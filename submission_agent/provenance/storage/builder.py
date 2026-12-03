"""阶段 1.5：端到端阶段 1 建库流水线（临时库批量事务写入、完整性校验与原子发布）。"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.provenance.config import AppConfig, load_config
from submission_agent.provenance.ingestion.index import load_scenario_index
from submission_agent.provenance.ingestion.reader import iter_records
from submission_agent.provenance.normalization.dedup import deduplicate_and_stitch
from submission_agent.provenance.normalization.entities import EntityRegistry
from submission_agent.provenance.normalization.models import ObservationCandidate
from submission_agent.provenance.normalization.parsers import parse_record
from submission_agent.provenance.storage.db import (
    SCHEMA_VERSION,
    create_secondary_indexes,
    init_schema,
    open_writer_connection,
    verify_and_finalize_db,
)
from submission_agent.provenance.storage.repository import ProvenanceRepository


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _chunks(items: list[Any], size: int):
    for i in range(0, len(items), size):
        yield items[i : i + size]


@dataclass
class BuildReport:
    """阶段 1 发布质量报告（对照开发文档 1.5 节）。"""

    scenario_id: str
    build_id: str
    db_path: str
    db_size_bytes: int = 0
    schema_version: str = SCHEMA_VERSION
    parser_version: str = "v1"
    config_hash: str = ""
    index_sha256: str = ""
    fts5_enabled: bool = False
    index_count: int = 0
    bound_count: int = 0
    parse_ok: int = 0
    parse_partial: int = 0
    parse_error: int = 0
    missing_ids_count: int = 0
    duplicate_locations_count: int = 0
    entities: int = 0
    aliases: int = 0
    observations: int = 0
    atomic_edges: int = 0
    edge_links: int = 0
    groups: int = 0
    retained_physical_ids: int = 0
    integrity_ok: bool = False
    integrity_errors: list[str] = field(default_factory=list)
    explain_plans: dict[str, list[str]] = field(default_factory=dict)
    query_benchmark: dict[str, dict[str, float]] = field(default_factory=dict)
    stage_seconds: dict[str, float] = field(default_factory=dict)
    elapsed_seconds: float = 0.0
    status: str = "FAILED"  # PUBLISHED / FAILED

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def write_json(self, output_path: Path) -> None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = output_path.with_suffix(output_path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        tmp.replace(output_path)


def build_scenario_db(
    scenario_dir: Path,
    work_dir: Path,
    *,
    config: AppConfig | None = None,
    enable_fts5: bool = True,
    run_benchmark: bool = True,
) -> BuildReport:
    """执行完整阶段 1（1.1 -> 1.2 -> 1.3 -> 1.4 -> 1.5），校验通过后原子发布 provenance.sqlite。"""
    t_total = time.monotonic()
    cfg = config or load_config()
    resolved_scenario = scenario_dir.resolve()
    work_dir = work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)

    build_id = uuid.uuid4().hex[:12]
    final_db_path = work_dir / "provenance.sqlite"
    tmp_db_path = work_dir / f"provenance.{build_id}.tmp.sqlite"
    report_path = work_dir / "build_report.json"

    stage_sec: dict[str, float] = {}
    batch_size = cfg.storage.batch_size

    # 1.1 加载索引
    t0 = time.monotonic()
    idx = load_scenario_index(resolved_scenario)
    index_sha = _sha256_file(idx.index_path)

    # 1.1 + 1.2 流式读取原始记录并解析为 ObservationCandidate
    raw_rows: list[tuple[Any, ...]] = []
    seen_raw_pids: set[str] = set()
    observations: list[ObservationCandidate] = []
    parse_ok = 0
    parse_partial = 0
    parse_error = 0

    for fp in idx.indexed_files:
        for raw in iter_records(fp, idx):
            cands = parse_record(raw)
            observations.extend(cands)
            obs_status = "OK"
            if any(c.parse_status == "ERROR" for c in cands):
                obs_status = "ERROR"
                parse_error += 1
            elif any(c.parse_status == "PARTIAL" for c in cands):
                obs_status = "PARTIAL"
                parse_partial += 1
            else:
                parse_ok += 1

            first_ts = cands[0].observed_us if cands else None
            first_host = cands[0].host_key if cands else None
            rhash = _sha256_text(raw.raw_text)
            for pid in raw.physical_ids:
                if pid in seen_raw_pids:
                    continue
                seen_raw_pids.add(pid)
                raw_rows.append(
                    (
                        pid,
                        raw.filepath,
                        raw.record_index,
                        raw.source,
                        first_host,
                        first_ts,
                        raw.raw_text,
                        rhash,
                        obs_status,
                        raw.parse_error,
                    )
                )
    stage_sec["read_and_parse"] = round(time.monotonic() - t0, 3)

    # 1.3 实体统一与进程生命周期
    t0 = time.monotonic()
    registry = EntityRegistry()
    resolved_obs, _ = registry.resolve_all(observations, scenario_id=resolved_scenario.name)
    stage_sec["entity_resolution"] = round(time.monotonic() - t0, 3)

    # 1.4 去重、跨源缝合与聚合
    t0 = time.monotonic()
    dedup_res = deduplicate_and_stitch(
        resolved_obs,
        registry,
        scenario_id=resolved_scenario.name,
        group_window_seconds=cfg.normalization.group_window_seconds,
    )
    stage_sec["dedup_and_stitch"] = round(time.monotonic() - t0, 3)

    # 1.5 写入临时 SQLite
    t0 = time.monotonic()
    if tmp_db_path.exists():
        tmp_db_path.unlink()
    conn = open_writer_connection(tmp_db_path, busy_timeout_ms=cfg.storage.busy_timeout_ms)
    try:
        fts_ok = init_schema(conn, enable_fts5=enable_fts5)

        meta_rows = [
            ("scenario_id", resolved_scenario.name),
            ("build_id", build_id),
            ("schema_version", SCHEMA_VERSION),
            ("parser_version", cfg.parser_version),
            ("config_version", cfg.config_version),
            ("config_hash", cfg.config_hash()),
            ("index_sha256", index_sha),
            ("fts5_enabled", "true" if fts_ok else "false"),
        ]
        conn.executemany("INSERT INTO meta(key, value) VALUES (?, ?);", meta_rows)
        conn.commit()

        # raw_evidence
        for chunk in _chunks(raw_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT INTO raw_evidence(physical_id, filepath, record_index, source, host, "
                    "observed_us, raw_text, raw_hash, parse_status, parse_error) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
                    chunk,
                )

        # entities (先写 HOST 保证外键顺序，其余再写)
        host_ents = [e for e in registry.entities.values() if e.type == "HOST"]
        other_ents = [e for e in registry.entities.values() if e.type != "HOST"]
        ent_rows = [
            (
                e.entity_id,
                e.type,
                e.canonical_key,
                e.display_name,
                e.host_id,
                e.first_us,
                e.last_us,
                json.dumps(e.attrs, ensure_ascii=False, separators=(",", ":")),
            )
            for e in (*host_ents, *other_ents)
        ]
        for chunk in _chunks(ent_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT INTO entities(entity_id, type, canonical_key, display_name, host_id, "
                    "first_us, last_us, attrs_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                    chunk,
                )

        # entity_aliases
        alias_rows = [
            (
                a.entity_id,
                a.namespace,
                a.alias_key,
                a.valid_from_us,
                a.valid_to_us,
                a.status,
                json.dumps(a.basis, ensure_ascii=False, separators=(",", ":")),
            )
            for a in registry.aliases
        ]
        for chunk in _chunks(alias_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT OR IGNORE INTO entity_aliases(entity_id, namespace, alias_key, "
                    "valid_from_us, valid_to_us, status, basis_json) VALUES (?, ?, ?, ?, ?, ?, ?);",
                    chunk,
                )

        # process_instances
        proc_rows = [
            (
                p.entity_id,
                p.host_id,
                p.pid,
                p.start_us,
                p.end_us,
                p.upper_bound_us,
                p.image_key,
                p.parent_id,
                p.status,
            )
            for p in registry.process_instances.values()
        ]
        for chunk in _chunks(proc_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT INTO process_instances(entity_id, host_id, pid, start_us, end_us, "
                    "upper_bound_us, image_key, parent_id, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);",
                    chunk,
                )

        # sessions
        sess_rows = [
            (
                s.entity_id,
                s.host_id,
                s.logon_id,
                s.session_id_raw,
                s.generation,
                s.start_us,
                s.end_us,
                s.user_id,
            )
            for s in registry.sessions.values()
        ]
        for chunk in _chunks(sess_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT INTO sessions(entity_id, host_id, logon_id, session_id_raw, generation, "
                    "start_us, end_us, user_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                    chunk,
                )

        # file_versions
        fv_rows = [
            (
                fv.file_entity_id,
                fv.version_index,
                fv.start_us,
                fv.last_write_us,
                fv.deleted_us,
                json.dumps(fv.evidence_ids, ensure_ascii=False, separators=(",", ":")),
            )
            for versions in registry.file_versions.values()
            for fv in versions
        ]
        for chunk in _chunks(fv_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT INTO file_versions(file_entity_id, version_index, start_us, last_write_us, "
                    "deleted_us, evidence_ids_json) VALUES (?, ?, ?, ?, ?, ?);",
                    chunk,
                )

        # ip_leases
        lease_rows = [
            (
                ls.ip,
                ls.host_id,
                ls.host_name,
                ls.mac,
                ls.valid_from_us,
                ls.valid_to_us,
                json.dumps(ls.physical_ids, ensure_ascii=False, separators=(",", ":")),
            )
            for ls in registry.ip_leases
        ]
        for chunk in _chunks(lease_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT INTO ip_leases(ip, host_id, host_name, mac, valid_from_us, valid_to_us, "
                    "evidence_ids_json) VALUES (?, ?, ?, ?, ?, ?, ?);",
                    chunk,
                )

        # flows
        flow_rows = [
            (
                e.entity_id,
                e.attrs.get("sensor"),
                e.attrs.get("uid"),
                e.attrs.get("src_ip"),
                e.attrs.get("src_port"),
                e.attrs.get("dst_ip"),
                e.attrs.get("dst_port"),
                e.attrs.get("proto"),
                e.first_us,
                e.last_us,
                json.dumps(e.attrs, ensure_ascii=False, separators=(",", ":")),
            )
            for e in registry.entities.values()
            if e.type == "FLOW"
        ]
        for chunk in _chunks(flow_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT INTO flows(flow_id, sensor, uid, src_ip, src_port, dst_ip, dst_port, "
                    "proto, start_us, end_us, attrs_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
                    chunk,
                )

        # observations + observation_evidence
        obs_rows = [
            (
                o.obs_index,
                o.source,
                o.native_key,
                o.observed_us,
                o.start_us,
                o.precision_us,
                o.relation,
                json.dumps(o.context, ensure_ascii=False, separators=(",", ":")),
                o.resolution_status,
            )
            for o in resolved_obs
        ]
        obs_ev_rows = [
            (o.obs_index, pid)
            for o in resolved_obs
            for pid in dict.fromkeys(o.physical_ids)
        ]
        for chunk in _chunks(obs_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT INTO observations(observation_id, source, native_key, observed_us, "
                    "start_us, precision_us, relation, fields_json, resolution_status) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);",
                    chunk,
                )
        for chunk in _chunks(obs_ev_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT OR IGNORE INTO observation_evidence(observation_id, physical_id) VALUES (?, ?);",
                    chunk,
                )

        # edges + edge_observations + edge_evidence + FTS5
        edge_rows = []
        edge_obs_rows = []
        edge_ev_rows = []
        fts_rows = []

        for edge in dedup_res.edges:
            # 精简 attrs 避免把整份原始 event_data/properties 重复写入 edges
            compact_attrs = {
                k: v
                for k, v in edge.attrs.items()
                if k not in {"event_data", "properties"} and v is not None
            }
            edge_rows.append(
                (
                    edge.edge_id,
                    edge.relation,
                    edge.subject_id,
                    edge.object_id,
                    edge.start_us,
                    edge.end_us,
                    edge.observed_min_us,
                    edge.observed_max_us,
                    edge.precision_us,
                    edge.host_id,
                    edge.user_id,
                    edge.session_id,
                    edge.flow_id,
                    edge.outcome,
                    edge.resolution_status,
                    json.dumps(compact_attrs, ensure_ascii=False, separators=(",", ":")),
                )
            )
            for oi in edge.observation_indices:
                edge_obs_rows.append((edge.edge_id, oi))
            for ev in edge.evidence:
                edge_ev_rows.append(
                    (
                        edge.edge_id,
                        ev.physical_id,
                        ev.role,
                        ev.match_strength,
                        json.dumps(ev.basis, ensure_ascii=False, separators=(",", ":")),
                    )
                )
            if fts_ok:
                parts: list[str] = []
                for key in ("command_line", "query", "query_name", "uri", "host", "server_name", "filename", "message", "subject"):
                    v = compact_attrs.get(key)
                    if isinstance(v, str) and v:
                        parts.append(v)
                subj_ent = registry.entities.get(edge.subject_id)
                obj_ent = registry.entities.get(edge.object_id)
                if subj_ent and subj_ent.display_name:
                    parts.append(subj_ent.display_name)
                if obj_ent and obj_ent.display_name:
                    parts.append(obj_ent.display_name)
                if parts:
                    fts_rows.append((edge.edge_id, edge.relation, " ".join(parts)))

        for chunk in _chunks(edge_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT INTO edges(edge_id, relation, subject_id, object_id, start_us, end_us, "
                    "observed_min_us, observed_max_us, precision_us, host_id, user_id, session_id, "
                    "flow_id, outcome, resolution_status, attrs_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
                    chunk,
                )
        for chunk in _chunks(edge_obs_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT OR IGNORE INTO edge_observations(edge_id, observation_id) VALUES (?, ?);",
                    chunk,
                )
        for chunk in _chunks(edge_ev_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT OR IGNORE INTO edge_evidence(edge_id, physical_id, role, match_strength, basis_json) "
                    "VALUES (?, ?, ?, ?, ?);",
                    chunk,
                )
        if fts_ok and fts_rows:
            for chunk in _chunks(fts_rows, batch_size):
                with conn:
                    conn.executemany(
                        "INSERT INTO edge_search_fts(edge_id, relation, search_text) VALUES (?, ?, ?);",
                        chunk,
                    )

        # edge_links
        link_rows = [
            (
                lk.from_edge_id,
                lk.to_edge_id,
                lk.link_type,
                lk.strength,
                json.dumps(lk.basis, ensure_ascii=False, separators=(",", ":")),
            )
            for lk in dedup_res.links
        ]
        for chunk in _chunks(link_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT OR IGNORE INTO edge_links(from_edge_id, to_edge_id, link_type, strength, basis_json) "
                    "VALUES (?, ?, ?, ?, ?);",
                    chunk,
                )

        # edge_groups + group_members
        group_rows = [
            (
                g.group_id,
                g.signature,
                g.relation,
                g.bucket_us,
                g.first_us,
                g.last_us,
                g.occurrence_count,
                json.dumps(g.stats, ensure_ascii=False, separators=(",", ":")),
            )
            for g in dedup_res.groups
        ]
        gm_rows = [
            (g.group_id, eid)
            for g in dedup_res.groups
            for eid in g.member_edge_ids
        ]
        for chunk in _chunks(group_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT INTO edge_groups(group_id, signature, relation, bucket_us, first_us, "
                    "last_us, occurrence_count, stats_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                    chunk,
                )
        for chunk in _chunks(gm_rows, batch_size):
            with conn:
                conn.executemany(
                    "INSERT OR IGNORE INTO group_members(group_id, edge_id) VALUES (?, ?);",
                    chunk,
                )

        stage_sec["sqlite_write"] = round(time.monotonic() - t0, 3)

        # 建索引 + ANALYZE + 完整性检查 + WAL checkpoint
        t0 = time.monotonic()
        create_secondary_indexes(conn)
        integrity_ok, integrity_errors = verify_and_finalize_db(conn)
        stage_sec["index_and_verify"] = round(time.monotonic() - t0, 3)

        # 核对落库物理 ID 覆盖率
        retained_in_db = conn.execute(
            "SELECT COUNT(DISTINCT physical_id) FROM edge_evidence;"
        ).fetchone()[0]
        raw_in_db = conn.execute("SELECT COUNT(*) FROM raw_evidence;").fetchone()[0]
    finally:
        conn.close()

    missing_ids_count = max(0, idx.valid_count - raw_in_db)
    if raw_in_db != idx.valid_count:
        integrity_ok = False
        integrity_errors.append(f"raw_evidence count ({raw_in_db}) != valid_index_count ({idx.valid_count})")
    if retained_in_db != idx.valid_count:
        integrity_ok = False
        integrity_errors.append(f"edge_evidence distinct physical_id ({retained_in_db}) != valid_index_count ({idx.valid_count})")

    # 校验通过才原子发布；失败保留错误信息且不覆盖旧库
    explain_plans: dict[str, list[str]] = {}
    query_benchmark: dict[str, dict[str, float]] = {}
    status = "FAILED"
    db_size = 0

    if integrity_ok:
        tmp_db_path.replace(final_db_path)
        db_size = final_db_path.stat().st_size
        status = "PUBLISHED"
        with ProvenanceRepository(final_db_path, busy_timeout_ms=cfg.storage.busy_timeout_ms) as repo:
            explain_plans = repo.explain_core_queries()
            if run_benchmark:
                query_benchmark = repo.benchmark_queries()
    else:
        if tmp_db_path.exists():
            tmp_db_path.unlink()

    report = BuildReport(
        scenario_id=resolved_scenario.name,
        build_id=build_id,
        db_path=str(final_db_path),
        db_size_bytes=db_size,
        schema_version=SCHEMA_VERSION,
        parser_version=cfg.parser_version,
        config_hash=cfg.config_hash(),
        index_sha256=index_sha,
        fts5_enabled=fts_ok,
        index_count=idx.total_raw_entries,
        bound_count=raw_in_db,
        parse_ok=parse_ok,
        parse_partial=parse_partial,
        parse_error=parse_error,
        missing_ids_count=missing_ids_count,
        duplicate_locations_count=len(idx.duplicate_locations),
        entities=len(registry.entities),
        aliases=len(registry.aliases),
        observations=len(resolved_obs),
        atomic_edges=len(dedup_res.edges),
        edge_links=len(dedup_res.links),
        groups=len(dedup_res.groups),
        retained_physical_ids=retained_in_db,
        integrity_ok=integrity_ok,
        integrity_errors=integrity_errors,
        explain_plans=explain_plans,
        query_benchmark=query_benchmark,
        stage_seconds=stage_sec,
        elapsed_seconds=round(time.monotonic() - t_total, 3),
        status=status,
    )
    report.write_json(report_path)
    return report
