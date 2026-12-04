"""阶段 1.5：端到端阶段 1 建库流水线（文件级多进程并发解析、临时库批量写入与原子发布）。"""

from __future__ import annotations

import gc
import hashlib
import json
import multiprocessing
import pickle
import shutil
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.provenance.config import AppConfig, load_config
from submission_agent.provenance.ingestion.index import load_scenario_index
from submission_agent.provenance.normalization.dedup import deduplicate_and_stitch
from submission_agent.provenance.normalization.entities import EntityRegistry
from submission_agent.provenance.normalization.models import ObservationCandidate
from submission_agent.provenance.normalization.parsers import iter_parsed_file_records
from submission_agent.provenance.storage.db import (
    SCHEMA_VERSION,
    create_fts5_table,
    create_secondary_indexes,
    init_schema,
    open_writer_connection,
    verify_and_finalize_db,
)
from submission_agent.provenance.storage.repository import ProvenanceRepository

# 自动启用多进程并发解析的最小输入字节门槛（避免小型单测被进程启动开销拖慢）
_AUTO_PARALLEL_MIN_TOTAL_BYTES = 512 * 1024
_FTS_ATTR_KEYS = (
    "command_line",
    "query",
    "query_name",
    "uri",
    "host",
    "server_name",
    "filename",
    "message",
    "subject",
)
_INSERT_RAW_SQL = (
    "INSERT INTO raw_evidence(physical_id, filepath, record_index, source, host, "
    "observed_us, raw_text, raw_hash, parse_status, parse_error) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);"
)


_SQLITE_INT64_MIN = -(1 << 63)
_SQLITE_INT64_MAX = (1 << 63) - 1
_GC_LOCK = threading.Lock()
_GC_SUPPRESS_DEPTH = 0
_GC_RESTORE_ENABLED = False


def _suppress_gc_enter() -> bool:
    """线程安全地暂停循环 GC（引用计数仍即时回收无环对象）。"""
    global _GC_SUPPRESS_DEPTH, _GC_RESTORE_ENABLED
    with _GC_LOCK:
        if _GC_SUPPRESS_DEPTH == 0:
            _GC_RESTORE_ENABLED = gc.isenabled()
            if _GC_RESTORE_ENABLED:
                gc.disable()
        _GC_SUPPRESS_DEPTH += 1
        return True


def _suppress_gc_exit() -> None:
    global _GC_SUPPRESS_DEPTH, _GC_RESTORE_ENABLED
    should_collect = False
    with _GC_LOCK:
        if _GC_SUPPRESS_DEPTH > 0:
            _GC_SUPPRESS_DEPTH -= 1
        if _GC_SUPPRESS_DEPTH == 0 and _GC_RESTORE_ENABLED:
            gc.enable()
            _GC_RESTORE_ENABLED = False
            should_collect = True
    if should_collect:
        gc.collect()


def _clamp_sqlite_int(val: Any) -> int | None:
    """防止极端时间戳/PID/端口超出 SQLite 64 位有符号整数上限导致 OverflowError。"""
    if val is None or isinstance(val, bool):
        return None
    if type(val) is int:
        return val if _SQLITE_INT64_MIN <= val <= _SQLITE_INT64_MAX else None
    try:
        iv = int(val)
    except (TypeError, ValueError, OverflowError):
        return None
    return iv if _SQLITE_INT64_MIN <= iv <= _SQLITE_INT64_MAX else None


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _dumps_dict(val: dict[str, Any] | None) -> str:
    if not val:
        return "{}"
    return json.dumps(val, ensure_ascii=False, separators=(",", ":"))


def _dumps_list(val: list[Any] | None) -> str:
    if not val:
        return "[]"
    return json.dumps(val, ensure_ascii=False, separators=(",", ":"))


def _iter_batches(items: Iterable[Any], size: int) -> Iterator[list[Any]]:
    batch: list[Any] = []
    for item in items:
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


def _executemany_single_tx(
    conn: sqlite3.Connection,
    sql: str,
    rows: Iterable[tuple[Any, ...]],
    batch_size: int,
) -> None:
    """在单事务内分批执行 executemany，既控内存峰值又避免数百次碎事务提交。"""
    with conn:
        for chunk in _iter_batches(rows, batch_size):
            conn.executemany(sql, chunk)


def _parse_file_worker(
    filepath: str,
    disk_path_str: str,
    pos_map: dict[int, tuple[str, ...]],
    raw_stage_path_str: str,
    raw_chunk_size: int = 5000,
    strict_xml: bool = True,
) -> tuple[str, int, int, int, list[ObservationCandidate], str]:
    """子进程单文件单遍解析 worker。

    raw_evidence 行按块落盘到临时暂存文件，避免海量 raw_text 集中通过进程管道造成 IPC 内存峰值；
    仅回传结构化观测列表，并剔除后续建库已不使用的冗余原始载荷字典（event_data/properties）。
    """
    disk_path = Path(disk_path_str)
    stage_path = Path(raw_stage_path_str)
    observations: list[ObservationCandidate] = []
    raw_chunk: list[tuple[Any, ...]] = []
    seen_local_pids: set[str] = set()
    parse_ok = 0
    parse_partial = 0
    parse_error = 0

    with stage_path.open("wb") as stage_f:
        for raw, cands in iter_parsed_file_records(
            filepath, disk_path, pos_map, strict_xml=strict_xml
        ):
            obs_status = "OK"
            if any(c.parse_status == "ERROR" for c in cands):
                obs_status = "ERROR"
                parse_error += 1
            elif any(c.parse_status == "PARTIAL" for c in cands):
                obs_status = "PARTIAL"
                parse_partial += 1
            else:
                parse_ok += 1

            first_ts = _clamp_sqlite_int(cands[0].observed_us) if cands else None
            first_host = cands[0].host_key if cands else None
            rhash = _sha256_text(raw.raw_text)

            for c in cands:
                # 建库阶段在 edges.attrs_json 写入前同样会剔除 event_data/properties，
                # 在 worker 侧提前移除可显著降低 IPC 序列化开销与主进程内存峰值。
                c.attributes.pop("event_data", None)
                c.attributes.pop("properties", None)
            observations.extend(cands)

            for pid in raw.physical_ids:
                if pid in seen_local_pids:
                    continue
                seen_local_pids.add(pid)
                raw_chunk.append(
                    (
                        pid,
                        raw.filepath,
                        _clamp_sqlite_int(raw.record_index),
                        raw.source,
                        first_host,
                        first_ts,
                        raw.raw_text,
                        rhash,
                        obs_status,
                        raw.parse_error,
                    )
                )
                if len(raw_chunk) >= raw_chunk_size:
                    pickle.dump(raw_chunk, stage_f, protocol=pickle.HIGHEST_PROTOCOL)
                    raw_chunk.clear()

        if raw_chunk:
            pickle.dump(raw_chunk, stage_f, protocol=pickle.HIGHEST_PROTOCOL)
            raw_chunk.clear()

    return filepath, parse_ok, parse_partial, parse_error, observations, raw_stage_path_str


def _ingest_staged_raw_file(
    conn: sqlite3.Connection,
    stage_path: Path,
    seen_raw_pids: set[str],
) -> None:
    """将单个 worker 的 raw_evidence 暂存分块流式写入 SQLite 并立即释放暂存文件。"""
    try:
        with conn:
            with stage_path.open("rb") as stage_f:
                while True:
                    try:
                        chunk: list[tuple[Any, ...]] = pickle.load(stage_f)
                    except EOFError:
                        break
                    if not chunk:
                        continue
                    # 跨文件 physical_id 理论上全局唯一，仍做去重兜底保持与单进程语义完全一致
                    filtered: list[tuple[Any, ...]] = []
                    for row in chunk:
                        pid = row[0]
                        if pid in seen_raw_pids:
                            continue
                        seen_raw_pids.add(pid)
                        filtered.append(row)
                    if filtered:
                        conn.executemany(_INSERT_RAW_SQL, filtered)
    finally:
        try:
            stage_path.unlink(missing_ok=True)
        except OSError:
            pass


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
    max_workers: int | None = None,
    strict_xml: bool = True,
    allow_partial_index: bool = False,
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
    tmp_stage_dir = work_dir / f".stage_{build_id}"
    report_path = work_dir / "build_report.json"

    stage_sec: dict[str, float] = {}
    batch_size = cfg.storage.batch_size

    # 1.1 加载索引
    t0 = time.monotonic()
    idx = load_scenario_index(resolved_scenario)
    index_sha = _sha256_file(idx.index_path)

    indexed_files = idx.indexed_files
    file_specs: list[tuple[str, Path, int]] = []
    missing_file_warnings: list[str] = []
    total_input_bytes = 0
    for fp in indexed_files:
        dp = idx.resolve_disk_path(fp)
        if not dp.is_file():
            if allow_partial_index:
                missing_file_warnings.append(f"indexed file missing on disk: {fp}")
                continue
            sz = 0
        else:
            sz = dp.stat().st_size
        total_input_bytes += sz
        file_specs.append((fp, dp, sz))

    requested_workers = (
        max(1, int(max_workers))
        if max_workers is not None
        else cfg.storage.resolved_ingest_workers()
    )
    use_parallel = (
        len(file_specs) > 1
        and requested_workers > 1
        and (max_workers is not None or total_input_bytes >= _AUTO_PARALLEL_MIN_TOTAL_BYTES)
    )
    effective_workers = min(requested_workers, len(file_specs)) if use_parallel else 1

    # 提前打开临时建库连接，使多进程解析阶段即可流式落盘 raw_evidence 并压低内存峰值
    if tmp_db_path.exists():
        tmp_db_path.unlink()
    conn = open_writer_connection(
        tmp_db_path,
        busy_timeout_ms=cfg.storage.busy_timeout_ms,
        bulk_build=True,
    )
    fts_ok = False
    integrity_ok = False
    integrity_errors: list[str] = []
    retained_in_db = 0
    raw_in_db = 0
    parse_ok = 0
    parse_partial = 0
    parse_error = 0
    observations: list[ObservationCandidate] = []
    seen_raw_pids: set[str] = set()
    published_ready = False
    # 阶段 1 建库期构造数十万无环临时对象，频繁触发 gen-2 循环 GC 会带来显著额外停顿；
    # 期间由引用计数即时回收无环对象，建库结束（含异常路径）在 finally 恢复 GC 并主动回收。
    _suppress_gc_enter()

    try:
        # 延迟 FTS5 建表至全部批量插入完成后统一构建
        init_schema(conn, enable_fts5=False)

        # 1.1 + 1.2 单遍流式读取、解析并流式写入 raw_evidence
        if use_parallel:
            tmp_stage_dir.mkdir(parents=True, exist_ok=True)
            # 按文件体积降序派发，优先消化大 sysmon.xml / security.xml / ecar.json 消除长尾
            dispatch_specs = sorted(file_specs, key=lambda item: (-item[2], item[0]))
            obs_by_file: dict[str, list[ObservationCandidate]] = {}

            # 显式使用 spawn 上下文，避免多线程调度器运行期间在 Linux 容器内 fork 导致死锁
            with ProcessPoolExecutor(
                max_workers=effective_workers,
                mp_context=multiprocessing.get_context("spawn"),
            ) as executor:
                future_map = {}
                for f_idx, (fp, dp, _sz) in enumerate(dispatch_specs):
                    stage_file = tmp_stage_dir / f"raw_{f_idx:04d}.pkl"
                    fut = executor.submit(
                        _parse_file_worker,
                        fp,
                        str(dp),
                        idx.get_file_positions(fp),
                        str(stage_file),
                        batch_size,
                        strict_xml,
                    )
                    future_map[fut] = fp

                for fut in as_completed(future_map):
                    fp = future_map[fut]
                    try:
                        fp, f_ok, f_partial, f_err, file_obs, stage_path_str = fut.result()
                    except Exception as exc:
                        if allow_partial_index:
                            missing_file_warnings.append(f"file parse skipped ({fp}): {exc}")
                            continue
                        raise
                    parse_ok += f_ok
                    parse_partial += f_partial
                    parse_error += f_err
                    obs_by_file[fp] = file_obs
                    _ingest_staged_raw_file(conn, Path(stage_path_str), seen_raw_pids)

            # 严格按 (filepath, record_index) 稳定顺序重排全部观测，保证 entity_id / edge_id 100% 确定性
            for fp in indexed_files:
                file_obs = obs_by_file.pop(fp, None)
                if file_obs:
                    observations.extend(file_obs)
        else:
            raw_chunk: list[tuple[Any, ...]] = []
            with conn:
                for fp, dp, _sz in file_specs:
                    pos_map = idx.get_file_positions(fp)
                    try:
                        for raw, cands in iter_parsed_file_records(
                            fp, dp, pos_map, strict_xml=strict_xml
                        ):
                            obs_status = "OK"
                            if any(c.parse_status == "ERROR" for c in cands):
                                obs_status = "ERROR"
                                parse_error += 1
                            elif any(c.parse_status == "PARTIAL" for c in cands):
                                obs_status = "PARTIAL"
                                parse_partial += 1
                            else:
                                parse_ok += 1

                            first_ts = _clamp_sqlite_int(cands[0].observed_us) if cands else None
                            first_host = cands[0].host_key if cands else None
                            rhash = _sha256_text(raw.raw_text)

                            for c in cands:
                                c.attributes.pop("event_data", None)
                                c.attributes.pop("properties", None)
                            observations.extend(cands)

                            for pid in raw.physical_ids:
                                if pid in seen_raw_pids:
                                    continue
                                seen_raw_pids.add(pid)
                                raw_chunk.append(
                                    (
                                        pid,
                                        raw.filepath,
                                        _clamp_sqlite_int(raw.record_index),
                                        raw.source,
                                        first_host,
                                        first_ts,
                                        raw.raw_text,
                                        rhash,
                                        obs_status,
                                        raw.parse_error,
                                    )
                                )
                                if len(raw_chunk) >= batch_size:
                                    conn.executemany(_INSERT_RAW_SQL, raw_chunk)
                                    raw_chunk.clear()
                    except Exception as exc:
                        if allow_partial_index:
                            missing_file_warnings.append(f"file parse skipped ({fp}): {exc}")
                            continue
                        raise
                if raw_chunk:
                    conn.executemany(_INSERT_RAW_SQL, raw_chunk)
                    raw_chunk.clear()

        seen_raw_pids.clear()
        stage_sec["read_and_parse"] = round(time.monotonic() - t0, 3)

        # 1.3 实体统一与进程生命周期
        t0 = time.monotonic()
        registry = EntityRegistry()
        resolved_obs, _ = registry.resolve_all(observations, scenario_id=resolved_scenario.name)
        observations.clear()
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

        # 1.5 批量单事务写入其余规范化表
        t0 = time.monotonic()

        # entities（先写 HOST 保证逻辑外键顺序，其余再写）
        host_ents = [e for e in registry.entities.values() if e.type == "HOST"]
        other_ents = [e for e in registry.entities.values() if e.type != "HOST"]
        _executemany_single_tx(
            conn,
            "INSERT INTO entities(entity_id, type, canonical_key, display_name, host_id, "
            "first_us, last_us, attrs_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
            (
                (
                    e.entity_id,
                    e.type,
                    e.canonical_key,
                    e.display_name,
                    e.host_id,
                    _clamp_sqlite_int(e.first_us),
                    _clamp_sqlite_int(e.last_us),
                    _dumps_dict(e.attrs),
                )
                for e in (*host_ents, *other_ents)
            ),
            batch_size,
        )

        # entity_aliases
        _executemany_single_tx(
            conn,
            "INSERT OR IGNORE INTO entity_aliases(entity_id, namespace, alias_key, "
            "valid_from_us, valid_to_us, status, basis_json) VALUES (?, ?, ?, ?, ?, ?, ?);",
            (
                (
                    a.entity_id,
                    a.namespace,
                    a.alias_key,
                    _clamp_sqlite_int(a.valid_from_us),
                    _clamp_sqlite_int(a.valid_to_us),
                    a.status,
                    _dumps_dict(a.basis),
                )
                for a in registry.aliases
            ),
            batch_size,
        )

        # process_instances
        _executemany_single_tx(
            conn,
            "INSERT INTO process_instances(entity_id, host_id, pid, start_us, end_us, "
            "upper_bound_us, image_key, parent_id, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);",
            (
                (
                    p.entity_id,
                    p.host_id,
                    _clamp_sqlite_int(p.pid),
                    _clamp_sqlite_int(p.start_us),
                    _clamp_sqlite_int(p.end_us),
                    _clamp_sqlite_int(p.upper_bound_us),
                    p.image_key,
                    p.parent_id,
                    p.status,
                )
                for p in registry.process_instances.values()
            ),
            batch_size,
        )

        # sessions
        _executemany_single_tx(
            conn,
            "INSERT INTO sessions(entity_id, host_id, logon_id, session_id_raw, generation, "
            "start_us, end_us, user_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
            (
                (
                    s.entity_id,
                    s.host_id,
                    s.logon_id,
                    s.session_id_raw,
                    _clamp_sqlite_int(s.generation),
                    _clamp_sqlite_int(s.start_us),
                    _clamp_sqlite_int(s.end_us),
                    s.user_id,
                )
                for s in registry.sessions.values()
            ),
            batch_size,
        )

        # file_versions
        _executemany_single_tx(
            conn,
            "INSERT INTO file_versions(file_entity_id, version_index, start_us, last_write_us, "
            "deleted_us, evidence_ids_json) VALUES (?, ?, ?, ?, ?, ?);",
            (
                (
                    fv.file_entity_id,
                    _clamp_sqlite_int(fv.version_index),
                    _clamp_sqlite_int(fv.start_us),
                    _clamp_sqlite_int(fv.last_write_us),
                    _clamp_sqlite_int(fv.deleted_us),
                    _dumps_list(fv.evidence_ids),
                )
                for versions in registry.file_versions.values()
                for fv in versions
            ),
            batch_size,
        )

        # ip_leases
        _executemany_single_tx(
            conn,
            "INSERT INTO ip_leases(ip, host_id, host_name, mac, valid_from_us, valid_to_us, "
            "evidence_ids_json) VALUES (?, ?, ?, ?, ?, ?, ?);",
            (
                (
                    ls.ip,
                    ls.host_id,
                    ls.host_name,
                    ls.mac,
                    _clamp_sqlite_int(ls.valid_from_us),
                    _clamp_sqlite_int(ls.valid_to_us),
                    _dumps_list(ls.physical_ids),
                )
                for ls in registry.ip_leases
            ),
            batch_size,
        )

        # flows
        _executemany_single_tx(
            conn,
            "INSERT INTO flows(flow_id, sensor, uid, src_ip, src_port, dst_ip, dst_port, "
            "proto, start_us, end_us, attrs_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
            (
                (
                    e.entity_id,
                    e.attrs.get("sensor"),
                    e.attrs.get("uid"),
                    e.attrs.get("src_ip"),
                    _clamp_sqlite_int(e.attrs.get("src_port")),
                    e.attrs.get("dst_ip"),
                    _clamp_sqlite_int(e.attrs.get("dst_port")),
                    e.attrs.get("proto"),
                    _clamp_sqlite_int(e.first_us),
                    _clamp_sqlite_int(e.last_us),
                    _dumps_dict(e.attrs),
                )
                for e in registry.entities.values()
                if e.type == "FLOW"
            ),
            batch_size,
        )

        # observations + observation_evidence
        _executemany_single_tx(
            conn,
            "INSERT INTO observations(observation_id, source, native_key, observed_us, "
            "start_us, precision_us, relation, fields_json, resolution_status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);",
            (
                (
                    o.obs_index,
                    o.source,
                    o.native_key,
                    _clamp_sqlite_int(o.observed_us),
                    _clamp_sqlite_int(o.start_us),
                    _clamp_sqlite_int(o.precision_us),
                    o.relation,
                    _dumps_dict(o.context),
                    o.resolution_status,
                )
                for o in resolved_obs
            ),
            batch_size,
        )
        _executemany_single_tx(
            conn,
            "INSERT OR IGNORE INTO observation_evidence(observation_id, physical_id) VALUES (?, ?);",
            (
                (o.obs_index, pid)
                for o in resolved_obs
                for pid in dict.fromkeys(o.physical_ids)
            ),
            batch_size,
        )

        # edges + edge_observations + edge_evidence
        def _iter_edge_rows() -> Iterator[tuple[Any, ...]]:
            for edge in dedup_res.edges:
                compact_attrs = {
                    k: v
                    for k, v in edge.attrs.items()
                    if k not in {"event_data", "properties"} and v is not None
                }
                yield (
                    edge.edge_id,
                    edge.relation,
                    edge.subject_id,
                    edge.object_id,
                    _clamp_sqlite_int(edge.start_us),
                    _clamp_sqlite_int(edge.end_us),
                    _clamp_sqlite_int(edge.observed_min_us),
                    _clamp_sqlite_int(edge.observed_max_us),
                    _clamp_sqlite_int(edge.precision_us),
                    edge.host_id,
                    edge.user_id,
                    edge.session_id,
                    edge.flow_id,
                    edge.outcome,
                    edge.resolution_status,
                    _dumps_dict(compact_attrs),
                )

        _executemany_single_tx(
            conn,
            "INSERT INTO edges(edge_id, relation, subject_id, object_id, start_us, end_us, "
            "observed_min_us, observed_max_us, precision_us, host_id, user_id, session_id, "
            "flow_id, outcome, resolution_status, attrs_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
            _iter_edge_rows(),
            batch_size,
        )
        _executemany_single_tx(
            conn,
            "INSERT OR IGNORE INTO edge_observations(edge_id, observation_id) VALUES (?, ?);",
            (
                (edge.edge_id, oi)
                for edge in dedup_res.edges
                for oi in edge.observation_indices
            ),
            batch_size,
        )
        _executemany_single_tx(
            conn,
            "INSERT OR IGNORE INTO edge_evidence(edge_id, physical_id, role, match_strength, basis_json) "
            "VALUES (?, ?, ?, ?, ?);",
            (
                (
                    edge.edge_id,
                    ev.physical_id,
                    ev.role,
                    ev.match_strength,
                    _dumps_dict(ev.basis),
                )
                for edge in dedup_res.edges
                for ev in edge.evidence
            ),
            batch_size,
        )

        # edge_links
        _executemany_single_tx(
            conn,
            "INSERT OR IGNORE INTO edge_links(from_edge_id, to_edge_id, link_type, strength, basis_json) "
            "VALUES (?, ?, ?, ?, ?);",
            (
                (
                    lk.from_edge_id,
                    lk.to_edge_id,
                    lk.link_type,
                    lk.strength,
                    _dumps_dict(lk.basis),
                )
                for lk in dedup_res.links
            ),
            batch_size,
        )

        # edge_groups + group_members
        _executemany_single_tx(
            conn,
            "INSERT INTO edge_groups(group_id, signature, relation, bucket_us, first_us, "
            "last_us, occurrence_count, stats_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
            (
                (
                    g.group_id,
                    g.signature,
                    g.relation,
                    _clamp_sqlite_int(g.bucket_us),
                    _clamp_sqlite_int(g.first_us),
                    _clamp_sqlite_int(g.last_us),
                    _clamp_sqlite_int(g.occurrence_count) or 0,
                    _dumps_dict(g.stats),
                )
                for g in dedup_res.groups
            ),
            batch_size,
        )
        _executemany_single_tx(
            conn,
            "INSERT OR IGNORE INTO group_members(group_id, edge_id) VALUES (?, ?);",
            (
                (g.group_id, eid)
                for g in dedup_res.groups
                for eid in g.member_edge_ids
            ),
            batch_size,
        )

        stage_sec["sqlite_write"] = round(time.monotonic() - t0, 3)

        # 批量插入完成后统一构建二级索引、FTS5 全文索引、ANALYZE 与完整性/外键校验
        t0 = time.monotonic()
        create_secondary_indexes(conn, analyze=False)

        if enable_fts5:
            fts_ok = create_fts5_table(conn)
            if fts_ok:
                entities_map = registry.entities

                def _iter_fts_rows() -> Iterator[tuple[int, str, str]]:
                    for edge in dedup_res.edges:
                        parts: list[str] = []
                        attrs = edge.attrs
                        for key in _FTS_ATTR_KEYS:
                            v = attrs.get(key)
                            if isinstance(v, str) and v:
                                parts.append(v)
                        subj_ent = entities_map.get(edge.subject_id)
                        obj_ent = entities_map.get(edge.object_id)
                        if subj_ent and subj_ent.display_name:
                            parts.append(subj_ent.display_name)
                        if obj_ent and obj_ent.display_name:
                            parts.append(obj_ent.display_name)
                        if parts:
                            yield (edge.edge_id, edge.relation, " ".join(parts))

                _executemany_single_tx(
                    conn,
                    "INSERT INTO edge_search_fts(edge_id, relation, search_text) VALUES (?, ?, ?);",
                    _iter_fts_rows(),
                    batch_size,
                )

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
        with conn:
            conn.executemany("INSERT INTO meta(key, value) VALUES (?, ?);", meta_rows)

        conn.execute("ANALYZE;")
        conn.commit()

        integrity_ok, integrity_errors = verify_and_finalize_db(conn)
        stage_sec["index_and_verify"] = round(time.monotonic() - t0, 3)

        # 核对落库物理 ID 覆盖率
        retained_in_db = conn.execute(
            "SELECT COUNT(DISTINCT physical_id) FROM edge_evidence;"
        ).fetchone()[0]
        raw_in_db = conn.execute("SELECT COUNT(*) FROM raw_evidence;").fetchone()[0]
        published_ready = True
    finally:
        conn.close()
        shutil.rmtree(tmp_stage_dir, ignore_errors=True)
        if not published_ready and tmp_db_path.exists():
            try:
                tmp_db_path.unlink()
            except OSError:
                pass
        _suppress_gc_exit()

    if missing_file_warnings:
        integrity_errors.extend(missing_file_warnings)

    missing_ids_count = max(0, idx.valid_count - raw_in_db)
    if raw_in_db != idx.valid_count:
        integrity_errors.append(
            f"raw_evidence count ({raw_in_db}) != valid_index_count ({idx.valid_count})"
        )
        if not (allow_partial_index and raw_in_db > 0):
            integrity_ok = False
    if retained_in_db != idx.valid_count:
        integrity_errors.append(
            f"edge_evidence distinct physical_id ({retained_in_db}) != valid_index_count ({idx.valid_count})"
        )
        if not (allow_partial_index and retained_in_db > 0):
            integrity_ok = False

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
