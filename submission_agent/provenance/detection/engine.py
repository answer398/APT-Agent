"""阶段 2.1：通用规则检测引擎与 rule_hits 持久化。"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import yaml

from submission_agent.provenance.detection.conditions import (
    check_required_fields,
    collect_missing_context_fields,
    evaluate_condition,
    validate_condition_tree,
)
from submission_agent.provenance.detection.external_kb import (
    ExternalRuleEngine,
    load_external_rule_engine,
)
from submission_agent.provenance.detection.matchers import _classify_anomalous_cert, get_matcher
from submission_agent.provenance.detection.models import (
    RuleDefinition,
    RuleEvalStats,
    RuleHit,
    RuleRunReport,
    RuleSetConfig,
)
from submission_agent.provenance.normalization.fields import decode_command_line
from submission_agent.provenance.storage.db import open_readonly_connection

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "configs" / "rules_v2.yaml"


def load_ruleset(path: Path | None = None) -> RuleSetConfig:
    """加载并静态校验 YAML 规则集（验证操作符、正则表达式与 matcher 名称）。"""
    rules_path = path or DEFAULT_RULES_PATH
    raw = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"规则集顶层必须为字典: {rules_path}")
    cfg = RuleSetConfig.model_validate(raw)

    seen_ids: set[str] = set()
    for rule in cfg.rules:
        if rule.id in seen_ids:
            raise ValueError(f"重复的 rule_id: {rule.id}")
        seen_ids.add(rule.id)
        if rule.condition is None and rule.matcher is None:
            raise ValueError(f"规则 {rule.id} 必须至少指定 condition 或 matcher")
        validate_condition_tree(rule.condition)
        if rule.matcher is not None:
            get_matcher(rule.matcher)
    return cfg


def _decode_json_dict(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def _basename(path: str | None) -> str:
    if not path:
        return ""
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()


_RFC5737_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def _is_private_ip_str(val: Any) -> bool:
    if not isinstance(val, str) or not val.strip():
        return False
    try:
        addr = ipaddress.ip_address(val.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in _RFC5737_TEST_NETS):
        return False
    return bool(addr.is_private or addr.is_loopback or addr.is_link_local)


def _build_edge_record(row: sqlite3.Row) -> dict[str, Any]:
    """将数据库联合查询行组装为规则求值上下文（只读派生解码/流/证书字段，不修改任何事实）。"""
    eattrs = _decode_json_dict(row["edge_attrs"])
    sattrs = _decode_json_dict(row["subject_attrs"])
    oattrs = _decode_json_dict(row["object_attrs"])
    s_name = row["subject_name"]
    o_name = row["object_name"]
    rel = str(row["relation"] or "")

    # 1. 静态只读预解码命令行（规则引擎共享，不修改原始 command_line）
    cmd = eattrs.get("command_line")
    if isinstance(cmd, str) and cmd:
        dec = decode_command_line(cmd)
        eattrs["has_encoded_command"] = dec.has_encoded
        eattrs["decoded_is_benign_readonly"] = dec.is_benign_readonly
        if dec.decoded_text:
            eattrs["decoded_command_line"] = dec.decoded_text
            eattrs["effective_command_line"] = f"{cmd}\n{dec.decoded_text}"
        else:
            eattrs["effective_command_line"] = cmd

    # 2. 注册表值兼容回填（支持 ECAR 将值存放在 object.attrs.registry_value 的旧库）
    if rel == "MODIFY_REGISTRY" and not eattrs.get("details") and oattrs.get("registry_value"):
        eattrs["details"] = oattrs["registry_value"]

    # 3. 网络连接五元组与方向兼容回填（支持 Zeek NETWORK_CONNECT 的 attrs.flow 及端点对象）
    if rel in ("CONNECT", "CONNECT_ATTEMPT", "NETWORK_CONNECT"):
        flow_sub = eattrs.get("flow") if isinstance(eattrs.get("flow"), dict) else {}
        if not eattrs.get("src_ip"):
            eattrs["src_ip"] = flow_sub.get("src_ip") or sattrs.get("ip") or oattrs.get("src_ip")
        if eattrs.get("src_port") is None:
            sp = flow_sub.get("src_port")
            if sp is None:
                sp = sattrs.get("port") if sattrs.get("port") is not None else oattrs.get("src_port")
            if sp is not None:
                eattrs["src_port"] = sp
        if not eattrs.get("dst_ip"):
            eattrs["dst_ip"] = flow_sub.get("dst_ip") or oattrs.get("ip") or oattrs.get("dst_ip")
        if eattrs.get("dst_port") is None:
            dp = flow_sub.get("dst_port")
            if dp is None:
                dp = oattrs.get("port") if oattrs.get("port") is not None else oattrs.get("dst_port")
            if dp is not None:
                eattrs["dst_port"] = dp
        if not eattrs.get("proto"):
            eattrs["proto"] = flow_sub.get("proto") or oattrs.get("proto") or sattrs.get("proto")
        if not eattrs.get("direction"):
            if eattrs.get("local_orig") is True and eattrs.get("local_resp") is False:
                eattrs["direction"] = "outbound"
            elif eattrs.get("local_orig") is False and eattrs.get("local_resp") is True:
                eattrs["direction"] = "inbound"
            elif _is_private_ip_str(eattrs.get("src_ip")) and eattrs.get("dst_ip") and not _is_private_ip_str(eattrs.get("dst_ip")):
                eattrs["direction"] = "outbound"

    # 4. TLS 证书异常只读派生标记
    if rel == "CERT_OBSERVED":
        creasons = _classify_anomalous_cert(eattrs)
        eattrs["cert_has_bare_ip_cn"] = "bare_ip_cn" in creasons
        eattrs["cert_is_self_signed_leaf"] = "self_signed_leaf" in creasons
        eattrs["cert_validation_failed"] = "cert_validation_failed" in creasons

    return {
        "edge": {
            "edge_id": row["edge_id"],
            "relation": row["relation"],
            "outcome": row["outcome"],
            "resolution_status": row["resolution_status"],
            "start_us": row["start_us"],
            "end_us": row["end_us"],
            "host_id": row["host_id"],
            "user_id": row["user_id"],
            "session_id": row["session_id"],
            "flow_id": row["flow_id"],
        },
        "attrs": eattrs,
        "subject": {
            "entity_id": row["subject_id"],
            "type": row["subject_type"],
            "canonical_key": row["subject_key"],
            "display_name": s_name,
            "basename": _basename(s_name),
            "attrs": sattrs,
        },
        "object": {
            "entity_id": row["object_id"],
            "type": row["object_type"],
            "canonical_key": row["object_key"],
            "display_name": o_name,
            "basename": _basename(o_name),
            "attrs": oattrs,
        },
    }


def _fetch_evidence_map(
    conn: sqlite3.Connection,
    edge_ids: set[int],
) -> dict[int, list[str]]:
    if not edge_ids:
        return {}
    ev_map: dict[int, list[str]] = {}
    sorted_ids = sorted(edge_ids)
    chunk_size = 500
    for i in range(0, len(sorted_ids), chunk_size):
        chunk = sorted_ids[i : i + chunk_size]
        placeholders = ",".join("?" for _ in chunk)
        rows = conn.execute(
            f"SELECT edge_id, physical_id FROM edge_evidence "
            f"WHERE edge_id IN ({placeholders}) ORDER BY edge_id, physical_id;",
            chunk,
        ).fetchall()
        for r in rows:
            ev_map.setdefault(r["edge_id"], []).append(r["physical_id"])
    return ev_map


def _persist_rule_hits(
    db_path: Path,
    feature_version: str,
    hits: list[RuleHit],
    *,
    busy_timeout_ms: int = 5000,
    batch_size: int = 5000,
) -> None:
    """按 feature_version 将规则命中写入 rule_hits 表，不触碰任何原始事实表。"""
    conn = sqlite3.connect(str(db_path.resolve()))
    try:
        conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)};")
        conn.execute("PRAGMA foreign_keys=ON;")
        with conn:
            conn.execute(
                "DELETE FROM rule_hits WHERE feature_version = ?;",
                (feature_version,),
            )
            rows = [
                (
                    feature_version,
                    h.anchor_edge_id,
                    h.rule_id,
                    h.severity,
                    json.dumps(h.detail_dict(), ensure_ascii=False, separators=(",", ":")),
                )
                for h in hits
            ]
            for i in range(0, len(rows), batch_size):
                conn.executemany(
                    "INSERT INTO rule_hits (feature_version, edge_id, rule_id, severity, detail_json) "
                    "VALUES (?, ?, ?, ?, ?);",
                    rows[i : i + batch_size],
                )
    finally:
        conn.close()


def run_rule_detection(
    db_path: Path,
    *,
    rules_path: Path | None = None,
    ruleset: RuleSetConfig | None = None,
    feature_version: str = "v1",
    persist: bool = True,
    output_report_path: Path | None = None,
    busy_timeout_ms: int = 5000,
    enable_external_kb: bool | None = None,
    external_rules_path: Path | None = None,
) -> tuple[list[RuleHit], RuleRunReport]:
    """在已发布的事实库上执行通用规则检测（核心规则集 + 可选预编译外部规则与威胁知识库）。"""
    t_total = time.monotonic()
    cfg = ruleset or load_ruleset(rules_path)
    enabled_rules = [r for r in cfg.rules if r.enabled]

    # 默认在未传入自定义 ruleset / 旧版 v1 规则路径时自动启用外部结构化规则包（支持显式开关消融对比）
    if enable_external_kb is None:
        use_external = ruleset is None and (
            rules_path is None or cfg.ruleset_version != "v1"
        )
    else:
        use_external = enable_external_kb
    ext_engine: ExternalRuleEngine | None = (
        load_external_rule_engine(str(external_rules_path) if external_rules_path else None)
        if use_external
        else None
    )

    conn = open_readonly_connection(db_path, busy_timeout_ms=busy_timeout_ms)
    try:
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta;").fetchall()}
        scenario_id = meta.get("scenario_id", db_path.parent.name)
        build_id = meta.get("build_id", "unknown")

        # 将声明式规则按 relation 分组，每种 relation 只扫描一次索引（同步复用执行外部规则库）
        declarative_by_rel: dict[str, list[RuleDefinition]] = {}
        sequence_rules: list[RuleDefinition] = []
        stats_by_rule: dict[str, RuleEvalStats] = {}

        for rule in enabled_rules:
            stats_by_rule[rule.id] = RuleEvalStats(
                rule_id=rule.id,
                rule_version=rule.version,
                family=rule.family,
                severity=rule.severity,
                applicable_relations=list(rule.relation),
            )
            if rule.matcher is not None:
                sequence_rules.append(rule)
            else:
                for rel in rule.relation:
                    declarative_by_rel.setdefault(rel, []).append(rule)

        scan_relations = set(declarative_by_rel)
        if ext_engine is not None:
            scan_relations |= ext_engine.supported_relations

        hits: list[RuleHit] = []
        seen_pair: set[tuple[int, str]] = set()
        ext_stats: dict[str, RuleEvalStats] = {}

        # 1. 执行声明式规则 + 外部结构化知识库/Sigma（按 relation 走 edge_by_relation 索引，单遍扫描）
        for rel in sorted(scan_relations):
            rules_for_rel = declarative_by_rel.get(rel, [])
            t_rel_start = time.perf_counter()
            cursor = conn.execute(
                "SELECT e.edge_id, e.relation, e.subject_id, e.object_id, e.start_us, e.end_us, "
                "       e.host_id, e.user_id, e.session_id, e.flow_id, e.outcome, "
                "       e.resolution_status, e.attrs_json AS edge_attrs, "
                "       s.type AS subject_type, s.canonical_key AS subject_key, "
                "       s.display_name AS subject_name, s.attrs_json AS subject_attrs, "
                "       o.type AS object_type, o.canonical_key AS object_key, "
                "       o.display_name AS object_name, o.attrs_json AS object_attrs "
                "FROM edges e "
                "JOIN entities s ON s.entity_id = e.subject_id "
                "JOIN entities o ON o.entity_id = e.object_id "
                "WHERE e.relation = ?;",
                (rel,),
            )
            rel_edges_scanned = 0
            for row in cursor:
                rel_edges_scanned += 1
                record = _build_edge_record(row)
                eid = row["edge_id"]
                for rule in rules_for_rel:
                    st = stats_by_rule[rule.id]
                    st.evaluated_edges += 1
                    missing_req = check_required_fields(record, rule.required_fields)
                    if missing_req:
                        st.not_applicable_count += 1
                        continue
                    matched, matched_fields = evaluate_condition(record, rule.condition)
                    if matched and (eid, rule.id) not in seen_pair:
                        seen_pair.add((eid, rule.id))
                        st.hit_count += 1
                        hits.append(
                            RuleHit(
                                feature_version=feature_version,
                                rule_id=rule.id,
                                rule_version=rule.version,
                                family=rule.family,
                                anchor_edge_id=eid,
                                severity=rule.severity,
                                rationale=rule.rationale,
                                support_edge_ids=[],
                                matched_fields=matched_fields,
                                time_delta_seconds=None,
                                missing_fields=collect_missing_context_fields(
                                    record, rule.context_fields
                                ),
                            )
                        )
                if ext_engine is not None:
                    ext_hits = ext_engine.evaluate_edge(record, feature_version=feature_version)
                    for eh in ext_hits:
                        key = (eh.anchor_edge_id, eh.rule_id)
                        if key in seen_pair:
                            continue
                        seen_pair.add(key)
                        hits.append(eh)
                        est = ext_stats.get(eh.rule_id)
                        if est is None:
                            est = RuleEvalStats(
                                rule_id=eh.rule_id,
                                rule_version=eh.rule_version,
                                family=eh.family,
                                severity=eh.severity,
                                applicable_relations=[rel],
                            )
                            ext_stats[eh.rule_id] = est
                        est.evaluated_edges += 1
                        est.hit_count += 1
            rel_elapsed_ms = (time.perf_counter() - t_rel_start) * 1000.0
            if rules_for_rel and rel_edges_scanned > 0:
                share_ms = rel_elapsed_ms / len(rules_for_rel)
                for rule in rules_for_rel:
                    stats_by_rule[rule.id].elapsed_ms += share_ms

        # 2. 执行局部序列匹配规则（基于索引查询）
        for rule in sequence_rules:
            st = stats_by_rule[rule.id]
            t0 = time.perf_counter()
            matcher_fn = get_matcher(rule.matcher or "")
            seq_matches = matcher_fn(conn, rule)
            st.elapsed_ms += (time.perf_counter() - t0) * 1000.0
            for sm in seq_matches:
                st.evaluated_edges += 1
                key = (sm.anchor_edge_id, rule.id)
                if key in seen_pair:
                    continue
                seen_pair.add(key)
                st.hit_count += 1
                hits.append(
                    RuleHit(
                        feature_version=feature_version,
                        rule_id=rule.id,
                        rule_version=rule.version,
                        family=rule.family,
                        anchor_edge_id=sm.anchor_edge_id,
                        severity=rule.severity,
                        rationale=rule.rationale,
                        support_edge_ids=list(sm.support_edge_ids),
                        matched_fields=dict(sm.matched_fields),
                        time_delta_seconds=sm.time_delta_seconds,
                        missing_fields=list(sm.missing_fields),
                    )
                )

        # 3. 为全部命中补齐可追溯的原始证据 Physical ID
        all_edge_ids: set[int] = set()
        for h in hits:
            all_edge_ids.add(h.anchor_edge_id)
            all_edge_ids.update(h.support_edge_ids)
        ev_map = _fetch_evidence_map(conn, all_edge_ids)
        for h in hits:
            pids: list[str] = list(ev_map.get(h.anchor_edge_id, []))
            for seid in h.support_edge_ids:
                for pid in ev_map.get(seid, []):
                    if pid not in pids:
                        pids.append(pid)
            h.evidence_physical_ids = pids
    finally:
        conn.close()

    # 稳定排序：高严重度优先，其次按 edge_id 与 rule_id
    hits.sort(key=lambda h: (-h.severity, h.anchor_edge_id, h.rule_id))

    if persist:
        _persist_rule_hits(db_path, feature_version, hits, busy_timeout_ms=busy_timeout_ms)

    hits_by_family: dict[str, int] = {}
    for h in hits:
        hits_by_family[h.family] = hits_by_family.get(h.family, 0) + 1

    rule_stats_list = []
    for r in enabled_rules:
        st = stats_by_rule[r.id]
        st.elapsed_ms = round(st.elapsed_ms, 2)
        rule_stats_list.append(st)
    for rid in sorted(ext_stats):
        est = ext_stats[rid]
        est.elapsed_ms = round(est.elapsed_ms, 2)
        rule_stats_list.append(est)

    ext_rule_cnt = ext_engine.sigma_rule_count + 8 if ext_engine is not None else 0
    report = RuleRunReport(
        scenario_id=scenario_id,
        build_id=build_id,
        ruleset_version=(
            f"{cfg.ruleset_version}+{ext_engine.pack_version}"
            if ext_engine is not None
            else cfg.ruleset_version
        ),
        feature_version=feature_version,
        total_rules=len(cfg.rules) + ext_rule_cnt,
        enabled_rules=len(enabled_rules) + ext_rule_cnt,
        total_hits=len(hits),
        distinct_hit_edges=len({h.anchor_edge_id for h in hits}),
        hits_by_family=hits_by_family,
        rule_stats=rule_stats_list,
        persisted=persist,
        elapsed_seconds=round(time.monotonic() - t_total, 3),
    )

    if output_report_path is not None:
        report.write_json(output_report_path)

    return hits, report
