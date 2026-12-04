"""阶段 2.3：多池候选排名、分组配额、主机/规则多样性轮询与定向游标分页。

所有池配额、主机与关系覆盖均从当前场景事实库动态计算，不硬编码任何训练集主机名、
攻击类型或关系集合，确保面对未知 B 榜场景时的泛化性。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.provenance.config import DetectionConfig
from submission_agent.provenance.normalization.fields import enrich_compact_command_attrs
from submission_agent.provenance.storage.db import open_readonly_connection

POOL_ORDER: tuple[str, ...] = (
    "HIGH_RULE",
    "PATTERN",
    "EXECUTION",
    "FILE_CONFIG",
    "NETWORK",
    "AUTH",
    "EXPLORE",
)

# 通用关系到默认功能池的映射；任何未见新关系（如 B 榜未知事件）自动落入 EXPLORE 兜底
RELATION_TO_POOL: dict[str, str] = {
    "SPAWN": "EXECUTION",
    "EXEC_COMMAND_OBSERVED": "EXECUTION",
    "OPEN_PROCESS": "EXECUTION",
    "REMOTE_THREAD_CREATE": "EXECUTION",
    "CREATE_FILE": "FILE_CONFIG",
    "WRITE_FILE": "FILE_CONFIG",
    "READ_FILE": "FILE_CONFIG",
    "DELETE_FILE": "FILE_CONFIG",
    "LOAD_MODULE": "FILE_CONFIG",
    "MODIFY_REGISTRY": "FILE_CONFIG",
    "CREATE_SERVICE": "FILE_CONFIG",
    "MODIFY_SERVICE": "FILE_CONFIG",
    "SCHEDULED_TASK": "FILE_CONFIG",
    "WMI_EVENT": "FILE_CONFIG",
    "MODIFY_ACL": "FILE_CONFIG",
    "LOG_CLEARED": "FILE_CONFIG",
    "DEFENSE_IMPAIRMENT": "FILE_CONFIG",
    "CONNECT": "NETWORK",
    "CONNECT_ATTEMPT": "NETWORK",
    "NETWORK_CONNECT": "NETWORK",
    "FLOW_ALLOWED": "NETWORK",
    "PIPE_EVENT": "NETWORK",
    "SHARE_ACCESS": "NETWORK",
    "ALERT_EVENT": "NETWORK",
    "DNS_QUERY": "NETWORK",
    "DNS_RESOLVE": "NETWORK",
    "TLS_HANDSHAKE": "NETWORK",
    "HTTP_REQUEST": "NETWORK",
    "HTTP_REQUEST_OBSERVED": "NETWORK",
    "TRANSFER_FILE": "NETWORK",
    "PE_OBSERVED": "NETWORK",
    "SMTP_MESSAGE": "NETWORK",
    "CERT_OBSERVED": "NETWORK",
    "CERT_STATUS": "NETWORK",
    "LOGIN": "AUTH",
    "LOGIN_FAILED": "AUTH",
    "LOGOUT": "AUTH",
    "AUTH_FAILURE": "AUTH",
    "EXPLICIT_CREDENTIAL_USE": "AUTH",
    "SERVICE_TICKET": "AUTH",
    "KERBEROS_TGT": "AUTH",
    "TICKET_RENEW": "AUTH",
    "CREDENTIAL_VALIDATION": "AUTH",
    "PRIVILEGE_ASSIGNED": "AUTH",
    "ACCOUNT_CHANGE": "AUTH",
    "ACCOUNT_ENUM": "AUTH",
}

HIGH_RULE_MIN_SEVERITY = 70


def _decode_json(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


@dataclass
class _EdgeRow:
    edge_id: int
    relation: str
    subject_id: int
    object_id: int
    host_id: int | None
    user_id: int | None
    start_us: int | None
    outcome: str
    rule_score: float
    rarity_score: float
    context_score: float
    rank_score: float
    rule_hits: list[dict[str, Any]]
    session_id: int | None = None
    flow_id: int | None = None
    cluster_score: float = 0.0
    cluster_key: str | None = None
    cluster_distinct_sigs: int = 0
    cluster_distinct_rels: int = 0
    group_id: int | None = None
    group_occurrence_count: int = 1
    low_support: bool = False
    feature_coverage: float = 1.0
    pattern_role: str | None = None
    signature: str = ""
    sig_count: int = 1
    sig_host_spread: int = 1
    global_sig_count: int = 1
    # 以下字段仅对最终入池的少量候选边（通常 <= 300）延迟补全，避免全表反序列化 attrs_json
    subject_name: str | None = None
    object_name: str | None = None
    host_name: str | None = None
    evidence_count: int = 1
    key_attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class SeedCandidate:
    """可供 Seed Agent 消费的紧凑候选对象（附完整入池依据、簇折叠摘要与组信息）。"""

    edge_id: int
    relation: str
    subject_id: int
    subject_name: str | None
    object_id: int
    object_name: str | None
    host_id: int | None
    host_name: str | None
    user_id: int | None
    start_us: int | None
    outcome: str
    rank_score: float
    rule_score: float
    rarity_score: float
    context_score: float
    pools: list[str]
    pool_reasons: list[dict[str, Any]]
    rule_ids: list[str]
    max_rule_severity: int
    signature: str
    group_id: int | None
    group_occurrence_count: int
    evidence_count: int
    key_attrs: dict[str, Any]
    low_support: bool = False
    feature_coverage: float = 1.0
    cluster_score: float = 0.0
    cluster_key: str | None = None
    cluster_distinct_sigs: int = 0
    cluster_distinct_rels: int = 0
    sig_host_spread: int = 1
    global_sig_count: int = 1
    cluster_members: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PoolCoverageStats:
    pool: str
    limit: int
    raw_eligible: int
    after_group_quota: int
    selected: int
    compressed_by_group_quota: int
    distinct_hosts: int
    distinct_relations: int


@dataclass
class RankingReport:
    scenario_id: str
    build_id: str
    feature_version: str
    total_edges: int
    total_hosts: int
    total_relations: int
    merged_candidates: int
    covered_hosts: int
    covered_relations: int
    uncovered_host_ids: list[int] = field(default_factory=list)
    uncovered_relations: list[str] = field(default_factory=list)
    pool_stats: list[PoolCoverageStats] = field(default_factory=list)
    elapsed_seconds: float = 0.0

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


def _extract_compact_attrs(relation: str, attrs: dict[str, Any]) -> dict[str, Any]:
    """提取紧凑且高信息量的属性，避免将冗长原文塞入候选批次。"""
    keep_keys = (
        "command_line",
        "granted_access",
        "details",
        "dst_ip",
        "dst_port",
        "src_ip",
        "src_port",
        "proto",
        "direction",
        "method",
        "uri",
        "status_code",
        "user_agent",
        "server_name",
        "version",
        "subject",
        "issuer",
        "ja3",
        "ja3s",
        "validation_status",
        "san_dns",
        "query",
        "qtype_name",
        "rcode_name",
        "filename",
        "mime_type",
        "source_proto",
        "orig_bytes",
        "resp_bytes",
        "duration_us",
        "ticket_encryption_type",
        "target_server_name",
        "auth_method",
        "signed",
        "signature_status",
        "start_module",
        "start_function",
        "app_name",
        "signature",
        "service_name",
        "task_name",
        "pipe_name",
        "share_name",
        "relative_target_name",
        "file_path",
        "image_path",
        "consumer",
        "destination",
        "query_name",
        "rule_description",
        "rule_level",
        "endpoint",
        "operation",
        "command",
        "arg",
        "note",
        "message",
        "username",
        "target_user",
        "group_name",
        "event_id",
        "channel",
        "cleared_channel",
    )
    out: dict[str, Any] = {}
    for k in keep_keys:
        if k in attrs and attrs[k] is not None and attrs[k] != "":
            val = attrs[k]
            if isinstance(val, str) and len(val) > 240:
                val = val[:240] + "...[truncated]"
            out[k] = val
    enrich_compact_command_attrs(attrs, out, max_len=240)
    _ = relation
    return out


def _select_group_representatives(
    rows: list[_EdgeRow],
    max_per_group: int,
    score_fn: Any,
) -> tuple[list[_EdgeRow], int]:
    """对同 group_id 的边最多保留 max_per_group 个代表：最高风险、最早、最新。"""
    if max_per_group <= 0:
        return rows, 0
    ungrouped: list[_EdgeRow] = []
    by_group: dict[int, list[_EdgeRow]] = defaultdict(list)
    for r in rows:
        if r.group_id is None:
            ungrouped.append(r)
        else:
            by_group[r.group_id].append(r)

    kept: list[_EdgeRow] = list(ungrouped)
    compressed = 0
    for gid in sorted(by_group):
        members = by_group[gid]
        if len(members) <= max_per_group:
            kept.extend(members)
            continue
        selected_ids: set[int] = set()
        selected: list[_EdgeRow] = []

        # 1. 最高风险代表
        best_risk = min(members, key=lambda r: (-score_fn(r), r.edge_id))
        selected.append(best_risk)
        selected_ids.add(best_risk.edge_id)

        # 2. 最早代表
        if len(selected) < max_per_group:
            earliest = min(
                members,
                key=lambda r: (r.start_us if r.start_us is not None else 1 << 62, r.edge_id),
            )
            if earliest.edge_id not in selected_ids:
                selected.append(earliest)
                selected_ids.add(earliest.edge_id)

        # 3. 最新代表
        if len(selected) < max_per_group:
            latest = max(
                members,
                key=lambda r: (r.start_us if r.start_us is not None else -1, -r.edge_id),
            )
            if latest.edge_id not in selected_ids:
                selected.append(latest)
                selected_ids.add(latest.edge_id)

        # 若仍有剩余配额，按风险分补齐
        if len(selected) < max_per_group:
            for m in sorted(members, key=lambda r: (-score_fn(r), r.edge_id)):
                if m.edge_id not in selected_ids:
                    selected.append(m)
                    selected_ids.add(m.edge_id)
                    if len(selected) >= max_per_group:
                        break

        kept.extend(selected)
        compressed += len(members) - len(selected)

    return kept, compressed


def _select_signature_representatives(
    rows: list[_EdgeRow],
    max_per_signature: int,
    score_fn: Any,
) -> tuple[list[_EdgeRow], int]:
    """跨 5 分钟时间桶按 (host_id, signature) 限制代表数（最高分 + 最早），防止同一常规行为跨桶占满候选池。"""
    if max_per_signature <= 0:
        return rows, 0
    unnamed: list[_EdgeRow] = []
    by_sig: dict[tuple[int | None, str], list[_EdgeRow]] = defaultdict(list)
    for r in rows:
        if not r.signature:
            unnamed.append(r)
        else:
            by_sig[(r.host_id, r.signature)].append(r)

    kept: list[_EdgeRow] = list(unnamed)
    compressed = 0
    for key in sorted(by_sig, key=lambda k: (k[0] if k[0] is not None else -1, k[1])):
        members = by_sig[key]
        if len(members) <= max_per_signature:
            kept.extend(members)
            continue
        selected_ids: set[int] = set()
        selected: list[_EdgeRow] = []

        best_risk = min(members, key=lambda r: (-score_fn(r), r.edge_id))
        selected.append(best_risk)
        selected_ids.add(best_risk.edge_id)

        if len(selected) < max_per_signature:
            earliest = min(
                members,
                key=lambda r: (r.start_us if r.start_us is not None else 1 << 62, r.edge_id),
            )
            if earliest.edge_id not in selected_ids:
                selected.append(earliest)
                selected_ids.add(earliest.edge_id)

        if len(selected) < max_per_signature:
            for m in sorted(members, key=lambda r: (-score_fn(r), r.edge_id)):
                if m.edge_id not in selected_ids:
                    selected.append(m)
                    selected_ids.add(m.edge_id)
                    if len(selected) >= max_per_signature:
                        break

        kept.extend(selected)
        compressed += len(members) - len(selected)
    return kept, compressed


def _round_robin_pick(
    rows: list[_EdgeRow],
    limit: int,
    bucket_key_fn: Any,
    score_fn: Any,
) -> list[_EdgeRow]:
    """按 bucket_key 分桶并按桶内最高分降序轮询抽取，兼顾高风险与多样性（永不永久屏蔽高频桶）。"""
    if limit <= 0 or not rows:
        return []
    buckets: dict[Any, list[_EdgeRow]] = defaultdict(list)
    for r in rows:
        buckets[bucket_key_fn(r)].append(r)

    # 每个桶内按风险分降序、edge_id 升序稳定排序
    queues: list[tuple[float, str, deque[_EdgeRow]]] = []
    for bk, items in buckets.items():
        items.sort(key=lambda r: (-score_fn(r), r.edge_id))
        top_score = float(score_fn(items[0]))
        queues.append((top_score, str(bk), deque(items)))

    # 桶顺序按各自最高分降序、桶键字符串升序确定
    queues.sort(key=lambda x: (-x[0], x[1]))

    picked: list[_EdgeRow] = []
    active = [q for _, _, q in queues]
    while active and len(picked) < limit:
        next_active: list[deque[_EdgeRow]] = []
        for q in active:
            if len(picked) >= limit:
                break
            picked.append(q.popleft())
            if q:
                next_active.append(q)
        active = next_active
    return picked


def _load_fact_rows_for_ranking(
    conn: sqlite3.Connection,
    feature_version: str,
    *,
    filters: dict[str, Any] | None = None,
) -> tuple[list[_EdgeRow], dict[int, str], set[int], set[str]]:
    """读取待排序的边特征与规则命中（支持定向 filters 过滤）。"""
    host_names: dict[int, str] = {
        r["entity_id"]: (r["display_name"] or r["canonical_key"])
        for r in conn.execute("SELECT entity_id, canonical_key, display_name FROM entities WHERE type = 'HOST';")
    }
    all_host_ids = set(host_names.keys())
    all_relations = {r["relation"] for r in conn.execute("SELECT DISTINCT relation FROM edges;")}

    # 加载 rule_hits
    hits_by_edge: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for r in conn.execute(
        "SELECT edge_id, rule_id, severity, detail_json FROM rule_hits WHERE feature_version = ? "
        "ORDER BY severity DESC, rule_id;",
        (feature_version,),
    ):
        hits_by_edge[r["edge_id"]].append(
            {
                "rule_id": r["rule_id"],
                "severity": int(r["severity"]),
                "detail": _decode_json(r["detail_json"]),
            }
        )

    # 加载 group_id / occurrence_count（纯整数映射，避免反序列化 36 万条 feature_json）
    grp_by_edge: dict[int, tuple[int, int]] = {
        r["edge_id"]: (int(r["group_id"]), int(r["occurrence_count"]))
        for r in conn.execute(
            "SELECT gm.edge_id, eg.group_id, eg.occurrence_count "
            "FROM group_members gm JOIN edge_groups eg ON eg.group_id = gm.group_id;"
        )
    }

    # 从 rule_hits 推导 pattern 锚点与支持边
    pattern_edges: dict[int, str] = {}
    for eid, hlist in hits_by_edge.items():
        for h in hlist:
            if h["detail"].get("family") == "PATTERN":
                pattern_edges[eid] = "anchor"
                for seid in h["detail"].get("support_edge_ids") or []:
                    if isinstance(seid, int) and seid not in pattern_edges:
                        pattern_edges[seid] = "support"

    # 构建过滤条件
    flt = filters or {}
    clauses = ["f.feature_version = ?"]
    params: list[Any] = [feature_version]

    if flt.get("host_id") is not None:
        clauses.append("e.host_id = ?")
        params.append(int(flt["host_id"]))
    elif flt.get("host"):
        target_host = str(flt["host"]).strip().lower()
        matched_hids = [
            hid for hid, hname in host_names.items() if hname.lower() == target_host or hname.lower().startswith(target_host + ".")
        ]
        if not matched_hids:
            return [], host_names, all_host_ids, all_relations
        placeholders = ",".join("?" for _ in matched_hids)
        clauses.append(f"e.host_id IN ({placeholders})")
        params.extend(matched_hids)

    if flt.get("relations"):
        rels = list(flt["relations"])
        placeholders = ",".join("?" for _ in rels)
        clauses.append(f"e.relation IN ({placeholders})")
        params.extend(rels)

    if flt.get("entity_id") is not None:
        ent_id = int(flt["entity_id"])
        clauses.append("(e.subject_id = ? OR e.object_id = ?)")
        params.extend([ent_id, ent_id])

    if flt.get("time_range"):
        t_start, t_end = flt["time_range"]
        if t_start is not None:
            clauses.append("e.start_us >= ?")
            params.append(int(t_start))
        if t_end is not None:
            clauses.append("e.start_us <= ?")
            params.append(int(t_end))

    exclude_ids = {int(x) for x in (flt.get("exclude_edge_ids") or ())}
    exclude_hosts = {int(x) for x in (flt.get("exclude_host_ids") or ())}

    # 轻量级查询：使用 SQLite C 级 json_extract 直接提取 signature/sig_count/cluster 字段，不 JOIN entities、不反序列化整块 JSON
    sql = (
        "SELECT f.edge_id, f.rule_score, f.rarity_score, f.context_score, f.rank_score, "
        "       json_extract(f.feature_json, '$.signature') AS sig, "
        "       json_extract(f.feature_json, '$.sig_count') AS sig_cnt, "
        "       json_extract(f.feature_json, '$.low_support') AS low_sup, "
        "       json_extract(f.feature_json, '$.cluster_score') AS clus_score, "
        "       json_extract(f.feature_json, '$.cluster_key') AS clus_key, "
        "       json_extract(f.feature_json, '$.cluster_distinct_sigs') AS clus_sigs, "
        "       json_extract(f.feature_json, '$.cluster_distinct_rels') AS clus_rels, "
        "       e.relation, e.subject_id, e.object_id, e.host_id, e.user_id, "
        "       e.session_id, e.flow_id, e.start_us, e.outcome "
        "FROM edge_features f "
        "JOIN edges e ON e.edge_id = f.edge_id "
        f"WHERE {' AND '.join(clauses)} "
        "ORDER BY f.rank_score DESC, f.edge_id;"
    )

    rows: list[_EdgeRow] = []
    for r in conn.execute(sql, params):
        eid = int(r["edge_id"])
        if eid in exclude_ids:
            continue
        hid = r["host_id"]
        if hid is not None and hid in exclude_hosts:
            continue
        gid_occ = grp_by_edge.get(eid)
        clus_key_val = r["clus_key"]
        rows.append(
            _EdgeRow(
                edge_id=eid,
                relation=r["relation"],
                subject_id=r["subject_id"],
                object_id=r["object_id"],
                host_id=hid,
                user_id=r["user_id"],
                start_us=r["start_us"],
                outcome=r["outcome"],
                rule_score=float(r["rule_score"]),
                rarity_score=float(r["rarity_score"]),
                context_score=float(r["context_score"]),
                rank_score=float(r["rank_score"]),
                rule_hits=hits_by_edge.get(eid, []),
                session_id=r["session_id"],
                flow_id=r["flow_id"],
                cluster_score=float(r["clus_score"] or 0.0),
                cluster_key=str(clus_key_val) if clus_key_val else None,
                cluster_distinct_sigs=int(r["clus_sigs"] or 0),
                cluster_distinct_rels=int(r["clus_rels"] or 0),
                group_id=gid_occ[0] if gid_occ else None,
                group_occurrence_count=gid_occ[1] if gid_occ else 1,
                low_support=bool(r["low_sup"]),
                pattern_role=pattern_edges.get(eid),
                signature=str(r["sig"] or ""),
                sig_count=int(r["sig_cnt"] or 1),
            )
        )
    return rows, host_names, all_host_ids, all_relations


def _hydrate_selected_rows(
    conn: sqlite3.Connection,
    rows_by_id: dict[int, _EdgeRow],
    feature_version: str,
    host_names: dict[int, str],
) -> None:
    """仅对最终入池的少量候选边及其簇内核心同簇边补全实体名称、紧凑属性、feature_json 细节与证据数量。"""
    if not rows_by_id:
        return
    ids = sorted(rows_by_id)
    for i in range(0, len(ids), 400):
        chunk = ids[i : i + 400]
        ph = ",".join("?" for _ in chunk)
        for r in conn.execute(
            f"SELECT f.edge_id, f.feature_json, e.attrs_json, "
            f"       s.display_name AS subject_name, o.display_name AS object_name "
            f"FROM edge_features f "
            f"JOIN edges e ON e.edge_id = f.edge_id "
            f"JOIN entities s ON s.entity_id = e.subject_id "
            f"JOIN entities o ON o.entity_id = e.object_id "
            f"WHERE f.feature_version = ? AND f.edge_id IN ({ph});",
            [feature_version, *chunk],
        ):
            row_obj = rows_by_id[int(r["edge_id"])]
            feat = _decode_json(r["feature_json"])
            eattrs = _decode_json(r["attrs_json"])
            row_obj.subject_name = r["subject_name"]
            row_obj.object_name = r["object_name"]
            row_obj.host_name = host_names.get(row_obj.host_id) if row_obj.host_id is not None else None
            row_obj.signature = str(feat.get("signature") or "")
            row_obj.low_support = bool(feat.get("low_support", False))
            row_obj.feature_coverage = float(feat.get("feature_coverage", 1.0))
            if "cluster_score" in feat and feat["cluster_score"] is not None:
                row_obj.cluster_score = float(feat["cluster_score"])
            if feat.get("cluster_key"):
                row_obj.cluster_key = str(feat["cluster_key"])
            if "cluster_distinct_sigs" in feat and feat["cluster_distinct_sigs"] is not None:
                row_obj.cluster_distinct_sigs = int(feat["cluster_distinct_sigs"])
            if "cluster_distinct_rels" in feat and feat["cluster_distinct_rels"] is not None:
                row_obj.cluster_distinct_rels = int(feat["cluster_distinct_rels"])
            if "sig_host_spread" in feat and feat["sig_host_spread"] is not None:
                row_obj.sig_host_spread = int(feat["sig_host_spread"])
            if "global_sig_count" in feat and feat["global_sig_count"] is not None:
                row_obj.global_sig_count = int(feat["global_sig_count"])
            row_obj.key_attrs = _extract_compact_attrs(row_obj.relation, eattrs)

        for r in conn.execute(
            f"SELECT edge_id, COUNT(*) AS cnt FROM edge_evidence WHERE edge_id IN ({ph}) GROUP BY edge_id;",
            chunk,
        ):
            rows_by_id[int(r["edge_id"])].evidence_count = int(r["cnt"])


def _build_candidate_pools(
    rows: list[_EdgeRow],
    *,
    pool_limits: dict[str, int],
    group_rep_limit: int,
    signature_rep_limit: int = 2,
    domain_rarity_quota_fraction: float = 0.5,
) -> tuple[dict[str, list[_EdgeRow]], list[PoolCoverageStats]]:
    """按 7 大候选池分别筛选、应用组/签名双层配额，并在功能池保留纯稀有度子配额。"""
    eligible_by_pool: dict[str, list[_EdgeRow]] = {p: [] for p in POOL_ORDER}

    for r in rows:
        max_sev = max((h["severity"] for h in r.rule_hits), default=0)
        if max_sev >= HIGH_RULE_MIN_SEVERITY:
            eligible_by_pool["HIGH_RULE"].append(r)

        if r.pattern_role in ("anchor", "support") or any(
            h["detail"].get("family") == "PATTERN" for h in r.rule_hits
        ):
            eligible_by_pool["PATTERN"].append(r)

        domain_pool = RELATION_TO_POOL.get(r.relation)
        if domain_pool in eligible_by_pool:
            # 功能池纳入规则命中、高分、高稀有度、多信号簇聚合或低频签名边
            if (
                r.rule_score > 0
                or r.rarity_score >= 70.0
                or r.cluster_score >= 35.0
                or r.rank_score >= 25.0
                or r.sig_count <= 3
            ):
                eligible_by_pool[domain_pool].append(r)
        else:
            # B 榜未知新关系或通用事件自动归入 EXPLORE，保证零漏网
            eligible_by_pool["EXPLORE"].append(r)

    selected_by_pool: dict[str, list[_EdgeRow]] = {}
    pool_stats: list[PoolCoverageStats] = []

    covered_hosts_so_far: set[int | None] = set()
    covered_rels_so_far: set[str] = set()

    def _dedup_group_and_sig(
        raw_items: list[_EdgeRow],
        s_fn: Any,
    ) -> tuple[list[_EdgeRow], int]:
        g_kept, c1 = _select_group_representatives(raw_items, group_rep_limit, s_fn)
        s_kept, c2 = _select_signature_representatives(g_kept, signature_rep_limit, s_fn)
        return s_kept, (c1 + c2)

    for pool_name in POOL_ORDER:
        limit = int(pool_limits.get(pool_name, 0))
        if pool_name == "EXPLORE":
            # EXPLORE 池动态补充：未覆盖主机、未覆盖关系、低支持度/弱特征或极罕见签名（sig_count<=2）
            explore_candidates = list(eligible_by_pool["EXPLORE"])
            seen_explore = {r.edge_id for r in explore_candidates}
            for r in rows:
                if r.edge_id in seen_explore:
                    continue
                is_uncovered_host = r.host_id is not None and r.host_id not in covered_hosts_so_far
                is_uncovered_rel = r.relation not in covered_rels_so_far
                is_low_sup = r.low_support
                is_weak_cov = r.feature_coverage < 1.0
                if (
                    is_uncovered_host
                    or is_uncovered_rel
                    or is_low_sup
                    or is_weak_cov
                    or r.rarity_score >= 95.0
                    or r.cluster_score >= 45.0
                    or r.sig_count <= 2
                ):
                    explore_candidates.append(r)
                    seen_explore.add(r.edge_id)

            raw_list = explore_candidates
            score_fn = lambda r: (
                (25.0 if (r.host_id is not None and r.host_id not in covered_hosts_so_far) else 0.0)
                + (20.0 if r.relation not in covered_rels_so_far else 0.0)
                + (15.0 if r.low_support else 0.0)
                + (15.0 / float(max(1, r.sig_count)))
                + 0.5 * r.rarity_score
                + 0.35 * r.cluster_score
                + 0.5 * r.rank_score
            )
            dedup_grp, compressed = _dedup_group_and_sig(raw_list, score_fn)
            picked = _round_robin_pick(
                dedup_grp,
                limit,
                bucket_key_fn=lambda r: (r.relation, r.host_id if r.host_id is not None else -1),
                score_fn=score_fn,
            )
        elif pool_name == "HIGH_RULE":
            raw_list = eligible_by_pool[pool_name]
            # 优先使用已衰减后的 rule_score + 稀有度 + 簇聚合信号，避免高频噪声规则压制低频高危规则
            score_fn = lambda r: r.rule_score + 0.25 * r.rarity_score + 0.2 * r.cluster_score + 0.1 * r.rank_score
            dedup_grp, compressed = _dedup_group_and_sig(raw_list, score_fn)
            picked = _round_robin_pick(
                dedup_grp,
                limit,
                bucket_key_fn=lambda r: (
                    r.rule_hits[0]["rule_id"] if r.rule_hits else "none",
                    r.host_id if r.host_id is not None else -1,
                ),
                score_fn=score_fn,
            )
        elif pool_name == "PATTERN":
            raw_list = eligible_by_pool[pool_name]
            score_fn = lambda r: r.rank_score + 0.2 * r.rarity_score + 0.2 * r.cluster_score
            dedup_grp, compressed = _dedup_group_and_sig(raw_list, score_fn)
            picked = _round_robin_pick(
                dedup_grp,
                limit,
                bucket_key_fn=lambda r: (r.host_id if r.host_id is not None else -1, r.relation),
                score_fn=score_fn,
            )
        else:
            # EXECUTION / FILE_CONFIG / NETWORK / AUTH 功能池：
            # 拆分为 [综合风险子配额] + [稀有度与二阶簇聚合子配额]，防止 R=0 的隐蔽多步手法被规则分挤出
            raw_list = eligible_by_pool[pool_name]
            if len(raw_list) < limit:
                seen_ids = {r.edge_id for r in raw_list}
                for r in rows:
                    if RELATION_TO_POOL.get(r.relation) == pool_name and r.edge_id not in seen_ids:
                        raw_list.append(r)
                        seen_ids.add(r.edge_id)

            rank_fn = lambda r: r.rank_score + 0.15 * r.cluster_score
            # 纯稀有度+高聚集子配额：显式优先零规则(rule_score==0)的高稀有度异常簇，
            # 防止未命中预设规则的隐蔽/自定义二进制执行被高频规则噪声挤出 Top-K
            rarity_fn = lambda r: (
                (28.0 if (r.rule_score == 0.0 and r.rarity_score >= 92.0 and r.cluster_score >= 45.0) else 0.0)
                + max(r.rarity_score, r.cluster_score)
                + 0.40 * r.cluster_score
                + (20.0 / float(max(1, r.sig_count)))
                + (8.0 if r.low_support else 0.0)
            )

            dedup_grp, compressed = _dedup_group_and_sig(
                raw_list,
                lambda r, rf=rank_fn, rar=rarity_fn: max(rf(r), rar(r)),
            )

            rarity_quota = int(round(limit * domain_rarity_quota_fraction))
            rank_quota = max(0, limit - rarity_quota)

            rank_picked = _round_robin_pick(
                list(dedup_grp),
                rank_quota,
                bucket_key_fn=lambda r: (r.host_id if r.host_id is not None else -1, r.relation),
                score_fn=rank_fn,
            )
            picked_ids = {r.edge_id for r in rank_picked}
            remaining_for_rarity = [r for r in dedup_grp if r.edge_id not in picked_ids]
            rarity_picked = _round_robin_pick(
                remaining_for_rarity,
                limit - len(rank_picked),
                bucket_key_fn=lambda r: (r.relation, r.host_id if r.host_id is not None else -1),
                score_fn=rarity_fn,
            )

            # 交替穿插综合高分与纯稀有度代表，保证首轮浅层切片（如 Top-48）也兼顾两类信号
            picked = []
            q_a, q_b = deque(rank_picked), deque(rarity_picked)
            while (q_a or q_b) and len(picked) < limit:
                if q_a:
                    picked.append(q_a.popleft())
                if q_b and len(picked) < limit:
                    picked.append(q_b.popleft())

        selected_by_pool[pool_name] = picked
        for r in picked:
            covered_hosts_so_far.add(r.host_id)
            covered_rels_so_far.add(r.relation)

        pool_stats.append(
            PoolCoverageStats(
                pool=pool_name,
                limit=limit,
                raw_eligible=len(raw_list),
                after_group_quota=len(dedup_grp),
                selected=len(picked),
                compressed_by_group_quota=compressed,
                distinct_hosts=len({r.host_id for r in picked if r.host_id is not None}),
                distinct_relations=len({r.relation for r in picked}),
            )
        )

    return selected_by_pool, pool_stats


_DOMAIN_POOLS: tuple[str, ...] = ("EXECUTION", "FILE_CONFIG", "NETWORK", "AUTH")
_MAX_CLUSTER_MEMBERS = 4


def _fold_key_for_row(r: _EdgeRow) -> str | None:
    """提取适合簇折叠的紧密结构键（同跨层流 / 同高信号进程树 / 同非背景会话）；宽泛主机突增键不折叠。"""
    if r.cluster_key and r.cluster_key.startswith("flow:"):
        return r.cluster_key
    if r.flow_id is not None:
        return f"flow:{r.flow_id}"
    if r.cluster_key and r.cluster_key.startswith(("proc:", "sess:")) and r.cluster_score >= 30.0:
        return r.cluster_key
    return None


def _format_cluster_member(sib: _EdgeRow) -> dict[str, Any]:
    """将同簇折叠兄弟边压缩为紧凑摘要，供 Seed Agent 一并参考与引用。"""
    compact_attrs: dict[str, Any] = {}
    for k in (
        "command_line",
        "decoded_command_line",
        "decoded_is_benign_readonly",
        "dst_ip",
        "dst_port",
        "server_name",
        "subject",
        "issuer",
        "query",
        "uri",
        "filename",
        "signed",
        "signature_status",
        "granted_access",
        "details",
    ):
        if k in sib.key_attrs:
            val = sib.key_attrs[k]
            if isinstance(val, str) and len(val) > 120:
                val = val[:120] + "..."
            compact_attrs[k] = val
            if len(compact_attrs) >= 4:
                break
    return {
        "edge_id": sib.edge_id,
        "relation": sib.relation,
        "subject": sib.subject_name,
        "object": sib.object_name,
        "rank_score": sib.rank_score,
        "rule_ids": [h["rule_id"] for h in sib.rule_hits][:3],
        "attrs": compact_attrs,
    }


def _collect_cluster_siblings_for_hydration(
    rows: list[_EdgeRow],
    selected_map: dict[int, _EdgeRow],
    *,
    max_per_key: int = 6,
) -> dict[str, list[_EdgeRow]]:
    """为已入池的紧密结构簇从全量边中收集 Top 同簇兄弟边，避免 Seed 额外消耗补查轮次。

    按实际容器归属（flow_id / session_id / proc entity_id / cluster_key）匹配，避免同会话不同进程
    因各自最优 cluster_key 名称不同而错失跨进程兄弟上下文。
    """
    needed_keys: set[str] = set()
    needed_flow_ids: set[int] = set()
    needed_sess_ids: set[int] = set()
    needed_proc_ids: set[int] = set()
    for r in selected_map.values():
        fkey = _fold_key_for_row(r)
        if fkey is None:
            continue
        needed_keys.add(fkey)
        kind, _, raw_id = fkey.partition(":")
        if raw_id.isdigit():
            val = int(raw_id)
            if kind == "flow":
                needed_flow_ids.add(val)
            elif kind == "sess":
                needed_sess_ids.add(val)
            elif kind == "proc":
                needed_proc_ids.add(val)
    if not needed_keys:
        return {}

    grouped: dict[str, list[_EdgeRow]] = defaultdict(list)
    for r in rows:
        matched_keys: set[str] = set()
        fkey = _fold_key_for_row(r)
        if fkey in needed_keys:
            matched_keys.add(fkey)
        if r.flow_id is not None and r.flow_id in needed_flow_ids:
            matched_keys.add(f"flow:{r.flow_id}")
        if r.session_id is not None and r.session_id in needed_sess_ids:
            matched_keys.add(f"sess:{r.session_id}")
        if r.subject_id in needed_proc_ids:
            matched_keys.add(f"proc:{r.subject_id}")
        if r.object_id in needed_proc_ids:
            matched_keys.add(f"proc:{r.object_id}")
        for mk in matched_keys:
            grouped[mk].append(r)

    siblings_by_key: dict[str, list[_EdgeRow]] = {}
    for fkey, items in grouped.items():
        items.sort(key=lambda x: (-x.rank_score, -x.rule_score, -x.cluster_score, x.edge_id))
        picked: list[_EdgeRow] = []
        seen_rel_sig: set[tuple[str, str]] = set()
        # 第一轮优先纳入不同 (relation, signature) 代表，最大化多阶段/跨层信息覆盖
        for it in items:
            rs = (it.relation, it.signature)
            if rs in seen_rel_sig:
                continue
            seen_rel_sig.add(rs)
            picked.append(it)
            if len(picked) >= max_per_key:
                break
        if len(picked) < max_per_key:
            picked_ids = {p.edge_id for p in picked}
            for it in items:
                if it.edge_id not in picked_ids:
                    picked.append(it)
                    picked_ids.add(it.edge_id)
                    if len(picked) >= max_per_key:
                        break
        siblings_by_key[fkey] = picked
    return siblings_by_key


def _peek_unseen_head(q: deque[_EdgeRow], seen_eids: set[int]) -> _EdgeRow | None:
    while q and q[0].edge_id in seen_eids:
        q.popleft()
    return q[0] if q else None


def _pop_unseen_item(q: deque[_EdgeRow], seen_eids: set[int]) -> _EdgeRow | None:
    while q:
        item = q.popleft()
        if item.edge_id not in seen_eids:
            seen_eids.add(item.edge_id)
            return item
    return None


def _merge_and_fold_pools(
    selected_by_pool: dict[str, list[_EdgeRow]],
    *,
    cluster_siblings_by_key: dict[str, list[_EdgeRow]] | None = None,
) -> tuple[list[SeedCandidate], dict[int, SeedCandidate]]:
    """按信号密度动态轮询合并，并对同流/同进程树/同非背景会话执行簇折叠（保留唯一主机与唯一关系覆盖）。"""
    reasons_by_edge: dict[int, list[dict[str, Any]]] = defaultdict(list)
    pools_by_edge: dict[int, list[str]] = defaultdict(list)
    row_by_edge: dict[int, _EdgeRow] = {}

    for pool_name in POOL_ORDER:
        for idx, r in enumerate(selected_by_pool.get(pool_name, []), start=1):
            row_by_edge[r.edge_id] = r
            if pool_name not in pools_by_edge[r.edge_id]:
                pools_by_edge[r.edge_id].append(pool_name)
            reasons_by_edge[r.edge_id].append(
                {
                    "pool": pool_name,
                    "pool_rank": idx,
                    "rule_ids": [h["rule_id"] for h in r.rule_hits],
                    "rank_score": r.rank_score,
                    "rarity_score": r.rarity_score,
                    "context_score": r.context_score,
                    "cluster_score": r.cluster_score,
                }
            )

    # 动态信号密度轮询：高危规则/组合模式头部强信号双倍吞吐，功能池按当轮头部最强信号动态排序，EXPLORE 首轮保底后降频
    pool_queues: dict[str, deque[_EdgeRow]] = {
        p: deque(selected_by_pool.get(p, [])) for p in POOL_ORDER if selected_by_pool.get(p)
    }
    ordered_eids: list[int] = []
    seen_eids: set[int] = set()
    cycle_idx = 0

    while True:
        # 清理已消费尽的队列
        active_pools = [p for p in POOL_ORDER if p in pool_queues and _peek_unseen_head(pool_queues[p], seen_eids) is not None]
        if not active_pools:
            break

        # 1. HIGH_RULE：首轮强信号取 2 条，后续每轮取 1 条，避免高频噪声规则垄断 Top-32 槽位
        if "HIGH_RULE" in active_pools:
            hr_q = pool_queues["HIGH_RULE"]
            hr_head = _peek_unseen_head(hr_q, seen_eids)
            hr_slots = (
                2
                if (
                    cycle_idx == 0
                    and hr_head is not None
                    and (hr_head.rule_score >= 65.0 or hr_head.rank_score >= 55.0)
                )
                else 1
            )
            for _ in range(hr_slots):
                item = _pop_unseen_item(hr_q, seen_eids)
                if item is None:
                    break
                ordered_eids.append(item.edge_id)

        # 2. PATTERN：每轮取 1 条（防止宽泛组合模式挤占域内纯稀有度与高信号簇）
        if "PATTERN" in active_pools:
            pt_q = pool_queues["PATTERN"]
            item = _pop_unseen_item(pt_q, seen_eids)
            if item is not None:
                ordered_eids.append(item.edge_id)

        # 3. 4 个功能池按当轮头部最高信号密度排序，每池各取 1 条（保证跨域覆盖同时高信号域优先）
        domain_heads: list[tuple[float, int, str]] = []
        for d_idx, dp in enumerate(_DOMAIN_POOLS):
            if dp not in pool_queues:
                continue
            head = _peek_unseen_head(pool_queues[dp], seen_eids)
            if head is not None:
                sig_strength = max(head.rank_score, head.cluster_score, head.rule_score)
                domain_heads.append((sig_strength, d_idx, dp))
        domain_heads.sort(key=lambda x: (-x[0], x[1]))
        for _, _, dp in domain_heads:
            item = _pop_unseen_item(pool_queues[dp], seen_eids)
            if item is not None:
                ordered_eids.append(item.edge_id)

        # 4. EXPLORE：首轮必然产出（保障未知主机/未知关系进入首批次），后续每两轮取 1 条；其余池耗尽时全量放出
        if "EXPLORE" in pool_queues:
            other_non_empty = any(
                p != "EXPLORE" and _peek_unseen_head(pool_queues[p], seen_eids) is not None
                for p in pool_queues
            )
            if cycle_idx == 0 or cycle_idx % 2 == 0 or not other_non_empty:
                item = _pop_unseen_item(pool_queues["EXPLORE"], seen_eids)
                if item is not None:
                    ordered_eids.append(item.edge_id)

        cycle_idx += 1

    raw_candidates: list[SeedCandidate] = []
    all_by_eid: dict[int, SeedCandidate] = {}
    for eid in ordered_eids:
        r = row_by_edge[eid]
        cand = SeedCandidate(
            edge_id=r.edge_id,
            relation=r.relation,
            subject_id=r.subject_id,
            subject_name=r.subject_name,
            object_id=r.object_id,
            object_name=r.object_name,
            host_id=r.host_id,
            host_name=r.host_name,
            user_id=r.user_id,
            start_us=r.start_us,
            outcome=r.outcome,
            rank_score=r.rank_score,
            rule_score=r.rule_score,
            rarity_score=r.rarity_score,
            context_score=r.context_score,
            pools=pools_by_edge[eid],
            pool_reasons=reasons_by_edge[eid],
            rule_ids=[h["rule_id"] for h in r.rule_hits],
            max_rule_severity=max((h["severity"] for h in r.rule_hits), default=0),
            signature=r.signature,
            group_id=r.group_id,
            group_occurrence_count=r.group_occurrence_count,
            evidence_count=r.evidence_count,
            key_attrs=r.key_attrs,
            low_support=r.low_support,
            feature_coverage=r.feature_coverage,
            cluster_score=r.cluster_score,
            cluster_key=r.cluster_key,
            cluster_distinct_sigs=r.cluster_distinct_sigs,
            cluster_distinct_rels=r.cluster_distinct_rels,
            sig_host_spread=r.sig_host_spread,
            global_sig_count=r.global_sig_count,
        )
        raw_candidates.append(cand)
        all_by_eid[eid] = cand

    # 簇折叠：同流/同进程树/同非背景会话合并至最高优先锚点，释放 Top-K 槽位并把兄弟摘要带给 Seed
    host_counts: dict[int, int] = defaultdict(int)
    rel_counts: dict[str, int] = defaultdict(int)
    for c in raw_candidates:
        if c.host_id is not None:
            host_counts[c.host_id] += 1
        rel_counts[c.relation] += 1

    anchor_by_fkey: dict[str, SeedCandidate] = {}
    anchor_member_ids: dict[int, set[int]] = defaultdict(set)
    folded_merged: list[SeedCandidate] = []

    for c in raw_candidates:
        r = row_by_edge[c.edge_id]
        fkey = _fold_key_for_row(r)
        if fkey is not None and fkey in anchor_by_fkey:
            anchor = anchor_by_fkey[fkey]
            is_sole_host = c.host_id is not None and host_counts[c.host_id] <= 1
            is_sole_rel = rel_counts[c.relation] <= 1
            is_distinct_high_rule = (
                (not fkey.startswith("flow:"))
                and c.max_rule_severity >= HIGH_RULE_MIN_SEVERITY
                and bool(set(c.rule_ids) - set(anchor.rule_ids))
                and c.relation != anchor.relation
            )
            is_much_stronger_rule = c.rule_score > anchor.rule_score + 10.0

            if not (is_sole_host or is_sole_rel or is_distinct_high_rule or is_much_stronger_rule):
                if c.edge_id not in anchor_member_ids[anchor.edge_id] and len(anchor.cluster_members) < _MAX_CLUSTER_MEMBERS:
                    anchor.cluster_members.append(_format_cluster_member(r))
                    anchor_member_ids[anchor.edge_id].add(c.edge_id)
                if c.host_id is not None:
                    host_counts[c.host_id] -= 1
                rel_counts[c.relation] -= 1
                continue

        folded_merged.append(c)
        if fkey is not None and fkey not in anchor_by_fkey:
            anchor_by_fkey[fkey] = c

    # 对每个锚点补齐来自全量事实表的同簇核心兄弟摘要（最多 4 条），使隐蔽零规则簇/跨层流一次呈现给 Seed
    if cluster_siblings_by_key:
        for c in folded_merged:
            r = row_by_edge[c.edge_id]
            fkey = _fold_key_for_row(r)
            if fkey is None or len(c.cluster_members) >= _MAX_CLUSTER_MEMBERS:
                continue
            existing_ids = anchor_member_ids[c.edge_id]
            for sib in cluster_siblings_by_key.get(fkey, ()):
                if sib.edge_id == c.edge_id or sib.edge_id in existing_ids:
                    continue
                c.cluster_members.append(_format_cluster_member(sib))
                existing_ids.add(sib.edge_id)
                if len(c.cluster_members) >= _MAX_CLUSTER_MEMBERS:
                    break

    return folded_merged, all_by_eid


def _merge_pools_fairly(
    selected_by_pool: dict[str, list[_EdgeRow]],
) -> list[SeedCandidate]:
    """兼容旧接口的合并入口。"""
    merged, _ = _merge_and_fold_pools(selected_by_pool)
    return merged


def rank_seed_candidates(
    db_path: Path,
    *,
    feature_version: str = "v1",
    detection_config: DetectionConfig | None = None,
    filters: dict[str, Any] | None = None,
    output_jsonl_path: Path | None = None,
    output_report_path: Path | None = None,
    busy_timeout_ms: int = 5000,
) -> tuple[list[SeedCandidate], dict[str, list[SeedCandidate]], RankingReport]:
    """执行完整多池候选排名，返回 (合并去重并簇折叠后的候选列表, 各池明细, 覆盖报告)。"""
    t0 = time.monotonic()
    cfg = detection_config or DetectionConfig(feature_version=feature_version)

    conn = open_readonly_connection(db_path, busy_timeout_ms=busy_timeout_ms)
    try:
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta;").fetchall()}
        scenario_id = meta.get("scenario_id", db_path.parent.name)
        build_id = meta.get("build_id", "unknown")

        rows, host_names, all_host_ids, all_relations = _load_fact_rows_for_ranking(
            conn, feature_version, filters=filters
        )
        selected_by_pool, pool_stats = _build_candidate_pools(
            rows,
            pool_limits=cfg.pool_limits,
            group_rep_limit=cfg.group_representative_limit,
            signature_rep_limit=cfg.signature_representative_limit,
            domain_rarity_quota_fraction=cfg.domain_rarity_quota_fraction,
        )
        selected_map: dict[int, _EdgeRow] = {}
        for rlist in selected_by_pool.values():
            for r in rlist:
                selected_map[r.edge_id] = r

        cluster_siblings_by_key = _collect_cluster_siblings_for_hydration(rows, selected_map)
        hydrate_map: dict[int, _EdgeRow] = dict(selected_map)
        for sib_list in cluster_siblings_by_key.values():
            for sib in sib_list:
                hydrate_map.setdefault(sib.edge_id, sib)
        _hydrate_selected_rows(conn, hydrate_map, feature_version, host_names)
    finally:
        conn.close()

    merged, all_by_eid = _merge_and_fold_pools(
        selected_by_pool,
        cluster_siblings_by_key=cluster_siblings_by_key,
    )

    candidates_by_pool: dict[str, list[SeedCandidate]] = {
        p: [all_by_eid[r.edge_id] for r in rlist if r.edge_id in all_by_eid]
        for p, rlist in selected_by_pool.items()
    }

    covered_hosts = {c.host_id for c in merged if c.host_id is not None}
    covered_rels = {c.relation for c in merged}

    report = RankingReport(
        scenario_id=scenario_id,
        build_id=build_id,
        feature_version=feature_version,
        total_edges=len(rows),
        total_hosts=len(all_host_ids),
        total_relations=len(all_relations),
        merged_candidates=len(merged),
        covered_hosts=len(covered_hosts),
        covered_relations=len(covered_rels),
        uncovered_host_ids=sorted(all_host_ids - covered_hosts),
        uncovered_relations=sorted(all_relations - covered_rels),
        pool_stats=pool_stats,
        elapsed_seconds=round(time.monotonic() - t0, 3),
    )

    if output_jsonl_path is not None:
        output_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = output_jsonl_path.with_suffix(output_jsonl_path.suffix + ".tmp")
        with tmp.open("w", encoding="utf-8") as f:
            for c in merged:
                f.write(json.dumps(c.to_dict(), ensure_ascii=False, separators=(",", ":")) + "\n")
        tmp.replace(output_jsonl_path)

    if output_report_path is not None:
        report.write_json(output_report_path)

    return merged, candidates_by_pool, report


def get_seed_candidates(
    db_path: Path,
    *,
    pool: str | None = None,
    filters: dict[str, Any] | None = None,
    cursor: str | None = None,
    limit: int = 12,
    feature_version: str = "v1",
    detection_config: DetectionConfig | None = None,
) -> dict[str, Any]:
    """工具契约接口：分页获取候选种子，支持按池、主机、关系、时间窗与实体过滤。"""
    lim = max(1, min(int(limit), 50))
    offset = 0
    if cursor:
        try:
            offset = int(cursor)
            if offset < 0:
                raise ValueError
        except ValueError as exc:
            raise ValueError(f"非法候选游标: {cursor!r}") from exc

    merged, by_pool, report = rank_seed_candidates(
        db_path,
        feature_version=feature_version,
        detection_config=detection_config,
        filters=filters,
    )

    warnings: list[str] = []
    if pool and pool.upper() != "ALL":
        pool_key = pool.upper()
        if pool_key not in by_pool:
            raise ValueError(f"未知候选池: {pool!r}，允许: ALL 或 {list(POOL_ORDER)}")
        target_list = by_pool[pool_key]
    else:
        pool_key = "ALL"
        target_list = merged

    page = target_list[offset : offset + lim]
    next_offset = offset + len(page)
    truncated = next_offset < len(target_list)
    next_cursor = str(next_offset) if truncated else None

    if not target_list:
        warnings.append("当前过滤条件下无匹配候选边")

    q_payload = json.dumps(
        {"pool": pool_key, "filters": filters or {}, "cursor": cursor, "limit": lim, "fv": feature_version},
        sort_keys=True,
        default=str,
    )
    query_id = "seedq_" + hashlib.sha256(q_payload.encode("utf-8")).hexdigest()[:12]

    return {
        "items": [c.to_dict() for c in page],
        "next_cursor": next_cursor,
        "truncated": truncated,
        "total_in_pool": len(target_list),
        "coverage": {
            "pool": pool_key,
            "merged_candidates": report.merged_candidates,
            "covered_hosts": report.covered_hosts,
            "total_hosts": report.total_hosts,
            "covered_relations": report.covered_relations,
            "total_relations": report.total_relations,
            "uncovered_host_ids": report.uncovered_host_ids,
            "uncovered_relations": report.uncovered_relations,
        },
        "query_id": query_id,
        "warnings": warnings,
    }
