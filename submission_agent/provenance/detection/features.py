"""阶段 2.2：行为签名、统计稀有度、数值异常特征（MAD）与综合评分（edge_features）。"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import sqlite3
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.provenance.config import DetectionWeights
from submission_agent.provenance.storage.db import open_readonly_connection

MIN_COHORT_SUPPORT = 10
MIN_NUMERIC_SUPPORT = 10

_HEX_OR_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}",
    re.IGNORECASE,
)
_DIGIT_RUN_RE = re.compile(r"\d{3,}")
_WIN_USER_DIR_RE = re.compile(r"(\\users\\)[^\\]+(\\)", re.IGNORECASE)
_LINUX_HOME_RE = re.compile(r"(/home/)[^/]+(/)")


def infer_host_role(hostname: str | None) -> str:
    """基于确定性命名约定推断通用主机角色（不依赖任何 Label）。"""
    if not hostname:
        return "unknown"
    short = hostname.strip().lower().split(".", 1)[0]
    if short.startswith(("dc-", "dc0", "dc1", "ad-", "kdc")):
        return "domain_controller"
    if short.startswith(("wks-", "workstation", "desktop", "laptop", "pc-", "client-")):
        return "workstation"
    if short.startswith(("web-", "www-", "nginx", "httpd", "proxy-")):
        return "web_server"
    if short.startswith(("db-", "sql-", "mysql", "postgres", "oracle", "mongo")):
        return "db_server"
    if short.startswith(("mail-", "smtp-", "mx-", "exch")):
        return "mail_server"
    if short.startswith(("fs-", "file-", "files-", "nas-", "smb-")):
        return "file_server"
    if short.startswith(("app-", "api-", "svc-", "srv-")):
        return "app_server"
    return "generic_host"


def _basename(path: str | None) -> str:
    if not path:
        return "unknown"
    norm = path.replace("\\", "/").rstrip("/")
    base = norm.rsplit("/", 1)[-1].lower()
    return base or "unknown"


def _template_path(path: str | None) -> str:
    """将文件路径模板化用于频率统计（绝不用于实体身份合并）。"""
    if not path:
        return "unknown_path"
    p = path.strip()
    if "\\" in p:
        p = _WIN_USER_DIR_RE.sub(r"\1<user>\2", p).lower()
        parts = [seg for seg in p.split("\\") if seg]
        if len(parts) > 4:
            head = "\\".join(parts[:3])
            ext = Path(parts[-1]).suffix.lower() or "<noext>"
            return f"{head}\\...\\*{ext}"
        cleaned = _HEX_OR_UUID_RE.sub("<hex>", p)
        return _DIGIT_RUN_RE.sub("<num>", cleaned)
    p = _LINUX_HOME_RE.sub(r"\1<user>\2", p)
    parts = [seg for seg in p.split("/") if seg]
    if len(parts) > 4:
        head = "/" + "/".join(parts[:3])
        ext = Path(parts[-1]).suffix.lower() or "<noext>"
        return f"{head}/.../*{ext}"
    cleaned = _HEX_OR_UUID_RE.sub("<hex>", p)
    return _DIGIT_RUN_RE.sub("<num>", cleaned)


def _template_registry(reg: str | None) -> str:
    if not reg:
        return "unknown_reg"
    parts = [seg for seg in reg.strip().lower().split("\\") if seg]
    if len(parts) <= 4:
        return "\\".join(parts)
    return "\\".join(parts[:4]) + "\\..."


def _template_uri(uri: str | None) -> str:
    if not uri:
        return "/"
    path_only = uri.split("?", 1)[0]
    parts = [seg for seg in path_only.split("/") if seg]
    if not parts:
        return "/"
    norm_parts = [_DIGIT_RUN_RE.sub("<num>", _HEX_OR_UUID_RE.sub("<hex>", seg)) for seg in parts[:3]]
    suffix = "/..." if len(parts) > 3 else ""
    return "/" + "/".join(norm_parts) + suffix


def _ip_category(ip_str: str | None) -> str:
    if not ip_str:
        return "unknown_ip"
    try:
        ip = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return "invalid_ip"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return "special"
    return "public"


def _domain_base(domain: str | None) -> str:
    if not domain:
        return "unknown_domain"
    d = domain.strip().lower().rstrip(".")
    labels = [x for x in d.split(".") if x]
    if len(labels) <= 2:
        return d or "unknown_domain"
    return ".".join(labels[-2:])


def _command_head(cmd: str | None) -> str:
    if not cmd:
        return "unknown_cmd"
    tok = cmd.strip().split(None, 1)[0]
    return _basename(tok)


def _decode_json(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def build_behavior_signature(
    *,
    relation: str,
    host_role: str,
    outcome: str,
    subject_type: str,
    subject_name: str | None,
    subject_attrs: dict[str, Any],
    object_type: str,
    object_name: str | None,
    object_attrs: dict[str, Any],
    edge_attrs: dict[str, Any],
) -> str:
    """按关系构建可读频率基线签名（禁止把 PID/GUID 作为频率键）。"""
    if relation == "SPAWN":
        return f"SPAWN|{host_role}|{_basename(subject_name)}->{_basename(object_name)}"
    if relation == "TERMINATE":
        return f"TERMINATE|{host_role}|{_basename(subject_name)}"
    if relation == "LOAD_MODULE":
        signed = edge_attrs.get("signed")
        s_tag = "signed" if signed is True else ("unsigned" if signed is False else "sign_unk")
        return f"LOAD_MODULE|{host_role}|{_basename(subject_name)}|{_template_path(object_name)}|{s_tag}"
    if relation in ("CREATE_FILE", "WRITE_FILE", "READ_FILE", "DELETE_FILE"):
        return f"{relation}|{host_role}|{_basename(subject_name)}|{_template_path(object_name)}"
    if relation == "MODIFY_REGISTRY":
        return f"MODIFY_REGISTRY|{host_role}|{_basename(subject_name)}|{_template_registry(object_name)}"
    if relation in ("OPEN_PROCESS", "REMOTE_THREAD_CREATE"):
        access = str(edge_attrs.get("granted_access") or "na").lower()
        return f"{relation}|{host_role}|{_basename(subject_name)}->{_basename(object_name)}|{access}"
    if relation in ("CONNECT", "CONNECT_ATTEMPT", "FLOW_ALLOWED", "NETWORK_CONNECT"):
        dst_ip = edge_attrs.get("dst_ip") or object_attrs.get("dst_ip") or object_attrs.get("ip")
        dst_port = edge_attrs.get("dst_port") or object_attrs.get("dst_port") or object_attrs.get("port")
        proto = str(edge_attrs.get("proto") or object_attrs.get("proto") or "unk").lower()
        subj_label = _basename(subject_name) if subject_type == "PROCESS" else subject_type.lower()
        svc = edge_attrs.get("service") or f"{dst_port if dst_port is not None else '*'}/{proto}"
        return f"{relation}|{host_role}|{subj_label}|{_ip_category(dst_ip)}:{svc}|{outcome}"
    if relation in ("DNS_QUERY", "DNS_RESOLVE"):
        qtype = str(edge_attrs.get("qtype_name") or "unk").upper()
        rcode = str(edge_attrs.get("rcode_name") or edge_attrs.get("rcode") or "unk").upper()
        return f"{relation}|{host_role}|{_domain_base(object_name)}|{qtype}|{rcode}"
    if relation in ("HTTP_REQUEST", "HTTP_REQUEST_OBSERVED"):
        method = str(edge_attrs.get("method") or "UNK").upper()
        status = edge_attrs.get("status_code")
        status_cls = f"{int(status) // 100}xx" if isinstance(status, int) else "unk"
        uri = edge_attrs.get("uri") or object_attrs.get("uri")
        return f"{relation}|{host_role}|{method}|{_template_uri(uri)}|{status_cls}"
    if relation == "TLS_HANDSHAKE":
        sni = _domain_base(edge_attrs.get("server_name")) if edge_attrs.get("server_name") else "no_sni"
        ver = str(edge_attrs.get("version") or "unk")
        return f"TLS_HANDSHAKE|{host_role}|{sni}|{ver}|{outcome}"
    if relation in ("TRANSFER_FILE", "PE_OBSERVED"):
        proto = str(edge_attrs.get("source_proto") or "unk").lower()
        mime = str(edge_attrs.get("mime_type") or "unk").lower()
        ext = Path(str(edge_attrs.get("filename") or "")).suffix.lower() or "noext"
        return f"{relation}|{host_role}|{proto}|{mime}|{ext}"
    if relation in ("LOGIN", "LOGIN_FAILED", "LOGOUT", "AUTH_FAILURE", "CREDENTIAL_VALIDATION"):
        acct_type = "sys_acct" if subject_attrs.get("high_freq_system") else "user_acct"
        src_ip = edge_attrs.get("src_ip") or object_attrs.get("src_ip")
        src_cat = _ip_category(src_ip) if src_ip else "local_or_unk"
        auth_m = str(edge_attrs.get("auth_method") or edge_attrs.get("logon_type") or "unk").lower()
        return f"{relation}|{host_role}|{acct_type}|{auth_m}|{src_cat}|{outcome}"
    if relation in ("SERVICE_TICKET", "KERBEROS_TGT", "TICKET_RENEW", "EXPLICIT_CREDENTIAL_USE"):
        acct_type = "sys_acct" if subject_attrs.get("high_freq_system") else "user_acct"
        enc = str(edge_attrs.get("ticket_encryption_type") or "na").lower()
        svc_prefix = (object_name or "unk").split("/", 1)[0].lower() if object_type == "SERVICE" else object_type.lower()
        return f"{relation}|{host_role}|{acct_type}|{svc_prefix}|{enc}|{outcome}"
    if relation == "EXEC_COMMAND_OBSERVED":
        acct_type = "sys_acct" if subject_attrs.get("high_freq_system") else "user_acct"
        cmd = edge_attrs.get("command_line") or object_attrs.get("command_line") or object_name
        return f"EXEC_COMMAND_OBSERVED|{host_role}|{acct_type}|{_command_head(cmd)}"
    app = str(edge_attrs.get("app_name") or subject_type).lower()
    return f"{relation}|{host_role}|{app}|{outcome}"


def _median(sorted_vals: list[float]) -> float:
    n = len(sorted_vals)
    mid = n // 2
    if n % 2 == 1:
        return sorted_vals[mid]
    return 0.5 * (sorted_vals[mid - 1] + sorted_vals[mid])


def _compute_robust_stats(values: list[float]) -> dict[str, float] | None:
    """计算稳健统计量（中位数、MAD、p95），避免 0 方差产生 NaN。"""
    clean = sorted(v for v in values if v is not None and math.isfinite(v))
    if len(clean) < MIN_NUMERIC_SUPPORT:
        return None
    med = _median(clean)
    abs_devs = sorted(abs(v - med) for v in clean)
    mad = _median(abs_devs)
    p95 = clean[min(len(clean) - 1, int(len(clean) * 0.95))]
    p99 = clean[min(len(clean) - 1, int(len(clean) * 0.99))]
    return {
        "n": float(len(clean)),
        "median": med,
        "mad": mad,
        "p95": p95,
        "p99": p99,
        "min": clean[0],
        "max": clean[-1],
    }


def _robust_anomaly_score(val: float, stats: dict[str, float]) -> float | None:
    """将单个数值相对 cohort 稳健分布映射为 [0, 100] 异常分（常量分布返回 None）。"""
    if not math.isfinite(val):
        return None
    if stats["min"] == stats["max"]:
        return None  # 全等常量分布，不产生虚假异常或 NaN
    mad = stats["mad"]
    med = stats["median"]
    if mad > 0.0:
        mod_z = 0.6745 * abs(val - med) / mad
        # mod_z=0 -> 0, mod_z=3.5 -> ~70, mod_z>=10 -> 100
        score = min(100.0, (mod_z / 5.0) * 100.0) if mod_z <= 5.0 else min(100.0, 90.0 + min(10.0, (mod_z - 5.0) * 2.0))
        return round(score, 2)
    # mad == 0 但存在极少数尾部离群值（如 90% 为 0，少数大字节传输）
    if val == med:
        return 0.0
    if val >= stats["p99"]:
        return 95.0
    if val >= stats["p95"]:
        return 80.0
    return 50.0


def _extract_numeric_metrics(relation: str, attrs: dict[str, Any]) -> dict[str, float]:
    """提取合法非空数值指标（缺失不填 0）。"""
    out: dict[str, float] = {}
    if relation == "NETWORK_CONNECT":
        orig_b = attrs.get("orig_bytes")
        resp_b = attrs.get("resp_bytes")
        if isinstance(orig_b, (int, float)) and not isinstance(orig_b, bool):
            out["orig_bytes"] = float(orig_b)
        if isinstance(resp_b, (int, float)) and not isinstance(resp_b, bool):
            out["resp_bytes"] = float(resp_b)
        if "orig_bytes" in out and "resp_bytes" in out:
            out["total_bytes"] = out["orig_bytes"] + out["resp_bytes"]
        dur = attrs.get("duration_us")
        if isinstance(dur, (int, float)) and not isinstance(dur, bool) and dur >= 0:
            out["duration_us"] = float(dur)
    elif relation == "TRANSFER_FILE":
        tb = attrs.get("total_bytes")
        sb = attrs.get("seen_bytes")
        if isinstance(tb, (int, float)) and not isinstance(tb, bool):
            out["total_bytes"] = float(tb)
        elif isinstance(sb, (int, float)) and not isinstance(sb, bool):
            out["seen_bytes"] = float(sb)
        dur = attrs.get("duration_us")
        if isinstance(dur, (int, float)) and not isinstance(dur, bool) and dur >= 0:
            out["duration_us"] = float(dur)
    elif relation in ("HTTP_REQUEST", "HTTP_REQUEST_OBSERVED"):
        req_b = attrs.get("request_body_len")
        resp_b = attrs.get("response_body_len")
        if isinstance(req_b, (int, float)) and not isinstance(req_b, bool):
            out["request_body_len"] = float(req_b)
        if isinstance(resp_b, (int, float)) and not isinstance(resp_b, bool):
            out["response_body_len"] = float(resp_b)
    return out


def _effective_rule_severity(raw_severity: int, rule_hit_count: int, pivot: int = 20) -> float:
    """对场景内高频触发的规则做对数衰减，避免常规背景规则淹没低频高危或高稀有度行为。

    当 rule_hit_count <= pivot 时保持原始严重度（衰减因子 1.0）；
    超出 pivot 后按 1 / (1 + 0.5 * ln(count / pivot)) 平滑衰减，下界保留 0.25。
    """
    if rule_hit_count <= pivot or pivot <= 0:
        return float(raw_severity)
    decay = 1.0 / (1.0 + 0.5 * math.log(rule_hit_count / float(pivot)))
    return float(raw_severity) * max(0.25, decay)


def _compute_rule_score(effective_severities: list[float]) -> float:
    """规则最高有效严重度 + 有限多规则加成，不超过 100。"""
    if not effective_severities:
        return 0.0
    max_sev = float(max(effective_severities))
    extra = min(len(effective_severities) - 1, 3)
    return round(min(100.0, max_sev + extra * 5.0), 2)


def _compute_rank_score(
    *,
    rule_score: float,
    has_rule_signal: bool,
    rarity_score: float | None,
    context_score: float,
    weights: DetectionWeights,
) -> tuple[float, float, list[str]]:
    """按已知有效特征项权重归一化计算 rank_score，返回 (rank_score, coverage, available_components)。"""
    components: list[tuple[str, float, float]] = []
    # 规则维度始终有效（0 表示未命中当前规则集，而非字段缺失）
    components.append(("rule", weights.rule, rule_score))
    if rarity_score is not None and math.isfinite(rarity_score):
        components.append(("rarity", weights.rarity, rarity_score))
    components.append(("context", weights.context, context_score))

    total_possible_w = weights.rule + weights.rarity + weights.context
    used_w = sum(w for _, w, _ in components)
    if used_w <= 0.0:
        return 0.0, 0.0, []

    weighted_sum = sum(w * val for _, w, val in components)
    rank = round(min(100.0, max(0.0, weighted_sum / used_w)), 2)
    coverage = round(used_w / total_possible_w, 3) if total_possible_w > 0 else 1.0
    available = [name for name, _, _ in components]
    # 保留 has_rule_signal 语义，调用方在 feature_json 中显式记录
    _ = has_rule_signal
    return rank, coverage, available


@dataclass
class RelationFeatureSummary:
    relation: str
    edge_count: int
    distinct_signatures: int
    low_support_edges: int
    rule_hit_edges: int
    mean_rank_score: float
    max_rank_score: float


@dataclass
class FeatureRunReport:
    """阶段 2.2 特征与稀有度计算报告。"""

    scenario_id: str
    build_id: str
    feature_version: str
    background_scope: str = "scenario_approximate"
    total_edges: int = 0
    rule_hit_edges: int = 0
    low_support_edges: int = 0
    numeric_anomaly_edges: int = 0
    persisted: bool = False
    elapsed_seconds: float = 0.0
    by_relation: list[RelationFeatureSummary] = field(default_factory=list)
    top_by_relation: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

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


def _persist_edge_features(
    db_path: Path,
    feature_version: str,
    rows: list[tuple[str, int, float, float, float, float, str]],
    *,
    busy_timeout_ms: int = 5000,
    batch_size: int = 5000,
) -> None:
    """按 feature_version 版本隔离写入 edge_features，不触碰底层事实表。"""
    conn = sqlite3.connect(str(db_path.resolve()))
    try:
        conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)};")
        conn.execute("PRAGMA foreign_keys=ON;")
        with conn:
            conn.execute(
                "DELETE FROM edge_features WHERE feature_version = ?;",
                (feature_version,),
            )
            for i in range(0, len(rows), batch_size):
                conn.executemany(
                    "INSERT INTO edge_features "
                    "(feature_version, edge_id, rule_score, rarity_score, context_score, rank_score, feature_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?);",
                    rows[i : i + batch_size],
                )
    finally:
        conn.close()


def compute_edge_features(
    db_path: Path,
    *,
    feature_version: str = "v1",
    weights: DetectionWeights | None = None,
    rule_frequency_pivot: int = 20,
    host_role_overrides: dict[str, str] | None = None,
    persist: bool = True,
    top_k_per_relation: int = 20,
    output_report_path: Path | None = None,
    busy_timeout_ms: int = 5000,
    batch_size: int = 5000,
) -> FeatureRunReport:
    """计算全场景行为签名、平滑稀有度分位数、数值异常特征（MAD）与综合 rank_score。"""
    t0 = time.monotonic()
    w = weights or DetectionWeights()
    role_map_override = {k.lower(): v for k, v in (host_role_overrides or {}).items()}

    conn = open_readonly_connection(db_path, busy_timeout_ms=busy_timeout_ms)
    try:
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta;").fetchall()}
        scenario_id = meta.get("scenario_id", db_path.parent.name)
        build_id = meta.get("build_id", "unknown")

        # 1. 加载主机角色映射
        host_roles: dict[int, str] = {}
        for r in conn.execute("SELECT entity_id, display_name FROM entities WHERE type = 'HOST';"):
            name = (r["display_name"] or "").lower()
            host_roles[r["entity_id"]] = role_map_override.get(name, infer_host_role(name))

        # 2. 加载该 feature_version 下的规则命中（包括 pattern 支持边与全场景规则触发频次）
        raw_hits_by_edge: dict[int, list[tuple[str, int]]] = defaultdict(list)
        rule_ids_by_edge: dict[int, list[str]] = defaultdict(list)
        rule_global_counts: Counter[str] = Counter()
        pattern_anchor_edges: set[int] = set()
        pattern_support_edges: set[int] = set()
        for r in conn.execute(
            "SELECT edge_id, rule_id, severity, detail_json FROM rule_hits WHERE feature_version = ?;",
            (feature_version,),
        ):
            eid = r["edge_id"]
            rid = r["rule_id"]
            sev = int(r["severity"])
            raw_hits_by_edge[eid].append((rid, sev))
            rule_ids_by_edge[eid].append(rid)
            rule_global_counts[rid] += 1
            detail = _decode_json(r["detail_json"])
            if detail.get("family") == "PATTERN":
                pattern_anchor_edges.add(eid)
                for seid in detail.get("support_edge_ids") or []:
                    if isinstance(seid, int):
                        pattern_support_edges.add(seid)

        rule_sevs_by_edge: dict[int, list[float]] = {
            eid: [
                _effective_rule_severity(sev, rule_global_counts[rid], pivot=rule_frequency_pivot)
                for rid, sev in pairs
            ]
            for eid, pairs in raw_hits_by_edge.items()
        }

        # 3. 加载跨源 edge_links 强关联计数（用于确定性局部组合强度 context_score）
        strong_link_count: Counter[int] = Counter()
        for r in conn.execute(
            "SELECT from_edge_id, to_edge_id, link_type, strength FROM edge_links;"
        ):
            if r["strength"] == "STRONG" and r["link_type"] != "POSSIBLE_SAME_EVENT":
                strong_link_count[r["from_edge_id"]] += 1
                strong_link_count[r["to_edge_id"]] += 1

        # 4. 加载每条边对应的多源佐证计数（用于防重复膨胀后的确凿度上下文）
        ev_count_by_edge: dict[int, int] = {
            r["edge_id"]: r["cnt"]
            for r in conn.execute("SELECT edge_id, COUNT(*) AS cnt FROM edge_evidence GROUP BY edge_id;")
        }

        # 5. 加载高频聚合组统计（occurrence_count 与时间跨度/平均到达间隔）
        group_info_by_edge: dict[int, tuple[int, int, float | None]] = {}
        for r in conn.execute(
            "SELECT gm.edge_id, eg.group_id, eg.occurrence_count, eg.first_us, eg.last_us "
            "FROM group_members gm JOIN edge_groups eg ON eg.group_id = gm.group_id;"
        ):
            occ = int(r["occurrence_count"])
            interarrival: float | None = None
            if occ > 1 and r["first_us"] is not None and r["last_us"] is not None:
                span_sec = max(0.0, (r["last_us"] - r["first_us"]) / 1_000_000.0)
                interarrival = round(span_sec / (occ - 1), 3)
            group_info_by_edge[r["edge_id"]] = (r["group_id"], occ, interarrival)

        # 6. 单遍扫描全部 Atomic Edges，构造签名、收集 cohort 计数与数值样本
        edge_meta_list: list[dict[str, Any]] = []
        cohort_sig_counts: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
        global_rel_sig_counts: dict[str, Counter[str]] = defaultdict(Counter)
        numeric_samples: dict[tuple[str, str], list[float]] = defaultdict(list)
        distinct_dst_by_subject: dict[tuple[str, int], set[int]] = defaultdict(set)

        cursor = conn.execute(
            "SELECT e.edge_id, e.relation, e.subject_id, e.object_id, e.host_id, e.outcome, "
            "       e.attrs_json AS edge_attrs, "
            "       s.type AS subject_type, s.display_name AS subject_name, s.attrs_json AS subject_attrs, "
            "       o.type AS object_type, o.display_name AS object_name, o.attrs_json AS object_attrs "
            "FROM edges e "
            "JOIN entities s ON s.entity_id = e.subject_id "
            "JOIN entities o ON o.entity_id = e.object_id "
            "ORDER BY e.edge_id;"
        )
        for r in cursor:
            eid = r["edge_id"]
            rel = r["relation"]
            h_role = host_roles.get(r["host_id"], "unknown") if r["host_id"] is not None else "network_sensor"
            eattrs = _decode_json(r["edge_attrs"])
            sattrs = _decode_json(r["subject_attrs"])
            oattrs = _decode_json(r["object_attrs"])

            sig = build_behavior_signature(
                relation=rel,
                host_role=h_role,
                outcome=r["outcome"],
                subject_type=r["subject_type"],
                subject_name=r["subject_name"],
                subject_attrs=sattrs,
                object_type=r["object_type"],
                object_name=r["object_name"],
                object_attrs=oattrs,
                edge_attrs=eattrs,
            )
            cohort_sig_counts[(rel, h_role)][sig] += 1
            global_rel_sig_counts[rel][sig] += 1

            num_vals = _extract_numeric_metrics(rel, eattrs)
            for m_name, m_val in num_vals.items():
                numeric_samples[(rel, m_name)].append(m_val)

            if rel in ("CONNECT", "CONNECT_ATTEMPT", "NETWORK_CONNECT", "DNS_QUERY"):
                distinct_dst_by_subject[(rel, r["subject_id"])].add(r["object_id"])

            edge_meta_list.append(
                {
                    "edge_id": eid,
                    "relation": rel,
                    "host_role": h_role,
                    "subject_id": r["subject_id"],
                    "subject_name": r["subject_name"],
                    "object_name": r["object_name"],
                    "signature": sig,
                    "numeric": num_vals,
                }
            )
    finally:
        conn.close()

    # 7. 为每个 cohort 计算平滑稀有度与 [0, 100] 分位数映射
    def _build_rarity_lookup(counter: Counter[str]) -> tuple[dict[str, float], int, int, bool, bool]:
        total_n = sum(counter.values())
        vocab_v = len(counter)
        if total_n < MIN_COHORT_SUPPORT or vocab_v <= 1:
            return {}, total_n, vocab_v, True, (vocab_v <= 1)

        raw_map: dict[str, float] = {}
        for s, n in counter.items():
            p = (n + 1.0) / (total_n + vocab_v)
            raw_map[s] = -math.log(p)

        raw_vals = sorted(raw_map.values())
        if raw_vals[0] == raw_vals[-1]:
            # 所有签名出现次数完全一致（全等分布），避免虚假 100 分或 NaN
            return {s: 50.0 for s in counter}, total_n, vocab_v, True, True

        # 按出现频次展开计算精确经验分位数（每个原子边按其 raw_rarity 排名）
        # 对于同一个 raw_rarity r，rank = 小于 r 的边数 + 0.5 * 等于 r 的边数
        by_raw: dict[float, int] = defaultdict(int)
        for s, n in counter.items():
            by_raw[raw_map[s]] += n
        sorted_raw_keys = sorted(by_raw)
        pct_by_raw: dict[float, float] = {}
        cum = 0
        for rv in sorted_raw_keys:
            cnt = by_raw[rv]
            pct = ((cum + 0.5 * cnt) / total_n) * 100.0
            pct_by_raw[rv] = round(min(100.0, max(0.0, pct)), 2)
            cum += cnt

        sig_to_pct = {s: pct_by_raw[raw_map[s]] for s in counter}
        return sig_to_pct, total_n, vocab_v, False, False

    cohort_rarity_cache: dict[tuple[str, str], tuple[dict[str, float], int, int, bool, bool]] = {
        k: _build_rarity_lookup(cnt) for k, cnt in cohort_sig_counts.items()
    }
    global_rarity_cache: dict[str, tuple[dict[str, float], int, int, bool, bool]] = {
        rel: _build_rarity_lookup(cnt) for rel, cnt in global_rel_sig_counts.items()
    }

    # 8. 为每种 (relation, metric) 计算稳健统计量（中位数 / MAD）
    robust_stats_map: dict[tuple[str, str], dict[str, float]] = {}
    for key, vals in numeric_samples.items():
        st = _compute_robust_stats(vals)
        if st is not None:
            robust_stats_map[key] = st

    # 9. 组装每条边的特征与综合评分
    db_rows: list[tuple[str, int, float, float, float, float, str]] = []
    rel_edge_counts: Counter[str] = Counter()
    rel_low_support: Counter[str] = Counter()
    rel_rule_hits: Counter[str] = Counter()
    rel_rank_sum: dict[str, float] = defaultdict(float)
    rel_rank_max: dict[str, float] = defaultdict(float)
    top_candidates_by_rel: dict[str, list[dict[str, Any]]] = defaultdict(list)

    total_rule_hit_edges = 0
    total_low_support_edges = 0
    total_numeric_anomaly_edges = 0

    for item in edge_meta_list:
        eid: int = item["edge_id"]
        rel: str = item["relation"]
        h_role: str = item["host_role"]
        sig: str = item["signature"]

        # 9.1 签名稀有度（优先 (relation, host_role)，样本不足回退 (relation, ALL)）
        pct_map, c_n, c_v, low_sup, const_dist = cohort_rarity_cache[(rel, h_role)]
        cohort_fallback = False
        sig_count = cohort_sig_counts[(rel, h_role)][sig]
        if low_sup:
            g_pct_map, g_n, g_v, g_low_sup, g_const_dist = global_rarity_cache[rel]
            if not g_low_sup:
                pct_map, c_n, c_v, low_sup, const_dist = g_pct_map, g_n, g_v, g_low_sup, g_const_dist
                sig_count = global_rel_sig_counts[rel][sig]
                cohort_fallback = True
            else:
                c_n, c_v, const_dist = g_n, g_v, g_const_dist
                sig_count = global_rel_sig_counts[rel][sig]
                cohort_fallback = True

        sig_rarity_pct: float | None = None if (low_sup and not pct_map) else pct_map.get(sig)
        if low_sup:
            total_low_support_edges += 1
            rel_low_support[rel] += 1

        # 9.2 数值异常特征（MAD）
        num_anomalies: dict[str, float] = {}
        for m_name, m_val in item["numeric"].items():
            st = robust_stats_map.get((rel, m_name))
            if st is None:
                continue
            sc = _robust_anomaly_score(m_val, st)
            if sc is not None:
                num_anomalies[m_name] = sc

        max_num_anomaly: float | None = max(num_anomalies.values()) if num_anomalies else None
        if max_num_anomaly is not None and max_num_anomaly >= 70.0:
            total_numeric_anomaly_edges += 1

        # 合并签名稀有度与数值异常为 rarity_score（保持缺失语义，无有效特征时为 None）
        if sig_rarity_pct is not None and max_num_anomaly is not None:
            eff_rarity: float | None = round(max(sig_rarity_pct, 0.7 * sig_rarity_pct + 0.3 * max_num_anomaly), 2)
        elif sig_rarity_pct is not None:
            eff_rarity = sig_rarity_pct
        elif max_num_anomaly is not None:
            eff_rarity = max_num_anomaly
        else:
            eff_rarity = None

        # 9.3 规则分
        sevs = rule_sevs_by_edge.get(eid, [])
        has_rule = bool(sevs)
        rule_score = _compute_rule_score(sevs)
        if has_rule:
            total_rule_hit_edges += 1
            rel_rule_hits[rel] += 1

        # 9.4 确定性局部组合强度 context_score ∈ [0, 100]
        # 仅在序列模式命中，或具备规则/高稀有度信号时叠加跨源强关联与多源佐证加成，
        # 避免数万条常规跨源网络流仅凭 SAME_FLOW 拿到高背景分挤占纯稀有度异常。
        ctx_score = 0.0
        if eid in pattern_anchor_edges:
            ctx_score += 75.0
        elif eid in pattern_support_edges:
            ctx_score += 55.0
        s_links = strong_link_count.get(eid, 0)
        has_anomaly_signal = has_rule or (eff_rarity is not None and eff_rarity >= 88.0)
        if has_anomaly_signal:
            if s_links > 0:
                ctx_score += min(25.0, 10.0 + 5.0 * min(s_links, 3))
            if ev_count_by_edge.get(eid, 1) >= 2:
                ctx_score += 10.0
        ctx_score = round(min(100.0, ctx_score), 2)

        # 9.5 综合排序分（缺失项权重归一化并标记覆盖率）
        rank_score, coverage, avail_comps = _compute_rank_score(
            rule_score=rule_score,
            has_rule_signal=has_rule,
            rarity_score=eff_rarity,
            context_score=ctx_score,
            weights=w,
        )

        grp_id, grp_occ, grp_interarrival = group_info_by_edge.get(eid, (None, 1, None))
        distinct_dsts = len(distinct_dst_by_subject.get((rel, item["subject_id"]), ()))

        feature_detail: dict[str, Any] = {
            "signature": sig,
            "host_role": h_role,
            "sig_count": sig_count,
            "cohort_n": c_n,
            "cohort_v": c_v,
            "cohort_fallback": cohort_fallback,
            "low_support": low_sup,
            "constant_distribution": const_dist,
            "background_scope": "scenario_approximate",
            "sig_rarity_pct": sig_rarity_pct,
            "numeric_anomalies": num_anomalies,
            "rule_ids": rule_ids_by_edge.get(eid, []),
            "pattern_role": "anchor" if eid in pattern_anchor_edges else ("support" if eid in pattern_support_edges else None),
            "strong_link_count": s_links,
            "group_id": grp_id,
            "group_occurrence_count": grp_occ,
            "group_interarrival_sec": grp_interarrival,
            "distinct_destinations": distinct_dsts if distinct_dsts > 0 else None,
            "feature_coverage": coverage,
            "available_components": avail_comps,
        }

        # SQLite 表列 NOT NULL：当 eff_rarity 为 None（极小样本无法算稀有度）时，列存 0.0 并在 feature_json 标记 low_support=True
        rarity_col = 0.0 if eff_rarity is None else eff_rarity
        db_rows.append(
            (
                feature_version,
                eid,
                rule_score,
                rarity_col,
                ctx_score,
                rank_score,
                json.dumps(feature_detail, ensure_ascii=False, separators=(",", ":")),
            )
        )

        rel_edge_counts[rel] += 1
        rel_rank_sum[rel] += rank_score
        if rank_score > rel_rank_max[rel]:
            rel_rank_max[rel] = rank_score

        # 维护每关系 Top-K（轻量插入，避免最后再排序 36 万条字典）
        if top_k_per_relation > 0:
            bucket = top_candidates_by_rel[rel]
            entry = {
                "edge_id": eid,
                "rank_score": rank_score,
                "rule_score": rule_score,
                "rarity_score": eff_rarity,
                "context_score": ctx_score,
                "signature": sig,
                "subject": item["subject_name"],
                "object": item["object_name"],
                "rule_ids": rule_ids_by_edge.get(eid, []),
            }
            if len(bucket) < top_k_per_relation:
                bucket.append(entry)
                if len(bucket) == top_k_per_relation:
                    bucket.sort(key=lambda x: (-x["rank_score"], x["edge_id"]))
            elif rank_score > bucket[-1]["rank_score"]:
                bucket[-1] = entry
                bucket.sort(key=lambda x: (-x["rank_score"], x["edge_id"]))

    if persist:
        _persist_edge_features(
            db_path,
            feature_version,
            db_rows,
            busy_timeout_ms=busy_timeout_ms,
            batch_size=batch_size,
        )

    rel_summaries: list[RelationFeatureSummary] = []
    for rel in sorted(rel_edge_counts):
        cnt = rel_edge_counts[rel]
        rel_summaries.append(
            RelationFeatureSummary(
                relation=rel,
                edge_count=cnt,
                distinct_signatures=len(global_rel_sig_counts[rel]),
                low_support_edges=rel_low_support[rel],
                rule_hit_edges=rel_rule_hits[rel],
                mean_rank_score=round(rel_rank_sum[rel] / cnt, 2) if cnt else 0.0,
                max_rank_score=round(rel_rank_max[rel], 2),
            )
        )

    for rel, bucket in top_candidates_by_rel.items():
        bucket.sort(key=lambda x: (-x["rank_score"], x["edge_id"]))

    report = FeatureRunReport(
        scenario_id=scenario_id,
        build_id=build_id,
        feature_version=feature_version,
        total_edges=len(edge_meta_list),
        rule_hit_edges=total_rule_hit_edges,
        low_support_edges=total_low_support_edges,
        numeric_anomaly_edges=total_numeric_anomaly_edges,
        persisted=persist,
        elapsed_seconds=round(time.monotonic() - t0, 3),
        by_relation=rel_summaries,
        top_by_relation=dict(sorted(top_candidates_by_rel.items())),
    )

    if output_report_path is not None:
        report.write_json(output_report_path)

    return report
