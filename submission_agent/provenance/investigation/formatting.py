"""V6 紧凑高密边格式化工具：单条边 ~35 tokens，支持 ISO 时间、实体简称、解码命令与风险特征标注。"""

from __future__ import annotations

import datetime
import json
from typing import Any

from submission_agent.provenance.normalization.fields import enrich_compact_command_attrs

_AMBIENT_RELATIONS = frozenset(
    {
        "DNS_RESOLVE",
        "IP_LEASE",
        "CERT_STATUS",
        "SESSION_LOCK",
        "SESSION_UNLOCK",
        "CREDENTIAL_VALIDATION",
        "PRIVILEGE_ASSIGNED",
        "FLOW_ALLOWED",
    }
)


def is_ambient_relation(relation: str) -> bool:
    return relation in _AMBIENT_RELATIONS


def format_us_iso(ts_us: int | None) -> str:
    """将微秒时间戳格式化为紧凑 UTC ISO 字符串（含毫秒），None 返回 '-'。"""
    if ts_us is None:
        return "-"
    try:
        sec = float(ts_us) / 1_000_000.0
        dt = datetime.datetime.fromtimestamp(sec, tz=datetime.UTC)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
    except (OSError, OverflowError, ValueError):
        return str(ts_us)


def parse_time_bound_us(val: Any) -> int | None:
    """支持微秒整数、秒浮点数或 ISO-8601 字符串解析为微秒时间戳。"""
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        # 兼容传入秒级时间戳（10位）或毫秒（13位）或微秒（16位）
        if 1_000_000_000 <= val < 10_000_000_000:
            return val * 1_000_000
        if 1_000_000_000_000 <= val < 10_000_000_000_000:
            return val * 1_000
        return val
    if isinstance(val, float):
        if val < 10_000_000_000:
            return int(val * 1_000_000)
        return int(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        if s.isdigit():
            return parse_time_bound_us(int(s))
        try:
            iso = s.replace("Z", "+00:00")
            dt = datetime.datetime.fromisoformat(iso)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.UTC)
            return int(dt.timestamp() * 1_000_000)
        except ValueError:
            return None
    return None


def short_entity_label(ent: dict[str, Any] | None, fallback_id: int | None = None) -> str:
    """将实体压缩为高信息量短标签，保留进程/文件/网络实体 ID 方便模型直接传入工具。"""
    if not ent:
        return f"#{fallback_id}" if fallback_id is not None else "?"
    etype = str(ent.get("type") or "")
    eid = ent.get("entity_id")
    raw_name = str(ent.get("display_name") or ent.get("canonical_key") or f"#{eid}")
    if etype == "PROCESS":
        base = raw_name.replace("\\", "/").rsplit("/", 1)[-1]
        # 保留非系统目录短路径帮助识别可疑落盘路径
        low = raw_name.lower()
        if any(
            m in low
            for m in ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\public\\", "\\appdata\\", "/tmp/", "/dev/shm/", "/home/", "/opt/", "/usr/local/")
        ):
            label = raw_name if len(raw_name) <= 68 else "..." + raw_name[-65:]
        else:
            label = base or raw_name
        return f"{label}(P{eid})"
    if etype == "FILE":
        label = raw_name if len(raw_name) <= 78 else "..." + raw_name[-75:]
        return f"{label}(F{eid})"
    if etype == "SESSION":
        attrs = ent.get("attrs") or {}
        ltype = attrs.get("logon_type")
        suffix = f":t{ltype}" if ltype is not None else ""
        return f"S{eid}{suffix}"
    if etype == "FLOW":
        attrs = ent.get("attrs") or {}
        src_ip = attrs.get("src_ip")
        dst_ip = attrs.get("dst_ip")
        dst_p = attrs.get("dst_port")
        if src_ip and dst_ip:
            port_s = f":{dst_p}" if dst_p is not None else ""
            return f"{src_ip}->{dst_ip}{port_s}(FL{eid})"
        return f"FL{eid}"
    if etype == "USER":
        return f"U:{raw_name[:36]}"
    if etype == "COMMAND":
        return raw_name[:80] + ("..." if len(raw_name) > 80 else "")
    if len(raw_name) > 68:
        return raw_name[:65] + "..."
    return raw_name


def _compact_attr_highlights(relation: str, attrs: dict[str, Any] | None) -> str:
    """提取边上最具调查价值的精简属性键值对（<= 160 字符）。"""
    if not attrs:
        return ""
    enriched: dict[str, Any] = {}
    enrich_compact_command_attrs(attrs, enriched, max_len=140)
    parts: list[str] = []

    def _add(label: str, val: Any, max_len: int = 120) -> None:
        if val is None or val == "" or val == "None" or val == "-":
            return
        s = str(val).replace("\n", " ").replace("\r", " ").strip()
        if not s:
            return
        if len(s) > max_len:
            s = s[: max_len - 3] + "..."
        parts.append(f"{label}={s}")

    # 命令与解码命令
    cmd = attrs.get("command_line") or attrs.get("command")
    _add("cmd", cmd, 130)
    if enriched.get("decoded_command_line"):
        _add("dec", enriched["decoded_command_line"], 110)
    if enriched.get("decoded_is_benign_readonly") is True:
        parts.append("ro_ps=true")

    # 网络与协议字段
    flow_d = attrs.get("flow") if isinstance(attrs.get("flow"), dict) else {}
    src_ip = attrs.get("src_ip") or attrs.get("client_ip") or flow_d.get("src_ip")
    dst_ip = attrs.get("dst_ip") or flow_d.get("dst_ip")
    dst_port = attrs.get("dst_port") or flow_d.get("dst_port")
    if src_ip or dst_ip:
        net_s = f"{src_ip or '?'}->{dst_ip or '?'}" + (f":{dst_port}" if dst_port is not None else "")
        parts.append(f"net={net_s}")
    if attrs.get("orig_bytes") is not None or attrs.get("resp_bytes") is not None:
        parts.append(f"bytes={attrs.get('orig_bytes', 0)}/{attrs.get('resp_bytes', 0)}")
    sni_val = attrs.get("server_name")
    if relation == "TLS_HANDSHAKE" and (sni_val is None or str(sni_val).strip() in ("", "-", "None")):
        parts.append("sni=MISSING")
    else:
        _add("sni", sni_val, 50)
    subj_val = attrs.get("subject")
    iss_val = attrs.get("issuer")
    _add("subj", subj_val, 60)
    _add("iss", iss_val, 50)
    if relation == "CERT_OBSERVED" and subj_val and iss_val and str(subj_val).strip() == str(iss_val).strip():
        parts.append("self_signed=true")
    _add("val", attrs.get("validation_status"), 40)
    _add("method", attrs.get("method"), 12)
    _add("uri", attrs.get("uri"), 70)
    _add("sc", attrs.get("status_code"), 8)
    _add("q", attrs.get("query"), 70)
    _add("fn", attrs.get("filename"), 50)
    mime_val = attrs.get("mime_type")
    if relation == "TRANSFER_FILE" and isinstance(mime_val, str) and ("pkix-cert" in mime_val.lower() or "x-x509" in mime_val.lower()):
        parts.append(f"mime={mime_val}(TLS_SERVER_CERT_HANDSHAKE)")
    else:
        _add("mime", mime_val, 35)
    _add("from", attrs.get("mailfrom"), 45)
    _add("to", attrs.get("rcptto"), 45)

    # 主机/认证/安全事件字段
    _add("lt", attrs.get("logon_type"), 8)
    _add("user", attrs.get("username") or attrs.get("target_user"), 32)
    _add("enc", attrs.get("ticket_encryption_type"), 16)
    _add("tgt", attrs.get("target_server_name"), 45)
    _add("acc", attrs.get("granted_access"), 16)
    _add("signed", attrs.get("signed"), 8)
    _add("sigst", attrs.get("signature_status"), 24)
    _add("svc", attrs.get("service_name"), 40)
    _add("task", attrs.get("task_name"), 40)
    _add("pipe", attrs.get("pipe_name"), 40)
    _add("share", attrs.get("share_name"), 40)
    _add("rel_tgt", attrs.get("relative_target_name"), 50)
    _add("sig", attrs.get("signature") or attrs.get("rule_description"), 65)
    _add("det", attrs.get("details"), 70)
    _add("ch", attrs.get("cleared_channel") or attrs.get("channel"), 30)
    _add("eid", attrs.get("event_id"), 12)
    if attrs.get("prior_file_write"):
        _add("prior_write", attrs.get("prior_file_write"), 70)
    if not parts and attrs.get("message"):
        _add("msg", attrs.get("message"), 90)

    joined = " ".join(parts[:6])
    return joined[:220] + ("..." if len(joined) > 220 else "")


def format_edge_compact(
    edge: dict[str, Any],
    *,
    subject_ent: dict[str, Any] | None = None,
    object_ent: dict[str, Any] | None = None,
    host_name: str | None = None,
    rule_ids: list[str] | None = None,
    rarity_score: float | None = None,
    rank_score: float | None = None,
    host_spread: int | None = None,
    global_count: int | None = None,
    pid_count: int | None = None,
    tag: str | None = None,
) -> str:
    """将单条 AtomicEdge 格式化为高密单行文本，兼顾可读性、零歧义 ID 与极低 Token 开销。"""
    eid = edge["edge_id"]
    ts = format_us_iso(edge.get("start_us"))
    host = (host_name or (f"H{edge['host_id']}" if edge.get("host_id") is not None else "NET"))
    if "." in host:
        host = host.split(".", 1)[0]
    rel = str(edge.get("relation") or "?")
    out_s = str(edge.get("outcome") or "")
    rel_disp = f"{rel}({out_s})" if out_s == "failure" else rel
    subj = short_entity_label(subject_ent, edge.get("subject_id"))
    obj = short_entity_label(object_ent, edge.get("object_id"))
    attr_s = _compact_attr_highlights(rel, edge.get("attrs"))

    meta_parts: list[str] = []
    if tag:
        meta_parts.append(f"[{tag}]")
    if rule_ids:
        short_rules = [r.split(":")[-1][:28] for r in rule_ids[:2]]
        meta_parts.append(f"rule={','.join(short_rules)}")
    if rarity_score is not None and rarity_score >= 70.0:
        meta_parts.append(f"rar={int(round(rarity_score))}")
    if host_spread is not None:
        if global_count is not None and global_count > 1:
            meta_parts.append(f"spr={host_spread}/cnt={global_count}")
        else:
            meta_parts.append(f"spr={host_spread}")
    if edge.get("flow_id") is not None:
        meta_parts.append(f"fl={edge['flow_id']}")
    if edge.get("session_id") is not None:
        meta_parts.append(f"sess={edge['session_id']}")
    if pid_count is not None and pid_count > 1:
        meta_parts.append(f"pids={pid_count}")

    cols = [f"E{eid}", ts, host, rel_disp, f"{subj} -> {obj}"]
    if attr_s:
        cols.append(attr_s)
    if meta_parts:
        cols.append(" ".join(meta_parts))
    return " | ".join(cols)


def decode_json_safe(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {}
    except json.JSONDecodeError:
        return {}
