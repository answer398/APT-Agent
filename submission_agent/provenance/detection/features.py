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
from submission_agent.provenance.detection.external_kb import load_external_rule_engine
from submission_agent.provenance.detection.matchers import _classify_anomalous_cert
from submission_agent.provenance.normalization.fields import (
    decode_command_line,
    is_benign_readonly_ps_command,
)
from submission_agent.provenance.storage.db import open_readonly_connection

MIN_COHORT_SUPPORT = 10
MIN_NUMERIC_SUPPORT = 10

_RFC5737_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

_TRUSTED_SYS_DIR_MARKERS = (
    "\\windows\\system32\\",
    "\\windows\\syswow64\\",
    "\\windows\\winsxs\\",
    "\\windows\\microsoft.net\\",
    "\\windows\\assembly\\",
    "\\program files\\",
    "\\program files (x86)\\",
    "/usr/lib/",
    "/usr/lib64/",
    "/lib/",
    "/lib64/",
)
_TRUSTED_BIN_DIR_MARKERS = (
    "\\windows\\system32\\",
    "\\windows\\syswow64\\",
    "\\program files\\",
    "\\program files (x86)\\",
    "/usr/bin/",
    "/bin/",
    "/usr/sbin/",
    "/sbin/",
)
_BENIGN_OS_MAINT_FILE_MARKERS = (
    "\\windows\\softwaredistribution\\download\\",
    "\\windows\\wer\\reportqueue\\",
    "\\windows\\wer\\reportarchive\\",
    "\\programdata\\microsoft\\windows defender\\scans\\history\\",
)
_SERVICE_HOST_BASES = frozenset({"svchost.exe", "services.exe"})
_NONSTANDARD_EXEC_MARKERS = (
    "\\downloads\\",
    "\\desktop\\",
    "\\users\\public\\",
    "\\windows\\temp\\",
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
    "/run/shm/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
    "/opt/",
    "/home/",
    "/root/",
)
_BENIGN_USER_APP_EXCLUSIONS = (
    "\\google\\chrome\\",
    "\\microsoft\\edge\\",
    "\\microsoft\\onedrive\\",
    "\\microsoft\\teams\\",
    "\\mozilla firefox\\",
    "\\zoom\\bin\\",
)
_SCRIPT_INTERPRETER_BASES = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "sh",
        "bash",
        "dash",
        "zsh",
        "python",
        "python3",
        "python.exe",
        "perl",
        "ruby",
        "php",
    }
)
_EXECUTABLE_FILE_SUFFIXES = (
    ".exe",
    ".dll",
    ".sys",
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
    ".js",
    ".hta",
    ".scr",
    ".jar",
    ".sh",
    ".so",
    ".elf",
    ".php",
    ".jsp",
    ".aspx",
)
_STANDARD_OUTBOUND_PORTS = frozenset({25, 53, 80, 123, 443, 465, 587})
_AMBIENT_BACKGROUND_RELATIONS = frozenset(
    {
        "READ_FILE",
        "SESSION_LOCK",
        "SESSION_UNLOCK",
        "FLOW_ALLOWED",
        "DNS_RESOLVE",
        "IP_LEASE",
        "CERT_STATUS",
        "LOGOUT",
        "TERMINATE",
        "PRIVILEGE_ASSIGNED",
        "CREDENTIAL_VALIDATION",
    }
)
_CLUSTER_ACTIVE_RELATIONS = frozenset(
    {
        "SPAWN",
        "EXEC_COMMAND_OBSERVED",
        "CREATE_FILE",
        "WRITE_FILE",
        "DELETE_FILE",
        "LOAD_MODULE",
        "MODIFY_REGISTRY",
        "OPEN_PROCESS",
        "REMOTE_THREAD_CREATE",
        "CONNECT",
        "CONNECT_ATTEMPT",
        "NETWORK_CONNECT",
        "DNS_QUERY",
        "TLS_HANDSHAKE",
        "CERT_OBSERVED",
        "HTTP_REQUEST",
        "HTTP_REQUEST_OBSERVED",
        "TRANSFER_FILE",
        "PE_OBSERVED",
        "SMTP_MESSAGE",
        "LOGIN",
        "LOGIN_FAILED",
        "AUTH_FAILURE",
        "EXPLICIT_CREDENTIAL_USE",
        "SERVICE_TICKET",
        "KERBEROS_TGT",
    }
)
_HIGH_RISK_CLI_RE = re.compile(
    r"""(?:\biex\b|invoke-expression|downloadstring|downloadfile|webclient|frombase64string|bypass.*hidden|hidden.*bypass|base64\s+(?:-d|--decode)|curl\s+.*\|\s*(?:ba|da|z)?sh|wget\s+.*\|\s*(?:ba|da|z)?sh|/dev/tcp/|certutil.*-urlcache|bitsadmin.*/transfer|vssadmin\s+delete|wevtutil\s+cl|mimikatz|sekurlsa|lsass|comsvcs\.dll|schtasks\s+/create|chmod\s+\+x\s+/|authorized_keys|/etc/ld\.so\.preload)""",
    re.IGNORECASE,
)
_INLINE_PS_CMD_RE = re.compile(r"""(?:^|\s)-(?:command|c)\s+(.+)$""", re.IGNORECASE)
_HIDDEN_DOTFILE_RE = re.compile(r"(?:^|/)\.[^/]+$")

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
    if isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in _RFC5737_TEST_NETS):
        return "public"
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
        s_low = str(signed).strip().lower() if signed is not None else ""
        s_tag = (
            "signed"
            if (signed is True or s_low == "true")
            else ("unsigned" if (signed is False or s_low == "false") else "sign_unk")
        )
        return f"LOAD_MODULE|{host_role}|{_basename(subject_name)}|{_template_path(object_name)}|{s_tag}"
    if relation in ("CREATE_FILE", "WRITE_FILE", "READ_FILE", "DELETE_FILE"):
        return f"{relation}|{host_role}|{_basename(subject_name)}|{_template_path(object_name)}"
    if relation == "MODIFY_REGISTRY":
        return f"MODIFY_REGISTRY|{host_role}|{_basename(subject_name)}|{_template_registry(object_name)}"
    if relation in ("OPEN_PROCESS", "REMOTE_THREAD_CREATE"):
        access = str(edge_attrs.get("granted_access") or "na").lower()
        return f"{relation}|{host_role}|{_basename(subject_name)}->{_basename(object_name)}|{access}"
    if relation in ("CONNECT", "CONNECT_ATTEMPT", "FLOW_ALLOWED", "NETWORK_CONNECT"):
        flow_sub = edge_attrs.get("flow") if isinstance(edge_attrs.get("flow"), dict) else {}
        dst_ip = edge_attrs.get("dst_ip") or flow_sub.get("dst_ip") or object_attrs.get("dst_ip") or object_attrs.get("ip")
        dst_port = edge_attrs.get("dst_port")
        if dst_port is None:
            dst_port = flow_sub.get("dst_port")
        if dst_port is None:
            dst_port = object_attrs.get("dst_port") if object_attrs.get("dst_port") is not None else object_attrs.get("port")
        proto = str(edge_attrs.get("proto") or flow_sub.get("proto") or object_attrs.get("proto") or "unk").lower()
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


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = float(len(text))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_in_markers(path_low: str, markers: tuple[str, ...]) -> bool:
    return any(m in path_low for m in markers)


def _compute_semantic_prior(
    *,
    relation: str,
    subject_type: str,
    subject_name: str | None,
    object_type: str,
    object_name: str | None,
    object_attrs: dict[str, Any],
    edge_attrs: dict[str, Any],
    benign_domains: frozenset[str],
) -> tuple[float, float, list[str], bool]:
    """计算通用行为语义先验：(boost_pts, benign_multiplier, reasons, is_benign_demoted)。

    完全基于操作系统/网络协议通用先验，绝不针对任何训练集主机/IOC/样本硬编码。
    """
    boost = 0.0
    mult = 1.0
    reasons: list[str] = []
    subj_low = (subject_name or "").lower()
    obj_low = (object_name or "").lower()

    # 1. 进程执行与命令行语义先验
    if relation in ("SPAWN", "EXEC_COMMAND_OBSERVED"):
        cmd = edge_attrs.get("command_line")
        cmd_s = str(cmd) if isinstance(cmd, str) else ""
        is_readonly_ps = False
        if cmd_s:
            dec = decode_command_line(cmd_s)
            if dec.has_encoded:
                if dec.is_benign_readonly:
                    is_readonly_ps = True
                    mult = min(mult, 0.40)
                    reasons.append("benign_readonly_encoded_ps")
                else:
                    boost += 14.0
                    reasons.append("non_benign_encoded_cmd")
            else:
                # 检查内联 PowerShell -Command 纯只读运维查询
                if _basename(object_name if relation == "SPAWN" else subject_name) in ("powershell.exe", "pwsh.exe"):
                    m_in = _INLINE_PS_CMD_RE.search(cmd_s)
                    if m_in and is_benign_readonly_ps_command(m_in.group(1).strip().strip("'\"")):
                        is_readonly_ps = True
                        mult = min(mult, 0.50)
                        reasons.append("benign_readonly_inline_ps")
            eff_cmd = f"{cmd_s}\n{dec.decoded_text}" if (dec.has_encoded and dec.decoded_text) else cmd_s
            if not is_readonly_ps:
                if _HIGH_RISK_CLI_RE.search(eff_cmd):
                    boost += 10.0
                    reasons.append("high_risk_cli_semantics")
                elif len(eff_cmd) >= 48 and _shannon_entropy(eff_cmd) >= 4.45:
                    boost += 6.0
                    reasons.append("high_entropy_cli")

        if relation == "SPAWN" and obj_low:
            if _HIDDEN_DOTFILE_RE.search(obj_low.replace("\\", "/")):
                boost += 12.0
                reasons.append("hidden_dotfile_exec")
            elif _is_in_markers(obj_low, _NONSTANDARD_EXEC_MARKERS) and not _is_in_markers(
                obj_low, _BENIGN_USER_APP_EXCLUSIONS
            ):
                boost += 10.0
                reasons.append("nonstandard_exec_dir")
            elif (
                not is_readonly_ps
                and _basename(subject_name) in _SERVICE_HOST_BASES
                and _basename(object_name) in _SCRIPT_INTERPRETER_BASES
            ):
                boost += 10.0
                reasons.append("service_spawns_shell")
            elif (
                boost == 0.0
                and not is_readonly_ps
                and _is_in_markers(obj_low, _TRUSTED_BIN_DIR_MARKERS)
                and _basename(object_name) not in _SCRIPT_INTERPRETER_BASES
            ):
                mult = min(mult, 0.72)
                reasons.append("trusted_bin_dir_spawn")

    # 2. 动态库加载语义先验（区分未签名/非常规路径 vs 系统目录已签名 DLL 长尾）
    elif relation == "LOAD_MODULE":
        signed = edge_attrs.get("signed")
        s_low = str(signed).strip().lower() if signed is not None else ""
        is_signed_true = signed is True or s_low == "true"
        is_signed_false = signed is False or s_low == "false"
        sig_status = str(edge_attrs.get("signature_status") or "").strip().lower()
        in_trusted = _is_in_markers(obj_low, _TRUSTED_SYS_DIR_MARKERS)

        if sig_status in ("invalid", "untrusted", "expired", "revoked"):
            boost += 14.0
            reasons.append("invalid_module_signature")
        elif is_signed_false and not in_trusted:
            boost += 12.0
            reasons.append("unsigned_non_sys_module")

        if _is_in_markers(obj_low, _NONSTANDARD_EXEC_MARKERS) and not _is_in_markers(
            obj_low, _BENIGN_USER_APP_EXCLUSIONS
        ):
            boost += 10.0
            reasons.append("nonstandard_module_dir")
        elif boost == 0.0 and in_trusted and (is_signed_true or not is_signed_false):
            mult = min(mult, 0.55)
            reasons.append("trusted_system_module_demote")

    # 3. 文件写入/删除语义先验
    elif relation in ("CREATE_FILE", "WRITE_FILE", "DELETE_FILE"):
        if obj_low.endswith(_EXECUTABLE_FILE_SUFFIXES):
            if _is_in_markers(obj_low, _NONSTANDARD_EXEC_MARKERS) and not _is_in_markers(
                obj_low, _BENIGN_USER_APP_EXCLUSIONS
            ):
                boost += 10.0
                reasons.append("executable_in_nonstandard_dir")
            else:
                boost += 5.0
                reasons.append("executable_file_op")
        elif _is_in_markers(obj_low, _BENIGN_OS_MAINT_FILE_MARKERS):
            mult = min(mult, 0.55)
            reasons.append("benign_os_maint_file_dir")

    # 4. 网络外联 / TLS / 证书 / DNS / HTTP 语义先验
    elif relation in ("CONNECT", "CONNECT_ATTEMPT", "NETWORK_CONNECT"):
        flow_sub = edge_attrs.get("flow") if isinstance(edge_attrs.get("flow"), dict) else {}
        dst_ip = edge_attrs.get("dst_ip") or flow_sub.get("dst_ip") or object_attrs.get("dst_ip") or object_attrs.get("ip")
        dst_port = edge_attrs.get("dst_port")
        if dst_port is None:
            dst_port = flow_sub.get("dst_port")
        if dst_port is None:
            dst_port = object_attrs.get("dst_port") if object_attrs.get("dst_port") is not None else object_attrs.get("port")
        direction = str(edge_attrs.get("direction") or "").lower()
        if direction != "inbound" and _ip_category(dst_ip) == "public":
            if isinstance(dst_port, int) and dst_port not in _STANDARD_OUTBOUND_PORTS:
                boost += 10.0
                reasons.append("public_nonstandard_port")
        if subject_type == "PROCESS" and _is_in_markers(subj_low, _NONSTANDARD_EXEC_MARKERS) and not _is_in_markers(
            subj_low, _BENIGN_USER_APP_EXCLUSIONS
        ):
            boost += 10.0
            reasons.append("nonstandard_proc_outbound")

    elif relation == "TLS_HANDSHAKE":
        sni = str(edge_attrs.get("server_name") or "").strip().lower().rstrip(".")
        ver = str(edge_attrs.get("version") or "").strip().lower()
        if not sni:
            boost += 12.0
            reasons.append("missing_sni")
        elif ver in ("sslv2", "sslv3", "tlsv10", "tlsv11"):
            boost += 10.0
            reasons.append("legacy_tls_version")
        elif benign_domains and _domain_base(sni) in benign_domains:
            mult = min(mult, 0.60)
            reasons.append("benign_top_domain")

    elif relation == "CERT_OBSERVED":
        creasons = _classify_anomalous_cert(edge_attrs)
        if creasons:
            boost += 14.0
            reasons.extend(creasons[:2])

    elif relation in ("DNS_QUERY", "HTTP_REQUEST", "HTTP_REQUEST_OBSERVED"):
        dom = (
            object_name
            if relation == "DNS_QUERY"
            else edge_attrs.get("host") or object_attrs.get("host")
        )
        if isinstance(dom, str) and dom:
            d_base = _domain_base(dom)
            if benign_domains and d_base in benign_domains:
                mult = min(mult, 0.62)
                reasons.append("benign_top_domain")

    # 5. 常规背景遥测关系温和降权（防孤立背景长尾抢占活跃攻击入口；若命中规则或归属高分簇仍会被提升）
    if boost == 0.0 and relation in _AMBIENT_BACKGROUND_RELATIONS:
        mult = min(mult, 0.68)
        reasons.append("ambient_relation_demote")

    return min(24.0, boost), mult, reasons, (mult < 1.0 and boost == 0.0)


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

        # 3. 加载跨源 edge_links 强关联计数与流/文件传输连通分量（用于 context_score 与 flow cluster_score）
        strong_link_count: Counter[int] = Counter()
        flow_uf_parent: dict[int, int] = {}

        def _uf_find(x: int) -> int:
            root = x
            while flow_uf_parent.get(root, root) != root:
                root = flow_uf_parent[root]
            cur = x
            while flow_uf_parent.get(cur, cur) != root:
                nxt = flow_uf_parent[cur]
                flow_uf_parent[cur] = root
                cur = nxt
            return root

        def _uf_union(a: int, b: int) -> None:
            ra, rb = _uf_find(a), _uf_find(b)
            if ra != rb:
                if ra < rb:
                    flow_uf_parent[rb] = ra
                else:
                    flow_uf_parent[ra] = rb

        for r in conn.execute(
            "SELECT from_edge_id, to_edge_id, link_type, strength FROM edge_links;"
        ):
            fe, te = int(r["from_edge_id"]), int(r["to_edge_id"])
            lt = str(r["link_type"] or "")
            if r["strength"] == "STRONG" and lt != "POSSIBLE_SAME_EVENT":
                strong_link_count[fe] += 1
                strong_link_count[te] += 1
            if lt in ("SAME_FLOW", "SAME_FILE_TRANSFER"):
                _uf_union(fe, te)

        # 3b. 加载进程父子关系（用于 1 跳进程树聚集打分 cluster_score）
        proc_parent_map: dict[int, int] = {}
        for r in conn.execute(
            "SELECT entity_id, parent_id FROM process_instances WHERE parent_id IS NOT NULL;"
        ):
            proc_parent_map[int(r["entity_id"])] = int(r["parent_id"])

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

        ext_engine = load_external_rule_engine()
        benign_domains: frozenset[str] = ext_engine.benign_domains if ext_engine is not None else frozenset()

        # 6. 单遍扫描全部 Atomic Edges，构造签名、语义先验、收集 cohort 计数与数值样本
        edge_meta_list: list[dict[str, Any]] = []
        cohort_sig_counts: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
        global_rel_sig_counts: dict[str, Counter[str]] = defaultdict(Counter)
        # 跨主机角色无关的全局行为签名（剥离 host_role，用于识别全网多主机重复的企业运维/更新背景）
        fleet_sig_counts: Counter[tuple[str, str]] = Counter()
        fleet_sig_hosts: dict[tuple[str, str], set[int]] = defaultdict(set)
        numeric_samples: dict[tuple[str, str], list[float]] = defaultdict(list)
        distinct_dst_by_subject: dict[tuple[str, int], set[int]] = defaultdict(set)
        session_total_edges: Counter[int] = Counter()
        flow_id_first_edge: dict[int, int] = {}

        cursor = conn.execute(
            "SELECT e.edge_id, e.relation, e.subject_id, e.object_id, e.host_id, e.session_id, e.flow_id, "
            "       e.start_us, e.outcome, e.attrs_json AS edge_attrs, "
            "       s.type AS subject_type, s.display_name AS subject_name, s.attrs_json AS subject_attrs, "
            "       o.type AS object_type, o.display_name AS object_name, o.attrs_json AS object_attrs "
            "FROM edges e "
            "JOIN entities s ON s.entity_id = e.subject_id "
            "JOIN entities o ON o.entity_id = e.object_id "
            "ORDER BY e.edge_id;"
        )
        for r in cursor:
            eid = int(r["edge_id"])
            rel = str(r["relation"])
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
            sig_parts = sig.split("|", 2)
            sig_no_role = f"{sig_parts[0]}|{sig_parts[2]}" if len(sig_parts) == 3 else sig
            fleet_sig_counts[(rel, sig_no_role)] += 1
            if r["host_id"] is not None:
                fleet_sig_hosts[(rel, sig_no_role)].add(int(r["host_id"]))

            num_vals = _extract_numeric_metrics(rel, eattrs)
            for m_name, m_val in num_vals.items():
                numeric_samples[(rel, m_name)].append(m_val)

            if rel in ("CONNECT", "CONNECT_ATTEMPT", "NETWORK_CONNECT", "DNS_QUERY"):
                distinct_dst_by_subject[(rel, r["subject_id"])].add(r["object_id"])

            sid = r["session_id"]
            if sid is not None:
                session_total_edges[int(sid)] += 1
            fid = r["flow_id"]
            if fid is not None:
                fid_int = int(fid)
                prev_e = flow_id_first_edge.get(fid_int)
                if prev_e is None:
                    flow_id_first_edge[fid_int] = eid
                else:
                    _uf_union(prev_e, eid)

            sem_boost, sem_mult, sem_reasons, sem_demoted = _compute_semantic_prior(
                relation=rel,
                subject_type=r["subject_type"],
                subject_name=r["subject_name"],
                object_type=r["object_type"],
                object_name=r["object_name"],
                object_attrs=oattrs,
                edge_attrs=eattrs,
                benign_domains=benign_domains,
            )

            # 归属的活跃进程实体 ID（用于实体/进程树聚集打分：SPAWN 同时关联父子进程）
            actor_proc_id: int | None = None
            child_proc_id: int | None = None
            if r["subject_type"] == "PROCESS":
                actor_proc_id = int(r["subject_id"])
            if rel == "SPAWN" and r["object_type"] == "PROCESS":
                child_proc_id = int(r["object_id"])

            edge_meta_list.append(
                {
                    "edge_id": eid,
                    "relation": rel,
                    "host_id": r["host_id"],
                    "host_role": h_role,
                    "subject_id": int(r["subject_id"]),
                    "object_id": int(r["object_id"]),
                    "session_id": int(sid) if sid is not None else None,
                    "flow_id": int(fid) if fid is not None else None,
                    "start_us": r["start_us"],
                    "actor_proc_id": actor_proc_id,
                    "child_proc_id": child_proc_id,
                    "subject_name": r["subject_name"],
                    "object_name": r["object_name"],
                    "signature": sig,
                    "sig_no_role": sig_no_role,
                    "numeric": num_vals,
                    "sem_boost": sem_boost,
                    "sem_mult": sem_mult,
                    "sem_reasons": sem_reasons,
                    "sem_demoted": sem_demoted,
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

    # 9. 第一遍特征评估：计算语义先验调整后的稀有度与规则分，并收集实体/会话/流/主机时间窗二阶聚集统计
    total_rule_hit_edges = 0
    total_low_support_edges = 0
    total_numeric_anomaly_edges = 0

    proc_anom_sigs: dict[int, set[str]] = defaultdict(set)
    proc_anom_rels: dict[int, set[str]] = defaultdict(set)
    proc_rule_hits: Counter[int] = Counter()
    proc_max_rule: dict[int, float] = defaultdict(float)

    sess_anom_sigs: dict[int, set[str]] = defaultdict(set)
    sess_anom_rels: dict[int, set[str]] = defaultdict(set)
    sess_rule_hits: Counter[int] = Counter()
    sess_max_rule: dict[int, float] = defaultdict(float)

    flow_anom_sigs: dict[int, set[str]] = defaultdict(set)
    flow_anom_rels: dict[int, set[str]] = defaultdict(set)
    flow_rule_hits: Counter[int] = Counter()
    flow_max_rule: dict[int, float] = defaultdict(float)

    host_win_anom_sigs: dict[tuple[int, int], set[str]] = defaultdict(set)
    host_win_anom_rels: dict[tuple[int, int], set[str]] = defaultdict(set)

    pass1_records: list[dict[str, Any]] = []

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

        # 9.3 规则分（结合跨多主机高频重复基线衰减：3+ 主机且 >=5 次的非危急规则行为降权）
        sevs = rule_sevs_by_edge.get(eid, [])
        has_rule = bool(sevs)
        rule_score = _compute_rule_score(sevs)
        raw_max_sev = max((s for _, s in raw_hits_by_edge.get(eid, ())), default=0)
        sig_no_role: str = item["sig_no_role"]
        sig_host_spread = len(fleet_sig_hosts.get((rel, sig_no_role), ()))
        global_sig_count = int(fleet_sig_counts.get((rel, sig_no_role), sig_count))
        is_fleet_background = sig_host_spread >= 3 and global_sig_count >= 5 and raw_max_sev < 85
        if has_rule and is_fleet_background:
            rule_score = round(rule_score * 0.65, 2)
        if has_rule:
            total_rule_hit_edges += 1

        # 9.4 合并签名稀有度、数值异常与通用语义先验（对无规则良性长尾与跨主机高频背景降权，对非常规语义加权）
        if sig_rarity_pct is not None and max_num_anomaly is not None:
            raw_rarity: float | None = round(max(sig_rarity_pct, 0.7 * sig_rarity_pct + 0.3 * max_num_anomaly), 2)
        elif sig_rarity_pct is not None:
            raw_rarity = sig_rarity_pct
        elif max_num_anomaly is not None:
            raw_rarity = max_num_anomaly
        else:
            raw_rarity = None

        sem_boost: float = item["sem_boost"]
        sem_mult: float = item["sem_mult"]
        sem_demoted: bool = item["sem_demoted"] and (not has_rule)
        if raw_rarity is not None:
            if is_fleet_background:
                eff_rarity: float | None = round(min(100.0, max(0.0, raw_rarity * 0.72)), 2)
            elif has_rule or sem_boost > 0.0:
                eff_rarity = round(min(100.0, max(0.0, raw_rarity + sem_boost)), 2)
            elif sem_mult < 1.0:
                eff_rarity = round(min(100.0, max(0.0, raw_rarity * sem_mult)), 2)
            else:
                eff_rarity = raw_rarity
        else:
            eff_rarity = None

        # 9.5 注册二阶图异常聚集信号（仅限活跃关系 + 规则命中或非降权极罕见行为/低支持度唯一行为）
        is_cluster_anom = rel in _CLUSTER_ACTIVE_RELATIONS and (
            rule_score >= 40.0
            or (
                not sem_demoted
                and eff_rarity is not None
                and eff_rarity >= 88.0
                and sig_count <= 3
            )
            or (not sem_demoted and low_sup and sig_count <= 2)
            or (not sem_demoted and sem_boost >= 10.0 and sig_count <= 3)
        )
        flow_root: int | None = None
        if item["flow_id"] is not None or eid in flow_uf_parent:
            flow_root = _uf_find(eid)

        if is_cluster_anom:
            proc_ids_to_credit: set[int] = set()
            if item["actor_proc_id"] is not None:
                proc_ids_to_credit.add(item["actor_proc_id"])
            if item["child_proc_id"] is not None:
                proc_ids_to_credit.add(item["child_proc_id"])
            # 向上传播 1 跳父进程，串联“同一交互 Shell / 父进程下连发多条极罕见子进程”
            for pid in list(proc_ids_to_credit):
                parent_pid = proc_parent_map.get(pid)
                if parent_pid is not None:
                    proc_ids_to_credit.add(parent_pid)

            for pid in proc_ids_to_credit:
                proc_anom_sigs[pid].add(sig)
                proc_anom_rels[pid].add(rel)
                if rule_score >= 40.0:
                    proc_rule_hits[pid] += 1
                    if rule_score > proc_max_rule[pid]:
                        proc_max_rule[pid] = rule_score

            sid = item["session_id"]
            if sid is not None:
                sess_anom_sigs[sid].add(sig)
                sess_anom_rels[sid].add(rel)
                if rule_score >= 40.0:
                    sess_rule_hits[sid] += 1
                    if rule_score > sess_max_rule[sid]:
                        sess_max_rule[sid] = rule_score

            if flow_root is not None:
                flow_anom_sigs[flow_root].add(sig)
                flow_anom_rels[flow_root].add(rel)
                if rule_score >= 40.0:
                    flow_rule_hits[flow_root] += 1
                    if rule_score > flow_max_rule[flow_root]:
                        flow_max_rule[flow_root] = rule_score

            hid = item["host_id"]
            st_us = item["start_us"]
            if hid is not None and st_us is not None:
                wkey = (int(hid), int(st_us) // 300_000_000)
                host_win_anom_sigs[wkey].add(sig)
                host_win_anom_rels[wkey].add(rel)

        pass1_records.append(
            {
                "item": item,
                "sig_count": sig_count,
                "sig_host_spread": sig_host_spread,
                "global_sig_count": global_sig_count,
                "c_n": c_n,
                "c_v": c_v,
                "cohort_fallback": cohort_fallback,
                "low_sup": low_sup,
                "const_dist": const_dist,
                "sig_rarity_pct": sig_rarity_pct,
                "num_anomalies": num_anomalies,
                "eff_rarity": eff_rarity,
                "has_rule": has_rule,
                "rule_score": rule_score,
                "sem_demoted": sem_demoted,
                "is_cluster_anom": is_cluster_anom,
                "flow_root": flow_root,
            }
        )

    # 10. 第二遍组装：计算每条边的 cluster_score、最终 context_score 与 rank_score
    db_rows: list[tuple[str, int, float, float, float, float, str]] = []
    rel_edge_counts: Counter[str] = Counter()
    rel_low_support: Counter[str] = Counter()
    rel_rule_hits: Counter[str] = Counter()
    rel_rank_sum: dict[str, float] = defaultdict(float)
    rel_rank_max: dict[str, float] = defaultdict(float)
    top_candidates_by_rel: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for rec in pass1_records:
        item = rec["item"]
        eid = item["edge_id"]
        rel = item["relation"]
        h_role = item["host_role"]
        sig = item["signature"]
        eff_rarity = rec["eff_rarity"]
        has_rule = rec["has_rule"]
        rule_score = rec["rule_score"]
        low_sup = rec["low_sup"]
        sig_count = rec["sig_count"]
        flow_root = rec["flow_root"]

        if low_sup:
            rel_low_support[rel] += 1
        if has_rule:
            rel_rule_hits[rel] += 1

        # 10.1 计算实体/会话/流/主机时间窗聚集分 cluster_score ∈ [0, 100]
        # 仅当当前边本身具备异常信号或归属含规则命中的跨层流/进程簇时赋予聚集分，防止孤立良性边搭便车
        cluster_score = 0.0
        cluster_key: str | None = None
        cluster_distinct_sigs = 0
        cluster_distinct_rels = 0
        cluster_rule_cnt = 0

        best_c_score = 0.0
        # (a) 进程/进程树簇
        if rec["is_cluster_anom"] or has_rule:
            cand_pids = [p for p in (item["child_proc_id"], item["actor_proc_id"]) if p is not None]
            for pid in cand_pids:
                psigs = len(proc_anom_sigs.get(pid, ()))
                prels = len(proc_anom_rels.get(pid, ()))
                prules = proc_rule_hits.get(pid, 0)
                if psigs >= 2 or prels >= 2 or (prules >= 1 and (psigs >= 2 or not has_rule)):
                    sc = min(
                        92.0,
                        max(0, psigs - 1) * 18.0
                        + max(0, prels - 1) * 16.0
                        + (22.0 if prules >= 1 else 0.0)
                        + (10.0 if proc_max_rule.get(pid, 0.0) >= 75.0 else 0.0),
                    )
                    if sc > best_c_score:
                        best_c_score = sc
                        cluster_key = f"proc:{pid}"
                        cluster_distinct_sigs = psigs
                        cluster_distinct_rels = prels
                        cluster_rule_cnt = prules

        # (b) 会话簇（过滤 >400 条边且无规则命中的系统常驻大环境会话，避免 Session 0 误聚集）
        sid = item["session_id"]
        if sid is not None and (rec["is_cluster_anom"] or has_rule):
            srules = sess_rule_hits.get(sid, 0)
            is_ambient_sess = session_total_edges.get(sid, 0) > 400 and srules == 0
            if not is_ambient_sess:
                ssigs = len(sess_anom_sigs.get(sid, ()))
                srels = len(sess_anom_rels.get(sid, ()))
                if ssigs >= 2 or (srules >= 1 and srels >= 2):
                    sc = min(
                        86.0,
                        max(0, ssigs - 1) * 16.0
                        + max(0, srels - 1) * 14.0
                        + (20.0 if srules >= 1 else 0.0),
                    )
                    if sc > best_c_score:
                        best_c_score = sc
                        cluster_key = f"sess:{sid}"
                        cluster_distinct_sigs = ssigs
                        cluster_distinct_rels = srels
                        cluster_rule_cnt = srules

        # (c) 跨层网络流/文件传输簇（使同流的 CONNECT_ATTEMPT 继承 Zeek TLS/CERT 异常信号）
        if flow_root is not None:
            frules = flow_rule_hits.get(flow_root, 0)
            frels = len(flow_anom_rels.get(flow_root, ()))
            fsigs = len(flow_anom_sigs.get(flow_root, ()))
            if (frules >= 1 and (frels >= 2 or not has_rule)) or (rec["is_cluster_anom"] and frels >= 2):
                sc = min(
                    92.0,
                    max(0, frels - 1) * 20.0
                    + (28.0 if frules >= 1 else 0.0)
                    + (12.0 if flow_max_rule.get(flow_root, 0.0) >= 75.0 else 0.0)
                    + (8.0 if fsigs >= 2 else 0.0),
                )
                if sc > best_c_score:
                    best_c_score = sc
                    cluster_key = f"flow:{flow_root}"
                    cluster_distinct_sigs = fsigs
                    cluster_distinct_rels = frels
                    cluster_rule_cnt = frules

        # (d) 主机 5 分钟短窗跨关系小幅爆发加成（仅辅助，不主导）
        host_burst = 0.0
        if rec["is_cluster_anom"] and item["host_id"] is not None and item["start_us"] is not None:
            wkey = (int(item["host_id"]), int(item["start_us"]) // 300_000_000)
            hrels = len(host_win_anom_rels.get(wkey, ()))
            hsigs = len(host_win_anom_sigs.get(wkey, ()))
            if hrels >= 2 and hsigs >= 3:
                host_burst = min(25.0, (hrels - 1) * 6.0 + (hsigs - 2) * 3.0)

        cluster_score = round(min(100.0, best_c_score + 0.15 * host_burst), 2)

        # 10.2 确定性局部组合强度 + 二阶聚集分融合为 context_score ∈ [0, 100]
        local_ctx = 0.0
        if eid in pattern_anchor_edges:
            local_ctx += 75.0
        elif eid in pattern_support_edges:
            local_ctx += 55.0
        s_links = strong_link_count.get(eid, 0)
        has_anomaly_signal = has_rule or (eff_rarity is not None and eff_rarity >= 88.0 and not rec["sem_demoted"])
        if has_anomaly_signal:
            if s_links > 0:
                local_ctx += min(25.0, 10.0 + 5.0 * min(s_links, 3))
            if ev_count_by_edge.get(eid, 1) >= 2:
                local_ctx += 10.0
        local_ctx = min(100.0, local_ctx)

        if cluster_score > 0.0:
            scaled_cluster = 0.85 * cluster_score
            ctx_score = round(
                min(100.0, max(local_ctx, scaled_cluster) + 0.15 * min(local_ctx, scaled_cluster)),
                2,
            )
        else:
            ctx_score = round(local_ctx, 2)

        # 10.3 综合排序分（缺失项权重归一化并标记覆盖率）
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
            "sig_host_spread": rec["sig_host_spread"],
            "global_sig_count": rec["global_sig_count"],
            "cohort_n": rec["c_n"],
            "cohort_v": rec["c_v"],
            "cohort_fallback": rec["cohort_fallback"],
            "low_support": low_sup,
            "constant_distribution": rec["const_dist"],
            "background_scope": "scenario_approximate",
            "sig_rarity_pct": rec["sig_rarity_pct"],
            "semantic_prior_boost": item["sem_boost"],
            "semantic_prior_mult": item["sem_mult"],
            "semantic_prior_reasons": item["sem_reasons"],
            "numeric_anomalies": rec["num_anomalies"],
            "rule_ids": rule_ids_by_edge.get(eid, []),
            "pattern_role": "anchor" if eid in pattern_anchor_edges else ("support" if eid in pattern_support_edges else None),
            "strong_link_count": s_links,
            "cluster_score": cluster_score,
            "cluster_key": cluster_key,
            "cluster_distinct_sigs": cluster_distinct_sigs,
            "cluster_distinct_rels": cluster_distinct_rels,
            "cluster_rule_hits": cluster_rule_cnt,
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
                "cluster_score": cluster_score,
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

    for _rel, bucket in top_candidates_by_rel.items():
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
