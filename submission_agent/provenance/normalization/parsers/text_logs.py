"""阶段 1.2f：文本与扩展异构日志解析器（Syslog RFC5424/3164、Bash History、Web Access、Auditd、Suricata、Squid、Wazuh、通用 JSONL）。"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from submission_agent.provenance.ingestion.reader import RawRecord
from submission_agent.provenance.normalization.fields import (
    clean_str,
    infer_host_from_filepath,
    normalize_host,
    normalize_ip,
    parse_int,
    parse_iso_timestamp,
    parse_pid,
    parse_port,
    parse_unix_seconds,
    parse_web_access_time,
)
from submission_agent.provenance.normalization.models import ObservationCandidate

# RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
_RFC5424_RE = re.compile(
    r"^<(\d{1,3})>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$"
)
# RFC 3164: [<PRI>]Mon DD HH:MM:SS HOSTNAME [facility.sev] APP[PID]: MSG
_RFC3164_RE = re.compile(
    r"^(?:<(\d{1,3})>)?([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+"
    r"(?:[a-z]+\.[a-z]+\s+)?([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$"
)
# Modern rsyslog ISO-8601 (Ubuntu 22.04+/Debian 12+/RHEL 9+): 2025-10-11T22:14:15.123456+00:00 HOST [facility.sev] APP[PID]: MSG
_ISO_SYSLOG_RE = re.compile(
    r"^(?:<(\d{1,3})>)?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(\S+)\s+(?:[a-z]+\.[a-z]+\s+)?([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$"
)
_MONTH_MAP = {
    m: idx
    for idx, m in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"),
        start=1,
    )
}
# Apache/Nginx Common, Combined, and vhost_combined Log Format
_WEB_ACCESS_RE = re.compile(
    r'^(?:(?P<vhost>[A-Za-z0-9._-]+:\d+)\s+)?(?P<client_ip>\S+)\s+(?P<ident>\S+)\s+(?P<auth_user>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+"(?P<req>[^"]*)"\s+(?P<status>\d{3}|-)\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)")?(?:\s+"(?P<ua>[^"]*)")?'
)
# IIS W3C Extended Log Format line (date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status ...)
_IIS_W3C_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|PROPFIND)\s+"
    r"(\S+)\s+(\S+)\s+(\d+|-)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d{3})(?:\s+.*)?$"
)
# Suricata fast.log
_SURICATA_RE = re.compile(
    r"^(\d{2})/(\d{2})/(\d{4})-(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s+"
    r"\[\*\*\]\s+\[(\d+):(\d+):(\d+)\]\s+(.*?)\s+\[\*\*\]"
    r"(?:\s+\[Classification:\s*([^\]]+)\])?"
    r"(?:\s+\[Priority:\s*(\d+)\])?\s+"
    r"\{([^}]+)\}\s+(\S+?)(?::(\d+))?\s*->\s*(\S+?)(?::(\d+))?\s*$"
)
# Squid access log
_SQUID_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|\d+(?:\.\d+)?)"
    r"(?:\s+[+-]\d{4}(?:\.\d+)?|\s+\d+)*\s+"
    r"((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+)\s+"
    r"([A-Z0-9_]+)/(\d+)\s+(\d+|-)\s+([A-Z]+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(\S+))?"
)
# Linux auditd
_AUDIT_MSG_RE = re.compile(r"\bmsg=audit\((\d+(?:\.\d+)?):(\d+)\):")
_AUDIT_KV_RE = re.compile(r'([A-Za-z0-9_]+)=(?:"([^"]*)"|\'([^\']*)\'|(\S+))')
_AUDIT_HEX_RE = re.compile(r"^[0-9A-Fa-f]{4,}$")

# Syslog 应用消息模式
_SSHD_ACCEPTED_RE = re.compile(
    r"Accepted\s+(\S+)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)"
)
_SSHD_FAILED_RE = re.compile(
    r"Failed\s+(\S+)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)"
)
_PAM_OPEN_RE = re.compile(
    r"pam_unix\(([^:]+):session\):\s+session opened for user\s+([^\s(]+)(?:\([^)]*\))?(?:\s+by\s+([^\s(]+))?"
)
_PAM_CLOSE_RE = re.compile(r"pam_unix\(([^:]+):session\):\s+session closed for user\s+([^\s(]+)")
_PAM_AUTH_FAIL_RE = re.compile(r"pam_unix\(([^:]+):auth\):\s+authentication failure;\s*(.*)$")
_PAM_KV_RE = re.compile(r"\b([a-zA-Z_]+)=([^\s;]*)")
_LOGIN_SUCCESS_RE = re.compile(
    r"^(?:(ROOT)\s+)?LOGIN\s+ON\s+(\S+)(?:\s+BY\s+([^\s(,;]+))?(?:\s+FROM\s+([^\s,;]+))?",
    re.IGNORECASE,
)
_LOGIN_FAILED_RE = re.compile(
    r"^FAILED LOGIN(?:\s*\(\d+\))?\s+ON\s+(\S+)\s+FOR\s+['\"]?([^\s,'\"]+)['\"]?",
    re.IGNORECASE,
)
_SUDO_CMD_RE = re.compile(
    r"^(\S+)\s*:\s*TTY=(\S+)\s*;\s*PWD=([^;]+)\s*;\s*USER=(\S+)\s*;\s*COMMAND=(.+)$"
)
_CRON_CMD_RE = re.compile(r"^\(([^)]+)\)\s+CMD\s+\((.+)\)$")
_LOGIND_NEW_RE = re.compile(r"New session\s+(\S+)\s+of user\s+([^\s.]+)")
_LOGIND_REM_RE = re.compile(r"Removed session\s+([^\s.]+)")


def _apply_pam_template(
    msg: str,
    *,
    host_key: str | None,
    proc_pid: int | None,
    attrs: dict[str, Any],
) -> tuple[str, str, dict[str, Any], dict[str, Any]] | None:
    """通用 pam_unix(<svc>:session / :auth) 模板：支持 sshd/sudo/login/su 等全部 PAM 会话与认证失败。"""
    if sm := _PAM_OPEN_RE.search(msg):
        pam_svc, user, by_user = sm.groups()
        sess_key = f"pam:{pam_svc}:{proc_pid}:{user}" if proc_pid is not None else None
        subject_hint = {"type": "USER", "host_key": host_key, "username": user}
        object_hint: dict[str, Any] = {
            "type": "SESSION",
            "host_key": host_key,
            "pam_service": pam_svc,
            "username": user,
        }
        if sess_key is not None:
            object_hint["session_id"] = sess_key
        attrs.update({"pam_service": pam_svc, "username": user, "by_user": by_user})
        return "LOGIN", "success", subject_hint, object_hint

    if sm := _PAM_CLOSE_RE.search(msg):
        pam_svc, user = sm.groups()
        sess_key = f"pam:{pam_svc}:{proc_pid}:{user}" if proc_pid is not None else None
        subject_hint = {
            "type": "SESSION",
            "host_key": host_key,
            "username": user,
            "pam_service": pam_svc,
        }
        if sess_key is not None:
            subject_hint["session_id"] = sess_key
        object_hint = {"type": "EVENT", "event_kind": "SESSION_LOGOUT", "host_key": host_key}
        attrs.update({"pam_service": pam_svc, "username": user})
        return "LOGOUT", "success", subject_hint, object_hint

    if sm := _PAM_AUTH_FAIL_RE.search(msg):
        pam_svc, kv_tail = sm.groups()
        kv = {k.lower(): v for k, v in _PAM_KV_RE.findall(kv_tail) if v}
        user = kv.get("user") or kv.get("ruser") or kv.get("logname")
        rhost_raw = kv.get("rhost")
        src_ip = normalize_ip(rhost_raw) if rhost_raw else None
        subject_hint = (
            {"type": "USER", "host_key": host_key, "username": user}
            if user
            else {"type": "HOST", "host_key": host_key}
        )
        object_hint = {
            "type": "AUTH_ATTEMPT",
            "host_key": host_key,
            "pam_service": pam_svc,
        }
        if src_ip:
            object_hint["src_ip"] = src_ip
        attrs.update(
            {
                "pam_service": pam_svc,
                "username": user,
                "rhost": rhost_raw,
                "src_ip": src_ip,
                "tty": kv.get("tty"),
            }
        )
        return "LOGIN_FAILED", "failure", subject_hint, object_hint

    return None


def parse_syslog(raw: RawRecord) -> list[ObservationCandidate]:
    """解析 RFC5424 / RFC3164 Syslog 行；未匹配应用模板时保留 SYSTEM_EVENT 与全文。"""
    pids = list(raw.physical_ids)
    dir_host = infer_host_from_filepath(raw.filepath)
    line = raw.raw_text.strip()
    warnings: list[str] = []

    m = _RFC5424_RE.match(line)
    if m:
        pri_str, ver_str, ts_str, hostname_str, app_name, procid_str, _msgid, sd, msg = m.groups()
        obs_us, prec_us = parse_iso_timestamp(ts_str)
        if obs_us is None:
            warnings.append("invalid_syslog_timestamp")
    elif m3164 := _RFC3164_RE.match(line):
        pri_str, mon_str, day_str, hms_str, hostname_str, app_name, procid_str, msg = m3164.groups()
        ver_str = None
        sd = None
        mon = _MONTH_MAP.get(mon_str.lower())
        obs_us, prec_us = None, None
        if mon is not None:
            try:
                hh, mm, ss = (int(x) for x in hms_str.split(":"))
                dt = datetime(datetime.now(UTC).year, mon, int(day_str), hh, mm, ss, tzinfo=UTC)
                obs_us = int(dt.timestamp() * 1_000_000)
                prec_us = 1_000_000
            except ValueError:
                warnings.append("invalid_syslog_timestamp")
    elif miso := _ISO_SYSLOG_RE.match(line):
        pri_str, ts_str, hostname_str, app_name, procid_str, msg = miso.groups()
        ver_str = None
        sd = None
        obs_us, prec_us = parse_iso_timestamp(ts_str.replace(" ", "T"))
        if obs_us is None:
            warnings.append("invalid_syslog_timestamp")
    else:
        warnings.append("unmatched_syslog_header")
        return [
            ObservationCandidate(
                source="SYSLOG",
                native_key=f"{raw.filepath}:{raw.record_index}",
                relation="SYSTEM_EVENT",
                host_key=dir_host,
                subject_hint={"type": "HOST", "host_key": dir_host},
                object_hint={"type": "EVENT", "event_kind": "SYSLOG_RAW", "host_key": dir_host},
                context={"dir_host": dir_host},
                attributes={"message": raw.raw_text},
                physical_ids=pids,
                parse_status="PARTIAL",
                warnings=warnings,
            )
        ]

    host_key = normalize_host(hostname_str) or dir_host
    app = clean_str(app_name)
    app_low = Path(app).name.lower() if app else ""
    proc_pid = parse_pid(procid_str)

    context: dict[str, Any] = {
        "host_key": host_key,
        "dir_host": dir_host,
        "app_name": app,
        "pid": proc_pid,
        "pri": parse_int(pri_str),
        "syslog_version": parse_int(ver_str),
    }
    context = {k: v for k, v in context.items() if v is not None}
    attrs: dict[str, Any] = {"app_name": app, "message": msg, "structured_data": clean_str(sd)}

    relation = "SYSTEM_EVENT"
    outcome = "unknown"
    subject_hint: dict[str, Any] = {"type": "HOST", "host_key": host_key}
    object_hint: dict[str, Any] = {"type": "EVENT", "event_kind": "SYSTEM_EVENT", "host_key": host_key, "app_name": app}

    if app_low == "sshd" or app_low.startswith("sshd-") or app_low.startswith("sshd."):
        if sm := _SSHD_ACCEPTED_RE.search(msg):
            method, user, src_ip_raw, src_port_raw = sm.groups()
            relation = "LOGIN"
            outcome = "success"
            subject_hint = {"type": "USER", "host_key": host_key, "username": user}
            object_hint = {
                "type": "SESSION",
                "host_key": host_key,
                "src_ip": normalize_ip(src_ip_raw),
                "src_port": parse_port(src_port_raw),
                "auth_method": method,
            }
            attrs.update({"auth_method": method, "username": user, "src_ip": normalize_ip(src_ip_raw), "src_port": parse_port(src_port_raw)})
        elif sm := _SSHD_FAILED_RE.search(msg):
            method, user, src_ip_raw, src_port_raw = sm.groups()
            relation = "LOGIN_FAILED"
            outcome = "failure"
            subject_hint = {"type": "USER", "host_key": host_key, "username": user}
            object_hint = {
                "type": "AUTH_ATTEMPT",
                "host_key": host_key,
                "src_ip": normalize_ip(src_ip_raw),
                "src_port": parse_port(src_port_raw),
                "auth_method": method,
            }
            attrs.update({"auth_method": method, "username": user, "src_ip": normalize_ip(src_ip_raw), "src_port": parse_port(src_port_raw)})
        elif pam := _apply_pam_template(msg, host_key=host_key, proc_pid=proc_pid, attrs=attrs):
            relation, outcome, subject_hint, object_hint = pam

    elif app_low == "sudo":
        if sm := _SUDO_CMD_RE.match(msg.strip()):
            actor_user, tty, pwd, target_user, cmd = sm.groups()
            relation = "EXEC_COMMAND_OBSERVED"
            outcome = "success"
            subject_hint = {"type": "USER", "host_key": host_key, "username": actor_user}
            object_hint = {"type": "COMMAND", "host_key": host_key, "command_line": cmd.strip()}
            attrs.update(
                {
                    "actor_user": actor_user,
                    "target_user": target_user,
                    "tty": tty,
                    "pwd": pwd.strip(),
                    "command_line": cmd.strip(),
                }
            )
        elif pam := _apply_pam_template(msg, host_key=host_key, proc_pid=proc_pid, attrs=attrs):
            relation, outcome, subject_hint, object_hint = pam

    elif app_low == "login":
        if pam := _apply_pam_template(msg, host_key=host_key, proc_pid=proc_pid, attrs=attrs):
            relation, outcome, subject_hint, object_hint = pam
        elif sm := _LOGIN_SUCCESS_RE.match(msg.strip()):
            root_kw, tty, by_user, from_host = sm.groups()
            user = by_user or ("root" if root_kw else None)
            src_ip = normalize_ip(from_host) if from_host else None
            relation = "LOGIN"
            outcome = "success"
            subject_hint = (
                {"type": "USER", "host_key": host_key, "username": user}
                if user
                else {"type": "HOST", "host_key": host_key}
            )
            sess_key = f"login:{proc_pid}:{tty}" if proc_pid is not None else None
            object_hint = {"type": "SESSION", "host_key": host_key, "tty": tty, "username": user}
            if sess_key is not None:
                object_hint["session_id"] = sess_key
            if src_ip:
                object_hint["src_ip"] = src_ip
            attrs.update({"username": user, "tty": tty, "from_host": from_host, "src_ip": src_ip})
        elif sm := _LOGIN_FAILED_RE.match(msg.strip()):
            tty, user = sm.groups()
            relation = "LOGIN_FAILED"
            outcome = "failure"
            subject_hint = {"type": "USER", "host_key": host_key, "username": user}
            object_hint = {"type": "AUTH_ATTEMPT", "host_key": host_key, "tty": tty}
            attrs.update({"username": user, "tty": tty})

    elif app_low in {"cron", "crond"}:
        if sm := _CRON_CMD_RE.match(msg.strip()):
            cron_user, cmd = sm.groups()
            relation = "EXEC_COMMAND_OBSERVED"
            outcome = "unknown"
            subject_hint = {"type": "USER", "host_key": host_key, "username": cron_user}
            object_hint = {"type": "COMMAND", "host_key": host_key, "command_line": cmd.strip()}
            attrs.update({"username": cron_user, "command_line": cmd.strip()})
        elif pam := _apply_pam_template(msg, host_key=host_key, proc_pid=proc_pid, attrs=attrs):
            relation, outcome, subject_hint, object_hint = pam

    elif app_low in {"useradd", "usermod", "userdel", "groupadd", "groupmod", "passwd", "chpasswd"}:
        relation = "ACCOUNT_CHANGE"
        outcome = "success"
        subject_hint = {"type": "HOST", "host_key": host_key}
        object_hint = {"type": "EVENT", "event_kind": "ACCOUNT_CHANGE", "host_key": host_key}
        attrs["event_id"] = 4720 if app_low == "useradd" else 4732

    elif app_low == "su":
        if pam := _apply_pam_template(msg, host_key=host_key, proc_pid=proc_pid, attrs=attrs):
            relation, outcome, subject_hint, object_hint = pam
        elif "failed" in msg.lower():
            relation = "LOGIN_FAILED"
            outcome = "failure"
            subject_hint = {"type": "HOST", "host_key": host_key}
            object_hint = {"type": "AUTH_ATTEMPT", "host_key": host_key}
        elif "successful su for" in msg.lower():
            relation = "LOGIN"
            outcome = "success"
            subject_hint = {"type": "HOST", "host_key": host_key}
            object_hint = {"type": "SESSION", "host_key": host_key}

    elif app_low == "kernel" and "SRC=" in msg and "DST=" in msg:
        kv_k: dict[str, str] = {}
        for km in _GENERIC_KV_RE.finditer(msg):
            kv_k[km.group(1).upper()] = km.group(2) if km.group(2) is not None else (km.group(3) if km.group(3) is not None else km.group(4))
        src_ip = normalize_ip(kv_k.get("SRC"))
        dst_ip = normalize_ip(kv_k.get("DST"))
        sport = parse_port(kv_k.get("SPT"))
        dport = parse_port(kv_k.get("DPT"))
        proto = clean_str(kv_k.get("PROTO"))
        relation = "NETWORK_CONNECT"
        outcome = "failure" if any(t in msg.lower() for t in ("drop", "block", "deny", "reject")) else "unknown"
        subject_hint = {"type": "ENDPOINT", "ip": src_ip, "port": sport} if src_ip else {"type": "HOST", "host_key": host_key}
        object_hint = {"type": "ENDPOINT", "ip": dst_ip, "port": dport} if dst_ip else {"type": "HOST", "host_key": host_key}
        attrs.update(
            {
                k: v
                for k, v in (
                    ("src_ip", src_ip),
                    ("src_port", sport),
                    ("dst_ip", dst_ip),
                    ("dst_port", dport),
                    ("proto", proto.lower() if proto else None),
                )
                if v is not None
            }
        )

    elif app_low == "systemd-logind":
        if sm := _LOGIND_NEW_RE.search(msg):
            sess_id, user = sm.groups()
            relation = "LOGIN"
            outcome = "success"
            subject_hint = {"type": "USER", "host_key": host_key, "username": user}
            object_hint = {"type": "SESSION", "host_key": host_key, "session_id": sess_id}
            attrs.update({"session_id": sess_id, "username": user})
        elif sm := _LOGIND_REM_RE.search(msg):
            sess_id = sm.group(1)
            relation = "LOGOUT"
            outcome = "success"
            subject_hint = {"type": "SESSION", "host_key": host_key, "session_id": sess_id}
            object_hint = {"type": "EVENT", "event_kind": "SESSION_LOGOUT", "host_key": host_key}
            attrs.update({"session_id": sess_id})
        elif pam := _apply_pam_template(msg, host_key=host_key, proc_pid=proc_pid, attrs=attrs):
            relation, outcome, subject_hint, object_hint = pam

    else:
        # 兜底匹配任意服务（如 su / crond / systemd / lightdm）发出的通用 pam_unix 会话/认证记录
        if pam := _apply_pam_template(msg, host_key=host_key, proc_pid=proc_pid, attrs=attrs):
            relation, outcome, subject_hint, object_hint = pam

    return [
        ObservationCandidate(
            source="SYSLOG",
            native_key=f"{raw.filepath}:{raw.record_index}",
            observed_us=obs_us,
            start_us=obs_us,
            precision_us=prec_us,
            relation=relation,
            host_key=host_key,
            subject_hint=subject_hint,
            object_hint=object_hint,
            context=context,
            attributes=attrs,
            outcome=outcome,
            physical_ids=pids,
            warnings=warnings,
        )
    ]


def parse_bash_history(raw: RawRecord) -> list[ObservationCandidate]:
    """解析 Bash History 命令块为 EXEC_COMMAND_OBSERVED（不推断执行成功，不强绑 PID）。"""
    pids = list(raw.physical_ids)
    host_key = infer_host_from_filepath(raw.filepath)
    # 从文件名提取所属账户（如 priya.patel.bash_history -> priya.patel；裸 .bash_history 取父目录名或 unknown）
    fname = Path(raw.filepath).name
    if fname.lower() == ".bash_history":
        parent_name = Path(raw.filepath).parent.name
        account = parent_name if parent_name and parent_name.lower() not in {"data", "bash_history", (host_key or "").lower()} else "unknown"
    else:
        account = fname[: -len(".bash_history")] if fname.endswith(".bash_history") else fname

    lines = raw.raw_text.splitlines()
    warnings: list[str] = []
    start_us: int | None = None
    prec_us: int | None = None
    cmd_lines = lines

    if lines and lines[0].startswith("#") and lines[0][1:].isdigit():
        start_us, prec_us = parse_unix_seconds(lines[0][1:])
        cmd_lines = lines[1:]
    else:
        warnings.append("missing_bash_timestamp")

    command_text = "\n".join(cmd_lines)
    return [
        ObservationCandidate(
            source="BASH_HISTORY",
            native_key=f"{raw.filepath}:{raw.record_index}",
            observed_us=start_us,
            start_us=start_us,
            precision_us=prec_us,
            relation="EXEC_COMMAND_OBSERVED",
            host_key=host_key,
            subject_hint={"type": "USER", "host_key": host_key, "username": account},
            object_hint={
                "type": "COMMAND",
                "host_key": host_key,
                "command_line": command_text,
            },
            context={"host_key": host_key, "username": account, "history_file": fname},
            attributes={"command_line": command_text, "history_owner": account},
            outcome="unknown",  # 历史文件不直接证明命令执行成功
            physical_ids=pids,
            warnings=warnings,
        )
    ]


def parse_web_access(raw: RawRecord) -> list[ObservationCandidate]:
    """解析 Web Access 日志（Apache/Nginx Common/Combined/vhost/JSON 及 IIS W3C）为 HTTP_REQUEST_OBSERVED。"""
    pids = list(raw.physical_ids)
    host_key = infer_host_from_filepath(raw.filepath)
    line = raw.raw_text.strip()
    warnings: list[str] = []

    if not line or line.startswith("#"):
        return []
    if line.startswith("{"):
        return parse_generic_jsonl(raw)

    if miis := _IIS_W3C_RE.match(line):
        d_str, t_str, _sip, method, stem, query, _sport, auth_user, cip, ua, ref, status_raw = miis.groups()
        obs_us, prec_us = parse_iso_timestamp(f"{d_str}T{t_str}Z")
        client_ip = normalize_ip(cip)
        uri = f"{stem}?{query}" if query and query != "-" else stem
        status_code = parse_int(status_raw)
        outcome = (
            "success"
            if (status_code is not None and 200 <= status_code < 400)
            else ("failure" if (status_code is not None and status_code >= 400) else "unknown")
        )
        attrs = {
            "client_ip": client_ip,
            "auth_user": clean_str(auth_user),
            "method": method,
            "uri": uri,
            "status_code": status_code,
            "referer": clean_str(ref),
            "user_agent": clean_str(ua.replace("+", " ") if ua else None),
        }
        return [
            ObservationCandidate(
                source="WEB_ACCESS",
                native_key=f"{raw.filepath}:{raw.record_index}",
                observed_us=obs_us,
                start_us=obs_us,
                precision_us=prec_us,
                relation="HTTP_REQUEST_OBSERVED",
                host_key=host_key,
                subject_hint={"type": "ENDPOINT", "ip": client_ip},
                object_hint={"type": "URL", "host": host_key, "uri": uri},
                context={"host_key": host_key, "client_ip": client_ip},
                attributes=attrs,
                outcome=outcome,
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    m = _WEB_ACCESS_RE.match(line)
    if not m:
        if "=" in line and ("http_method=" in line or "src_ip=" in line or "uri=" in line or "url=" in line):
            return parse_universal_text(raw)
        warnings.append("unmatched_web_access_format")
        return [
            ObservationCandidate(
                source="WEB_ACCESS",
                native_key=f"{raw.filepath}:{raw.record_index}",
                relation="OBSERVED_EVENT",
                host_key=host_key,
                subject_hint={"type": "HOST", "host_key": host_key},
                object_hint={"type": "EVENT", "event_kind": "WEB_ACCESS_RAW", "host_key": host_key},
                context={"host_key": host_key},
                attributes={"raw_line": raw.raw_text},
                physical_ids=pids,
                parse_status="PARTIAL",
                warnings=warnings,
            )
        ]

    client_ip_raw = m.group("client_ip")
    auth_user = m.group("auth_user")
    time_raw = m.group("time")
    req_line = m.group("req")
    status_raw = m.group("status")
    bytes_raw = m.group("bytes")
    referer = m.group("referer")
    ua = m.group("ua")
    vhost = m.group("vhost")
    obs_us, prec_us = parse_web_access_time(time_raw)
    if obs_us is None:
        warnings.append("invalid_web_access_time")

    client_ip = normalize_ip(client_ip_raw)
    req_parts = req_line.split()
    method = req_parts[0] if len(req_parts) >= 1 else None
    uri = req_parts[1] if len(req_parts) >= 2 else None
    http_ver = req_parts[2] if len(req_parts) >= 3 else None

    status_code = parse_int(status_raw)
    resp_bytes = parse_int(bytes_raw)
    outcome = (
        "success"
        if (status_code is not None and 200 <= status_code < 400)
        else ("failure" if (status_code is not None and status_code >= 400) else "unknown")
    )

    attrs = {
        "client_ip": client_ip,
        "auth_user": clean_str(auth_user),
        "method": method,
        "uri": uri,
        "http_version": http_ver,
        "status_code": status_code,
        "response_bytes": resp_bytes,
        "referer": clean_str(referer),
        "user_agent": clean_str(ua),
    }
    if vhost:
        attrs["vhost"] = vhost
    return [
        ObservationCandidate(
            source="WEB_ACCESS",
            native_key=f"{raw.filepath}:{raw.record_index}",
            observed_us=obs_us,
            start_us=obs_us,
            precision_us=prec_us,
            relation="HTTP_REQUEST_OBSERVED",
            host_key=host_key,
            subject_hint={"type": "ENDPOINT", "ip": client_ip},
            object_hint={"type": "URL", "host": host_key, "uri": uri},
            context={"host_key": host_key, "client_ip": client_ip},
            attributes=attrs,
            outcome=outcome,
            physical_ids=pids,
            warnings=warnings,
        )
    ]


def _decode_audit_hex(val: str) -> str:
    if len(val) >= 4 and len(val) % 2 == 0 and _AUDIT_HEX_RE.fullmatch(val):
        try:
            decoded = bytes.fromhex(val).decode("utf-8", errors="replace").replace("\x00", " ").strip()
            if decoded and all(32 <= ord(ch) < 127 or ord(ch) >= 160 for ch in decoded):
                return decoded
        except ValueError:
            pass
    return val


def parse_auditd(raw: RawRecord) -> list[ObservationCandidate]:
    """解析 Linux auditd 日志（SYSCALL/EXECVE/PATH/USER_LOGIN/USER_CMD 等）。"""
    pids = list(raw.physical_ids)
    host_key = infer_host_from_filepath(raw.filepath)
    line = raw.raw_text.strip()
    obs_us: int | None = None
    prec_us: int | None = None
    audit_id: str | None = None
    if tm := _AUDIT_MSG_RE.search(line):
        obs_us, prec_us = parse_unix_seconds(tm.group(1))
        audit_id = f"{tm.group(1)}:{tm.group(2)}"

    kv: dict[str, str] = {}
    for m in _AUDIT_KV_RE.finditer(line):
        k = m.group(1)
        v = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
        if k not in kv:
            kv[k] = v

    rec_type = kv.get("type", "").upper()
    proc_pid = parse_pid(kv.get("pid"))
    ppid = parse_pid(kv.get("ppid"))
    exe = clean_str(kv.get("exe"))
    comm = clean_str(kv.get("comm"))
    user = clean_str(kv.get("acct")) or clean_str(kv.get("auid")) or clean_str(kv.get("uid"))
    success_raw = kv.get("success", "").lower()
    outcome = "success" if success_raw in {"yes", "1", "success"} else ("failure" if success_raw in {"no", "0", "failed"} else "unknown")

    attrs: dict[str, Any] = {
        "audit_type": rec_type or None,
        "audit_id": audit_id,
        "exe": exe,
        "comm": comm,
        "syscall": clean_str(kv.get("syscall")),
        "pid": proc_pid,
        "ppid": ppid,
        "uid": clean_str(kv.get("uid")),
        "auid": clean_str(kv.get("auid")),
        "euid": clean_str(kv.get("euid")),
        "key": clean_str(kv.get("key")),
        "cwd": clean_str(kv.get("cwd")),
    }

    relation = "SYSTEM_EVENT"
    subject_hint: dict[str, Any] = (
        {"type": "PROCESS", "host_key": host_key, "pid": proc_pid, "image": exe or comm}
        if proc_pid is not None
        else {"type": "HOST", "host_key": host_key}
    )
    object_hint: dict[str, Any] = {"type": "EVENT", "event_kind": f"AUDIT_{rec_type or 'RAW'}", "host_key": host_key}

    if rec_type == "PROCTITLE":
        pt = _decode_audit_hex(kv.get("proctitle", ""))
        if pt:
            attrs["command_line"] = pt
            relation = "EXEC_COMMAND_OBSERVED"
            object_hint = {"type": "COMMAND", "host_key": host_key, "command_line": pt}
    elif rec_type == "EXECVE":
        arg_items: list[tuple[int, str]] = []
        for k, v in kv.items():
            if k.startswith("a") and k[1:].isdigit():
                arg_items.append((int(k[1:]), _decode_audit_hex(v)))
        arg_items.sort()
        cmdline = " ".join(v for _, v in arg_items).strip()
        if cmdline:
            attrs["command_line"] = cmdline
            relation = "EXEC_COMMAND_OBSERVED"
            object_hint = {"type": "COMMAND", "host_key": host_key, "command_line": cmdline}
    elif rec_type == "USER_CMD":
        cmd = _decode_audit_hex(kv.get("cmd", ""))
        if cmd:
            attrs["command_line"] = cmd
            relation = "EXEC_COMMAND_OBSERVED"
            subject_hint = {"type": "USER", "host_key": host_key, "username": user} if user else subject_hint
            object_hint = {"type": "COMMAND", "host_key": host_key, "command_line": cmd}
    elif rec_type in {"USER_LOGIN", "USER_AUTH", "USER_START"}:
        src_ip = normalize_ip(kv.get("addr"))
        attrs["src_ip"] = src_ip
        attrs["username"] = user
        relation = "LOGIN_FAILED" if outcome == "failure" else "LOGIN"
        subject_hint = {"type": "USER", "host_key": host_key, "username": user} if user else subject_hint
        object_hint = {"type": "SESSION", "host_key": host_key, "src_ip": src_ip, "username": user}
    elif rec_type == "SYSCALL":
        sc = (kv.get("syscall") or "").lower()
        if sc in {"59", "322", "execve", "execveat"} or exe:
            relation = "SPAWN"
            subject_hint = (
                {"type": "PROCESS", "host_key": host_key, "pid": ppid}
                if ppid is not None
                else {"type": "HOST", "host_key": host_key}
            )
            object_hint = {"type": "PROCESS", "host_key": host_key, "pid": proc_pid, "image": exe or comm}
            if exe:
                attrs["image"] = exe
        elif sc in {"42", "connect"}:
            relation = "CONNECT_ATTEMPT"
    elif rec_type == "PATH":
        fpath = clean_str(kv.get("name"))
        nametype = (kv.get("nametype") or "").upper()
        if fpath:
            attrs["file_path"] = fpath
            attrs["nametype"] = nametype
            relation = "DELETE_FILE" if nametype == "DELETE" else ("CREATE_FILE" if nametype == "CREATE" else "READ_FILE")
            object_hint = {"type": "FILE", "host_key": host_key, "path": fpath}

    attrs = {k: v for k, v in attrs.items() if v is not None}
    if not attrs:
        attrs["raw_text"] = raw.raw_text[:400]
    return [
        ObservationCandidate(
            source="AUDITD",
            native_key=f"{raw.filepath}:{raw.record_index}",
            observed_us=obs_us,
            start_us=obs_us,
            precision_us=prec_us,
            relation=relation,
            host_key=host_key,
            subject_hint=subject_hint,
            object_hint=object_hint,
            context={"host_key": host_key, "pid": proc_pid, "audit_id": audit_id},
            attributes=attrs,
            outcome=outcome,
            physical_ids=pids,
            parse_status="OK" if (obs_us is not None or rec_type) else "PARTIAL",
        )
    ]


def parse_suricata(raw: RawRecord) -> list[ObservationCandidate]:
    """解析 Suricata fast.log 文本行或 eve.json JSONL 告警/流记录。"""
    pids = list(raw.physical_ids)
    host_key = infer_host_from_filepath(raw.filepath)
    line = raw.raw_text.strip()
    if line.startswith("{"):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            obs_us, prec_us = parse_iso_timestamp(obj.get("timestamp"))
            src_ip = normalize_ip(obj.get("src_ip"))
            dst_ip = normalize_ip(obj.get("dest_ip") or obj.get("dst_ip"))
            sport = parse_port(obj.get("src_port"))
            dport = parse_port(obj.get("dest_port") or obj.get("dst_port"))
            proto = clean_str(obj.get("proto"))
            alert = obj.get("alert") if isinstance(obj.get("alert"), dict) else {}
            http = obj.get("http") if isinstance(obj.get("http"), dict) else {}
            dns = obj.get("dns") if isinstance(obj.get("dns"), dict) else {}
            event_type = (clean_str(obj.get("event_type")) or "alert").lower()
            relation = "ALERT_EVENT" if (event_type == "alert" or alert.get("signature")) else "NETWORK_CONNECT"
            if event_type == "dns" or dns.get("rrname"):
                relation = "DNS_QUERY"
            elif event_type == "http" or http.get("url"):
                relation = "HTTP_REQUEST_OBSERVED"
            elif event_type == "tls":
                relation = "TLS_HANDSHAKE"
            attrs: dict[str, Any] = {
                "event_type": event_type,
                "signature": clean_str(alert.get("signature")),
                "sid": parse_int(alert.get("signature_id")),
                "category": clean_str(alert.get("category")),
                "severity": parse_int(alert.get("severity")),
                "proto": proto.lower() if proto else None,
                "src_ip": src_ip,
                "src_port": sport,
                "dst_ip": dst_ip,
                "dst_port": dport,
                "query_name": clean_str(dns.get("rrname")),
                "uri": clean_str(http.get("url")),
                "http_host": clean_str(http.get("hostname")),
                "method": clean_str(http.get("http_method")),
            }
            attrs = {k: v for k, v in attrs.items() if v is not None}
            return [
                ObservationCandidate(
                    source="SURICATA",
                    native_key=f"{raw.filepath}:{raw.record_index}",
                    observed_us=obs_us,
                    start_us=obs_us,
                    precision_us=prec_us,
                    relation=relation,
                    host_key=host_key,
                    subject_hint={"type": "ENDPOINT", "ip": src_ip, "port": sport}
                    if src_ip
                    else {"type": "HOST", "host_key": host_key},
                    object_hint={"type": "ENDPOINT", "ip": dst_ip, "port": dport}
                    if dst_ip
                    else {"type": "EVENT", "event_kind": "SURICATA_EVE", "host_key": host_key},
                    context={"host_key": host_key, "src_ip": src_ip, "dst_ip": dst_ip},
                    attributes=attrs,
                    outcome="unknown",
                    physical_ids=pids,
                )
            ]
    m = _SURICATA_RE.match(line)
    if not m:
        return [
            ObservationCandidate(
                source="SURICATA",
                native_key=f"{raw.filepath}:{raw.record_index}",
                relation="OBSERVED_EVENT",
                host_key=host_key,
                subject_hint={"type": "HOST", "host_key": host_key},
                object_hint={"type": "EVENT", "event_kind": "SURICATA_RAW", "host_key": host_key},
                attributes={"message": raw.raw_text[:400]},
                physical_ids=pids,
                parse_status="PARTIAL",
            )
        ]
    mon, day, yr, hh, mm, ss, frac, gid, sid, rev, sig, cls_name, prio, proto, src_raw, sport_raw, dst_raw, dport_raw = m.groups()
    obs_us = None
    try:
        us_frac = int((frac or "0").ljust(6, "0")[:6])
        dt = datetime(int(yr), int(mon), int(day), int(hh), int(mm), int(ss), us_frac, tzinfo=UTC)
        obs_us = int(dt.timestamp() * 1_000_000)
    except ValueError:
        pass
    src_ip = normalize_ip(src_raw)
    dst_ip = normalize_ip(dst_raw)
    sport = parse_port(sport_raw)
    dport = parse_port(dport_raw)
    attrs = {
        "signature": sig.strip(),
        "sid": parse_int(sid),
        "gid": parse_int(gid),
        "rev": parse_int(rev),
        "classification": clean_str(cls_name),
        "priority": parse_int(prio),
        "proto": proto.strip().lower(),
        "src_ip": src_ip,
        "src_port": sport,
        "dst_ip": dst_ip,
        "dst_port": dport,
    }
    attrs = {k: v for k, v in attrs.items() if v is not None}
    return [
        ObservationCandidate(
            source="SURICATA",
            native_key=f"{raw.filepath}:{raw.record_index}",
            observed_us=obs_us,
            start_us=obs_us,
            precision_us=1 if frac else 1_000_000,
            relation="NETWORK_CONNECT",
            host_key=host_key,
            subject_hint={"type": "ENDPOINT", "ip": src_ip, "port": sport},
            object_hint={"type": "ENDPOINT", "ip": dst_ip, "port": dport},
            context={"host_key": host_key, "src_ip": src_ip, "dst_ip": dst_ip},
            attributes=attrs,
            outcome="unknown",
            physical_ids=pids,
        )
    ]


def parse_squid(raw: RawRecord) -> list[ObservationCandidate]:
    """解析 Squid 代理访问日志为 HTTP_REQUEST_OBSERVED。"""
    pids = list(raw.physical_ids)
    host_key = infer_host_from_filepath(raw.filepath)
    line = raw.raw_text.strip()
    m = _SQUID_RE.match(line)
    if not m:
        return [
            ObservationCandidate(
                source="SQUID",
                native_key=f"{raw.filepath}:{raw.record_index}",
                relation="OBSERVED_EVENT",
                host_key=host_key,
                subject_hint={"type": "HOST", "host_key": host_key},
                object_hint={"type": "EVENT", "event_kind": "SQUID_RAW", "host_key": host_key},
                attributes={"message": raw.raw_text[:400]},
                physical_ids=pids,
                parse_status="PARTIAL",
            )
        ]
    ts_raw, src_ip_raw, sq_stat, status_raw, bytes_raw, method, uri, user, hier, mime = m.groups()
    obs_us, prec_us = (
        parse_iso_timestamp(ts_raw) if "T" in ts_raw else parse_unix_seconds(ts_raw)
    )
    src_ip = normalize_ip(src_ip_raw)
    status_code = parse_int(status_raw)
    attrs = {
        "client_ip": src_ip,
        "src_ip": src_ip,
        "squid_status": sq_stat,
        "status_code": status_code,
        "response_bytes": parse_int(bytes_raw),
        "method": method,
        "uri": uri,
        "username": clean_str(user) if user != "-" else None,
        "hierarchy": clean_str(hier),
        "mime_type": clean_str(mime),
    }
    attrs = {k: v for k, v in attrs.items() if v is not None}
    return [
        ObservationCandidate(
            source="SQUID",
            native_key=f"{raw.filepath}:{raw.record_index}",
            observed_us=obs_us,
            start_us=obs_us,
            precision_us=prec_us,
            relation="HTTP_REQUEST_OBSERVED",
            host_key=host_key,
            subject_hint={"type": "ENDPOINT", "ip": src_ip},
            object_hint={"type": "URL", "host": host_key, "uri": uri},
            context={"host_key": host_key, "client_ip": src_ip},
            attributes=attrs,
            outcome="success" if (status_code and 200 <= status_code < 400) else "unknown",
            physical_ids=pids,
        )
    ]


def parse_wazuh(raw: RawRecord, *, parsed_obj: dict[str, Any] | None = None) -> list[ObservationCandidate]:
    """解析 Wazuh alerts.json 记录，保留规则级别、MITRE 映射、主机与核心实体字段。"""
    pids = list(raw.physical_ids)
    dir_host = infer_host_from_filepath(raw.filepath)
    obj = parsed_obj
    if obj is None:
        try:
            loaded = json.loads(raw.raw_text)
            obj = loaded if isinstance(loaded, dict) else None
        except (ValueError, TypeError):
            obj = None
    if obj is None:
        return [
            ObservationCandidate(
                source="WAZUH",
                native_key=f"{raw.filepath}:{raw.record_index}",
                relation="OBSERVED_EVENT",
                host_key=dir_host,
                subject_hint={"type": "HOST", "host_key": dir_host},
                object_hint={"type": "EVENT", "event_kind": "WAZUH_RAW", "host_key": dir_host},
                attributes={"raw_text": raw.raw_text[:400]},
                physical_ids=pids,
                parse_status="PARTIAL",
            )
        ]

    obs_us, prec_us = parse_iso_timestamp(obj.get("timestamp"))
    agent = obj.get("agent") if isinstance(obj.get("agent"), dict) else {}
    rule = obj.get("rule") if isinstance(obj.get("rule"), dict) else {}
    data = obj.get("data") if isinstance(obj.get("data"), dict) else {}
    host_key = normalize_host(agent.get("name")) or dir_host
    src_ip = normalize_ip(data.get("srcip") or data.get("src_ip") or agent.get("ip"))
    dst_ip = normalize_ip(data.get("dstip") or data.get("dst_ip"))
    user = clean_str(data.get("dstuser") or data.get("srcuser") or data.get("user"))
    cmd = clean_str(data.get("command") or data.get("command_line") or data.get("cmdline"))
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}

    attrs: dict[str, Any] = {
        "rule_id": clean_str(rule.get("id")),
        "rule_level": parse_int(rule.get("level")),
        "rule_description": clean_str(rule.get("description")),
        "mitre_ids": mitre.get("id") if isinstance(mitre.get("id"), list) else None,
        "mitre_tactics": mitre.get("tactic") if isinstance(mitre.get("tactic"), list) else None,
        "agent_ip": normalize_ip(agent.get("ip")),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "username": user,
        "command_line": cmd,
        "full_log": clean_str(obj.get("full_log"))[:300] if isinstance(obj.get("full_log"), str) else None,
    }
    attrs = {k: v for k, v in attrs.items() if v is not None}

    if cmd:
        relation = "EXEC_COMMAND_OBSERVED"
        subject_hint: dict[str, Any] = {"type": "USER", "host_key": host_key, "username": user} if user else {"type": "HOST", "host_key": host_key}
        object_hint: dict[str, Any] = {"type": "COMMAND", "host_key": host_key, "command_line": cmd}
    elif src_ip and dst_ip:
        relation = "NETWORK_CONNECT"
        subject_hint = {"type": "ENDPOINT", "ip": src_ip}
        object_hint = {"type": "ENDPOINT", "ip": dst_ip}
    else:
        relation = "SYSTEM_EVENT"
        subject_hint = {"type": "HOST", "host_key": host_key}
        object_hint = {"type": "EVENT", "event_kind": f"WAZUH_{rule.get('id') or 'ALERT'}", "host_key": host_key}

    return [
        ObservationCandidate(
            source="WAZUH",
            native_key=f"{raw.filepath}:{raw.record_index}",
            observed_us=obs_us,
            start_us=obs_us,
            precision_us=prec_us,
            relation=relation,
            host_key=host_key,
            subject_hint=subject_hint,
            object_hint=object_hint,
            context={"host_key": host_key, "src_ip": src_ip, "dst_ip": dst_ip},
            attributes=attrs,
            outcome="unknown",
            physical_ids=pids,
        )
    ]


_CEF_RE = re.compile(
    r"CEF:(?P<ver>\d+)\|(?P<vendor>[^|]*)\|(?P<product>[^|]*)\|(?P<dev_ver>[^|]*)\|"
    r"(?P<sig_id>[^|]*)\|(?P<name>[^|]*)\|(?P<sev>[^|]*)\|(?P<ext>.*)$"
)
_LEEF_RE = re.compile(
    r"LEEF:(?P<ver>[^|]*)\|(?P<vendor>[^|]*)\|(?P<product>[^|]*)\|(?P<dev_ver>[^|]*)\|"
    r"(?P<event_id>[^|]*)\|(?P<ext>.*)$"
)
_GENERIC_KV_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_.-]{0,31})=(?:"([^"]*)"|\'([^\']*)\'|([^\s,;]+))')
_ISO_IN_TEXT_RE = re.compile(
    r"\b(\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b"
)
_IPV4_PORT_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?\b")
_URL_IN_TEXT_RE = re.compile(r"\b(https?://[^\s\"'<>]+)", re.IGNORECASE)


def _nested_get(obj: dict[str, Any], *paths: str) -> Any:
    """按顶层键或点分嵌套路径（ECS/CloudTrail/EDR JSON）依次取值。"""
    for path in paths:
        if path in obj and obj[path] not in (None, ""):
            return obj[path]
        if "." in path:
            cur: Any = obj
            for part in path.split("."):
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    cur = None
                    break
            if cur not in (None, ""):
                return cur
    return None


def parse_generic_jsonl(raw: RawRecord, *, parsed_obj: dict[str, Any] | None = None) -> list[ObservationCandidate]:
    """未知 JSONL 格式通用字段提取（支持平铺 SIEM、ECS 点分嵌套、CloudTrail 及内容自动识别）。"""
    pids = list(raw.physical_ids)
    dir_host = infer_host_from_filepath(raw.filepath)
    obj = parsed_obj
    if obj is None and raw.parse_status != "ERROR":
        try:
            loaded = json.loads(raw.raw_text)
            obj = loaded if isinstance(loaded, dict) else None
        except (ValueError, TypeError):
            obj = None
    if obj is None:
        return [
            ObservationCandidate(
                source=raw.source,
                native_key=f"{raw.filepath}:{raw.record_index}",
                relation="OBSERVED_EVENT",
                host_key=dir_host,
                subject_hint={"type": "HOST", "host_key": dir_host},
                object_hint={"type": "EVENT", "event_kind": "UNKNOWN_JSONL", "host_key": dir_host},
                attributes={"raw_text": raw.raw_text[:400]},
                physical_ids=pids,
                parse_status="PARTIAL",
            )
        ]

    # 内容自嗅探：即使文件名非标准，也自动路由至专用解析器
    if "object" in obj and "action" in obj and isinstance(obj.get("properties"), dict):
        from submission_agent.provenance.normalization.parsers.ecar import parse_ecar

        return parse_ecar(raw, parsed_obj=obj)
    if (
        obj.get("EventID") is not None
        and (
            obj.get("Channel") is not None
            or obj.get("ProviderGuid") is not None
            or obj.get("SourceName") is not None
        )
    ):
        from submission_agent.provenance.normalization.parsers.windows_xml import parse_windows_xml_fields

        sys_info = {
            "EventID": str(obj.get("EventID")),
            "Channel": clean_str(obj.get("Channel")),
            "Computer": clean_str(obj.get("Hostname") or obj.get("Computer") or obj.get("host")),
            "provider_name": clean_str(obj.get("SourceName") or obj.get("Provider")),
            "provider_guid": clean_str(obj.get("ProviderGuid")),
            "EventRecordID": str(obj.get("RecordNumber") or obj.get("EventRecordID") or raw.record_index),
            "system_time": clean_str(obj.get("TimeCreated") or obj.get("@timestamp") or obj.get("EventTime") or obj.get("TimeGenerated")),
            "logger_pid": parse_pid(obj.get("ExecutionProcessID")),
        }
        chan_low = (clean_str(obj.get("Channel")) or "").lower()
        win_src = (
            "WINDOWS_SYSMON"
            if "sysmon" in chan_low
            else ("WINDOWS_SECURITY" if chan_low == "security" else "WINDOWS_XML")
        )
        return parse_windows_xml_fields(
            sys_info,
            obj,
            dir_host=dir_host,
            source=win_src,
            pids=pids,
        )
    if isinstance(obj.get("rule"), dict) and (isinstance(obj.get("agent"), dict) or "full_log" in obj):
        return parse_wazuh(raw, parsed_obj=obj)
    if "event_type" in obj and (isinstance(obj.get("alert"), dict) or ("src_ip" in obj and "dest_ip" in obj)):
        return parse_suricata(raw)
    if ("@stream" in obj and obj.get("@proc") == "zeek") or ("uid" in obj and ("id_orig_h" in obj or "id.orig_h" in obj)):
        from submission_agent.provenance.normalization.parsers.zeek import parse_zeek

        stream_map = {
            "conn": "ZEEK_CONN", "dns": "ZEEK_DNS", "http": "ZEEK_HTTP", "ssl": "ZEEK_SSL",
            "files": "ZEEK_FILES", "x509": "ZEEK_X509", "kerberos": "ZEEK_KERBEROS",
            "ntlm": "ZEEK_NTLM", "smb_files": "ZEEK_SMB_FILES", "smb_mapping": "ZEEK_SMB_MAPPING",
            "dce_rpc": "ZEEK_DCE_RPC", "rdp": "ZEEK_RDP", "ssh": "ZEEK_SSH", "ftp": "ZEEK_FTP",
            "notice": "ZEEK_NOTICE", "weird": "ZEEK_WEIRD",
        }
        inferred_z = stream_map.get(str(obj.get("@stream") or "").lower())
        if inferred_z:
            zraw = RawRecord(
                filepath=raw.filepath,
                record_index=raw.record_index,
                physical_ids=raw.physical_ids,
                source=inferred_z,
                raw_text=raw.raw_text,
                parse_status=raw.parse_status,
                parse_error=raw.parse_error,
            )
            return parse_zeek(zraw, parsed_obj=obj)

    ts_raw = _nested_get(
        obj,
        "timestamp",
        "@timestamp",
        "eventTime",
        "event_time",
        "ts",
        "time",
        "datetime",
        "TimeGenerated",
        "event.created",
        "created_at",
    )
    obs_us, prec_us = (None, None)
    if isinstance(ts_raw, (int, float)):
        obs_us, prec_us = parse_unix_seconds(ts_raw / 1000.0 if ts_raw > 1e11 else ts_raw)
    elif isinstance(ts_raw, str):
        obs_us, prec_us = parse_iso_timestamp(ts_raw)

    host_raw = _nested_get(obj, "hostname", "host.name", "host.hostname", "host", "computer", "agent.name", "device")
    host_key = normalize_host(host_raw if isinstance(host_raw, str) else None) or dir_host
    src_ip = normalize_ip(
        _nested_get(obj, "src_ip", "source.ip", "srcip", "client.ip", "client_ip", "sourceIPAddress", "id.orig_h", "src")
    )
    dst_ip = normalize_ip(
        _nested_get(obj, "dst_ip", "destination.ip", "dstip", "dest_ip", "server.ip", "id.resp_h", "dst")
    )
    src_port = parse_port(_nested_get(obj, "src_port", "source.port", "id.orig_p", "spt"))
    dst_port = parse_port(_nested_get(obj, "dst_port", "destination.port", "dest_port", "id.resp_p", "dpt"))
    user = clean_str(
        _nested_get(obj, "user.name", "user", "username", "principal", "userIdentity.userName", "actor.user")
    )
    cmd = clean_str(
        _nested_get(obj, "process.command_line", "command_line", "cmdline", "command", "cmd")
    )
    image = clean_str(_nested_get(obj, "process.executable", "process.name", "image_path", "image"))
    fpath = clean_str(_nested_get(obj, "file.path", "file_path", "target_filename", "path", "filename"))
    uri = clean_str(_nested_get(obj, "url.full", "url.path", "uri", "url", "http.url"))
    qname = clean_str(_nested_get(obj, "dns.question.name", "query_name", "query"))
    sni = clean_str(_nested_get(obj, "server_name", "tls.client.server_name"))
    zeek_uid = clean_str(obj.get("uid")) if ("id.orig_h" in obj or "id.resp_h" in obj) else None
    sig = clean_str(_nested_get(obj, "rule.name", "alert.signature", "signature", "threat.name", "eventName"))
    action_low = (clean_str(_nested_get(obj, "event.action", "action", "eventName", "event_type")) or "").lower()
    outcome_raw = (clean_str(_nested_get(obj, "event.outcome", "outcome", "status", "result")) or "").lower()
    outcome = (
        "failure"
        if any(t in outcome_raw for t in ("fail", "deny", "denied", "block", "error", "reject"))
        else ("success" if any(t in outcome_raw for t in ("succ", "allow", "ok", "accept")) else "unknown")
    )

    attrs: dict[str, Any] = {
        k: (v[:300] if isinstance(v, str) and len(v) > 300 else v)
        for k, v in obj.items()
        if isinstance(v, (str, int, float, bool)) and v != ""
    }
    for k, v in (
        ("src_ip", src_ip),
        ("src_port", src_port),
        ("dst_ip", dst_ip),
        ("dst_port", dst_port),
        ("username", user),
        ("command_line", cmd),
        ("image_path", image),
        ("file_path", fpath),
        ("uri", uri),
        ("query_name", qname),
        ("server_name", sni),
        ("uid", zeek_uid),
        ("signature", sig),
    ):
        if v is not None and k not in attrs:
            attrs[k] = v

    if cmd:
        relation = "SPAWN" if image else "EXEC_COMMAND_OBSERVED"
        subject_hint: dict[str, Any] = (
            {"type": "USER", "host_key": host_key, "username": user}
            if user
            else {"type": "HOST", "host_key": host_key}
        )
        object_hint: dict[str, Any] = (
            {"type": "PROCESS", "host_key": host_key, "image": image, "command_line": cmd}
            if image
            else {"type": "COMMAND", "host_key": host_key, "command_line": cmd}
        )
    elif qname:
        relation = "DNS_QUERY"
        subject_hint = {"type": "ENDPOINT", "ip": src_ip} if src_ip else {"type": "HOST", "host_key": host_key}
        object_hint = {"type": "DOMAIN", "domain": qname}
    elif uri:
        relation = "HTTP_REQUEST_OBSERVED"
        subject_hint = {"type": "ENDPOINT", "ip": src_ip} if src_ip else {"type": "HOST", "host_key": host_key}
        object_hint = {"type": "URL", "host": host_key, "uri": uri}
    elif any(t in action_low for t in ("login", "logon", "signin", "auth")):
        relation = "LOGIN_FAILED" if outcome == "failure" else "LOGIN"
        subject_hint = (
            {"type": "ENDPOINT", "ip": src_ip}
            if src_ip
            else ({"type": "USER", "host_key": host_key, "username": user} if user else {"type": "HOST", "host_key": host_key})
        )
        object_hint = {"type": "HOST", "host_key": host_key}
    elif sig and ("alert" in action_low or _nested_get(obj, "rule.name", "alert.signature", "threat.name")):
        relation = "ALERT_EVENT"
        subject_hint = {"type": "ENDPOINT", "ip": src_ip, "port": src_port} if src_ip else {"type": "HOST", "host_key": host_key}
        object_hint = (
            {"type": "ENDPOINT", "ip": dst_ip, "port": dst_port}
            if dst_ip
            else {"type": "EVENT", "event_kind": "ALERT", "host_key": host_key}
        )
    elif src_ip and dst_ip:
        relation = "NETWORK_CONNECT"
        subject_hint = {"type": "ENDPOINT", "ip": src_ip, "port": src_port}
        object_hint = {"type": "ENDPOINT", "ip": dst_ip, "port": dst_port}
    elif fpath:
        relation = "WRITE_FILE" if any(t in action_low for t in ("write", "create", "modify", "put")) else "OBSERVED_EVENT"
        subject_hint = {"type": "HOST", "host_key": host_key}
        object_hint = {"type": "FILE", "host_key": host_key, "path": fpath}
    else:
        relation = "OBSERVED_EVENT"
        subject_hint = {"type": "HOST", "host_key": host_key}
        object_hint = {"type": "EVENT", "event_kind": "GENERIC_JSONL", "host_key": host_key}

    structured = bool(obs_us is not None or relation != "OBSERVED_EVENT")
    return [
        ObservationCandidate(
            source=raw.source,
            native_key=f"{raw.filepath}:{raw.record_index}",
            observed_us=obs_us,
            start_us=obs_us,
            precision_us=prec_us,
            relation=relation,
            host_key=host_key,
            subject_hint=subject_hint,
            object_hint=object_hint,
            context={"host_key": host_key, "src_ip": src_ip, "dst_ip": dst_ip},
            attributes=attrs,
            outcome=outcome,
            physical_ids=pids,
            parse_status="OK" if structured else "PARTIAL",
        )
    ]


def _parse_cef_or_leef(raw: RawRecord, line: str, dir_host: str | None) -> list[ObservationCandidate] | None:
    """解析标准 CEF / LEEF 安全设备日志（防火墙/IDS/WAF/EDR/SIEM）。"""
    m_cef = _CEF_RE.search(line)
    m_leef = None if m_cef else _LEEF_RE.search(line)
    if not m_cef and not m_leef:
        return None

    prefix = line[: (m_cef.start() if m_cef else m_leef.start())].strip()  # type: ignore[union-attr]
    obs_us, prec_us = (None, None)
    if ts_m := _ISO_IN_TEXT_RE.search(prefix):
        obs_us, prec_us = parse_iso_timestamp(ts_m.group(1).replace(" ", "T"))

    ext = (m_cef.group("ext") if m_cef else m_leef.group("ext")) or ""  # type: ignore[union-attr]
    kv: dict[str, str] = {}
    for km in _GENERIC_KV_RE.finditer(ext):
        kv[km.group(1)] = km.group(2) if km.group(2) is not None else (km.group(3) if km.group(3) is not None else km.group(4))

    src_ip = normalize_ip(kv.get("src") or kv.get("srcip") or kv.get("srcIP"))
    dst_ip = normalize_ip(kv.get("dst") or kv.get("dstip") or kv.get("dstIP"))
    sport = parse_port(kv.get("spt") or kv.get("srcPort"))
    dport = parse_port(kv.get("dpt") or kv.get("dstPort"))
    user = clean_str(kv.get("suser") or kv.get("duser") or kv.get("usrName"))
    host_key = normalize_host(kv.get("shost") or kv.get("dhost") or kv.get("dvchost")) or dir_host
    sig = clean_str(m_cef.group("name") if m_cef else m_leef.group("event_id"))  # type: ignore[union-attr]
    sev = parse_int(m_cef.group("sev")) if m_cef else parse_int(kv.get("sev"))
    uri = clean_str(kv.get("request") or kv.get("url"))
    fpath = clean_str(kv.get("filePath") or kv.get("fname"))
    cmd = clean_str(kv.get("sproc") or kv.get("cmd"))
    act = clean_str(kv.get("act") or kv.get("action"))

    attrs: dict[str, Any] = {
        "format": "CEF" if m_cef else "LEEF",
        "vendor": clean_str(m_cef.group("vendor") if m_cef else m_leef.group("vendor")),  # type: ignore[union-attr]
        "product": clean_str(m_cef.group("product") if m_cef else m_leef.group("product")),  # type: ignore[union-attr]
        "signature": sig,
        "severity": sev,
        "action": act,
        "src_ip": src_ip,
        "src_port": sport,
        "dst_ip": dst_ip,
        "dst_port": dport,
        "proto": clean_str(kv.get("proto")),
        "username": user,
        "uri": uri,
        "file_path": fpath,
        "command_line": cmd,
        "message": clean_str(kv.get("msg")),
    }
    attrs = {k: v for k, v in attrs.items() if v is not None}
    relation = "ALERT_EVENT" if (sig and (sev is None or sev >= 4)) else ("HTTP_REQUEST_OBSERVED" if uri else "NETWORK_CONNECT")
    return [
        ObservationCandidate(
            source="CEF" if m_cef else "LEEF",
            native_key=f"{raw.filepath}:{raw.record_index}",
            observed_us=obs_us,
            start_us=obs_us,
            precision_us=prec_us,
            relation=relation,
            host_key=host_key,
            subject_hint={"type": "ENDPOINT", "ip": src_ip, "port": sport} if src_ip else {"type": "HOST", "host_key": host_key},
            object_hint={"type": "ENDPOINT", "ip": dst_ip, "port": dport}
            if dst_ip
            else ({"type": "URL", "host": host_key, "uri": uri} if uri else {"type": "EVENT", "event_kind": relation, "host_key": host_key}),
            context={"host_key": host_key, "src_ip": src_ip, "dst_ip": dst_ip},
            attributes=attrs,
            outcome="failure" if (act and any(t in act.lower() for t in ("drop", "deny", "block"))) else "unknown",
            physical_ids=list(raw.physical_ids),
            parse_status="OK",
        )
    ]


def parse_universal_text(raw: RawRecord) -> list[ObservationCandidate]:
    """未知文本/日志/CSV/KV/CEF/JSON-in-log 通用内容自嗅探解析器（兜底覆盖所有 B 榜未见格式）。"""
    pids = list(raw.physical_ids)
    dir_host = infer_host_from_filepath(raw.filepath)
    line = raw.raw_text.strip()
    if not line:
        return [
            ObservationCandidate(
                source=raw.source,
                native_key=f"{raw.filepath}:{raw.record_index}",
                relation="OBSERVED_EVENT",
                host_key=dir_host,
                subject_hint={"type": "HOST", "host_key": dir_host},
                object_hint={"type": "EVENT", "event_kind": "EMPTY_LINE", "host_key": dir_host},
                attributes={},
                physical_ids=pids,
                parse_status="PARTIAL",
            )
        ]

    # 1. JSON lines inside .log / .txt
    if line.startswith("{"):
        return parse_generic_jsonl(raw)

    # 2. CEF / LEEF
    if "CEF:" in line or "LEEF:" in line:
        cef_res = _parse_cef_or_leef(raw, line, dir_host)
        if cef_res is not None:
            return cef_res

    # 3. 内容自嗅探已知文本格式（避免因文件名非标准落入盲区）
    if _SURICATA_RE.match(line):
        return parse_suricata(raw)
    if _SQUID_RE.match(line):
        return parse_squid(raw)
    if _AUDIT_MSG_RE.search(line):
        return parse_auditd(raw)
    if _WEB_ACCESS_RE.match(line) or _IIS_W3C_RE.match(line):
        return parse_web_access(raw)
    if _RFC5424_RE.match(line) or _RFC3164_RE.match(line) or _ISO_SYSLOG_RE.match(line):
        return parse_syslog(raw)

    # 4. 通用 Key=Value 与时间戳/IP/URL 启发式提取（覆盖 iptables/FortiGate/Cisco/IIS/CSV/应用日志）
    obs_us, prec_us = (None, None)
    if ts_m := _ISO_IN_TEXT_RE.search(line):
        obs_us, prec_us = parse_iso_timestamp(ts_m.group(1).replace("/", "-").replace(" ", "T"))

    kv: dict[str, str] = {}
    for km in _GENERIC_KV_RE.finditer(line):
        k_low = km.group(1).lower()
        val = km.group(2) if km.group(2) is not None else (km.group(3) if km.group(3) is not None else km.group(4))
        if k_low not in kv:
            kv[k_low] = val

    if obs_us is None:
        if kv.get("time_local"):
            obs_us, prec_us = parse_web_access_time(kv["time_local"])
        elif kv.get("time"):
            tval = kv["time"]
            obs_us, prec_us = (
                parse_unix_seconds(tval) if tval.replace(".", "", 1).isdigit() else parse_iso_timestamp(tval)
            )

    src_ip = normalize_ip(kv.get("src") or kv.get("srcip") or kv.get("src_ip") or kv.get("client_ip") or kv.get("rhost"))
    dst_ip = normalize_ip(kv.get("dst") or kv.get("dstip") or kv.get("dst_ip") or kv.get("dest_ip") or kv.get("server_ip"))
    sport = parse_port(kv.get("spt") or kv.get("srcport") or kv.get("src_port"))
    dport = parse_port(kv.get("dpt") or kv.get("dstport") or kv.get("dst_port") or kv.get("dest_port"))
    proto = clean_str(kv.get("proto") or kv.get("protocol"))
    user = clean_str(kv.get("user") or kv.get("username") or kv.get("acct") or kv.get("suser"))
    cmd = clean_str(kv.get("cmd") or kv.get("command") or kv.get("command_line"))
    uri = clean_str(kv.get("url") or kv.get("uri") or kv.get("path"))
    action = clean_str(kv.get("action") or kv.get("act"))
    msg = clean_str(kv.get("msg") or kv.get("message") or kv.get("attack") or kv.get("signature"))
    host_key = normalize_host(kv.get("host") or kv.get("hostname") or kv.get("devname")) or dir_host

    # 若 KV 未提齐 IP / URL，用正则补抽
    if not src_ip or not dst_ip:
        ip_matches = _IPV4_PORT_RE.findall(line)
        if ip_matches:
            if not src_ip:
                src_ip = normalize_ip(ip_matches[0][0])
                sport = sport or parse_port(ip_matches[0][1])
            if not dst_ip and len(ip_matches) >= 2:
                dst_ip = normalize_ip(ip_matches[1][0])
                dport = dport or parse_port(ip_matches[1][1])
    if not uri:
        if um := _URL_IN_TEXT_RE.search(line):
            uri = um.group(1)[:300]

    low = line.lower()
    if cmd:
        relation = "EXEC_COMMAND_OBSERVED"
        subject_hint: dict[str, Any] = {"type": "USER", "host_key": host_key, "username": user} if user else {"type": "HOST", "host_key": host_key}
        object_hint: dict[str, Any] = {"type": "COMMAND", "host_key": host_key, "command_line": cmd}
    elif uri:
        relation = "HTTP_REQUEST_OBSERVED"
        subject_hint = {"type": "ENDPOINT", "ip": src_ip, "port": sport} if src_ip else {"type": "HOST", "host_key": host_key}
        object_hint = {"type": "URL", "host": host_key, "uri": uri}
    elif any(t in low for t in ("failed password", "authentication failure", "login failed", "logon failed")):
        relation = "LOGIN_FAILED"
        subject_hint = {"type": "ENDPOINT", "ip": src_ip} if src_ip else {"type": "HOST", "host_key": host_key}
        object_hint = {"type": "HOST", "host_key": host_key}
    elif any(t in low for t in ("accepted password", "accepted publickey", "login succeeded", "session opened")):
        relation = "LOGIN"
        subject_hint = {"type": "ENDPOINT", "ip": src_ip} if src_ip else {"type": "HOST", "host_key": host_key}
        object_hint = {"type": "HOST", "host_key": host_key}
    elif src_ip and dst_ip:
        relation = "NETWORK_CONNECT"
        subject_hint = {"type": "ENDPOINT", "ip": src_ip, "port": sport}
        object_hint = {"type": "ENDPOINT", "ip": dst_ip, "port": dport}
    else:
        relation = "OBSERVED_EVENT"
        subject_hint = {"type": "HOST", "host_key": host_key}
        object_hint = {"type": "EVENT", "event_kind": "TEXT_LOG", "host_key": host_key}

    attrs: dict[str, Any] = {
        "src_ip": src_ip,
        "src_port": sport,
        "dst_ip": dst_ip,
        "dst_port": dport,
        "proto": proto.lower() if proto else None,
        "username": user,
        "command_line": cmd,
        "uri": uri,
        "action": action,
        "signature": msg if (msg and any(t in low for t in ("alert", "attack", "trojan", "malware", "exploit", "intrusion"))) else None,
        "message": msg or line[:350],
    }
    attrs = {k: v for k, v in attrs.items() if v is not None}
    outcome = (
        "failure"
        if (action and any(t in action.lower() for t in ("drop", "deny", "block", "reject")))
        or relation == "LOGIN_FAILED"
        else ("success" if relation == "LOGIN" else "unknown")
    )
    structured = bool(obs_us is not None or relation != "OBSERVED_EVENT" or len(kv) >= 3)
    return [
        ObservationCandidate(
            source=raw.source,
            native_key=f"{raw.filepath}:{raw.record_index}",
            observed_us=obs_us,
            start_us=obs_us,
            precision_us=prec_us,
            relation=relation,
            host_key=host_key,
            subject_hint=subject_hint,
            object_hint=object_hint,
            context={"host_key": host_key, "src_ip": src_ip, "dst_ip": dst_ip},
            attributes=attrs,
            outcome=outcome,
            physical_ids=pids,
            parse_status="OK" if structured else "PARTIAL",
        )
    ]
