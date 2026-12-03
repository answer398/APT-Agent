"""阶段 1.2f：文本日志解析器（Syslog RFC5424、Bash History、Web Access）。"""

from __future__ import annotations

import re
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
# Apache/Nginx Combined Log Format
_WEB_ACCESS_RE = re.compile(
    r'^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d{3}|-)\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?'
)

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
    """解析 RFC5424 Syslog 行；未匹配应用模板时保留 SYSTEM_EVENT 与全文。"""
    pids = list(raw.physical_ids)
    dir_host = infer_host_from_filepath(raw.filepath)
    line = raw.raw_text.strip()
    warnings: list[str] = []

    m = _RFC5424_RE.match(line)
    if not m:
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

    pri_str, ver_str, ts_str, hostname_str, app_name, procid_str, msgid, sd, msg = m.groups()
    obs_us, prec_us = parse_iso_timestamp(ts_str)
    if obs_us is None:
        warnings.append("invalid_syslog_timestamp")

    host_key = normalize_host(hostname_str) or dir_host
    app = clean_str(app_name)
    app_low = (app or "").lower()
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

    if app_low == "sshd":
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

    elif app_low == "cron":
        if sm := _CRON_CMD_RE.match(msg.strip()):
            cron_user, cmd = sm.groups()
            relation = "EXEC_COMMAND_OBSERVED"
            outcome = "unknown"
            subject_hint = {"type": "USER", "host_key": host_key, "username": cron_user}
            object_hint = {"type": "COMMAND", "host_key": host_key, "command_line": cmd.strip()}
            attrs.update({"username": cron_user, "command_line": cmd.strip()})
        elif pam := _apply_pam_template(msg, host_key=host_key, proc_pid=proc_pid, attrs=attrs):
            relation, outcome, subject_hint, object_hint = pam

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
    # 从文件名提取所属账户（如 priya.patel.bash_history -> priya.patel）
    fname = Path(raw.filepath).name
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
    """解析 Web Access 日志为 HTTP_REQUEST_OBSERVED。"""
    pids = list(raw.physical_ids)
    host_key = infer_host_from_filepath(raw.filepath)
    line = raw.raw_text.strip()
    warnings: list[str] = []

    m = _WEB_ACCESS_RE.match(line)
    if not m:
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

    client_ip_raw, ident, auth_user, time_raw, req_line, status_raw, bytes_raw, referer, ua = m.groups()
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
