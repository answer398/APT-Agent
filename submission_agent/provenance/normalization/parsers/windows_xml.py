"""阶段 1.2c / 1.2d：Windows Event XML 解析器（Sysmon 9 类 + Security 15 类）。"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from submission_agent.provenance.ingestion.reader import RawRecord, extract_xml_event_fields
from submission_agent.provenance.normalization.fields import (
    clean_str,
    infer_host_from_filepath,
    normalize_domain,
    normalize_guid,
    normalize_host,
    normalize_ip,
    normalize_logon_id,
    normalize_path,
    normalize_protocol,
    normalize_sid,
    parse_int,
    parse_iso_timestamp,
    parse_pid,
    parse_port,
    windows_status_to_outcome,
)
from submission_agent.provenance.normalization.models import ObservationCandidate

_WFP_DIRECTION_MAP = {
    "%%14592": "inbound",
    "%%14593": "outbound",
}


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[1] if "}" in tag else tag


def _extract_event_fields(elem: ET.Element) -> tuple[dict[str, Any], dict[str, Any]]:
    """提取 <System> 和 <EventData> 字段；重复 <Data Name> 保留列表。"""
    sys_info, ed = extract_xml_event_fields(elem)
    if "logger_pid" in sys_info:
        sys_info["logger_pid"] = parse_pid(sys_info.get("logger_pid"))
    if "logger_tid" in sys_info:
        sys_info["logger_tid"] = parse_pid(sys_info.get("logger_tid"))
    if "logger_user_sid" in sys_info:
        sys_info["logger_user_sid"] = normalize_sid(sys_info.get("logger_user_sid"))
    return sys_info, ed


def _get_ci(data: dict[str, Any], *names: str) -> Any:
    """大小写兼容查找 EventData 字段。"""
    for n in names:
        if n in data:
            return data[n]
    lower_map = {k.lower(): v for k, v in data.items()}
    for n in names:
        v = lower_map.get(n.lower())
        if v is not None:
            return v
    return None


def _win_proc_hint(
    *,
    host_key: str | None,
    guid: str | None = None,
    pid: int | None = None,
    image: Any = None,
    command_line: str | None = None,
    user: str | None = None,
) -> dict[str, Any]:
    hint: dict[str, Any] = {"type": "PROCESS", "host_key": host_key}
    if guid:
        hint["sysmon_guid"] = guid
    if pid is not None:
        hint["pid"] = pid
    np = normalize_path(image, is_windows=True)
    if np:
        hint["image_path"] = np.raw
        hint["image_key"] = np.compare_key
    if command_line:
        hint["command_line"] = command_line
    if user:
        hint["user"] = user
    return hint


def _win_user_hint(
    *,
    host_key: str | None,
    username: str | None = None,
    domain: str | None = None,
    sid: str | None = None,
) -> dict[str, Any]:
    hint: dict[str, Any] = {"type": "USER", "host_key": host_key}
    if username:
        hint["username"] = username
    if domain:
        hint["domain"] = domain
    if sid:
        hint["sid"] = sid
    return hint


def _parse_sysmon_dns_results(raw_results: str | None) -> list[tuple[str, str]]:
    """解析 Sysmon EventID 22 QueryResults，返回 [(target_type, value), ...]。"""
    text = clean_str(raw_results)
    if not text:
        return []
    targets: list[tuple[str, str]] = []
    for part in text.split(";"):
        item = part.strip()
        if not item:
            continue
        if item.lower().startswith("type:"):
            # 例如 type:  5 cname.example.com
            tokens = item.split()
            if len(tokens) >= 3:
                val = tokens[-1]
                ip = normalize_ip(val)
                if ip:
                    targets.append(("ENDPOINT_IP", ip))
                else:
                    dom = normalize_domain(val)
                    if dom:
                        targets.append(("DOMAIN", dom))
            continue
        ip = normalize_ip(item)
        if ip:
            targets.append(("ENDPOINT_IP", ip))
        else:
            dom = normalize_domain(item)
            if dom:
                targets.append(("DOMAIN", dom))
    return targets


def parse_windows_xml(
    raw: RawRecord,
    *,
    pre_extracted: tuple[dict[str, Any], dict[str, Any]] | None = None,
) -> list[ObservationCandidate]:
    """解析单条 Windows Event XML（Sysmon 或 Security）为 ObservationCandidate 列表。"""
    pids = list(raw.physical_ids)
    dir_host = infer_host_from_filepath(raw.filepath)
    source = raw.source if raw.source in {"WINDOWS_SYSMON", "WINDOWS_SECURITY"} else "WINDOWS_XML"

    if pre_extracted is not None:
        sys_info, ed = pre_extracted
    else:
        try:
            elem = ET.fromstring(raw.raw_text)
        except ET.ParseError as exc:
            return [
                ObservationCandidate(
                    source=source,
                    relation="PARSE_ERROR",
                    host_key=dir_host,
                    attributes={"parse_error": str(exc)},
                    physical_ids=pids,
                    parse_status="ERROR",
                    warnings=[f"xml parse error: {exc}"],
                )
            ]

        sys_info, ed = _extract_event_fields(elem)
    return parse_windows_xml_fields(
        sys_info,
        ed,
        dir_host=dir_host,
        source=source,
        pids=pids,
    )


def parse_windows_xml_fields(
    sys_info: dict[str, Any],
    ed: dict[str, Any],
    *,
    dir_host: str | None,
    source: str,
    pids: list[str],
) -> list[ObservationCandidate]:
    """由已提取的 <System>/<EventData> 字典构建 ObservationCandidate 列表（供单遍流式解析复用）。"""
    warnings: list[str] = []

    channel = clean_str(sys_info.get("Channel")) or ""
    if "sysmon" in channel.lower():
        source = "WINDOWS_SYSMON"
    elif "security" in channel.lower():
        source = "WINDOWS_SECURITY"

    event_id = parse_int(sys_info.get("EventID"))
    event_record_id = clean_str(sys_info.get("EventRecordID"))
    computer = normalize_host(sys_info.get("Computer"))
    host_key = computer or dir_host
    native_key = (
        f"{host_key}:{channel or source}:{event_record_id}"
        if (host_key and event_record_id)
        else event_record_id
    )

    obs_us, obs_prec = parse_iso_timestamp(sys_info.get("system_time"))
    utc_us, utc_prec = parse_iso_timestamp(_get_ci(ed, "UtcTime"))
    start_us = utc_us if utc_us is not None else obs_us
    precision_us = utc_prec if utc_us is not None else obs_prec
    if obs_us is None and utc_us is None:
        warnings.append("missing_timestamp")

    context: dict[str, Any] = {
        "host_key": host_key,
        "computer": clean_str(sys_info.get("Computer")),
        "dir_host": dir_host,
        "channel": channel or None,
        "event_id": event_id,
        "event_record_id": event_record_id,
        "logger_pid": parse_pid(sys_info.get("logger_pid")),
        "logger_tid": parse_pid(sys_info.get("logger_tid")),
    }
    context = {k: v for k, v in context.items() if v is not None}

    base_attrs: dict[str, Any] = {"event_data": ed}

    # --- Sysmon ---
    if source == "WINDOWS_SYSMON":
        return _build_sysmon_candidates(
            event_id=event_id,
            ed=ed,
            host_key=host_key,
            native_key=native_key,
            obs_us=obs_us,
            start_us=start_us,
            precision_us=precision_us,
            context=context,
            base_attrs=base_attrs,
            pids=pids,
            warnings=warnings,
        )

    # --- Windows Security ---
    if source == "WINDOWS_SECURITY":
        return _build_security_candidates(
            event_id=event_id,
            ed=ed,
            host_key=host_key,
            native_key=native_key,
            obs_us=obs_us,
            start_us=start_us,
            precision_us=precision_us,
            context=context,
            base_attrs=base_attrs,
            pids=pids,
            warnings=warnings,
        )

    return _build_other_windows_channel_candidates(
        source=source,
        channel=channel,
        event_id=event_id,
        ed=ed,
        host_key=host_key,
        native_key=native_key,
        obs_us=obs_us,
        start_us=start_us,
        precision_us=precision_us,
        context=context,
        base_attrs=base_attrs,
        pids=pids,
        warnings=warnings,
    )


def _build_other_windows_channel_candidates(
    *,
    source: str,
    channel: str,
    event_id: int | None,
    ed: dict[str, Any],
    host_key: str | None,
    native_key: str | None,
    obs_us: int | None,
    start_us: int | None,
    precision_us: int | None,
    context: dict[str, Any],
    base_attrs: dict[str, Any],
    pids: list[str],
    warnings: list[str],
) -> list[ObservationCandidate]:
    """解析非 Sysmon/Security 的 Windows 事件通道（System/PowerShell/TaskScheduler/RDP/Defender/WMI 及通用通道）。"""
    ch_low = channel.lower()
    attrs = {**base_attrs, "event_id": event_id, "channel": channel or None}

    # 1. PowerShell Operational / Windows PowerShell（4104 ScriptBlock, 4103 Module, 400/800 Engine）
    if "powershell" in ch_low or event_id in {4104, 4103}:
        script_txt = clean_str(
            _get_ci(ed, "ScriptBlockText", "Payload", "HostApplication", "ContextInfo", "CommandLine")
        )
        script_path = clean_str(_get_ci(ed, "Path", "ScriptName"))
        if script_txt:
            attrs["command_line"] = script_txt[:1200]
        if script_path:
            attrs["file_path"] = script_path
        attrs["script_block_id"] = clean_str(_get_ci(ed, "ScriptBlockId"))
        attrs = {k: v for k, v in attrs.items() if v is not None}
        return [
            ObservationCandidate(
                source="WINDOWS_POWERSHELL",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="EXEC_COMMAND_OBSERVED",
                host_key=host_key,
                subject_hint={"type": "HOST", "host_key": host_key},
                object_hint={"type": "EVENT", "event_kind": "POWERSHELL_SCRIPT", "host_key": host_key},
                context=context,
                attributes=attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    # 2. Windows System 通道（7045 新建服务 / 7040 服务启动方式修改 / 104 清除事件日志 / 7036 服务启停）
    if ch_low == "system" or event_id in {7045, 7040, 104}:
        if event_id == 7045:
            svc_name = clean_str(_get_ci(ed, "ServiceName"))
            img_path = clean_str(_get_ci(ed, "ImagePath", "ServiceFileName"))
            svc_type = clean_str(_get_ci(ed, "ServiceType"))
            start_type = clean_str(_get_ci(ed, "StartType"))
            acct = clean_str(_get_ci(ed, "AccountName"))
            attrs.update(
                {
                    "service_name": svc_name,
                    "image_path": img_path,
                    "command_line": img_path,
                    "service_type": svc_type,
                    "start_type": start_type,
                    "account_name": acct,
                }
            )
            attrs = {k: v for k, v in attrs.items() if v is not None}
            return [
                ObservationCandidate(
                    source="WINDOWS_SYSTEM",
                    native_key=native_key,
                    observed_us=obs_us,
                    start_us=start_us,
                    precision_us=precision_us,
                    relation="CREATE_SERVICE",
                    host_key=host_key,
                    subject_hint={"type": "USER", "username": acct, "host_key": host_key}
                    if acct
                    else {"type": "HOST", "host_key": host_key},
                    object_hint={
                        "type": "FILE" if img_path else "EVENT",
                        "path": img_path,
                        "event_kind": "CREATE_SERVICE",
                        "host_key": host_key,
                    },
                    context=context,
                    attributes=attrs,
                    outcome="success",
                    physical_ids=pids,
                    warnings=warnings,
                )
            ]
        if event_id == 7040:
            svc_name = clean_str(_get_ci(ed, "param1", "ServiceName"))
            attrs.update(
                {
                    "service_name": svc_name,
                    "from_state": clean_str(_get_ci(ed, "param2")),
                    "to_state": clean_str(_get_ci(ed, "param3")),
                }
            )
            attrs = {k: v for k, v in attrs.items() if v is not None}
            return [
                ObservationCandidate(
                    source="WINDOWS_SYSTEM",
                    native_key=native_key,
                    observed_us=obs_us,
                    start_us=start_us,
                    precision_us=precision_us,
                    relation="MODIFY_SERVICE",
                    host_key=host_key,
                    subject_hint={"type": "HOST", "host_key": host_key},
                    object_hint={"type": "EVENT", "event_kind": "MODIFY_SERVICE", "host_key": host_key},
                    context=context,
                    attributes=attrs,
                    outcome="success",
                    physical_ids=pids,
                    warnings=warnings,
                )
            ]
        if event_id == 104:
            acct = clean_str(_get_ci(ed, "SubjectUserName", "User"))
            log_chan = clean_str(_get_ci(ed, "Channel"))
            attrs.update({"username": acct, "cleared_channel": log_chan})
            attrs = {k: v for k, v in attrs.items() if v is not None}
            return [
                ObservationCandidate(
                    source="WINDOWS_SYSTEM",
                    native_key=native_key,
                    observed_us=obs_us,
                    start_us=start_us,
                    precision_us=precision_us,
                    relation="LOG_CLEARED",
                    host_key=host_key,
                    subject_hint={"type": "USER", "username": acct, "host_key": host_key}
                    if acct
                    else {"type": "HOST", "host_key": host_key},
                    object_hint={"type": "EVENT", "event_kind": "LOG_CLEARED", "host_key": host_key},
                    context=context,
                    attributes=attrs,
                    outcome="success",
                    physical_ids=pids,
                    warnings=warnings,
                )
            ]

    # 3. TaskScheduler 通道（106/140/141/200/201）
    if "taskscheduler" in ch_low:
        task_name = clean_str(_get_ci(ed, "TaskName"))
        action_name = clean_str(_get_ci(ed, "ActionName", "UserContext"))
        attrs.update({"task_name": task_name, "action_name": action_name, "command_line": action_name})
        attrs = {k: v for k, v in attrs.items() if v is not None}
        return [
            ObservationCandidate(
                source="WINDOWS_TASKSCHEDULER",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="SCHEDULED_TASK",
                host_key=host_key,
                subject_hint={"type": "HOST", "host_key": host_key},
                object_hint={"type": "EVENT", "event_kind": "SCHEDULED_TASK", "host_key": host_key},
                context=context,
                attributes=attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    # 4. TerminalServices / RDP 通道（21/22/24/25/1149）
    if "terminalservices" in ch_low and event_id in {21, 22, 24, 25, 1149}:
        user = clean_str(_get_ci(ed, "User", "Param1"))
        src_ip = normalize_ip(_get_ci(ed, "Address", "Param3"))
        attrs.update({"username": user, "src_ip": src_ip, "logon_type": 10})
        attrs = {k: v for k, v in attrs.items() if v is not None}
        return [
            ObservationCandidate(
                source="WINDOWS_RDP",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="LOGIN",
                host_key=host_key,
                subject_hint={"type": "ENDPOINT", "ip": src_ip}
                if src_ip
                else {"type": "USER", "username": user, "host_key": host_key},
                object_hint={"type": "HOST", "host_key": host_key},
                context={**context, "src_ip": src_ip, "user": user},
                attributes=attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    # 5. Windows Defender 通道（1116/1117/1121/1122 恶意软件与 ASR 告警；5001/5007/5010/5012 防御关闭/排除项）
    if "defender" in ch_low:
        threat = clean_str(_get_ci(ed, "Threat Name", "ThreatName", "ID", "RuleId"))
        fpath = clean_str(_get_ci(ed, "Path", "TargetCommandline"))
        new_val = clean_str(_get_ci(ed, "New Value", "NewValue"))
        rel = (
            "DEFENSE_IMPAIRMENT"
            if event_id in {5001, 5007, 5010, 5012}
            else ("ALERT_EVENT" if event_id in {1116, 1117, 1121, 1122} else "OBSERVED_EVENT")
        )
        attrs.update({"signature": threat, "file_path": fpath, "details": new_val})
        attrs = {k: v for k, v in attrs.items() if v is not None}
        return [
            ObservationCandidate(
                source="WINDOWS_DEFENDER",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation=rel,
                host_key=host_key,
                subject_hint={"type": "HOST", "host_key": host_key},
                object_hint={"type": "FILE", "path": fpath, "host_key": host_key}
                if fpath
                else {"type": "EVENT", "event_kind": rel, "host_key": host_key},
                context=context,
                attributes=attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    # 6. WMI-Activity 通道（5857/5858/5859/5860/5861）
    if "wmi-activity" in ch_low:
        consumer = clean_str(_get_ci(ed, "Consumer", "PossibleCause", "Query"))
        attrs.update({"consumer": consumer, "user": clean_str(_get_ci(ed, "User"))})
        attrs = {k: v for k, v in attrs.items() if v is not None}
        return [
            ObservationCandidate(
                source="WINDOWS_WMI",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="WMI_EVENT",
                host_key=host_key,
                subject_hint={"type": "HOST", "host_key": host_key},
                object_hint={"type": "EVENT", "event_kind": "WMI_EVENT", "host_key": host_key},
                context=context,
                attributes=attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    # 7. 其他未知 Windows XML 通道：提取常见结构化字段避免丢失关键证据
    for k_src, k_dst in (
        ("CommandLine", "command_line"),
        ("Image", "image_path"),
        ("TargetFilename", "file_path"),
        ("TargetObject", "target_object"),
        ("ServiceName", "service_name"),
        ("TaskName", "task_name"),
        ("TargetUserName", "username"),
        ("SubjectUserName", "subject_user"),
        ("SourceIp", "src_ip"),
        ("DestinationIp", "dst_ip"),
        ("Message", "message"),
    ):
        v = clean_str(_get_ci(ed, k_src))
        if v:
            attrs[k_dst] = v
    attrs = {k: v for k, v in attrs.items() if v is not None}
    warnings.append(f"unknown_windows_channel:{channel}")
    return [
        ObservationCandidate(
            source=source,
            native_key=native_key,
            observed_us=obs_us,
            start_us=start_us,
            precision_us=precision_us,
            relation="OBSERVED_EVENT",
            host_key=host_key,
            subject_hint={"type": "HOST", "host_key": host_key},
            object_hint={"type": "EVENT", "host_key": host_key, "event_id": event_id},
            context=context,
            attributes=attrs,
            physical_ids=pids,
            parse_status="PARTIAL",
            warnings=warnings,
        )
    ]


def _build_sysmon_candidates(
    *,
    event_id: int | None,
    ed: dict[str, Any],
    host_key: str | None,
    native_key: str | None,
    obs_us: int | None,
    start_us: int | None,
    precision_us: int | None,
    context: dict[str, Any],
    base_attrs: dict[str, Any],
    pids: list[str],
    warnings: list[str],
) -> list[ObservationCandidate]:
    proc_guid = normalize_guid(_get_ci(ed, "ProcessGuid", "ProcessGUID"))
    proc_pid = parse_pid(_get_ci(ed, "ProcessId"))
    image = _get_ci(ed, "Image")
    user = clean_str(_get_ci(ed, "User"))
    logon_id = normalize_logon_id(_get_ci(ed, "LogonId"))
    if user:
        context["user"] = user
    if logon_id:
        context["logon_id"] = logon_id

    if event_id == 1:  # Process Create
        cmd = clean_str(_get_ci(ed, "CommandLine"))
        subject = _win_proc_hint(
            host_key=host_key,
            guid=normalize_guid(_get_ci(ed, "ParentProcessGuid")),
            pid=parse_pid(_get_ci(ed, "ParentProcessId")),
            image=_get_ci(ed, "ParentImage"),
            command_line=clean_str(_get_ci(ed, "ParentCommandLine")),
            user=clean_str(_get_ci(ed, "ParentUser")),
        )
        obj = _win_proc_hint(
            host_key=host_key,
            guid=proc_guid,
            pid=proc_pid,
            image=image,
            command_line=cmd,
            user=user,
        )
        attrs = {
            **base_attrs,
            "command_line": cmd,
            "parent_command_line": clean_str(_get_ci(ed, "ParentCommandLine")),
            "original_file_name": clean_str(_get_ci(ed, "OriginalFileName")),
            "product": clean_str(_get_ci(ed, "Product")),
            "description": clean_str(_get_ci(ed, "Description")),
            "company": clean_str(_get_ci(ed, "Company")),
            "hashes": clean_str(_get_ci(ed, "Hashes")),
            "integrity_level": clean_str(_get_ci(ed, "IntegrityLevel")),
            "current_directory": clean_str(_get_ci(ed, "CurrentDirectory")),
            "logon_guid": normalize_guid(_get_ci(ed, "LogonGuid")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="SPAWN",
                host_key=host_key,
                subject_hint=subject,
                object_hint=obj,
                context=context,
                attributes=attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 3:  # Network Connection
        initiated_raw = clean_str(_get_ci(ed, "Initiated"))
        initiated = None if initiated_raw is None else initiated_raw.lower() == "true"
        direction = "outbound" if initiated is True else ("inbound" if initiated is False else None)
        src_ip = normalize_ip(_get_ci(ed, "SourceIp"))
        src_port = parse_port(_get_ci(ed, "SourcePort"))
        dst_ip = normalize_ip(_get_ci(ed, "DestinationIp"))
        dst_port = parse_port(_get_ci(ed, "DestinationPort"))
        proto = normalize_protocol(_get_ci(ed, "Protocol"))
        subject = _win_proc_hint(host_key=host_key, guid=proc_guid, pid=proc_pid, image=image, user=user)
        obj = {
            "type": "FLOW",
            "host_key": host_key,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "proto": proto,
            "direction": direction,
        }
        attrs = {
            **base_attrs,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "proto": proto,
            "initiated": initiated,
            "direction": direction,
            "source_hostname": normalize_host(_get_ci(ed, "SourceHostname")),
            "destination_hostname": normalize_host(_get_ci(ed, "DestinationHostname")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="CONNECT",
                host_key=host_key,
                subject_hint=subject,
                object_hint=obj,
                context=context,
                attributes=attrs,
                outcome="unknown",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 5:  # Process Terminated
        subject = _win_proc_hint(host_key=host_key, guid=proc_guid, pid=proc_pid, image=image, user=user)
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="TERMINATE",
                host_key=host_key,
                subject_hint=subject,
                object_hint={"type": "EVENT", "event_kind": "PROCESS_TERMINATE", "host_key": host_key},
                context=context,
                attributes=base_attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 7:  # Image Loaded
        subject = _win_proc_hint(host_key=host_key, guid=proc_guid, pid=proc_pid, image=image, user=user)
        np = normalize_path(_get_ci(ed, "ImageLoaded"), is_windows=True)
        obj: dict[str, Any] = {"type": "FILE", "host_key": host_key}
        if np:
            obj.update({"path": np.raw, "path_key": np.compare_key})
        attrs = {
            **base_attrs,
            "hashes": clean_str(_get_ci(ed, "Hashes")),
            "signed": clean_str(_get_ci(ed, "Signed")),
            "signature": clean_str(_get_ci(ed, "Signature")),
            "signature_status": clean_str(_get_ci(ed, "SignatureStatus")),
            "original_file_name": clean_str(_get_ci(ed, "OriginalFileName")),
            "product": clean_str(_get_ci(ed, "Product")),
            "description": clean_str(_get_ci(ed, "Description")),
            "company": clean_str(_get_ci(ed, "Company")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="LOAD_MODULE",
                host_key=host_key,
                subject_hint=subject,
                object_hint=obj,
                context=context,
                attributes=attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 8:  # CreateRemoteThread
        subject = _win_proc_hint(
            host_key=host_key,
            guid=normalize_guid(_get_ci(ed, "SourceProcessGuid", "SourceProcessGUID")),
            pid=parse_pid(_get_ci(ed, "SourceProcessId")),
            image=_get_ci(ed, "SourceImage"),
        )
        obj = _win_proc_hint(
            host_key=host_key,
            guid=normalize_guid(_get_ci(ed, "TargetProcessGuid", "TargetProcessGUID")),
            pid=parse_pid(_get_ci(ed, "TargetProcessId")),
            image=_get_ci(ed, "TargetImage"),
        )
        attrs = {
            **base_attrs,
            "new_thread_id": parse_pid(_get_ci(ed, "NewThreadId")),
            "start_address": clean_str(_get_ci(ed, "StartAddress")),
            "start_module": clean_str(_get_ci(ed, "StartModule")),
            "start_function": clean_str(_get_ci(ed, "StartFunction")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="REMOTE_THREAD_CREATE",
                host_key=host_key,
                subject_hint=subject,
                object_hint=obj,
                context=context,
                attributes=attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 10:  # ProcessAccess
        subject = _win_proc_hint(
            host_key=host_key,
            guid=normalize_guid(_get_ci(ed, "SourceProcessGUID", "SourceProcessGuid")),
            pid=parse_pid(_get_ci(ed, "SourceProcessId")),
            image=_get_ci(ed, "SourceImage"),
            user=clean_str(_get_ci(ed, "SourceUser")),
        )
        obj = _win_proc_hint(
            host_key=host_key,
            guid=normalize_guid(_get_ci(ed, "TargetProcessGUID", "TargetProcessGuid")),
            pid=parse_pid(_get_ci(ed, "TargetProcessId")),
            image=_get_ci(ed, "TargetImage"),
            user=clean_str(_get_ci(ed, "TargetUser")),
        )
        attrs = {
            **base_attrs,
            "granted_access": clean_str(_get_ci(ed, "GrantedAccess")),
            "call_trace": clean_str(_get_ci(ed, "CallTrace")),
            "source_thread_id": parse_pid(_get_ci(ed, "SourceThreadId")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="OPEN_PROCESS",
                host_key=host_key,
                subject_hint=subject,
                object_hint=obj,
                context=context,
                attributes=attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 11:  # FileCreate
        subject = _win_proc_hint(host_key=host_key, guid=proc_guid, pid=proc_pid, image=image, user=user)
        np = normalize_path(_get_ci(ed, "TargetFilename"), is_windows=True)
        obj = {"type": "FILE", "host_key": host_key}
        if np:
            obj.update({"path": np.raw, "path_key": np.compare_key})
        creation_us, _ = parse_iso_timestamp(_get_ci(ed, "CreationUtcTime"))
        attrs = {
            **base_attrs,
            "creation_utc_time_us": creation_us,
            "creation_utc_time_raw": clean_str(_get_ci(ed, "CreationUtcTime")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="CREATE_FILE",
                host_key=host_key,
                subject_hint=subject,
                object_hint=obj,
                context=context,
                attributes=attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 13:  # RegistryEvent (Value Set)
        subject = _win_proc_hint(host_key=host_key, guid=proc_guid, pid=proc_pid, image=image, user=user)
        target_obj = clean_str(_get_ci(ed, "TargetObject"))
        details = clean_str(_get_ci(ed, "Details"))
        obj = {
            "type": "REGISTRY",
            "host_key": host_key,
            "registry_key": target_obj,
            "registry_key_norm": target_obj.lower() if target_obj else None,
            "registry_value": details,
        }
        attrs = {**base_attrs, "event_type": clean_str(_get_ci(ed, "EventType")), "details": details}
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="MODIFY_REGISTRY",
                host_key=host_key,
                subject_hint=subject,
                object_hint=obj,
                context=context,
                attributes=attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 22:  # DNSEvent
        subject = _win_proc_hint(host_key=host_key, guid=proc_guid, pid=proc_pid, image=image, user=user)
        qname = normalize_domain(_get_ci(ed, "QueryName"))
        qstatus = parse_int(_get_ci(ed, "QueryStatus"))
        outcome = "success" if qstatus == 0 else ("failure" if qstatus is not None else "unknown")
        attrs = {
            **base_attrs,
            "query_name": qname,
            "query_status": qstatus,
            "query_results_raw": clean_str(_get_ci(ed, "QueryResults")),
        }
        results: list[ObservationCandidate] = [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=f"{native_key}:q" if native_key else None,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="DNS_QUERY",
                host_key=host_key,
                subject_hint=subject,
                object_hint={"type": "DOMAIN", "domain": qname},
                context=context,
                attributes=attrs,
                outcome=outcome,
                physical_ids=pids,
                warnings=warnings,
            )
        ]
        resolved_targets = _parse_sysmon_dns_results(clean_str(_get_ci(ed, "QueryResults")))
        for idx, (ttype, tval) in enumerate(resolved_targets):
            obj_hint = (
                {"type": "ENDPOINT", "ip": tval}
                if ttype == "ENDPOINT_IP"
                else {"type": "DOMAIN", "domain": tval}
            )
            results.append(
                ObservationCandidate(
                    source="WINDOWS_SYSMON",
                    native_key=f"{native_key}:r:{idx}" if native_key else None,
                    observed_us=obs_us,
                    start_us=start_us,
                    precision_us=precision_us,
                    relation="DNS_RESOLVE",
                    host_key=host_key,
                    subject_hint={"type": "DOMAIN", "domain": qname},
                    object_hint=obj_hint,
                    context=context,
                    attributes={"query_name": qname, "answer_index": idx, "query_status": qstatus},
                    outcome=outcome,
                    physical_ids=pids,
                    warnings=warnings,
                )
            )
        return results

    if event_id == 2:  # FileCreateTime (Timestomping)
        subject = _win_proc_hint(host_key=host_key, guid=proc_guid, pid=proc_pid, image=image, user=user)
        fpath = clean_str(_get_ci(ed, "TargetFilename"))
        attrs = {
            **base_attrs,
            "event_id": 2,
            "file_path": fpath,
            "creation_utc_time": clean_str(_get_ci(ed, "CreationUtcTime")),
            "previous_creation_utc_time": clean_str(_get_ci(ed, "PreviousCreationUtcTime")),
            "timestomp": True,
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="WRITE_FILE",
                host_key=host_key,
                subject_hint=subject,
                object_hint={"type": "FILE", "host_key": host_key, "path": fpath},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 6:  # Driver Loaded
        img_loaded = clean_str(_get_ci(ed, "ImageLoaded"))
        attrs = {
            **base_attrs,
            "event_id": 6,
            "file_path": img_loaded,
            "hashes": clean_str(_get_ci(ed, "Hashes")),
            "signed": clean_str(_get_ci(ed, "Signed")),
            "signature": clean_str(_get_ci(ed, "Signature")),
            "signature_status": clean_str(_get_ci(ed, "SignatureStatus")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="LOAD_MODULE",
                host_key=host_key,
                subject_hint={"type": "HOST", "host_key": host_key},
                object_hint={"type": "FILE", "host_key": host_key, "path": img_loaded},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id in {12, 14}:  # RegistryEvent (Object Create/Delete/Rename)
        subject = _win_proc_hint(host_key=host_key, guid=proc_guid, pid=proc_pid, image=image, user=user)
        target_obj = clean_str(_get_ci(ed, "TargetObject"))
        new_name = clean_str(_get_ci(ed, "NewName"))
        attrs = {
            **base_attrs,
            "event_id": event_id,
            "event_type": clean_str(_get_ci(ed, "EventType")),
            "target_object": target_obj,
            "details": new_name,
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="MODIFY_REGISTRY",
                host_key=host_key,
                subject_hint=subject,
                object_hint={"type": "REGISTRY_KEY", "host_key": host_key, "path": target_obj},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 15:  # FileCreateStreamHash (ADS)
        subject = _win_proc_hint(host_key=host_key, guid=proc_guid, pid=proc_pid, image=image, user=user)
        fpath = clean_str(_get_ci(ed, "TargetFilename"))
        attrs = {
            **base_attrs,
            "event_id": 15,
            "file_path": fpath,
            "hash": clean_str(_get_ci(ed, "Hash")),
            "contents": clean_str(_get_ci(ed, "Contents")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="CREATE_FILE",
                host_key=host_key,
                subject_hint=subject,
                object_hint={"type": "FILE", "host_key": host_key, "path": fpath},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id in {17, 18}:  # Pipe Created / Connected
        subject = _win_proc_hint(host_key=host_key, guid=proc_guid, pid=proc_pid, image=image, user=user)
        pipe_name = clean_str(_get_ci(ed, "PipeName"))
        attrs = {
            **base_attrs,
            "event_id": event_id,
            "event_type": "PipeCreated" if event_id == 17 else "PipeConnected",
            "pipe_name": pipe_name,
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="PIPE_EVENT",
                host_key=host_key,
                subject_hint=subject,
                object_hint={"type": "EVENT", "event_kind": "NAMED_PIPE", "pipe_name": pipe_name, "host_key": host_key},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id in {19, 20, 21}:  # WMI EventFilter / Consumer / Binding
        attrs = {
            **base_attrs,
            "event_id": event_id,
            "event_type": clean_str(_get_ci(ed, "EventType")),
            "operation": clean_str(_get_ci(ed, "Operation")),
            "name": clean_str(_get_ci(ed, "Name")),
            "query": clean_str(_get_ci(ed, "Query")),
            "destination": clean_str(_get_ci(ed, "Destination")),
            "consumer": clean_str(_get_ci(ed, "Consumer")),
            "filter": clean_str(_get_ci(ed, "Filter")),
            "command_line": clean_str(_get_ci(ed, "Destination", "Query")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="WMI_EVENT",
                host_key=host_key,
                subject_hint={"type": "USER", "username": user, "host_key": host_key}
                if user
                else {"type": "HOST", "host_key": host_key},
                object_hint={"type": "EVENT", "event_kind": "WMI_PERSISTENCE", "host_key": host_key},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id in {23, 26}:  # FileDelete / FileDeleteDetected
        subject = _win_proc_hint(host_key=host_key, guid=proc_guid, pid=proc_pid, image=image, user=user)
        fpath = clean_str(_get_ci(ed, "TargetFilename"))
        attrs = {
            **base_attrs,
            "event_id": event_id,
            "file_path": fpath,
            "hashes": clean_str(_get_ci(ed, "Hashes")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="DELETE_FILE",
                host_key=host_key,
                subject_hint=subject,
                object_hint={"type": "FILE", "host_key": host_key, "path": fpath},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 25:  # ProcessTampering
        subject = _win_proc_hint(host_key=host_key, guid=proc_guid, pid=proc_pid, image=image, user=user)
        attrs = {
            **base_attrs,
            "event_id": 25,
            "tamper_type": clean_str(_get_ci(ed, "Type")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="OPEN_PROCESS",
                host_key=host_key,
                subject_hint=subject,
                object_hint=subject,
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    warnings.append(f"unmapped_sysmon_event_id:{event_id}")
    return [
        ObservationCandidate(
            source="WINDOWS_SYSMON",
            native_key=native_key,
            observed_us=obs_us,
            start_us=start_us,
            precision_us=precision_us,
            relation="OBSERVED_EVENT",
            host_key=host_key,
            subject_hint=_win_proc_hint(host_key=host_key, guid=proc_guid, pid=proc_pid, image=image)
            if (proc_guid or proc_pid is not None)
            else {"type": "HOST", "host_key": host_key},
            object_hint={"type": "EVENT", "host_key": host_key, "event_id": event_id},
            context=context,
            attributes=base_attrs,
            physical_ids=pids,
            parse_status="PARTIAL",
            warnings=warnings,
        )
    ]


def _build_security_candidates(
    *,
    event_id: int | None,
    ed: dict[str, Any],
    host_key: str | None,
    native_key: str | None,
    obs_us: int | None,
    start_us: int | None,
    precision_us: int | None,
    context: dict[str, Any],
    base_attrs: dict[str, Any],
    pids: list[str],
    warnings: list[str],
) -> list[ObservationCandidate]:
    subj_logon = normalize_logon_id(_get_ci(ed, "SubjectLogonId"))
    tgt_logon = normalize_logon_id(_get_ci(ed, "TargetLogonId"))
    if subj_logon:
        context["subject_logon_id"] = subj_logon
    if tgt_logon:
        context["target_logon_id"] = tgt_logon

    if event_id == 4688:  # Process Creation
        subject = _win_proc_hint(
            host_key=host_key,
            pid=parse_pid(_get_ci(ed, "ProcessId")),
            image=_get_ci(ed, "ParentProcessName"),
        )
        cmd = clean_str(_get_ci(ed, "CommandLine"))
        obj = _win_proc_hint(
            host_key=host_key,
            pid=parse_pid(_get_ci(ed, "NewProcessId")),
            image=_get_ci(ed, "NewProcessName"),
            command_line=cmd,
            user=clean_str(_get_ci(ed, "SubjectUserName")),
        )
        attrs = {
            **base_attrs,
            "command_line": cmd,
            "token_elevation_type": clean_str(_get_ci(ed, "TokenElevationType")),
            "mandatory_label": clean_str(_get_ci(ed, "MandatoryLabel")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="SPAWN",
                host_key=host_key,
                subject_hint=subject,
                object_hint=obj,
                context=context,
                attributes=attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 4689:  # Process Exit
        subject = _win_proc_hint(
            host_key=host_key,
            pid=parse_pid(_get_ci(ed, "ProcessId")),
            image=_get_ci(ed, "ProcessName"),
            user=clean_str(_get_ci(ed, "SubjectUserName")),
        )
        attrs = {**base_attrs, "exit_status": clean_str(_get_ci(ed, "Status"))}
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="TERMINATE",
                host_key=host_key,
                subject_hint=subject,
                object_hint={"type": "EVENT", "event_kind": "PROCESS_TERMINATE", "host_key": host_key},
                context=context,
                attributes=attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id in {4624, 4625}:  # Logon / Failed Logon
        is_failed = event_id == 4625
        relation = "LOGIN_FAILED" if is_failed else "LOGIN"
        outcome = "failure" if is_failed else "success"
        src_ip = normalize_ip(_get_ci(ed, "IpAddress"))
        src_port = parse_port(_get_ci(ed, "IpPort"))
        logon_type = parse_int(_get_ci(ed, "LogonType"))
        subject = _win_user_hint(
            host_key=host_key,
            username=clean_str(_get_ci(ed, "TargetUserName")),
            domain=clean_str(_get_ci(ed, "TargetDomainName")),
            sid=normalize_sid(_get_ci(ed, "TargetUserSid")),
        )
        if is_failed:
            obj: dict[str, Any] = {
                "type": "AUTH_ATTEMPT",
                "host_key": host_key,
                "native_key": native_key,
                "src_ip": src_ip,
                "src_port": src_port,
                "logon_type": logon_type,
            }
        else:
            obj = {
                "type": "SESSION",
                "host_key": host_key,
                "logon_id": tgt_logon,
                "logon_guid": normalize_guid(_get_ci(ed, "LogonGuid")),
                "logon_type": logon_type,
                "src_ip": src_ip,
                "src_port": src_port,
            }
        attrs = {
            **base_attrs,
            "logon_type": logon_type,
            "src_ip": src_ip,
            "src_port": src_port,
            "workstation_name": normalize_host(_get_ci(ed, "WorkstationName")),
            "auth_package": clean_str(_get_ci(ed, "AuthenticationPackageName")),
            "status": clean_str(_get_ci(ed, "Status")),
            "sub_status": clean_str(_get_ci(ed, "SubStatus")),
            "failure_reason": clean_str(_get_ci(ed, "FailureReason")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation=relation,
                host_key=host_key,
                subject_hint=subject,
                object_hint=obj,
                context=context,
                attributes=attrs,
                outcome=outcome,
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 4634:  # Logoff
        subject = {
            "type": "SESSION",
            "host_key": host_key,
            "logon_id": tgt_logon,
            "username": clean_str(_get_ci(ed, "TargetUserName")),
            "domain": clean_str(_get_ci(ed, "TargetDomainName")),
            "sid": normalize_sid(_get_ci(ed, "TargetUserSid")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="LOGOUT",
                host_key=host_key,
                subject_hint=subject,
                object_hint={"type": "EVENT", "event_kind": "SESSION_LOGOUT", "host_key": host_key},
                context=context,
                attributes={**base_attrs, "logon_type": parse_int(_get_ci(ed, "LogonType"))},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 5156:  # WFP Allowed Connection (不等于真实连接成功)
        proc_pid = parse_pid(_get_ci(ed, "ProcessID", "ProcessId"))
        app_path = _get_ci(ed, "Application")
        subject = (
            _win_proc_hint(host_key=host_key, pid=proc_pid, image=app_path)
            if (proc_pid is not None or clean_str(app_path))
            else {"type": "HOST", "host_key": host_key}
        )
        src_ip = normalize_ip(_get_ci(ed, "SourceAddress"))
        src_port = parse_port(_get_ci(ed, "SourcePort"))
        dst_ip = normalize_ip(_get_ci(ed, "DestAddress"))
        dst_port = parse_port(_get_ci(ed, "DestPort"))
        proto = normalize_protocol(_get_ci(ed, "Protocol"))
        raw_dir = clean_str(_get_ci(ed, "Direction"))
        direction = _WFP_DIRECTION_MAP.get(raw_dir or "", raw_dir.lower() if raw_dir else None)
        obj = {
            "type": "FLOW",
            "host_key": host_key,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "proto": proto,
            "direction": direction,
        }
        attrs = {
            **base_attrs,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "proto": proto,
            "direction": direction,
            "layer_name": clean_str(_get_ci(ed, "LayerName")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="FLOW_ALLOWED",
                host_key=host_key,
                subject_hint=subject,
                object_hint=obj,
                context=context,
                attributes=attrs,
                outcome="unknown",  # WFP 允许不等于网络连接成功
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 4648:  # Explicit Credential Logon
        subject = _win_proc_hint(
            host_key=host_key,
            pid=parse_pid(_get_ci(ed, "ProcessId")),
            image=_get_ci(ed, "ProcessName"),
            user=clean_str(_get_ci(ed, "SubjectUserName")),
        )
        obj = _win_user_hint(
            host_key=normalize_host(_get_ci(ed, "TargetServerName")) or host_key,
            username=clean_str(_get_ci(ed, "TargetUserName")),
            domain=clean_str(_get_ci(ed, "TargetDomainName")),
        )
        attrs = {
            **base_attrs,
            "target_server_name": normalize_host(_get_ci(ed, "TargetServerName")),
            "network_address": normalize_ip(_get_ci(ed, "NetworkAddress", "IpAddress")),
            "network_port": parse_port(_get_ci(ed, "NetworkPort", "IpPort")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="EXPLICIT_CREDENTIAL_USE",
                host_key=host_key,
                subject_hint=subject,
                object_hint=obj,
                context=context,
                attributes=attrs,
                outcome="unknown",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 4672:  # Special Privileges Assigned
        subject = {
            "type": "SESSION",
            "host_key": host_key,
            "logon_id": subj_logon,
            "username": clean_str(_get_ci(ed, "SubjectUserName")),
            "domain": clean_str(_get_ci(ed, "SubjectDomainName")),
            "sid": normalize_sid(_get_ci(ed, "SubjectUserSid")),
        }
        raw_privs = clean_str(_get_ci(ed, "PrivilegeList")) or ""
        priv_list = [p.strip() for p in raw_privs.split() if p.strip()]
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="PRIVILEGE_ASSIGNED",
                host_key=host_key,
                subject_hint=subject,
                object_hint={"type": "EVENT", "event_kind": "PRIVILEGE_ASSIGNED", "host_key": host_key},
                context=context,
                attributes={**base_attrs, "privileges": priv_list},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id in {4768, 4769, 4770, 4771}:  # Kerberos
        rel_map = {
            4768: "KERBEROS_TGT",
            4769: "SERVICE_TICKET",
            4770: "TICKET_RENEW",
            4771: "AUTH_FAILURE",
        }
        relation = rel_map[event_id]
        status_raw = _get_ci(ed, "Status")
        outcome = "failure" if event_id == 4771 else windows_status_to_outcome(status_raw)
        src_ip = normalize_ip(_get_ci(ed, "IpAddress"))
        src_port = parse_port(_get_ci(ed, "IpPort"))
        subject = _win_user_hint(
            host_key=host_key,
            username=clean_str(_get_ci(ed, "TargetUserName")),
            domain=clean_str(_get_ci(ed, "TargetDomainName")),
            sid=normalize_sid(_get_ci(ed, "TargetSid")),
        )
        obj = {
            "type": "SERVICE",
            "host_key": host_key,
            "service_name": clean_str(_get_ci(ed, "ServiceName")),
            "service_sid": normalize_sid(_get_ci(ed, "ServiceSid")),
        }
        attrs = {
            **base_attrs,
            "src_ip": src_ip,
            "src_port": src_port,
            "status": clean_str(status_raw),
            "ticket_encryption_type": clean_str(_get_ci(ed, "TicketEncryptionType")),
            "ticket_options": clean_str(_get_ci(ed, "TicketOptions")),
            "pre_auth_type": clean_str(_get_ci(ed, "PreAuthType")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation=relation,
                host_key=host_key,
                subject_hint=subject,
                object_hint=obj,
                context=context,
                attributes=attrs,
                outcome=outcome,
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 4776:  # Credential Validation
        status_raw = _get_ci(ed, "Status")
        outcome = windows_status_to_outcome(status_raw)
        subject = _win_user_hint(
            host_key=host_key,
            username=clean_str(_get_ci(ed, "TargetUserName")),
        )
        obj = {
            "type": "AUTH_ATTEMPT",
            "host_key": host_key,
            "native_key": native_key,
            "workstation": normalize_host(_get_ci(ed, "Workstation")),
        }
        attrs = {
            **base_attrs,
            "package_name": clean_str(_get_ci(ed, "PackageName")),
            "workstation": normalize_host(_get_ci(ed, "Workstation")),
            "status": clean_str(status_raw),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="CREDENTIAL_VALIDATION",
                host_key=host_key,
                subject_hint=subject,
                object_hint=obj,
                context=context,
                attributes=attrs,
                outcome=outcome,
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id in {4800, 4801}:  # Workstation Lock / Unlock
        relation = "SESSION_LOCK" if event_id == 4800 else "SESSION_UNLOCK"
        subject = {
            "type": "SESSION",
            "host_key": host_key,
            "logon_id": tgt_logon,
            "session_id": clean_str(_get_ci(ed, "SessionId")),
            "username": clean_str(_get_ci(ed, "TargetUserName")),
            "domain": clean_str(_get_ci(ed, "TargetDomainName")),
            "sid": normalize_sid(_get_ci(ed, "TargetUserSid")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation=relation,
                host_key=host_key,
                subject_hint=subject,
                object_hint={"type": "EVENT", "event_kind": relation, "host_key": host_key},
                context=context,
                attributes=base_attrs,
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 4647:  # User Initiated Logoff
        subject = {
            "type": "SESSION",
            "host_key": host_key,
            "logon_id": tgt_logon or subj_logon,
            "username": clean_str(_get_ci(ed, "TargetUserName", "SubjectUserName")),
            "domain": clean_str(_get_ci(ed, "TargetDomainName", "SubjectDomainName")),
            "sid": normalize_sid(_get_ci(ed, "TargetUserSid", "SubjectUserSid")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="LOGOUT",
                host_key=host_key,
                subject_hint=subject,
                object_hint={"type": "HOST", "host_key": host_key},
                context=context,
                attributes={**base_attrs, "event_id": 4647},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 1102:  # Audit Log Cleared
        user = clean_str(_get_ci(ed, "SubjectUserName"))
        attrs = {
            **base_attrs,
            "event_id": 1102,
            "username": user,
            "domain": clean_str(_get_ci(ed, "SubjectDomainName")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="LOG_CLEARED",
                host_key=host_key,
                subject_hint={"type": "USER", "username": user, "host_key": host_key}
                if user
                else {"type": "HOST", "host_key": host_key},
                object_hint={"type": "EVENT", "event_kind": "AUDIT_LOG_CLEARED", "host_key": host_key},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id in {4719, 4946, 4947, 4948}:  # Audit Policy / Firewall Rule Changed
        user = clean_str(_get_ci(ed, "SubjectUserName"))
        attrs = {
            **base_attrs,
            "event_id": event_id,
            "username": user,
            "rule_name": clean_str(_get_ci(ed, "RuleName", "SubcategoryGuid", "CategoryId")),
            "audit_policy_changes": clean_str(_get_ci(ed, "AuditPolicyChanges")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="DEFENSE_IMPAIRMENT",
                host_key=host_key,
                subject_hint={"type": "USER", "username": user, "host_key": host_key}
                if user
                else {"type": "HOST", "host_key": host_key},
                object_hint={"type": "EVENT", "event_kind": "DEFENSE_IMPAIRMENT", "host_key": host_key},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id == 4697:  # Service Installed in the System
        svc_name = clean_str(_get_ci(ed, "ServiceName"))
        svc_file = clean_str(_get_ci(ed, "ServiceFileName"))
        user = clean_str(_get_ci(ed, "SubjectUserName"))
        attrs = {
            **base_attrs,
            "event_id": 4697,
            "service_name": svc_name,
            "image_path": svc_file,
            "command_line": svc_file,
            "service_account": clean_str(_get_ci(ed, "ServiceAccount")),
            "username": user,
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="CREATE_SERVICE",
                host_key=host_key,
                subject_hint={"type": "USER", "username": user, "host_key": host_key}
                if user
                else {"type": "HOST", "host_key": host_key},
                object_hint={"type": "FILE", "path": svc_file, "host_key": host_key}
                if svc_file
                else {"type": "EVENT", "event_kind": "CREATE_SERVICE", "host_key": host_key},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id in {4698, 4699, 4702}:  # Scheduled Task Created/Deleted/Updated
        task_name = clean_str(_get_ci(ed, "TaskName"))
        task_content = clean_str(_get_ci(ed, "TaskContent", "TaskContentNew"))
        user = clean_str(_get_ci(ed, "SubjectUserName"))
        attrs = {
            **base_attrs,
            "event_id": event_id,
            "task_name": task_name,
            "command_line": task_content[:800] if task_content else None,
            "username": user,
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="SCHEDULED_TASK",
                host_key=host_key,
                subject_hint={"type": "USER", "username": user, "host_key": host_key}
                if user
                else {"type": "HOST", "host_key": host_key},
                object_hint={"type": "EVENT", "event_kind": "SCHEDULED_TASK", "host_key": host_key},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id in {4720, 4722, 4726, 4728, 4732, 4738, 4740}:  # Account / Group Management
        subj_user = clean_str(_get_ci(ed, "SubjectUserName"))
        tgt_user = clean_str(_get_ci(ed, "TargetUserName", "MemberName"))
        group_name = clean_str(_get_ci(ed, "TargetUserName")) if event_id in {4728, 4732} else None
        attrs = {
            **base_attrs,
            "event_id": event_id,
            "subject_user": subj_user,
            "target_user": tgt_user,
            "group_name": group_name,
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="ACCOUNT_CHANGE",
                host_key=host_key,
                subject_hint={"type": "USER", "username": subj_user, "host_key": host_key}
                if subj_user
                else {"type": "HOST", "host_key": host_key},
                object_hint={"type": "USER", "username": tgt_user, "host_key": host_key}
                if tgt_user
                else {"type": "EVENT", "event_kind": "ACCOUNT_CHANGE", "host_key": host_key},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id in {4798, 4799}:  # Local Account/Group Enumeration
        proc_name = clean_str(_get_ci(ed, "CallerProcessName"))
        proc_pid = parse_pid(_get_ci(ed, "CallerProcessId"))
        tgt_user = clean_str(_get_ci(ed, "TargetUserName"))
        attrs = {
            **base_attrs,
            "event_id": event_id,
            "target_user": tgt_user,
            "caller_process": proc_name,
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="ACCOUNT_ENUM",
                host_key=host_key,
                subject_hint=_win_proc_hint(host_key=host_key, pid=proc_pid, image=proc_name)
                if (proc_name or proc_pid is not None)
                else {"type": "HOST", "host_key": host_key},
                object_hint={"type": "USER", "username": tgt_user, "host_key": host_key}
                if tgt_user
                else {"type": "EVENT", "event_kind": "ACCOUNT_ENUM", "host_key": host_key},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id in {5140, 5145}:  # Network Share Object Accessed (SMB)
        src_ip = normalize_ip(_get_ci(ed, "IpAddress"))
        src_port = parse_port(_get_ci(ed, "IpPort"))
        share_name = clean_str(_get_ci(ed, "ShareName"))
        rel_target = clean_str(_get_ci(ed, "RelativeTargetName"))
        user = clean_str(_get_ci(ed, "SubjectUserName"))
        attrs = {
            **base_attrs,
            "event_id": event_id,
            "src_ip": src_ip,
            "src_port": src_port,
            "share_name": share_name,
            "relative_target_name": rel_target,
            "file_path": f"{share_name}\\{rel_target}" if (share_name and rel_target) else share_name,
            "access_mask": clean_str(_get_ci(ed, "AccessMask")),
            "username": user,
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation="SHARE_ACCESS",
                host_key=host_key,
                subject_hint={"type": "ENDPOINT", "ip": src_ip, "port": src_port}
                if src_ip
                else {"type": "USER", "username": user, "host_key": host_key},
                object_hint={"type": "FILE", "path": attrs.get("file_path"), "host_key": host_key}
                if attrs.get("file_path")
                else {"type": "HOST", "host_key": host_key},
                context={**context, "src_ip": src_ip, "user": user},
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if event_id in {4663, 4670}:  # Object/File Access or Permissions Modified
        proc_name = clean_str(_get_ci(ed, "ProcessName"))
        proc_pid = parse_pid(_get_ci(ed, "ProcessId"))
        obj_name = clean_str(_get_ci(ed, "ObjectName"))
        access_mask = clean_str(_get_ci(ed, "AccessMask")) or ""
        if event_id == 4670:
            rel = "MODIFY_ACL"
        else:
            rel = "WRITE_FILE" if any(t in access_mask.lower() for t in ("0x2", "0x4", "0x6", "0x10000")) else "READ_FILE"
        attrs = {
            **base_attrs,
            "event_id": event_id,
            "file_path": obj_name,
            "access_mask": access_mask or None,
            "username": clean_str(_get_ci(ed, "SubjectUserName")),
        }
        return [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key=native_key,
                observed_us=obs_us,
                start_us=start_us,
                precision_us=precision_us,
                relation=rel,
                host_key=host_key,
                subject_hint=_win_proc_hint(host_key=host_key, pid=proc_pid, image=proc_name)
                if (proc_name or proc_pid is not None)
                else {"type": "HOST", "host_key": host_key},
                object_hint={"type": "FILE", "path": obj_name, "host_key": host_key}
                if obj_name
                else {"type": "EVENT", "event_kind": rel, "host_key": host_key},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="success",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    warnings.append(f"unmapped_security_event_id:{event_id}")
    return [
        ObservationCandidate(
            source="WINDOWS_SECURITY",
            native_key=native_key,
            observed_us=obs_us,
            start_us=start_us,
            precision_us=precision_us,
            relation="OBSERVED_EVENT",
            host_key=host_key,
            subject_hint={"type": "HOST", "host_key": host_key},
            object_hint={"type": "EVENT", "host_key": host_key, "event_id": event_id},
            context=context,
            attributes=base_attrs,
            physical_ids=pids,
            parse_status="PARTIAL",
            warnings=warnings,
        )
    ]
