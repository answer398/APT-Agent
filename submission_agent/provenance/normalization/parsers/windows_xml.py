"""阶段 1.2c / 1.2d：Windows Event XML 解析器（Sysmon 9 类 + Security 15 类）。"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from submission_agent.provenance.ingestion.reader import RawRecord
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
    system_info: dict[str, Any] = {}
    event_data: dict[str, Any] = {}

    for child in elem:
        cname = _local_tag(child.tag)
        if cname == "System":
            for s in child:
                sname = _local_tag(s.tag)
                if sname == "Provider":
                    system_info["provider_name"] = s.attrib.get("Name")
                    system_info["provider_guid"] = s.attrib.get("Guid")
                elif sname == "TimeCreated":
                    system_info["system_time"] = s.attrib.get("SystemTime")
                elif sname == "Execution":
                    # XML System/Execution 的 PID 是日志记录器 PID，不是行为进程
                    system_info["logger_pid"] = parse_pid(s.attrib.get("ProcessID"))
                    system_info["logger_tid"] = parse_pid(s.attrib.get("ThreadID"))
                elif sname == "Security":
                    system_info["logger_user_sid"] = normalize_sid(s.attrib.get("UserID"))
                elif sname in {"EventID", "Version", "Level", "Task", "Opcode", "EventRecordID", "Channel", "Computer"}:
                    system_info[sname] = (s.text or "").strip()
        elif cname == "EventData":
            for d in child:
                if _local_tag(d.tag) != "Data":
                    continue
                name = d.attrib.get("Name")
                val = d.text if d.text is not None else ""
                if not name:
                    event_data.setdefault("_unnamed", []).append(val)
                    continue
                if name in event_data:
                    existing = event_data[name]
                    if isinstance(existing, list):
                        existing.append(val)
                    else:
                        event_data[name] = [existing, val]
                else:
                    event_data[name] = val

    return system_info, event_data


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


def parse_windows_xml(raw: RawRecord) -> list[ObservationCandidate]:
    """解析单条 Windows Event XML（Sysmon 或 Security）为 ObservationCandidate 列表。"""
    pids = list(raw.physical_ids)
    dir_host = infer_host_from_filepath(raw.filepath)
    source = raw.source if raw.source in {"WINDOWS_SYSMON", "WINDOWS_SECURITY"} else "WINDOWS_XML"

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
        "logger_pid": sys_info.get("logger_pid"),
        "logger_tid": sys_info.get("logger_tid"),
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
            attributes=base_attrs,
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
