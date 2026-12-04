"""阶段 1.2b：ECAR JSONL 解析器（覆盖全部 13 种行为组合，未知组合落 OBSERVED_EVENT）。"""

from __future__ import annotations

import json
from typing import Any

from submission_agent.provenance.ingestion.reader import RawRecord
from submission_agent.provenance.normalization.fields import (
    clean_str,
    infer_host_from_filepath,
    normalize_guid,
    normalize_host,
    normalize_ip,
    normalize_logon_id,
    normalize_outcome,
    normalize_path,
    normalize_protocol,
    parse_ecar_timestamp_ms,
    parse_pid,
    parse_port,
)
from submission_agent.provenance.normalization.models import ObservationCandidate


def _path_info(val: Any) -> dict[str, Any] | None:
    np = normalize_path(val)
    if np is None:
        return None
    info: dict[str, Any] = {
        "raw": np.raw,
        "compare_key": np.compare_key,
        "is_windows": np.is_windows,
    }
    if np.unc_server:
        info["unc_server"] = np.unc_server
        info["unc_share"] = np.unc_share
    return info


def _process_hint(
    *,
    host_key: str | None,
    uuid: str | None = None,
    pid: int | None = None,
    image_path: Any = None,
    command_line: str | None = None,
) -> dict[str, Any]:
    hint: dict[str, Any] = {"type": "PROCESS", "host_key": host_key}
    if uuid:
        hint["ecar_uuid"] = uuid
    if pid is not None:
        hint["pid"] = pid
    img = _path_info(image_path)
    if img:
        hint["image_path"] = img["raw"]
        hint["image_key"] = img["compare_key"]
    if command_line:
        hint["command_line"] = command_line
    return hint


def parse_ecar(
    raw: RawRecord,
    *,
    parsed_obj: dict[str, Any] | None = None,
) -> list[ObservationCandidate]:
    """解析单条 ECAR 记录为 ObservationCandidate 列表。"""
    pids = list(raw.physical_ids)
    dir_host = infer_host_from_filepath(raw.filepath)

    if raw.parse_status != "OK":
        return [
            ObservationCandidate(
                source="ECAR",
                relation="PARSE_ERROR",
                host_key=dir_host,
                attributes={"parse_error": raw.parse_error},
                physical_ids=pids,
                parse_status="ERROR",
                warnings=[raw.parse_error or "invalid jsonl"],
            )
        ]

    if parsed_obj is not None:
        obj: Any = parsed_obj
    else:
        try:
            obj = json.loads(raw.raw_text)
        except json.JSONDecodeError as exc:
            return [
                ObservationCandidate(
                    source="ECAR",
                    relation="PARSE_ERROR",
                    host_key=dir_host,
                    attributes={"parse_error": str(exc)},
                    physical_ids=pids,
                    parse_status="ERROR",
                    warnings=[f"json decode error: {exc.msg}"],
                )
            ]

    if not isinstance(obj, dict):
        return [
            ObservationCandidate(
                source="ECAR",
                relation="PARSE_ERROR",
                host_key=dir_host,
                physical_ids=pids,
                parse_status="ERROR",
                warnings=["ecar record is not a json object"],
            )
        ]

    warnings: list[str] = []
    ecar_obj = (clean_str(obj.get("object")) or "").upper()
    ecar_action = (clean_str(obj.get("action")) or "").upper()
    props = obj.get("properties") if isinstance(obj.get("properties"), dict) else {}

    obs_us, prec_us = parse_ecar_timestamp_ms(obj.get("timestamp_ms"))
    if obs_us is None:
        warnings.append("missing_timestamp_ms")

    raw_hostname = normalize_host(obj.get("hostname"))
    host_key = raw_hostname or dir_host
    event_id = normalize_guid(obj.get("id"))
    native_key = f"{host_key}:{event_id}" if (host_key and event_id) else event_id

    actor_uuid = normalize_guid(obj.get("actorID"))
    object_uuid = normalize_guid(obj.get("objectID"))
    pid = parse_pid(obj.get("pid"))
    ppid = parse_pid(obj.get("ppid"))
    tid = parse_pid(obj.get("tid"))
    principal = clean_str(obj.get("principal"))
    logon_id = normalize_logon_id(props.get("logon_id"))
    session_id = clean_str(props.get("session_id"))

    context: dict[str, Any] = {
        "host_key": host_key,
        "hostname_raw": clean_str(obj.get("hostname")),
        "dir_host": dir_host,
        "principal": principal,
        "logon_id": logon_id,
        "session_id": session_id,
        "tid": tid,
        "ecar_object": ecar_obj,
        "ecar_action": ecar_action,
    }
    context = {k: v for k, v in context.items() if v is not None}

    base_attrs: dict[str, Any] = {
        "ecar_id": clean_str(obj.get("id")),
        "ecar_object_id": clean_str(obj.get("objectID")),
        "ecar_actor_id": clean_str(obj.get("actorID")),
        "properties": props,
    }
    base_attrs = {k: v for k, v in base_attrs.items() if v is not None}

    subject_hint: dict[str, Any] = {}
    object_hint: dict[str, Any] = {}
    relation = "OBSERVED_EVENT"
    outcome = "unknown"
    parse_status = "OK"

    key = (ecar_obj, ecar_action)

    if key == ("PROCESS", "CREATE"):
        relation = "SPAWN"
        subject_hint = _process_hint(
            host_key=host_key,
            uuid=actor_uuid,
            pid=ppid,
            image_path=props.get("parent_image_path"),
        )
        object_hint = _process_hint(
            host_key=host_key,
            uuid=object_uuid,
            pid=pid,
            image_path=props.get("image_path"),
            command_line=clean_str(props.get("command_line")),
        )
        base_attrs["command_line"] = clean_str(props.get("command_line"))

    elif key == ("PROCESS", "TERMINATE"):
        relation = "TERMINATE"
        subject_hint = _process_hint(
            host_key=host_key,
            uuid=object_uuid or actor_uuid,
            pid=pid,
            image_path=props.get("image_path"),
        )
        object_hint = {
            "type": "EVENT",
            "event_kind": "PROCESS_TERMINATE",
            "host_key": host_key,
            "native_key": native_key,
        }

    elif key == ("PROCESS", "OPEN"):
        relation = "OPEN_PROCESS"
        subject_hint = _process_hint(
            host_key=host_key,
            uuid=actor_uuid,
            pid=pid,
            image_path=props.get("image_path"),
            command_line=clean_str(props.get("command_line")),
        )
        target_uuid = normalize_guid(props.get("target_process_uuid")) or object_uuid
        target_pid = parse_pid(props.get("target_pid"))
        object_hint = _process_hint(
            host_key=host_key,
            uuid=target_uuid,
            pid=target_pid,
            image_path=props.get("target_image_path"),
        )
        base_attrs["granted_access"] = clean_str(props.get("granted_access"))
        base_attrs["call_trace"] = clean_str(props.get("call_trace"))

    elif key == ("THREAD", "REMOTE_CREATE"):
        relation = "REMOTE_THREAD_CREATE"
        src_pid = parse_pid(props.get("src_pid"))
        if src_pid is None:
            src_pid = pid
        subject_hint = _process_hint(
            host_key=host_key,
            uuid=actor_uuid,
            pid=src_pid,
            image_path=props.get("image_path"),
        )
        # objectID 是线程对象，不是目标进程
        object_hint = _process_hint(
            host_key=host_key,
            uuid=normalize_guid(props.get("target_process_uuid")),
            pid=parse_pid(props.get("target_pid")),
        )
        base_attrs["thread_object_id"] = object_uuid
        base_attrs["tgt_tid"] = parse_pid(props.get("tgt_tid"))
        base_attrs["src_tid"] = parse_pid(props.get("src_tid"))
        base_attrs["start_address"] = clean_str(props.get("start_address"))

    elif key == ("MODULE", "LOAD"):
        relation = "LOAD_MODULE"
        subject_hint = _process_hint(
            host_key=host_key,
            uuid=actor_uuid,
            pid=pid,
            image_path=props.get("image_path"),
        )
        fpath = _path_info(props.get("file_path") or props.get("module_path") or props.get("module"))
        object_hint = {"type": "FILE", "host_key": host_key}
        if fpath:
            object_hint.update({"path": fpath["raw"], "path_key": fpath["compare_key"]})
        if object_uuid:
            object_hint["ecar_object_id"] = object_uuid
        for src_k, dst_k in (
            ("signed", "signed"),
            ("signature", "signature"),
            ("signature_status", "signature_status"),
            ("hashes", "hashes"),
            ("file_hash", "file_hash"),
            ("sha256", "sha256"),
        ):
            val = props.get(src_k)
            if val is not None and val != "":
                base_attrs[dst_k] = val

    elif key in {
        ("FILE", "CREATE"),
        ("FILE", "WRITE"),
        ("FILE", "MODIFY"),
        ("FILE", "RENAME"),
        ("FILE", "READ"),
        ("FILE", "DELETE"),
    }:
        rel_map = {
            "CREATE": "CREATE_FILE",
            "WRITE": "WRITE_FILE",
            "MODIFY": "WRITE_FILE",
            "RENAME": "WRITE_FILE",
            "READ": "READ_FILE",
            "DELETE": "DELETE_FILE",
        }
        relation = rel_map[ecar_action]
        if actor_uuid is not None or pid is not None:
            subject_hint = _process_hint(
                host_key=host_key,
                uuid=actor_uuid,
                pid=pid,
                image_path=props.get("image_path"),
                command_line=clean_str(props.get("command_line")),
            )
        else:
            subject_hint = {"type": "HOST", "host_key": host_key}
        fpath = _path_info(props.get("file_path") or props.get("module_path") or props.get("module"))
        object_hint = {"type": "FILE", "host_key": host_key}
        if fpath:
            object_hint.update({"path": fpath["raw"], "path_key": fpath["compare_key"]})
            if "unc_server" in fpath:
                object_hint["unc_server"] = fpath["unc_server"]
                object_hint["unc_share"] = fpath["unc_share"]
        if object_uuid:
            object_hint["ecar_object_id"] = object_uuid

    elif ecar_obj == "REGISTRY" and ecar_action in {"MODIFY", "ADD", "EDIT", "CREATE", "DELETE", "REMOVE"}:
        relation = "MODIFY_REGISTRY"
        subject_hint = _process_hint(
            host_key=host_key,
            uuid=actor_uuid,
            pid=pid,
            image_path=props.get("image_path"),
            command_line=clean_str(props.get("command_line")),
        )
        reg_key = clean_str(props.get("registry_key") or props.get("key"))
        reg_val = clean_str(props.get("registry_value") or props.get("value"))
        object_hint = {
            "type": "REGISTRY",
            "host_key": host_key,
            "registry_key": reg_key,
            "registry_key_norm": reg_key.lower() if reg_key else None,
            "registry_value": reg_val,
        }
        if object_uuid:
            object_hint["ecar_object_id"] = object_uuid
        if reg_val:
            base_attrs["details"] = reg_val

    elif key == ("USER_SESSION", "LOGIN"):
        outcome = normalize_outcome(props.get("outcome"))
        relation = "LOGIN_FAILED" if outcome == "failure" else "LOGIN"
        subject_hint = {
            "type": "USER",
            "host_key": host_key,
            "username": principal,
        }
        src_ip = normalize_ip(props.get("src_ip"))
        if relation == "LOGIN_FAILED":
            object_hint = {
                "type": "AUTH_ATTEMPT",
                "host_key": host_key,
                "native_key": native_key,
                "ecar_object_id": object_uuid,
                "src_ip": src_ip,
            }
        else:
            object_hint = {
                "type": "SESSION",
                "host_key": host_key,
                "ecar_object_id": object_uuid,
                "logon_id": logon_id,
                "session_id": session_id,
                "logon_guid": normalize_guid(props.get("logon_guid")),
                "src_ip": src_ip,
            }
        base_attrs["src_ip"] = src_ip
        base_attrs["session_type"] = clean_str(props.get("session_type"))

    elif key == ("USER_SESSION", "LOGOUT"):
        relation = "LOGOUT"
        subject_hint = {
            "type": "SESSION",
            "host_key": host_key,
            "ecar_object_id": object_uuid,
            "logon_id": logon_id,
            "session_id": session_id,
            "username": principal,
        }
        object_hint = {
            "type": "EVENT",
            "event_kind": "SESSION_LOGOUT",
            "host_key": host_key,
            "native_key": native_key,
        }
        base_attrs["src_ip"] = normalize_ip(props.get("src_ip"))
        base_attrs["src_port"] = parse_port(props.get("src_port"))

    elif ecar_obj == "FLOW" and ecar_action in {"CONNECT", "START", "OPEN", "MESSAGE"}:
        outcome = normalize_outcome(props.get("outcome"))
        # 连接成功未知时不得标为成功
        relation = "CONNECT" if outcome == "success" else "CONNECT_ATTEMPT"
        # FLOW 缺 PID 时禁止把 tid 当作 pid
        if actor_uuid is not None or pid is not None:
            subject_hint = _process_hint(
                host_key=host_key,
                uuid=actor_uuid,
                pid=pid,
                image_path=props.get("image_path"),
            )
        else:
            subject_hint = {"type": "HOST", "host_key": host_key}

        src_ip = normalize_ip(props.get("src_ip"))
        src_port = parse_port(props.get("src_port"))
        dst_ip = normalize_ip(props.get("dst_ip"))
        dst_port = parse_port(props.get("dst_port"))
        proto = normalize_protocol(props.get("protocol"))
        direction = clean_str(props.get("direction"))

        object_hint = {
            "type": "FLOW",
            "host_key": host_key,
            "ecar_object_id": object_uuid,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "proto": proto,
            "direction": direction.lower() if direction else None,
        }
        base_attrs.update(
            {
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "proto": proto,
                "direction": direction.lower() if direction else None,
            }
        )

    elif ecar_obj in {"SERVICE", "TASK", "SHELL", "COMMAND", "PIPE", "WMI", "USER_ACCOUNT", "ACCOUNT"}:
        if ecar_obj == "SERVICE":
            relation = "CREATE_SERVICE" if ecar_action in {"CREATE", "ADD", "INSTALL"} else "MODIFY_SERVICE"
        elif ecar_obj == "TASK":
            relation = "SCHEDULED_TASK"
        elif ecar_obj in {"SHELL", "COMMAND"}:
            relation = "EXEC_COMMAND_OBSERVED"
        elif ecar_obj == "PIPE":
            relation = "PIPE_EVENT"
        elif ecar_obj == "WMI":
            relation = "WMI_EVENT"
        else:
            relation = "ACCOUNT_CHANGE"
        subject_hint = (
            _process_hint(
                host_key=host_key,
                uuid=actor_uuid,
                pid=pid,
                image_path=props.get("image_path"),
                command_line=clean_str(props.get("command_line")),
            )
            if (actor_uuid or pid is not None)
            else {"type": "HOST", "host_key": host_key}
        )
        object_hint = {
            "type": "EVENT",
            "host_key": host_key,
            "event_kind": relation,
            "ecar_object": ecar_obj,
            "ecar_action": ecar_action,
            "ecar_object_id": object_uuid,
        }
        for k in (
            "command_line",
            "image_path",
            "file_path",
            "service_name",
            "task_name",
            "pipe_name",
            "consumer",
            "query",
            "name",
            "target_user",
        ):
            v = clean_str(props.get(k))
            if v:
                base_attrs[k] = v

    else:
        relation = "OBSERVED_EVENT"
        parse_status = "PARTIAL"
        warnings.append(f"unknown_ecar_combination:{ecar_obj}/{ecar_action}")
        subject_hint = (
            _process_hint(host_key=host_key, uuid=actor_uuid, pid=pid)
            if (actor_uuid or pid is not None)
            else {"type": "HOST", "host_key": host_key}
        )
        object_hint = {
            "type": "EVENT",
            "host_key": host_key,
            "ecar_object": ecar_obj,
            "ecar_action": ecar_action,
            "ecar_object_id": object_uuid,
        }
        # 提升未知组合核心字段，防止 builder 剔除 properties 时丢失原始业务信息
        for k in ("command_line", "file_path", "image_path", "src_ip", "dst_ip", "registry_key", "service_name", "task_name"):
            v = clean_str(props.get(k))
            if v:
                base_attrs[k] = v

    return [
        ObservationCandidate(
            source="ECAR",
            native_key=native_key,
            observed_us=obs_us,
            start_us=obs_us,
            precision_us=prec_us,
            relation=relation,
            host_key=host_key,
            subject_hint=subject_hint,
            object_hint=object_hint,
            context=context,
            attributes=base_attrs,
            outcome=outcome,
            physical_ids=pids,
            parse_status=parse_status,
            warnings=warnings,
        )
    ]
