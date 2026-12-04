"""阶段 1.2e：Zeek JSONL 解析器（conn/dns/http/ssl/files/x509/ocsp/pe/dhcp/smtp）。"""

from __future__ import annotations

import json
from typing import Any

from submission_agent.provenance.ingestion.reader import RawRecord
from submission_agent.provenance.normalization.fields import (
    clean_str,
    infer_host_from_filepath,
    normalize_domain,
    normalize_host,
    normalize_ip,
    normalize_protocol,
    parse_duration_us,
    parse_int,
    parse_port,
    parse_zeek_ts,
)
from submission_agent.provenance.normalization.models import ObservationCandidate

_CONN_SUCCESS_STATES = frozenset({"SF", "S1", "S2", "S3", "RSTO", "RSTR"})
_CONN_FAILURE_STATES = frozenset({"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"})


def _endpoint_hint(ip: str | None, port: int | None, proto: str | None) -> dict[str, Any]:
    hint: dict[str, Any] = {"type": "ENDPOINT"}
    if ip:
        hint["ip"] = ip
    if port is not None:
        hint["port"] = port
    if proto:
        hint["proto"] = proto
    return hint


def _flow_hint(
    *,
    sensor: str | None,
    uid: str | None,
    src_ip: str | None = None,
    src_port: int | None = None,
    dst_ip: str | None = None,
    dst_port: int | None = None,
    proto: str | None = None,
) -> dict[str, Any]:
    hint: dict[str, Any] = {"type": "FLOW"}
    if sensor:
        hint["sensor"] = sensor
    if uid:
        hint["uid"] = uid
    if src_ip:
        hint["src_ip"] = src_ip
    if src_port is not None:
        hint["src_port"] = src_port
    if dst_ip:
        hint["dst_ip"] = dst_ip
    if dst_port is not None:
        hint["dst_port"] = dst_port
    if proto:
        hint["proto"] = proto
    return hint


def parse_zeek(
    raw: RawRecord,
    *,
    parsed_obj: dict[str, Any] | None = None,
) -> list[ObservationCandidate]:
    """解析单条 Zeek JSONL 记录（10 类来源）。"""
    pids = list(raw.physical_ids)
    sensor = infer_host_from_filepath(raw.filepath)
    source = raw.source

    if raw.parse_status != "OK":
        return [
            ObservationCandidate(
                source=source,
                relation="PARSE_ERROR",
                host_key=None,
                context={"sensor": sensor},
                attributes={"parse_error": raw.parse_error},
                physical_ids=pids,
                parse_status="ERROR",
                warnings=[raw.parse_error or "invalid jsonl"],
            )
        ]

    if parsed_obj is not None:
        if parsed_obj.get("_zeek_comment"):
            return []
        obj: Any = parsed_obj
    else:
        if raw.raw_text.lstrip().startswith("#") or not raw.raw_text.strip():
            return []
        try:
            obj = json.loads(raw.raw_text)
        except json.JSONDecodeError as exc:
            return [
                ObservationCandidate(
                    source=source,
                    relation="PARSE_ERROR",
                    host_key=None,
                    context={"sensor": sensor},
                    attributes={"parse_error": str(exc)},
                    physical_ids=pids,
                    parse_status="ERROR",
                    warnings=[f"json decode error: {exc.msg}"],
                )
            ]

    if not isinstance(obj, dict):
        return [
            ObservationCandidate(
                source=source,
                relation="PARSE_ERROR",
                host_key=None,
                context={"sensor": sensor},
                physical_ids=pids,
                parse_status="ERROR",
                warnings=["zeek record is not a json object"],
            )
        ]

    warnings: list[str] = []
    start_us, prec_us = parse_zeek_ts(obj.get("ts"))
    if start_us is None:
        warnings.append("missing_ts")
    duration_us = parse_duration_us(obj.get("duration"))
    end_us = (start_us + duration_us) if (start_us is not None and duration_us is not None) else None

    uid = clean_str(obj.get("uid"))
    orig_h = normalize_ip(obj.get("id.orig_h") if obj.get("id.orig_h") is not None else obj.get("id_orig_h"))
    orig_p = parse_port(obj.get("id.orig_p") if obj.get("id.orig_p") is not None else obj.get("id_orig_p"))
    resp_h = normalize_ip(obj.get("id.resp_h") if obj.get("id.resp_h") is not None else obj.get("id_resp_h"))
    resp_p = parse_port(obj.get("id.resp_p") if obj.get("id.resp_p") is not None else obj.get("id_resp_p"))
    proto = normalize_protocol(obj.get("proto"))

    # 传感器不是通信端主机，host_key 不把传感器冒充为端点主机
    context: dict[str, Any] = {
        "sensor": sensor,
        "uid": uid,
        "src_ip": orig_h,
        "src_port": orig_p,
        "dst_ip": resp_h,
        "dst_port": resp_p,
        "proto": proto,
    }
    context = {k: v for k, v in context.items() if v is not None}

    if source == "ZEEK_CONN":
        conn_state = clean_str(obj.get("conn_state"))
        if conn_state in _CONN_SUCCESS_STATES:
            outcome = "success"
        elif conn_state in _CONN_FAILURE_STATES:
            outcome = "failure"
        else:
            outcome = "unknown"
        native_key = f"{sensor}:{uid}" if (sensor and uid) else uid
        attrs = {
            "uid": uid,
            "service": clean_str(obj.get("service")),
            "conn_state": conn_state,
            "history": clean_str(obj.get("history")),
            "duration_us": duration_us,
            "orig_bytes": parse_int(obj.get("orig_bytes")),
            "resp_bytes": parse_int(obj.get("resp_bytes")),
            "orig_pkts": parse_int(obj.get("orig_pkts")),
            "resp_pkts": parse_int(obj.get("resp_pkts")),
            "local_orig": obj.get("local_orig"),
            "local_resp": obj.get("local_resp"),
            "flow": _flow_hint(
                sensor=sensor,
                uid=uid,
                src_ip=orig_h,
                src_port=orig_p,
                dst_ip=resp_h,
                dst_port=resp_p,
                proto=proto,
            ),
        }
        return [
            ObservationCandidate(
                source=source,
                native_key=native_key,
                observed_us=start_us,
                start_us=start_us,
                end_us=end_us,
                precision_us=prec_us,
                relation="NETWORK_CONNECT",
                host_key=None,
                subject_hint=_endpoint_hint(orig_h, orig_p, proto),
                object_hint=_endpoint_hint(resp_h, resp_p, proto),
                context=context,
                attributes=attrs,
                outcome=outcome,
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if source == "ZEEK_DNS":
        query = normalize_domain(obj.get("query"))
        trans_id = parse_int(obj.get("trans_id"))
        rcode = parse_int(obj.get("rcode"))
        rcode_name = clean_str(obj.get("rcode_name"))
        qtype_name = clean_str(obj.get("qtype_name"))
        outcome = "success" if rcode == 0 else ("failure" if rcode is not None else "unknown")
        # 同一 uid 可有多次 DNS 查询，使用 uid + trans_id + query + ts 作为事务键
        base_key = f"{sensor}:{uid}:{trans_id}:{query}:{start_us}"
        answers = obj.get("answers") if isinstance(obj.get("answers"), list) else []
        ttls = obj.get("TTLs") if isinstance(obj.get("TTLs"), list) else []

        attrs = {
            "uid": uid,
            "trans_id": trans_id,
            "query": query,
            "qtype_name": qtype_name,
            "rcode": rcode,
            "rcode_name": rcode_name,
            "answers": answers,
            "ttls": ttls,
            "rejected": obj.get("rejected"),
        }
        results: list[ObservationCandidate] = [
            ObservationCandidate(
                source=source,
                native_key=f"{base_key}:q",
                observed_us=start_us,
                start_us=start_us,
                precision_us=prec_us,
                relation="DNS_QUERY",
                host_key=None,
                subject_hint=_flow_hint(
                    sensor=sensor,
                    uid=uid,
                    src_ip=orig_h,
                    src_port=orig_p,
                    dst_ip=resp_h,
                    dst_port=resp_p,
                    proto=proto,
                ),
                object_hint={"type": "DOMAIN", "domain": query},
                context=context,
                attributes=attrs,
                outcome=outcome,
                physical_ids=pids,
                warnings=warnings,
            )
        ]
        for idx, ans in enumerate(answers):
            ans_str = clean_str(ans)
            if not ans_str:
                continue
            ttl_val = ttls[idx] if idx < len(ttls) else None
            ip = normalize_ip(ans_str)
            if ip:
                obj_hint: dict[str, Any] = {"type": "ENDPOINT", "ip": ip}
            else:
                obj_hint = {"type": "DOMAIN", "domain": normalize_domain(ans_str)}
            results.append(
                ObservationCandidate(
                    source=source,
                    native_key=f"{base_key}:a:{idx}",
                    observed_us=start_us,
                    start_us=start_us,
                    precision_us=prec_us,
                    relation="DNS_RESOLVE",
                    host_key=None,
                    subject_hint={"type": "DOMAIN", "domain": query},
                    object_hint=obj_hint,
                    context=context,
                    attributes={
                        "uid": uid,
                        "trans_id": trans_id,
                        "query": query,
                        "answer_raw": ans_str,
                        "ttl": ttl_val,
                        "rcode": rcode,
                    },
                    outcome=outcome,
                    physical_ids=pids,
                    warnings=warnings,
                )
            )
        return results

    if source == "ZEEK_HTTP":
        trans_depth = parse_int(obj.get("trans_depth"))
        method = clean_str(obj.get("method"))
        host_hdr = clean_str(obj.get("host"))
        uri = clean_str(obj.get("uri"))
        status_code = parse_int(obj.get("status_code"))
        outcome = (
            "success"
            if (status_code is not None and 200 <= status_code < 400)
            else ("failure" if (status_code is not None and status_code >= 400) else "unknown")
        )
        native_key = f"{sensor}:{uid}:{trans_depth}:{start_us}"
        attrs = {
            "uid": uid,
            "trans_depth": trans_depth,
            "method": method,
            "host": host_hdr,
            "uri": uri,
            "version": clean_str(obj.get("version")),
            "user_agent": clean_str(obj.get("user_agent")),
            "referrer": clean_str(obj.get("referrer")),
            "status_code": status_code,
            "status_msg": clean_str(obj.get("status_msg")),
            "request_body_len": parse_int(obj.get("request_body_len")),
            "response_body_len": parse_int(obj.get("response_body_len")),
            "resp_fuids": obj.get("resp_fuids"),
            "orig_fuids": obj.get("orig_fuids"),
        }
        return [
            ObservationCandidate(
                source=source,
                native_key=native_key,
                observed_us=start_us,
                start_us=start_us,
                precision_us=prec_us,
                relation="HTTP_REQUEST",
                host_key=None,
                subject_hint=_flow_hint(
                    sensor=sensor,
                    uid=uid,
                    src_ip=orig_h,
                    src_port=orig_p,
                    dst_ip=resp_h,
                    dst_port=resp_p,
                    proto=proto or "tcp",
                ),
                object_hint={
                    "type": "URL",
                    "host": host_hdr.lower() if host_hdr else None,
                    "uri": uri,
                    "port": resp_p,
                },
                context=context,
                attributes=attrs,
                outcome=outcome,
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if source == "ZEEK_SSL":
        established = obj.get("established")
        outcome = "success" if established is True else ("failure" if established is False else "unknown")
        server_name = normalize_domain(obj.get("server_name"))
        native_key = f"{sensor}:{uid}:{start_us}"
        attrs = {
            "uid": uid,
            "server_name": server_name,
            "version": clean_str(obj.get("version")),
            "cipher": clean_str(obj.get("cipher")),
            "established": established,
            "resumed": obj.get("resumed"),
            "ssl_history": clean_str(obj.get("ssl_history")),
            "cert_chain_fuids": obj.get("cert_chain_fuids"),
            "client_cert_chain_fuids": obj.get("client_cert_chain_fuids"),
            "ja3": clean_str(obj.get("ja3")),
            "ja3s": clean_str(obj.get("ja3s")),
            "validation_status": clean_str(obj.get("validation_status")),
        }
        return [
            ObservationCandidate(
                source=source,
                native_key=native_key,
                observed_us=start_us,
                start_us=start_us,
                precision_us=prec_us,
                relation="TLS_HANDSHAKE",
                host_key=None,
                subject_hint=_flow_hint(
                    sensor=sensor,
                    uid=uid,
                    src_ip=orig_h,
                    src_port=orig_p,
                    dst_ip=resp_h,
                    dst_port=resp_p,
                    proto=proto or "tcp",
                ),
                object_hint={
                    "type": "EVENT",
                    "event_kind": "TLS_HANDSHAKE",
                    "server_name": server_name,
                    "cert_chain_fuids": obj.get("cert_chain_fuids"),
                },
                context=context,
                attributes=attrs,
                outcome=outcome,
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if source == "ZEEK_FILES":
        fuid = clean_str(obj.get("fuid"))
        conn_uids = obj.get("conn_uids") if isinstance(obj.get("conn_uids"), list) else []
        tx_hosts = [normalize_ip(h) for h in (obj.get("tx_hosts") or []) if normalize_ip(h)]
        rx_hosts = [normalize_ip(h) for h in (obj.get("rx_hosts") or []) if normalize_ip(h)]
        primary_uid = clean_str(conn_uids[0]) if len(conn_uids) == 1 else None
        native_key = f"{sensor}:file:{fuid}" if (sensor and fuid) else fuid
        attrs = {
            "fuid": fuid,
            "conn_uids": conn_uids,
            "tx_hosts": tx_hosts,
            "rx_hosts": rx_hosts,
            "source_proto": clean_str(obj.get("source")),
            "filename": clean_str(obj.get("filename")),
            "mime_type": clean_str(obj.get("mime_type")),
            "md5": clean_str(obj.get("md5")),
            "sha1": clean_str(obj.get("sha1")),
            "sha256": clean_str(obj.get("sha256")),
            "seen_bytes": parse_int(obj.get("seen_bytes")),
            "total_bytes": parse_int(obj.get("total_bytes")),
            "duration_us": duration_us,
            "timedout": obj.get("timedout"),
        }
        subj = (
            _flow_hint(sensor=sensor, uid=primary_uid)
            if primary_uid
            else {"type": "EVENT", "event_kind": "FILE_TRANSFER", "sensor": sensor, "conn_uids": conn_uids}
        )
        return [
            ObservationCandidate(
                source=source,
                native_key=native_key,
                observed_us=start_us,
                start_us=start_us,
                end_us=end_us,
                precision_us=prec_us,
                relation="TRANSFER_FILE",
                host_key=None,
                subject_hint=subj,
                object_hint={
                    "type": "NETWORK_FILE",
                    "sensor": sensor,
                    "fuid": fuid,
                    "filename": clean_str(obj.get("filename")),
                    "md5": clean_str(obj.get("md5")),
                    "sha256": clean_str(obj.get("sha256")),
                },
                context={**context, "fuid": fuid, "conn_uids": conn_uids},
                attributes=attrs,
                outcome="failure" if obj.get("timedout") is True else "unknown",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if source == "ZEEK_X509":
        obs_id = clean_str(obj.get("id"))
        fp = clean_str(obj.get("fingerprint"))
        native_key = f"{sensor}:x509:{obs_id}:{start_us}"
        attrs = {
            "id": obs_id,
            "fingerprint": fp.lower() if fp else None,
            "subject": clean_str(obj.get("certificate.subject")),
            "issuer": clean_str(obj.get("certificate.issuer")),
            "serial": clean_str(obj.get("certificate.serial")),
            "not_valid_before": obj.get("certificate.not_valid_before"),
            "not_valid_after": obj.get("certificate.not_valid_after"),
            "san_dns": obj.get("san.dns"),
            "san_ip": obj.get("san.ip"),
            "basic_constraints_ca": obj.get("basic_constraints.ca"),
        }
        return [
            ObservationCandidate(
                source=source,
                native_key=native_key,
                observed_us=start_us,
                start_us=start_us,
                precision_us=prec_us,
                relation="CERT_OBSERVED",
                host_key=None,
                subject_hint={"type": "NETWORK_FILE", "sensor": sensor, "fuid": obs_id},
                object_hint={
                    "type": "CERTIFICATE",
                    "fingerprint": fp.lower() if fp else None,
                    "subject": attrs["subject"],
                    "issuer": attrs["issuer"],
                },
                context={**context, "fuid": obs_id},
                attributes=attrs,
                outcome="unknown",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if source == "ZEEK_OCSP":
        obs_id = clean_str(obj.get("id"))
        native_key = f"{sensor}:ocsp:{obs_id}:{start_us}"
        cert_status = clean_str(obj.get("certStatus"))
        attrs = {
            "id": obs_id,
            "hash_algorithm": clean_str(obj.get("hashAlgorithm")),
            "issuer_name_hash": clean_str(obj.get("issuerNameHash")),
            "issuer_key_hash": clean_str(obj.get("issuerKeyHash")),
            "serial_number": clean_str(obj.get("serialNumber")),
            "cert_status": cert_status,
            "this_update": obj.get("thisUpdate"),
            "next_update": obj.get("nextUpdate"),
        }
        return [
            ObservationCandidate(
                source=source,
                native_key=native_key,
                observed_us=start_us,
                start_us=start_us,
                precision_us=prec_us,
                relation="CERT_STATUS",
                host_key=None,
                subject_hint={"type": "EVENT", "event_kind": "OCSP_OBSERVATION", "sensor": sensor, "id": obs_id},
                object_hint={
                    "type": "CERTIFICATE",
                    "obs_id": obs_id,
                    "serial_number": attrs["serial_number"],
                    "issuer_key_hash": attrs["issuer_key_hash"],
                },
                context={**context, "fuid": obs_id},
                attributes=attrs,
                outcome="success" if (cert_status and cert_status.lower() == "good") else "unknown",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if source == "ZEEK_PE":
        obs_id = clean_str(obj.get("id"))
        native_key = f"{sensor}:pe:{obs_id}:{start_us}"
        attrs = {
            "id": obs_id,
            "machine": clean_str(obj.get("machine")),
            "compile_ts": obj.get("compile_ts"),
            "os": clean_str(obj.get("os")),
            "subsystem": clean_str(obj.get("subsystem")),
            "is_exe": obj.get("is_exe"),
            "is_64bit": obj.get("is_64bit"),
            "uses_aslr": obj.get("uses_aslr"),
            "uses_dep": obj.get("uses_dep"),
            "uses_code_integrity": obj.get("uses_code_integrity"),
            "uses_seh": obj.get("uses_seh"),
            "section_names": obj.get("section_names"),
        }
        return [
            ObservationCandidate(
                source=source,
                native_key=native_key,
                observed_us=start_us,
                start_us=start_us,
                precision_us=prec_us,
                relation="PE_OBSERVED",
                host_key=None,
                subject_hint={"type": "EVENT", "event_kind": "PE_ANALYSIS", "sensor": sensor, "id": obs_id},
                object_hint={"type": "NETWORK_FILE", "sensor": sensor, "fuid": obs_id},
                context={**context, "fuid": obs_id},
                attributes=attrs,
                outcome="unknown",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if source == "ZEEK_DHCP":
        uids = obj.get("uids") if isinstance(obj.get("uids"), list) else []
        assigned = normalize_ip(obj.get("assigned_addr")) or normalize_ip(obj.get("client_addr"))
        host_name = normalize_host(obj.get("host_name"))
        domain = normalize_domain(obj.get("domain"))
        mac = clean_str(obj.get("mac"))
        lease_us = parse_duration_us(obj.get("lease_time"))
        lease_end = (start_us + lease_us) if (start_us is not None and lease_us is not None) else None
        native_key = f"{sensor}:dhcp:{assigned}:{mac}:{start_us}"
        attrs = {
            "uids": uids,
            "client_addr": normalize_ip(obj.get("client_addr")),
            "server_addr": normalize_ip(obj.get("server_addr")),
            "assigned_addr": assigned,
            "mac": mac.lower() if mac else None,
            "host_name": host_name,
            "domain": domain,
            "msg_types": obj.get("msg_types"),
            "lease_time_us": lease_us,
        }
        return [
            ObservationCandidate(
                source=source,
                native_key=native_key,
                observed_us=start_us,
                start_us=start_us,
                end_us=lease_end,
                precision_us=prec_us,
                relation="IP_LEASE",
                host_key=host_name,
                subject_hint={"type": "HOST", "host_key": host_name, "mac": attrs["mac"], "domain": domain},
                object_hint={"type": "ENDPOINT", "ip": assigned},
                context={**context, "uids": uids},
                attributes=attrs,
                outcome="success" if assigned else "unknown",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    if source == "ZEEK_SMTP":
        trans_depth = parse_int(obj.get("trans_depth"))
        native_key = f"{sensor}:smtp:{uid}:{trans_depth}:{start_us}"
        attrs = {
            "uid": uid,
            "trans_depth": trans_depth,
            "helo": clean_str(obj.get("helo")),
            "mailfrom": clean_str(obj.get("mailfrom")),
            "rcptto": obj.get("rcptto"),
            "from": clean_str(obj.get("from")),
            "to": obj.get("to"),
            "cc": obj.get("cc"),
            "subject": clean_str(obj.get("subject")),
            "msg_id": clean_str(obj.get("msg_id")),
            "last_reply": clean_str(obj.get("last_reply")),
            "fuids": obj.get("fuids"),
            "tls": obj.get("tls"),
        }
        return [
            ObservationCandidate(
                source=source,
                native_key=native_key,
                observed_us=start_us,
                start_us=start_us,
                precision_us=prec_us,
                relation="SMTP_MESSAGE",
                host_key=None,
                subject_hint=_flow_hint(
                    sensor=sensor,
                    uid=uid,
                    src_ip=orig_h,
                    src_port=orig_p,
                    dst_ip=resp_h,
                    dst_port=resp_p,
                    proto=proto or "tcp",
                ),
                object_hint={
                    "type": "EVENT",
                    "event_kind": "SMTP_MESSAGE",
                    "msg_id": attrs["msg_id"],
                    "subject": attrs["subject"],
                },
                context=context,
                attributes=attrs,
                outcome="unknown",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    # --- 11. ZEEK_KERBEROS ---
    if source == "ZEEK_KERBEROS":
        req_type = (clean_str(obj.get("request_type")) or "").upper()
        relation = "KERBEROS_TGT" if req_type == "AS" else "SERVICE_TICKET"
        success = obj.get("success")
        outcome = "success" if success is True else ("failure" if success is False else "unknown")
        attrs = {
            "request_type": req_type or None,
            "client": clean_str(obj.get("client")),
            "service": clean_str(obj.get("service")),
            "cipher": clean_str(obj.get("cipher")),
            "error_msg": clean_str(obj.get("error_msg")),
            "src_ip": orig_h,
            "src_port": orig_p,
            "dst_ip": resp_h,
            "dst_port": resp_p,
        }
        return [
            ObservationCandidate(
                source=source,
                native_key=f"{sensor}:{uid}:{start_us}",
                observed_us=start_us,
                start_us=start_us,
                precision_us=prec_us,
                relation=relation,
                host_key=None,
                subject_hint=_flow_hint(sensor=sensor, uid=uid, src_ip=orig_h, src_port=orig_p, dst_ip=resp_h, dst_port=resp_p, proto=proto),
                object_hint={"type": "EVENT", "event_kind": relation, "service": attrs["service"]},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome=outcome,
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    # --- 12. ZEEK_NTLM ---
    if source == "ZEEK_NTLM":
        success = obj.get("success")
        outcome = "success" if success is True else ("failure" if success is False else "unknown")
        attrs = {
            "username": clean_str(obj.get("username")),
            "hostname": clean_str(obj.get("hostname")),
            "domainname": clean_str(obj.get("domainname")),
            "server_nb_computer_name": clean_str(obj.get("server_nb_computer_name")),
            "server_dns_computer_name": clean_str(obj.get("server_dns_computer_name")),
            "status": clean_str(obj.get("status")),
            "src_ip": orig_h,
            "dst_ip": resp_h,
            "dst_port": resp_p,
        }
        return [
            ObservationCandidate(
                source=source,
                native_key=f"{sensor}:{uid}:{start_us}",
                observed_us=start_us,
                start_us=start_us,
                precision_us=prec_us,
                relation="CREDENTIAL_VALIDATION",
                host_key=None,
                subject_hint=_flow_hint(sensor=sensor, uid=uid, src_ip=orig_h, src_port=orig_p, dst_ip=resp_h, dst_port=resp_p, proto=proto or "tcp"),
                object_hint={"type": "ENDPOINT", "ip": resp_h, "port": resp_p} if resp_h else {"type": "EVENT", "event_kind": "NTLM"},
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome=outcome,
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    # --- 13. ZEEK_SMB_FILES / ZEEK_SMB_MAPPING ---
    if source in {"ZEEK_SMB_FILES", "ZEEK_SMB_MAPPING"}:
        action = (clean_str(obj.get("action")) or "").upper()
        path = clean_str(obj.get("path"))
        name = clean_str(obj.get("name"))
        full_path = f"{path}\\{name}" if (path and name) else (path or name)
        relation = "SHARE_ACCESS"
        if source == "ZEEK_SMB_FILES":
            if "WRITE" in action or "OPEN" in action:
                relation = "TRANSFER_FILE"
            elif "DELETE" in action:
                relation = "DELETE_FILE"
        attrs = {
            "action": action or None,
            "share_name": path,
            "file_path": full_path,
            "share_type": clean_str(obj.get("share_type")),
            "size": parse_int(obj.get("size")),
            "src_ip": orig_h,
            "dst_ip": resp_h,
            "dst_port": resp_p,
        }
        return [
            ObservationCandidate(
                source=source,
                native_key=f"{sensor}:{uid}:{start_us}:{full_path or ''}",
                observed_us=start_us,
                start_us=start_us,
                precision_us=prec_us,
                relation=relation,
                host_key=None,
                subject_hint=_flow_hint(sensor=sensor, uid=uid, src_ip=orig_h, src_port=orig_p, dst_ip=resp_h, dst_port=resp_p, proto=proto or "tcp"),
                object_hint={"type": "FILE", "path": full_path} if full_path else _endpoint_hint(resp_h, resp_p, proto),
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome="unknown",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    # --- 14. ZEEK_RDP / ZEEK_SSH ---
    if source in {"ZEEK_RDP", "ZEEK_SSH"}:
        auth_ok = obj.get("auth_success")
        result_str = (clean_str(obj.get("result")) or "").lower()
        if auth_ok is True or "encrypted" in result_str or "success" in result_str:
            outcome = "success"
        elif auth_ok is False or "fail" in result_str or "denied" in result_str:
            outcome = "failure"
        else:
            outcome = "unknown"
        relation = "LOGIN_FAILED" if outcome == "failure" else "LOGIN"
        attrs = {
            "protocol": "rdp" if source == "ZEEK_RDP" else "ssh",
            "cookie": clean_str(obj.get("cookie")),
            "client": clean_str(obj.get("client")),
            "server": clean_str(obj.get("server")),
            "auth_attempts": parse_int(obj.get("auth_attempts")),
            "direction": clean_str(obj.get("direction")),
            "result": result_str or None,
            "src_ip": orig_h,
            "src_port": orig_p,
            "dst_ip": resp_h,
            "dst_port": resp_p,
        }
        return [
            ObservationCandidate(
                source=source,
                native_key=f"{sensor}:{uid}:{start_us}",
                observed_us=start_us,
                start_us=start_us,
                precision_us=prec_us,
                relation=relation,
                host_key=None,
                subject_hint=_flow_hint(sensor=sensor, uid=uid, src_ip=orig_h, src_port=orig_p, dst_ip=resp_h, dst_port=resp_p, proto=proto or "tcp"),
                object_hint=_endpoint_hint(resp_h, resp_p, proto or "tcp"),
                context=context,
                attributes={k: v for k, v in attrs.items() if v is not None},
                outcome=outcome,
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    # --- 15. ZEEK_DCE_RPC / ZEEK_FTP / ZEEK_NOTICE / ZEEK_WEIRD / 其他扩展 Zeek 流 ---
    if source in {
        "ZEEK_DCE_RPC",
        "ZEEK_FTP",
        "ZEEK_NOTICE",
        "ZEEK_WEIRD",
        "ZEEK_TUNNEL",
        "ZEEK_MYSQL",
        "ZEEK_IRC",
        "ZEEK_DPD",
        "ZEEK_SOFTWARE",
        "ZEEK_SIP",
        "ZEEK_SNMP",
        "ZEEK_RADIUS",
    }:
        relation = "NETWORK_CONNECT"
        if source == "ZEEK_FTP":
            cmd = (clean_str(obj.get("command")) or "").upper()
            if cmd in {"STOR", "RETR", "APPE", "PUT", "GET"}:
                relation = "TRANSFER_FILE"
        elif source == "ZEEK_NOTICE":
            relation = "ALERT_EVENT"
        attrs = {
            "src_ip": orig_h or normalize_ip(obj.get("src")),
            "src_port": orig_p or parse_port(obj.get("p")),
            "dst_ip": resp_h or normalize_ip(obj.get("dst")),
            "dst_port": resp_p,
            "proto": proto,
            "endpoint": clean_str(obj.get("endpoint")),
            "operation": clean_str(obj.get("operation")),
            "command": clean_str(obj.get("command")),
            "arg": clean_str(obj.get("arg")),
            "user": clean_str(obj.get("user")),
            "note": clean_str(obj.get("note")),
            "signature": clean_str(obj.get("note") or obj.get("name")),
            "message": clean_str(obj.get("msg") or obj.get("addl") or obj.get("cmd")),
            "sub": clean_str(obj.get("sub")),
            "tunnel_type": clean_str(obj.get("tunnel_type")),
        }
        attrs = {k: v for k, v in attrs.items() if v is not None}
        subj = (
            _flow_hint(sensor=sensor, uid=uid, src_ip=attrs.get("src_ip"), src_port=attrs.get("src_port"), dst_ip=attrs.get("dst_ip"), dst_port=attrs.get("dst_port"), proto=proto)
            if uid
            else _endpoint_hint(attrs.get("src_ip"), attrs.get("src_port"), proto)
        )
        obj_hint = (
            _endpoint_hint(attrs.get("dst_ip"), attrs.get("dst_port"), proto)
            if attrs.get("dst_ip")
            else {"type": "EVENT", "event_kind": source, "sensor": sensor}
        )
        return [
            ObservationCandidate(
                source=source,
                native_key=f"{sensor}:{uid or raw.record_index}:{start_us}",
                observed_us=start_us,
                start_us=start_us,
                precision_us=prec_us,
                relation=relation,
                host_key=None,
                subject_hint=subj,
                object_hint=obj_hint,
                context=context,
                attributes=attrs,
                outcome="unknown",
                physical_ids=pids,
                warnings=warnings,
            )
        ]

    warnings.append(f"unmapped_zeek_source:{source}")
    return [
        ObservationCandidate(
            source=source,
            native_key=f"{sensor}:{uid}:{start_us}",
            observed_us=start_us,
            start_us=start_us,
            precision_us=prec_us,
            relation="OBSERVED_EVENT",
            host_key=None,
            subject_hint={"type": "EVENT", "sensor": sensor},
            object_hint={"type": "EVENT", "sensor": sensor},
            context=context,
            attributes={"raw_json": obj},
            physical_ids=pids,
            parse_status="PARTIAL",
            warnings=warnings,
        )
    ]
