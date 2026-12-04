"""阶段 1.2 单元测试：字段规范化 + ECAR 13 组合 + Sysmon 9 类 + Security 15 类 + Zeek 10 类 + 文本 3 类。"""

from __future__ import annotations

import json
from typing import Any

import pytest

from submission_agent.provenance.ingestion.reader import RawRecord
from submission_agent.provenance.normalization.fields import (
    normalize_guid,
    normalize_host,
    normalize_ip,
    normalize_logon_id,
    normalize_path,
    normalize_protocol,
    parse_ecar_timestamp_ms,
    parse_iso_timestamp,
    parse_pid,
    parse_port,
    parse_web_access_time,
    parse_zeek_ts,
)
from submission_agent.provenance.normalization.parsers import parse_record


def _raw(filepath: str, source: str, text: str, pid: str = "pr-test-1") -> RawRecord:
    return RawRecord(
        filepath=filepath,
        record_index=1,
        physical_ids=(pid,),
        source=source,
        raw_text=text,
    )


def _xml_event(
    channel: str,
    event_id: int,
    event_data: dict[str, str],
    *,
    system_time: str = "2024-05-29T16:00:23.9089864Z",
    computer: str = "DC-01.example.local",
    record_id: int = 1001,
    logger_pid: int = 2824,
) -> str:
    data_tags = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in event_data.items())
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        f"<EventID>{event_id}</EventID>"
        f'<TimeCreated SystemTime="{system_time}"/>'
        f"<EventRecordID>{record_id}</EventRecordID>"
        f'<Execution ProcessID="{logger_pid}" ThreadID="999"/>'
        f"<Channel>{channel}</Channel>"
        f"<Computer>{computer}</Computer>"
        "</System>"
        f"<EventData>{data_tags}</EventData>"
        "</Event>"
    )


class TestFieldNormalization:
    def test_timestamps_and_precision(self) -> None:
        assert parse_ecar_timestamp_ms(1717000000123) == (1717000000123000, 1000)
        assert parse_ecar_timestamp_ms(None) == (None, None)
        assert parse_zeek_ts(1716998421.254455) == (1716998421254455, 1)
        # XML 7 位小数截断到微秒
        us7, prec7 = parse_iso_timestamp("2024-05-29T16:00:23.9089864Z")
        assert us7 == 1716998423908986
        assert prec7 == 1
        # Sysmon 3 位小数
        us3, prec3 = parse_iso_timestamp("2024-05-29 16:00:23.908")
        assert us3 == 1716998423908000
        assert prec3 == 1000
        # 无时间不填 0
        assert parse_iso_timestamp("-") == (None, None)
        assert parse_iso_timestamp("") == (None, None)
        # Web Access 时间
        web_us, web_prec = parse_web_access_time("29/Dec/2023:15:12:53 +0000")
        assert web_us == 1703862773000000
        assert web_prec == 1_000_000

    def test_pid_port_guid_host_ip_path(self) -> None:
        assert parse_pid("0x11f0") == 4592
        assert parse_pid("2252") == 2252
        assert parse_pid("-1") is None
        assert parse_pid(True) is None

        assert parse_port("443") == 443
        assert parse_port("70000") is None
        assert normalize_logon_id("0x3E7") == "0x3e7"
        assert normalize_guid("{83EB9C06-6803-664F-DD02-0000C724FDF1}") == "83eb9c06-6803-664f-dd02-0000c724fdf1"
        assert normalize_host("DC-01.Example.Local.") == "dc-01.example.local"
        assert normalize_ip("::ffff:10.20.40.20") == "10.20.40.20"
        assert normalize_protocol("17") == "udp"
        assert normalize_protocol("6") == "tcp"

        # Windows 路径大小写折叠，Linux 保留大小写
        win_p = normalize_path("C:/Windows/System32/CMD.EXE")
        assert win_p is not None and win_p.is_windows and win_p.compare_key == "c:\\windows\\system32\\cmd.exe"
        lin_p = normalize_path("/Tmp/MyScript.Sh")
        assert lin_p is not None and not lin_p.is_windows and lin_p.compare_key == "/Tmp/MyScript.Sh"
        unc_p = normalize_path("\\\\DC-01\\Projects\\A.pdf")
        assert unc_p is not None and unc_p.unc_server == "dc-01" and unc_p.unc_share == "projects"


class TestEcarParser:
    @pytest.mark.parametrize(
        "obj_type,action,extra,expected_rel",
        [
            ("PROCESS", "CREATE", {"pid": 200, "ppid": 100, "properties": {"image_path": "C:\\a.exe", "parent_image_path": "C:\\p.exe", "command_line": "a.exe -x"}}, "SPAWN"),
            ("PROCESS", "TERMINATE", {"pid": 200, "properties": {"image_path": "C:\\a.exe"}}, "TERMINATE"),
            ("PROCESS", "OPEN", {"pid": 100, "properties": {"target_pid": 200, "target_process_uuid": "22222222-2222-2222-2222-222222222222", "granted_access": "0x1010"}}, "OPEN_PROCESS"),
            ("THREAD", "REMOTE_CREATE", {"pid": 100, "properties": {"src_pid": 100, "target_pid": 300, "target_process_uuid": "33333333-3333-3333-3333-333333333333", "tgt_tid": 999}}, "REMOTE_THREAD_CREATE"),
            ("MODULE", "LOAD", {"pid": 100, "properties": {"file_path": "C:\\x.dll", "image_path": "C:\\a.exe"}}, "LOAD_MODULE"),
            ("FILE", "CREATE", {"pid": 100, "properties": {"file_path": "C:\\temp\\1.bin"}}, "CREATE_FILE"),
            ("FILE", "WRITE", {"pid": 100, "properties": {"file_path": "C:\\temp\\1.bin"}}, "WRITE_FILE"),
            ("FILE", "READ", {"pid": 100, "properties": {"file_path": "C:\\temp\\1.bin"}}, "READ_FILE"),
            ("FILE", "DELETE", {"pid": 4, "properties": {"file_path": "C:\\temp\\1.bin"}}, "DELETE_FILE"),
            ("REGISTRY", "MODIFY", {"pid": 100, "properties": {"registry_key": "HKLM\\Software\\Run", "registry_value": "evil.exe"}}, "MODIFY_REGISTRY"),
            ("USER_SESSION", "LOGIN", {"principal": "alice", "properties": {"outcome": "success", "logon_id": "0x555", "src_ip": "10.0.0.2"}}, "LOGIN"),
            ("USER_SESSION", "LOGOUT", {"principal": "alice", "properties": {"logon_id": "0x555"}}, "LOGOUT"),
            ("FLOW", "CONNECT", {"tid": 9876, "properties": {"src_ip": "10.0.0.1", "src_port": 50000, "dst_ip": "10.0.0.2", "dst_port": 445, "protocol": "tcp"}}, "CONNECT_ATTEMPT"),
        ],
    )
    def test_all_13_ecar_combinations(
        self, obj_type: str, action: str, extra: dict[str, Any], expected_rel: str
    ) -> None:
        payload: dict[str, Any] = {
            "timestamp_ms": 1717000000100,
            "id": "11111111-1111-1111-1111-111111111111",
            "hostname": "DC-01",
            "object": obj_type,
            "action": action,
            "objectID": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "actorID": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        }
        if obj_type == "FLOW":
            payload.pop("actorID")
        payload.update(extra)
        cands = parse_record(_raw("data/DC-01/ecar.json", "ECAR", json.dumps(payload)))
        assert len(cands) == 1
        c = cands[0]
        assert c.relation == expected_rel
        assert c.physical_ids == ["pr-test-1"]
        assert c.parse_status == "OK"

        # 关键语义防错检查
        if (obj_type, action) == ("PROCESS", "CREATE"):
            assert c.subject_hint["ecar_uuid"] == "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
            assert c.object_hint["ecar_uuid"] == "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        if (obj_type, action) == ("THREAD", "REMOTE_CREATE"):
            # objectID 是线程对象，不是目标进程
            assert c.object_hint["ecar_uuid"] == "33333333-3333-3333-3333-333333333333"
            assert c.attributes["thread_object_id"] == "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        if (obj_type, action) == ("FLOW", "CONNECT"):
            # 缺 PID 不得把 tid 当作 pid
            assert c.subject_hint["type"] == "HOST"
            assert "pid" not in c.subject_hint
            assert c.outcome == "unknown"

    def test_ecar_unknown_combination_falls_back_to_observed_event(self) -> None:
        pipe_payload = {
            "timestamp_ms": 1717000000100,
            "id": "11111111-1111-1111-1111-111111111111",
            "hostname": "DC-01",
            "object": "PIPE",
            "action": "CONNECT",
            "properties": {"pipe_name": "\\\\pipe\\\\msagent_123"},
        }
        pipe_cands = parse_record(_raw("data/DC-01/ecar.json", "ECAR", json.dumps(pipe_payload)))
        assert pipe_cands[0].relation == "PIPE_EVENT"

        payload = {
            "timestamp_ms": 1717000000100,
            "id": "11111111-1111-1111-1111-111111111112",
            "hostname": "DC-01",
            "object": "CUSTOM_WIDGET",
            "action": "FROBNICATE",
            "properties": {},
        }
        cands = parse_record(_raw("data/DC-01/ecar.json", "ECAR", json.dumps(payload)))
        assert cands[0].relation == "OBSERVED_EVENT"
        assert cands[0].parse_status == "PARTIAL"


class TestWindowsXmlParser:
    @pytest.mark.parametrize(
        "eid,data,expected_rels",
        [
            (1, {"UtcTime": "2024-05-29 16:03:41.794", "ProcessGuid": "{11111111-1111-1111-1111-111111111111}", "ProcessId": "4592", "Image": "C:\\a.exe", "ParentProcessGuid": "{22222222-2222-2222-2222-222222222222}", "ParentProcessId": "2340", "ParentImage": "C:\\p.exe"}, ["SPAWN"]),
            (3, {"UtcTime": "2024-05-29 16:03:41.794", "ProcessGuid": "{11111111-1111-1111-1111-111111111111}", "ProcessId": "4592", "Protocol": "tcp", "Initiated": "true", "SourceIp": "10.0.0.1", "SourcePort": "50000", "DestinationIp": "10.0.0.2", "DestinationPort": "443"}, ["CONNECT"]),
            (5, {"UtcTime": "2024-05-29 16:03:41.794", "ProcessGuid": "{11111111-1111-1111-1111-111111111111}", "ProcessId": "4592", "Image": "C:\\a.exe"}, ["TERMINATE"]),
            (7, {"UtcTime": "2024-05-29 16:03:41.794", "ProcessGuid": "{11111111-1111-1111-1111-111111111111}", "ProcessId": "4592", "ImageLoaded": "C:\\x.dll", "Signed": "true"}, ["LOAD_MODULE"]),
            (8, {"UtcTime": "2024-05-29 16:03:41.794", "SourceProcessGuid": "{11111111-1111-1111-1111-111111111111}", "SourceProcessId": "100", "TargetProcessGuid": "{22222222-2222-2222-2222-222222222222}", "TargetProcessId": "200", "NewThreadId": "99"}, ["REMOTE_THREAD_CREATE"]),
            (10, {"UtcTime": "2024-05-29 16:03:41.794", "SourceProcessGUID": "{11111111-1111-1111-1111-111111111111}", "SourceProcessId": "100", "TargetProcessGUID": "{22222222-2222-2222-2222-222222222222}", "TargetProcessId": "200", "GrantedAccess": "0x1000"}, ["OPEN_PROCESS"]),
            (11, {"UtcTime": "2024-05-29 16:03:41.794", "ProcessGuid": "{11111111-1111-1111-1111-111111111111}", "ProcessId": "100", "TargetFilename": "C:\\temp\\a.dll", "CreationUtcTime": "2024-05-29 16:00:00.000"}, ["CREATE_FILE"]),
            (13, {"UtcTime": "2024-05-29 16:03:41.794", "ProcessGuid": "{11111111-1111-1111-1111-111111111111}", "ProcessId": "100", "TargetObject": "HKLM\\Run\\X", "Details": "val"}, ["MODIFY_REGISTRY"]),
            (22, {"UtcTime": "2024-05-29 16:03:41.794", "ProcessGuid": "{11111111-1111-1111-1111-111111111111}", "ProcessId": "100", "QueryName": "a.example.com", "QueryStatus": "0", "QueryResults": "1.2.3.4;5.6.7.8;"}, ["DNS_QUERY", "DNS_RESOLVE", "DNS_RESOLVE"]),
        ],
    )
    def test_all_9_sysmon_events(self, eid: int, data: dict[str, str], expected_rels: list[str]) -> None:
        xml_text = _xml_event("Microsoft-Windows-Sysmon/Operational", eid, data, logger_pid=2824)
        cands = parse_record(_raw("data/DC-01/windows_event_sysmon.xml", "WINDOWS_SYSMON", xml_text))
        assert [c.relation for c in cands] == expected_rels
        # 确保 System/Execution logger_pid (2824) 没有混入行为进程 PID
        assert cands[0].context["logger_pid"] == 2824
        if eid == 1:
            assert cands[0].object_hint["pid"] == 4592
            assert cands[0].subject_hint["pid"] == 2340

    @pytest.mark.parametrize(
        "eid,data,expected_rel,expected_outcome",
        [
            (4688, {"NewProcessId": "0x11f0", "NewProcessName": "C:\\a.exe", "ProcessId": "0x924", "ParentProcessName": "C:\\p.exe", "SubjectLogonId": "0x3e7"}, "SPAWN", "success"),
            (4689, {"ProcessId": "0x11f0", "ProcessName": "C:\\a.exe", "Status": "0x0"}, "TERMINATE", "success"),
            (4624, {"TargetUserName": "alice", "TargetDomainName": "EXAMPLE", "TargetLogonId": "0x5374506", "LogonType": "3", "IpAddress": "10.0.0.5"}, "LOGIN", "success"),
            (4625, {"TargetUserName": "alice", "TargetDomainName": "EXAMPLE", "Status": "0xc000006d", "LogonType": "3"}, "LOGIN_FAILED", "failure"),
            (4634, {"TargetUserName": "alice", "TargetLogonId": "0x5374506", "LogonType": "3"}, "LOGOUT", "success"),
            (5156, {"ProcessID": "2420", "Application": "\\device\\harddiskvolume1\\windows\\system32\\dns.exe", "Direction": "%%14592", "SourceAddress": "10.0.0.1", "SourcePort": "1234", "DestAddress": "10.0.0.2", "DestPort": "53", "Protocol": "17"}, "FLOW_ALLOWED", "unknown"),
            (4648, {"SubjectUserName": "alice", "TargetUserName": "admin", "TargetServerName": "FS-01", "ProcessId": "0x1358"}, "EXPLICIT_CREDENTIAL_USE", "unknown"),
            (4672, {"SubjectUserName": "SYSTEM", "SubjectLogonId": "0x3e7", "PrivilegeList": "SeDebugPrivilege\nSeTcbPrivilege"}, "PRIVILEGE_ASSIGNED", "success"),
            (4768, {"TargetUserName": "alice", "ServiceName": "krbtgt", "Status": "0x0", "IpAddress": "::ffff:10.0.0.5"}, "KERBEROS_TGT", "success"),
            (4769, {"TargetUserName": "alice", "ServiceName": "cifs/FS-01", "Status": "0x0"}, "SERVICE_TICKET", "success"),
            (4770, {"TargetUserName": "FS-01$", "ServiceName": "krbtgt", "Status": "0x0"}, "TICKET_RENEW", "success"),
            (4771, {"TargetUserName": "alice", "ServiceName": "krbtgt", "Status": "0x18"}, "AUTH_FAILURE", "failure"),
            (4776, {"TargetUserName": "alice", "Workstation": "WKS-1", "Status": "0xc000006a"}, "CREDENTIAL_VALIDATION", "failure"),
            (4800, {"TargetUserName": "alice", "TargetLogonId": "0xb16", "SessionId": "2"}, "SESSION_LOCK", "success"),
            (4801, {"TargetUserName": "alice", "TargetLogonId": "0xb16", "SessionId": "2"}, "SESSION_UNLOCK", "success"),
        ],
    )
    def test_all_15_security_events(
        self, eid: int, data: dict[str, str], expected_rel: str, expected_outcome: str
    ) -> None:
        xml_text = _xml_event("Security", eid, data)
        cands = parse_record(_raw("data/DC-01/windows_event_security.xml", "WINDOWS_SECURITY", xml_text))
        assert len(cands) == 1
        assert cands[0].relation == expected_rel
        assert cands[0].outcome == expected_outcome
        if eid == 4625:
            assert cands[0].object_hint["type"] == "AUTH_ATTEMPT"
        if eid == 5156:
            assert cands[0].attributes["proto"] == "udp"
            assert cands[0].attributes["direction"] == "inbound"


class TestZeekAndTextParsers:
    def test_zeek_10_sources(self) -> None:
        cases = [
            ("conn.json", "ZEEK_CONN", {"ts": 1716998421.254455, "uid": "C1", "id.orig_h": "10.0.0.1", "id.orig_p": 50000, "id.resp_h": "10.0.0.2", "id.resp_p": 22, "proto": "tcp", "duration": 2.5, "conn_state": "SF"}, ["NETWORK_CONNECT"]),
            ("dns.json", "ZEEK_DNS", {"ts": 1716998472.73716, "uid": "C2", "id.orig_h": "10.0.0.1", "id.orig_p": 55555, "id.resp_h": "10.0.0.10", "id.resp_p": 53, "proto": "udp", "trans_id": 100, "query": "ex.com", "rcode": 0, "answers": ["1.2.3.4", "alias.ex.com"], "TTLs": [60, 60]}, ["DNS_QUERY", "DNS_RESOLVE", "DNS_RESOLVE"]),
            ("http.json", "ZEEK_HTTP", {"ts": 1716998754.96, "uid": "C3", "trans_depth": 2, "id.orig_h": "10.0.0.1", "id.orig_p": 53102, "id.resp_h": "10.0.0.2", "id.resp_p": 8080, "method": "GET", "host": "app.local", "uri": "/a", "status_code": 200}, ["HTTP_REQUEST"]),
            ("ssl.json", "ZEEK_SSL", {"ts": 1716998514.11, "uid": "C4", "id.orig_h": "10.0.0.1", "id.orig_p": 53362, "id.resp_h": "91.189.91.40", "id.resp_p": 443, "server_name": "ubuntu.com", "established": True}, ["TLS_HANDSHAKE"]),
            ("files.json", "ZEEK_FILES", {"ts": 1716998486.59, "fuid": "F1", "conn_uids": ["C5"], "tx_hosts": ["10.0.0.2"], "rx_hosts": ["10.0.0.1"], "filename": "a.pdf", "md5": "abc"}, ["TRANSFER_FILE"]),
            ("x509.json", "ZEEK_X509", {"ts": 1716998696.85, "id": "F2", "fingerprint": "AABBCC", "certificate.subject": "CN=x"}, ["CERT_OBSERVED"]),
            ("ocsp.json", "ZEEK_OCSP", {"ts": 1716999772.47, "id": "F3", "serialNumber": "AA", "certStatus": "good"}, ["CERT_STATUS"]),
            ("pe.json", "ZEEK_PE", {"ts": 1717001975.22, "id": "F4", "machine": "I386", "is_exe": True}, ["PE_OBSERVED"]),
            ("dhcp.json", "ZEEK_DHCP", {"ts": 1716998637.97, "uids": ["C6"], "assigned_addr": "10.0.0.9", "host_name": "WKS-1", "lease_time": 3600}, ["IP_LEASE"]),
            ("smtp.json", "ZEEK_SMTP", {"ts": 1717000863.41, "uid": "C7", "trans_depth": 1, "id.orig_h": "1.2.3.4", "id.orig_p": 5555, "id.resp_h": "10.0.0.20", "id.resp_p": 25, "subject": "hi"}, ["SMTP_MESSAGE"]),
        ]
        for fname, src, payload, expected_rels in cases:
            cands = parse_record(_raw(f"data/SENSOR-NET-01/{fname}", src, json.dumps(payload)))
            assert [c.relation for c in cands] == expected_rels
            if src == "ZEEK_CONN":
                assert cands[0].end_us == cands[0].start_us + 2_500_000
                assert cands[0].host_key is None  # 传感器不是通信端主机
            if src == "ZEEK_DHCP":
                assert cands[0].end_us == cands[0].start_us + 3600_000_000

    def test_syslog_bash_and_web_access(self) -> None:
        # Syslog sudo command
        s1 = parse_record(
            _raw(
                "data/APP-LNX-02/syslog.log",
                "SYSLOG",
                "<85>1 2024-05-29T16:09:32.715622Z APP-LNX-02 sudo 133340 - - backup : TTY=pts/3 ; PWD=/home/admin ; USER=root ; COMMAND=/usr/bin/id",
            )
        )
        assert s1[0].relation == "EXEC_COMMAND_OBSERVED"
        assert s1[0].attributes["command_line"] == "/usr/bin/id"

        # Syslog unknown app -> SYSTEM_EVENT
        s2 = parse_record(
            _raw(
                "data/APP-LNX-02/syslog.log",
                "SYSLOG",
                "<30>1 2024-05-29T16:03:54.021015Z APP-LNX-02 irqbalance 13973 - - IRQ 137 classified",
            )
        )
        assert s2[0].relation == "SYSTEM_EVENT"
        assert "IRQ 137" in s2[0].attributes["message"]

        # Bash history
        b1 = parse_record(
            _raw(
                "data/APP-LNX-02/bash_history/priya.patel.bash_history",
                "BASH_HISTORY",
                "#1717002512\nwhoami",
            )
        )
        assert b1[0].relation == "EXEC_COMMAND_OBSERVED"
        assert b1[0].subject_hint["username"] == "priya.patel"
        assert b1[0].outcome == "unknown"
        assert b1[0].start_us == 1717002512000000

        # Web access
        w1 = parse_record(
            _raw(
                "data/WEB-01/web_access.log",
                "WEB_ACCESS",
                '10.20.20.14 - - [29/Dec/2023:15:12:53 +0000] "GET /about HTTP/1.1" 200 66904 "-" "Mozilla/5.0"',
            )
        )
        assert w1[0].relation == "HTTP_REQUEST_OBSERVED"
        assert w1[0].attributes["method"] == "GET"
        assert w1[0].attributes["uri"] == "/about"
        assert w1[0].attributes["status_code"] == 200
        assert w1[0].outcome == "success"
