"""C1 单元测试：单遍 XML/JSONL 解析、多进程确定性建库、SQLite 批量优化与 e2e_train 本地工作目录。

全部用例使用脱离 A1—A3 的纯通用合成场景与边界构造，验证泛化能力、100% Physical ID 保留率与确定性顺序。
"""

from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest

from submission_agent.provenance.config import StorageConfig
from submission_agent.provenance.ingestion import reader as reader_mod
from submission_agent.provenance.ingestion.index import (
    IndexValidationError,
    load_scenario_index,
)
from submission_agent.provenance.ingestion.reader import (
    StreamReadError,
    iter_records,
    iter_records_with_parsed,
)
from submission_agent.provenance.normalization.parsers import (
    iter_parsed_file_records,
    parse_record,
)
from submission_agent.provenance.normalization.parsers.windows_xml import parse_windows_xml
from submission_agent.provenance.storage.builder import build_scenario_db
from submission_agent.provenance.storage.db import (
    init_schema,
    open_writer_connection,
    verify_and_finalize_db,
)
from submission_agent.provenance.storage.repository import ProvenanceRepository

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _load_e2e_train_module() -> Any:
    path = PROJECT_ROOT / "scripts" / "e2e_train.py"
    spec = importlib.util.spec_from_file_location("e2e_train_c1_test", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["e2e_train_c1_test"] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_scenario(tmp_path: Path, name: str, files: dict[str, str | bytes], index_obj: dict) -> Path:
    sc_dir = tmp_path / name
    data_dir = sc_dir / "data"
    for rel, content in files.items():
        target = data_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
    (sc_dir / "Label_Index.json").write_text(
        json.dumps(index_obj, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return sc_dir


def test_c1_xml_streaming_parity_and_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """验证 expat 滚动缓冲单遍 XML 解析在极小分块、实体转义、自闭合/嵌套 Event 下与 ET 解析完全等价。"""
    # 故意缩小块尺寸为 19 字节，强迫在标签名、属性、中文 UTF-8 与 </Event> 中间切分
    monkeypatch.setattr(reader_mod, "_XML_READ_CHUNK_BYTES", 19)

    xml_body = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<!-- leading comment before events -->\n"
        "<Events>\n"
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        "  <System>\n"
        '    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>\n'
        "    <EventID>1</EventID>\n"
        '    <TimeCreated SystemTime="2025-03-10T08:15:30.1234567Z"/>\n'
        "    <EventRecordID>9001</EventRecordID>\n"
        '    <Execution ProcessID="400" ThreadID="800"/>\n'
        "    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>\n"
        "    <Computer>WK-ZETA-01.corp.test</Computer>\n"
        '    <Security UserID="S-1-5-18"/>\n'
        "  </System>\n"
        "  <EventData>\n"
        '    <Data Name="UtcTime">2025-03-10 08:15:30.123</Data>\n'
        '    <Data Name="ProcessGuid">{aaaa1111-2222-3333-4444-555566667777}</Data>\n'
        '    <Data Name="ProcessId">3210</Data>\n'
        '    <Data Name="Image">C:\\Users\\alice\\AppData\\Local\\Temp\\测试_runner.exe</Data>\n'
        '    <Data Name="CommandLine">测试_runner.exe /c "a &amp; b &lt; c"</Data>\n'
        '    <Data Name="ParentProcessId">1200</Data>\n'
        '    <Data Name="ParentImage">C:\\Windows\\explorer.exe</Data>\n'
        '    <Data Name="DupTag">first</Data>\n'
        '    <Data Name="DupTag">second</Data>\n'
        "    <Data>unnamed_payload</Data>\n"
        "  </EventData>\n"
        "</Event>\n"
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><EventID>22</EventID>"
        '<TimeCreated SystemTime="2025-03-10T08:15:32.5000000Z"/>'
        "<EventRecordID>9002</EventRecordID>"
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        "<Computer>WK-ZETA-01.corp.test</Computer></System>"
        "<EventData>"
        '<Data Name="UtcTime">2025-03-10 08:15:32.500</Data>'
        '<Data Name="ProcessGuid">{aaaa1111-2222-3333-4444-555566667777}</Data>'
        '<Data Name="ProcessId">3210</Data>'
        '<Data Name="QueryName">beacon.example.test</Data>'
        '<Data Name="QueryStatus">0</Data>'
        '<Data Name="QueryResults">198.51.100.42;203.0.113.18;</Data>'
        "</EventData></Event>\n"
        '<Event note="a>b" other=\'c>d\'/>\n'
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><EventID>999</EventID><EventRecordID>9004</EventRecordID>"
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>WK-ZETA-01.corp.test</Computer></System>"
        "<UserData><Event><Inner>nested</Inner></Event></UserData>"
        "</Event>\n"
        "</Events>\n"
    )

    sc_dir = _make_scenario(
        tmp_path,
        "BLIND-C1-XML",
        {"WK-ZETA-01.corp.test/windows_event_sysmon.xml": xml_body},
        {
            f"pr-xml-{i}": {
                "filepath": "data/WK-ZETA-01.corp.test/windows_event_sysmon.xml",
                "linenumber": i,
            }
            for i in range(1, 5)
        },
    )
    idx = load_scenario_index(sc_dir)
    fp = "data/WK-ZETA-01.corp.test/windows_event_sysmon.xml"
    dp = idx.resolve_disk_path(fp)
    pos_map = idx.get_file_positions(fp)

    single_pass = list(iter_parsed_file_records(fp, dp, pos_map))
    assert len(single_pass) == 4
    assert [raw.record_index for raw, _ in single_pass] == [1, 2, 3, 4]
    assert [raw.physical_ids for raw, _ in single_pass] == [
        ("pr-xml-1",),
        ("pr-xml-2",),
        ("pr-xml-3",),
        ("pr-xml-4",),
    ]

    # 逐条对比单遍预提取结果与传统 ET.fromstring(raw.raw_text) 的输出必须 100% 一致
    for raw, sp_cands in single_pass:
        et_cands = parse_windows_xml(raw)
        assert [c.model_dump() for c in sp_cands] == [c.model_dump() for c in et_cands]

    # 验证中文、XML 实体转义、重复 Data 与无名 Data 准确还原
    ev1 = single_pass[0][1][0]
    assert ev1.relation == "SPAWN"
    assert ev1.attributes["command_line"] == '测试_runner.exe /c "a & b < c"'
    assert ev1.attributes["event_data"]["DupTag"] == ["first", "second"]
    assert ev1.attributes["event_data"]["_unnamed"] == ["unnamed_payload"]
    assert ev1.context["logger_pid"] == 400
    assert ev1.object_hint["pid"] == 3210

    # 验证自闭合含 '>' 属性的 Event 精确切片
    assert single_pass[2][0].raw_text == '<Event note="a>b" other=\'c>d\'/>'
    # 验证嵌套 <UserData><Event> 未干扰外层编号
    assert "<Inner>nested</Inner>" in single_pass[3][0].raw_text


def test_c1_xml_fallbacks_utf16_prefixed_ns_and_corruption(tmp_path: Path) -> None:
    """验证 UTF-16LE、父级带前缀命名空间自动单遍回退，以及损坏 XML 精确中止不顺延。"""
    # 1. UTF-16LE 带 BOM XML
    utf16_xml = (
        '<?xml version="1.0" encoding="utf-16"?>\n'
        "<Events>\n"
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><EventID>4688</EventID>"
        '<TimeCreated SystemTime="2025-03-11T10:00:00.0000000Z"/>'
        "<EventRecordID>11</EventRecordID><Channel>Security</Channel><Computer>HOST-U16</Computer></System>"
        "<EventData>"
        '<Data Name="NewProcessId">0x100</Data>'
        '<Data Name="NewProcessName">C:\\Tools\\u16.exe</Data>'
        '<Data Name="ProcessId">0x50</Data>'
        '<Data Name="ParentProcessName">C:\\Windows\\cmd.exe</Data>'
        "</EventData></Event>\n"
        "</Events>\n"
    ).encode("utf-16")

    # 2. 父级声明前缀命名空间 xmlns:ev="..."
    prefixed_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<ev:Events xmlns:ev="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        "<ev:Event><ev:System><ev:EventID>5</ev:EventID>"
        '<ev:TimeCreated SystemTime="2025-03-11T10:01:00.0000000Z"/>'
        "<ev:EventRecordID>12</ev:EventRecordID>"
        "<ev:Channel>Microsoft-Windows-Sysmon/Operational</ev:Channel>"
        "<ev:Computer>HOST-PFX</ev:Computer></ev:System>"
        '<ev:EventData><ev:Data Name="ProcessId">256</ev:Data>'
        '<ev:Data Name="Image">C:\\Tools\\u16.exe</ev:Data></ev:EventData></ev:Event>\n'
        "</ev:Events>\n"
    )

    # 3. 同一块内第 1、2 条合法、第 3 条损坏
    corrupt_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n<Events>\n'
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1</EventID></System></Event>\n'
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>5</EventID></System></Event>\n'
        "<Event><System><EventID>BROKEN</Event>\n"
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>7</EventID></System></Event>\n'
        "</Events>\n"
    )

    sc_dir = _make_scenario(
        tmp_path,
        "BLIND-C1-XML-EDGE",
        {
            "HOST-U16/windows_event_security.xml": utf16_xml,
            "HOST-PFX/windows_event_sysmon.xml": prefixed_xml,
            "HOST-BAD/windows_event_sysmon.xml": corrupt_xml,
        },
        {
            "pr-u16-1": {"filepath": "data/HOST-U16/windows_event_security.xml", "linenumber": 1},
            "pr-pfx-1": {"filepath": "data/HOST-PFX/windows_event_sysmon.xml", "linenumber": 1},
            "pr-bad-1": {"filepath": "data/HOST-BAD/windows_event_sysmon.xml", "linenumber": 1},
            "pr-bad-2": {"filepath": "data/HOST-BAD/windows_event_sysmon.xml", "linenumber": 2},
            "pr-bad-3": {"filepath": "data/HOST-BAD/windows_event_sysmon.xml", "linenumber": 3},
            "pr-bad-4": {"filepath": "data/HOST-BAD/windows_event_sysmon.xml", "linenumber": 4},
        },
    )
    idx = load_scenario_index(sc_dir)

    fp_u16 = "data/HOST-U16/windows_event_security.xml"
    u16_recs = list(iter_parsed_file_records(fp_u16, idx.resolve_disk_path(fp_u16), idx.get_file_positions(fp_u16)))
    assert len(u16_recs) == 1
    assert u16_recs[0][1][0].relation == "SPAWN"
    assert u16_recs[0][1][0].object_hint["pid"] == 256

    fp_pfx = "data/HOST-PFX/windows_event_sysmon.xml"
    pfx_recs = list(iter_parsed_file_records(fp_pfx, idx.resolve_disk_path(fp_pfx), idx.get_file_positions(fp_pfx)))
    assert len(pfx_recs) == 1
    assert pfx_recs[0][1][0].relation == "TERMINATE"
    # 回退产物同样可独立由 ET.fromstring 解析
    assert parse_windows_xml(pfx_recs[0][0])[0].relation == "TERMINATE"

    fp_bad = "data/HOST-BAD/windows_event_sysmon.xml"
    good_before_err = []
    with pytest.raises(StreamReadError) as exc_info:
        for raw, _ in iter_records_with_parsed(fp_bad, idx.resolve_disk_path(fp_bad), idx.get_file_positions(fp_bad)):
            good_before_err.append(raw)
    assert [r.record_index for r in good_before_err] == [1, 2]
    assert [r.physical_ids for r in good_before_err] == [("pr-bad-1",), ("pr-bad-2",)]
    assert exc_info.value.last_valid_index == 2


def test_c1_jsonl_single_pass_parity_and_bad_lines(tmp_path: Path) -> None:
    """验证 JSONL 单遍解析与传统两遍解析完全一致，坏行与空行不导致编号顺延。"""
    ecar_text = (
        json.dumps(
            {
                "timestamp_ms": 1741590000000,
                "id": "e1",
                "hostname": "NODE-9",
                "object": "PROCESS",
                "action": "CREATE",
                "actorID": "p-parent",
                "objectID": "p-child",
                "pid": 700,
                "ppid": 100,
                "properties": {"image_path": "/opt/bin/run", "parent_image_path": "/bin/sh"},
            }
        )
        + "\n"
        + "{broken json\n"
        + "\n"
        + "[1, 2, 3]\n"
        + json.dumps(
            {
                "timestamp_ms": 1741590005000,
                "id": "e5",
                "hostname": "NODE-9",
                "object": "FILE",
                "action": "CREATE",
                "actorID": "p-child",
                "objectID": "f-1",
                "pid": 700,
                "properties": {"file_path": "/tmp/out.bin"},
            }
        )
        + "\n"
    )
    sc_dir = _make_scenario(
        tmp_path,
        "BLIND-C1-JSONL",
        {"NODE-9/ecar.json": ecar_text},
        {f"pr-j-{i}": {"filepath": "data/NODE-9/ecar.json", "linenumber": i} for i in range(1, 6)},
    )
    idx = load_scenario_index(sc_dir)
    fp = "data/NODE-9/ecar.json"
    single_pass = list(iter_parsed_file_records(fp, idx.resolve_disk_path(fp), idx.get_file_positions(fp)))
    legacy = [(r, parse_record(r)) for r in iter_records(fp, idx)]

    assert len(single_pass) == 5 == len(legacy)
    assert [r.parse_status for r, _ in single_pass] == ["OK", "ERROR", "ERROR", "ERROR", "OK"]
    for (r1, c1), (r2, c2) in zip(single_pass, legacy, strict=True):
        assert r1 == r2
        assert [x.model_dump() for x in c1] == [x.model_dump() for x in c2]


def _make_multiformat_blind_scenario(tmp_path: Path, name: str = "BLIND-C1-DET") -> Path:
    """构造覆盖全部日志格式（XML/ECAR/Zeek/Syslog/Bash/Web）与重复位置的多主机盲测场景。"""
    base_ms = 1742000000000
    base_sec = base_ms / 1000.0
    files: dict[str, str] = {}
    idx: dict[str, dict[str, Any]] = {}

    def add_idx(pid: str, rel: str, ln: int) -> None:
        idx[pid] = {"filepath": f"data/{rel}", "linenumber": ln}

    # 1. Windows host A: ECAR + Sysmon XML + Security XML
    win_a = "APP-WIN-77.corp.test"
    ecar_a = [
        json.dumps(
            {
                "timestamp_ms": base_ms,
                "id": "aa111111-1111-1111-1111-111111111111",
                "hostname": "APP-WIN-77",
                "object": "PROCESS",
                "action": "CREATE",
                "actorID": "11111111-0000-0000-0000-000000000001",
                "objectID": "11111111-0000-0000-0000-000000000002",
                "pid": 4200,
                "ppid": 1100,
                "properties": {
                    "parent_image_path": r"C:\Windows\explorer.exe",
                    "image_path": r"C:\Users\bob\Downloads\updater.exe",
                    "command_line": r'"C:\Users\bob\Downloads\updater.exe" --sync',
                },
            }
        ),
        json.dumps(
            {
                "timestamp_ms": base_ms + 1500,
                "id": "aa111111-1111-1111-1111-111111111112",
                "hostname": "APP-WIN-77",
                "object": "FILE",
                "action": "CREATE",
                "actorID": "11111111-0000-0000-0000-000000000002",
                "objectID": "11111111-0000-0000-0000-000000000003",
                "pid": 4200,
                "properties": {
                    "image_path": r"C:\Users\bob\Downloads\updater.exe",
                    "file_path": r"C:\Users\bob\Downloads\helper.dll",
                },
            }
        ),
        json.dumps(
            {
                "timestamp_ms": base_ms + 3000,
                "id": "aa111111-1111-1111-1111-111111111113",
                "hostname": "APP-WIN-77",
                "object": "FLOW",
                "action": "CONNECT",
                "actorID": "11111111-0000-0000-0000-000000000002",
                "objectID": "11111111-0000-0000-0000-000000000004",
                "pid": 4200,
                "properties": {
                    "src_ip": "10.88.1.15",
                    "src_port": 52110,
                    "dst_ip": "198.51.100.77",
                    "dst_port": 8443,
                    "protocol": "tcp",
                    "direction": "outbound",
                },
            }
        ),
    ]
    files[f"{win_a}/ecar.json"] = "\n".join(ecar_a) + "\n"
    for i in range(1, len(ecar_a) + 1):
        add_idx(f"pr-det-wa-ecar-{i}", f"{win_a}/ecar.json", i)

    sysmon_a = (
        '<?xml version="1.0" encoding="utf-8"?>\n<Events>\n'
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><EventID>1</EventID>"
        '<TimeCreated SystemTime="2025-03-15T00:26:40.2000000Z"/>'
        "<EventRecordID>101</EventRecordID>"
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        "<Computer>APP-WIN-77.corp.test</Computer></System>"
        "<EventData>"
        '<Data Name="UtcTime">2025-03-15 00:26:40.200</Data>'
        '<Data Name="ProcessGuid">{22222222-0000-0000-0000-000000000002}</Data>'
        '<Data Name="ProcessId">4200</Data>'
        '<Data Name="Image">C:\\Users\\bob\\Downloads\\updater.exe</Data>'
        '<Data Name="CommandLine">"C:\\Users\\bob\\Downloads\\updater.exe" --sync</Data>'
        '<Data Name="ParentProcessId">1100</Data>'
        '<Data Name="ParentImage">C:\\Windows\\explorer.exe</Data>'
        "</EventData></Event>\n"
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><EventID>7</EventID>"
        '<TimeCreated SystemTime="2025-03-15T00:26:42.0000000Z"/>'
        "<EventRecordID>102</EventRecordID>"
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        "<Computer>APP-WIN-77.corp.test</Computer></System>"
        "<EventData>"
        '<Data Name="UtcTime">2025-03-15 00:26:42.000</Data>'
        '<Data Name="ProcessGuid">{22222222-0000-0000-0000-000000000002}</Data>'
        '<Data Name="ProcessId">4200</Data>'
        '<Data Name="Image">C:\\Users\\bob\\Downloads\\updater.exe</Data>'
        '<Data Name="ImageLoaded">C:\\Users\\bob\\Downloads\\helper.dll</Data>'
        '<Data Name="Signed">false</Data>'
        "</EventData></Event>\n"
        "</Events>\n"
    )
    files[f"{win_a}/windows_event_sysmon.xml"] = sysmon_a
    add_idx("pr-det-wa-sys-1", f"{win_a}/windows_event_sysmon.xml", 1)
    add_idx("pr-det-wa-sys-2", f"{win_a}/windows_event_sysmon.xml", 2)

    sec_a = (
        '<?xml version="1.0" encoding="utf-8"?>\n<Events>\n'
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><EventID>4624</EventID>"
        '<TimeCreated SystemTime="2025-03-15T00:26:35.0000000Z"/>'
        "<EventRecordID>501</EventRecordID><Channel>Security</Channel>"
        "<Computer>APP-WIN-77.corp.test</Computer></System>"
        "<EventData>"
        '<Data Name="TargetUserName">bob</Data>'
        '<Data Name="TargetDomainName">CORP</Data>'
        '<Data Name="TargetLogonId">0x77aa</Data>'
        '<Data Name="LogonType">2</Data>'
        "</EventData></Event>\n"
        "</Events>\n"
    )
    files[f"{win_a}/windows_event_security.xml"] = sec_a
    add_idx("pr-det-wa-sec-1", f"{win_a}/windows_event_security.xml", 1)

    # 2. Sensor Zeek: conn + ssl + x509
    sensor = "NET-TAP-09"
    files[f"{sensor}/conn.json"] = (
        json.dumps(
            {
                "ts": base_sec + 3.05,
                "uid": "CDetFlow01",
                "id.orig_h": "10.88.1.15",
                "id.orig_p": 52110,
                "id.resp_h": "198.51.100.77",
                "id.resp_p": 8443,
                "proto": "tcp",
                "duration": 1.4,
                "conn_state": "SF",
            }
        )
        + "\n"
    )
    add_idx("pr-det-zeek-conn-1", f"{sensor}/conn.json", 1)

    files[f"{sensor}/ssl.json"] = (
        json.dumps(
            {
                "ts": base_sec + 3.1,
                "uid": "CDetFlow01",
                "id.orig_h": "10.88.1.15",
                "id.orig_p": 52110,
                "id.resp_h": "198.51.100.77",
                "id.resp_p": 8443,
                "server_name": "",
                "established": True,
                "cert_chain_fuids": ["FDetCert01"],
                "validation_status": "self signed certificate",
            }
        )
        + "\n"
    )
    add_idx("pr-det-zeek-ssl-1", f"{sensor}/ssl.json", 1)

    files[f"{sensor}/x509.json"] = (
        json.dumps(
            {
                "ts": base_sec + 3.15,
                "id": "FDetCert01",
                "fingerprint": "deadbeef1234",
                "certificate.subject": "CN=198.51.100.77",
                "certificate.issuer": "CN=198.51.100.77",
            }
        )
        + "\n"
    )
    add_idx("pr-det-zeek-x509-1", f"{sensor}/x509.json", 1)

    # 3. Linux host B: syslog (含 login/PAM + 重复位置多 ID) + bash_history + web_access
    lnx_b = "GATE-LNX-04.corp.test"
    files[f"{lnx_b}/syslog.log"] = (
        "<86>1 2025-03-15T00:26:50.000000Z GATE-LNX-04 login 2100 - - "
        "pam_unix(login:session): session opened for user ops(uid=1001) by LOGIN(uid=0)\n"
        "<86>1 2025-03-15T00:27:10.000000Z GATE-LNX-04 login 2100 - - "
        "pam_unix(login:session): session closed for user ops\n"
    )
    add_idx("pr-det-lnx-sys-1a", f"{lnx_b}/syslog.log", 1)
    add_idx("pr-det-lnx-sys-1b", f"{lnx_b}/syslog.log", 1)  # 同位置双 physical_id
    add_idx("pr-det-lnx-sys-2", f"{lnx_b}/syslog.log", 2)

    files[f"{lnx_b}/bash_history/ops.bash_history"] = "#1742000020\nuname -a\nid\n"
    add_idx("pr-det-lnx-bash-1", f"{lnx_b}/bash_history/ops.bash_history", 1)

    files[f"{lnx_b}/web_access.log"] = (
        '10.88.1.15 - - [15/Mar/2025:00:27:00 +0000] "GET /health HTTP/1.1" 200 12 "-" "curl/8.0"\n'
    )
    add_idx("pr-det-lnx-web-1", f"{lnx_b}/web_access.log", 1)

    return _make_scenario(tmp_path, name, files, idx)


def _snapshot_db(db_path: Path) -> dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    try:
        return {
            "journal_mode": conn.execute("PRAGMA journal_mode;").fetchone()[0].lower(),
            "entities": conn.execute(
                "SELECT entity_id, type, canonical_key, display_name, host_id, first_us, last_us, attrs_json "
                "FROM entities ORDER BY entity_id;"
            ).fetchall(),
            "aliases": conn.execute(
                "SELECT entity_id, namespace, alias_key, valid_from_us, valid_to_us, status, basis_json "
                "FROM entity_aliases ORDER BY entity_id, namespace, alias_key;"
            ).fetchall(),
            "procs": conn.execute(
                "SELECT entity_id, host_id, pid, start_us, end_us, upper_bound_us, image_key, parent_id, status "
                "FROM process_instances ORDER BY entity_id;"
            ).fetchall(),
            "sessions": conn.execute(
                "SELECT entity_id, host_id, logon_id, session_id_raw, generation, start_us, end_us, user_id "
                "FROM sessions ORDER BY entity_id;"
            ).fetchall(),
            "file_versions": conn.execute(
                "SELECT file_entity_id, version_index, start_us, last_write_us, deleted_us, evidence_ids_json "
                "FROM file_versions ORDER BY file_entity_id, version_index;"
            ).fetchall(),
            "flows": conn.execute(
                "SELECT flow_id, sensor, uid, src_ip, src_port, dst_ip, dst_port, proto, start_us, end_us, attrs_json "
                "FROM flows ORDER BY flow_id;"
            ).fetchall(),
            "observations": conn.execute(
                "SELECT observation_id, source, native_key, observed_us, start_us, precision_us, relation, fields_json, resolution_status "
                "FROM observations ORDER BY observation_id;"
            ).fetchall(),
            "edges": conn.execute(
                "SELECT edge_id, relation, subject_id, object_id, start_us, end_us, observed_min_us, observed_max_us, "
                "precision_us, host_id, user_id, session_id, flow_id, outcome, resolution_status, attrs_json "
                "FROM edges ORDER BY edge_id;"
            ).fetchall(),
            "edge_evidence": conn.execute(
                "SELECT edge_id, physical_id, role, match_strength, basis_json "
                "FROM edge_evidence ORDER BY edge_id, physical_id;"
            ).fetchall(),
            "edge_links": conn.execute(
                "SELECT from_edge_id, to_edge_id, link_type, strength, basis_json "
                "FROM edge_links ORDER BY from_edge_id, to_edge_id, link_type;"
            ).fetchall(),
            "edge_groups": conn.execute(
                "SELECT group_id, signature, relation, bucket_us, first_us, last_us, occurrence_count, stats_json "
                "FROM edge_groups ORDER BY group_id;"
            ).fetchall(),
            "group_members": conn.execute(
                "SELECT group_id, edge_id FROM group_members ORDER BY group_id, edge_id;"
            ).fetchall(),
            "raw_evidence": conn.execute(
                "SELECT physical_id, filepath, record_index, source, host, observed_us, raw_text, raw_hash, parse_status, parse_error "
                "FROM raw_evidence ORDER BY physical_id;"
            ).fetchall(),
        }
    finally:
        conn.close()


def test_c1_multiprocess_vs_singleprocess_determinism_and_id_retention(tmp_path: Path) -> None:
    """验证多进程(4 workers)与单进程(1 worker)以及多次重复建库的 100% 确定性与零临时文件残留。"""
    sc_dir = _make_multiformat_blind_scenario(tmp_path)

    work_w1 = tmp_path / "work_w1"
    work_w4_a = tmp_path / "work_w4_a"
    work_w4_b = tmp_path / "work_w4_b"

    rep_w1 = build_scenario_db(sc_dir, work_w1, enable_fts5=True, run_benchmark=False, max_workers=1)
    rep_w4_a = build_scenario_db(sc_dir, work_w4_a, enable_fts5=True, run_benchmark=False, max_workers=4)
    rep_w4_b = build_scenario_db(sc_dir, work_w4_b, enable_fts5=True, run_benchmark=False, max_workers=4)

    for rep, wdir in ((rep_w1, work_w1), (rep_w4_a, work_w4_a), (rep_w4_b, work_w4_b)):
        assert rep.status == "PUBLISHED"
        assert rep.integrity_ok is True
        assert rep.missing_ids_count == 0
        assert rep.bound_count == rep.index_count == 14
        assert rep.retained_physical_ids == 14
        assert rep.duplicate_locations_count == 1
        # 发布后目录内不得残留临时暂存目录、.tmp.sqlite 或 WAL/SHM 旁路文件
        leftovers = [p.name for p in wdir.iterdir()]
        assert sorted(leftovers) == ["build_report.json", "provenance.sqlite"]

    snap_w1 = _snapshot_db(work_w1 / "provenance.sqlite")
    snap_w4_a = _snapshot_db(work_w4_a / "provenance.sqlite")
    snap_w4_b = _snapshot_db(work_w4_b / "provenance.sqlite")

    assert snap_w1["journal_mode"] == "delete"
    assert snap_w4_a == snap_w1
    assert snap_w4_b == snap_w1

    # 验证延迟构建的 FTS5 索引正常工作
    with ProvenanceRepository(work_w4_a / "provenance.sqlite") as repo:
        res = repo.search_edges("updater.exe")
        assert len(res["items"]) >= 1
        # 同位置双 ID 均被保留且映射到同一条 LOGIN 边
        e1a = repo.find_edges_by_physical_id("pr-det-lnx-sys-1a")
        e1b = repo.find_edges_by_physical_id("pr-det-lnx-sys-1b")
        assert len(e1a) == 1 and e1a == e1b


def test_c1_bulk_build_fk_check_still_enforced(tmp_path: Path) -> None:
    """验证 bulk_build=True 临时关闭插入期外键时，verify_and_finalize_db 发布前仍强制拦截外键违约。"""
    db_path = tmp_path / "fk_violation.sqlite"
    conn = open_writer_connection(db_path, bulk_build=True)
    try:
        init_schema(conn, enable_fts5=False)
        with conn:
            conn.execute(
                "INSERT INTO edges(edge_id, relation, subject_id, object_id, outcome, resolution_status) "
                "VALUES (1, 'SPAWN', 999999, 888888, 'success', 'RESOLVED');"
            )
        ok, errors = verify_and_finalize_db(conn)
        assert ok is False
        assert any("foreign_key_check failed" in e for e in errors)
    finally:
        conn.close()


def test_c1_index_path_memoization_preserves_security_and_errors(tmp_path: Path) -> None:
    """验证索引路径安全校验缓存后，仍对每条路径穿越或符号链接逃逸条目精确报错且不漏报。"""
    outside = tmp_path / "outside.log"
    outside.write_text("secret\n", encoding="utf-8")

    sc_dir = tmp_path / "BLIND-C1-SEC"
    hdir = sc_dir / "data" / "H1"
    hdir.mkdir(parents=True)
    (hdir / "ok.log").write_text("a\nb\n", encoding="utf-8")
    os.symlink(outside, hdir / "escape.log")

    index_obj = {
        "pr-ok-1": {"filepath": "data/H1/ok.log", "linenumber": 1},
        "pr-ok-2": {"filepath": "data/H1/ok.log", "linenumber": 2},
        "pr-trav-1": {"filepath": "data/../Label.json", "linenumber": 1},
        "pr-trav-2": {"filepath": "data/../Label.json", "linenumber": 2},
        "pr-sym-1": {"filepath": "data/H1/escape.log", "linenumber": 1},
        "pr-sym-2": {"filepath": "data/H1/escape.log", "linenumber": 2},
    }
    (sc_dir / "Label_Index.json").write_text(json.dumps(index_obj), encoding="utf-8")

    idx = load_scenario_index(sc_dir, strict=False)
    assert idx.valid_count == 2
    assert len(idx.invalid_entries) == 4
    invalid_pids = {e.physical_id for e in idx.invalid_entries}
    assert invalid_pids == {"pr-trav-1", "pr-trav-2", "pr-sym-1", "pr-sym-2"}

    with pytest.raises(IndexValidationError):
        load_scenario_index(sc_dir, strict=True)

    # StorageConfig 默认 worker 解析遵循 min(4, cpu_count)
    scfg = StorageConfig()
    assert 1 <= scfg.resolved_ingest_workers() <= 4
    assert StorageConfig(ingest_workers=2).resolved_ingest_workers() == 2


def test_c1_e2e_train_save_workdir_uses_container_local_tmp(tmp_path: Path) -> None:
    """验证 e2e_train.py --save-workdir 使用容器本地 /tmp/provenance（不挂载宿主机 VirtioFS 到工作目录）。"""
    e2e_mod = _load_e2e_train_module()
    root = tmp_path / "proj"
    answers = tmp_path / "answers"

    cmd_save = e2e_mod.build_docker_run_command(
        root=root,
        image="contest-participant:local",
        container="test-c1-save",
        answers=answers,
        names=["A2"],
        save_workdir=True,
        env={},
    )
    assert "--rm" not in cmd_save
    assert "PROVENANCE_WORK_DIR=/tmp/provenance" in cmd_save
    # 严禁将宿主机目录直接 bind-mount 到 /work 或 /tmp/provenance
    assert not any("dst=/work" in arg or "dst=/tmp/provenance" in arg for arg in cmd_save)

    cmd_nosave = e2e_mod.build_docker_run_command(
        root=root,
        image="contest-participant:local",
        container="test-c1-nosave",
        answers=answers,
        names=["A2"],
        save_workdir=False,
        env={},
    )
    assert "--rm" in cmd_nosave
    assert "PROVENANCE_WORK_DIR=/tmp/provenance" in cmd_nosave
