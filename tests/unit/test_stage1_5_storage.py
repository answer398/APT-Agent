"""阶段 1.5 单元测试：SQLite 建库、只读约束、Repository 分页/反查、FTS5/降级搜索与 EXPLAIN 索引验证。"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from submission_agent.provenance.storage.builder import build_scenario_db
from submission_agent.provenance.storage.repository import ProvenanceRepository


def _make_mini_scenario(tmp_path: Path) -> Path:
    sdir = tmp_path / "MINI_S1"
    ddir = sdir / "data"
    (ddir / "DC-01.example.local").mkdir(parents=True)
    (ddir / "SENSOR-NET-01").mkdir(parents=True)

    ecar_lines = [
        json.dumps(
            {
                "timestamp_ms": 1717000000100,
                "id": "11111111-1111-1111-1111-111111111111",
                "hostname": "DC-01",
                "object": "PROCESS",
                "action": "CREATE",
                "objectID": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "actorID": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                "pid": 500,
                "ppid": 100,
                "properties": {
                    "image_path": "C:\\Windows\\System32\\powershell.exe",
                    "parent_image_path": "C:\\Windows\\System32\\cmd.exe",
                    "command_line": "powershell.exe -enc SQBFAFgA",
                },
            }
        ),
        json.dumps(
            {
                "timestamp_ms": 1717000005100,
                "id": "22222222-2222-2222-2222-222222222222",
                "hostname": "DC-01",
                "object": "FILE",
                "action": "CREATE",
                "objectID": "cccccccc-cccc-cccc-cccc-cccccccccccc",
                "actorID": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "pid": 500,
                "properties": {"file_path": "C:\\Temp\\payload.dll"},
            }
        ),
        json.dumps(
            {
                "timestamp_ms": 1717000010100,
                "id": "33333333-3333-3333-3333-333333333333",
                "hostname": "DC-01",
                "object": "MODULE",
                "action": "LOAD",
                "objectID": "dddddddd-dddd-dddd-dddd-dddddddddddd",
                "actorID": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "pid": 500,
                "properties": {"file_path": "C:\\Temp\\payload.dll"},
            }
        ),
    ]
    (ddir / "DC-01.example.local" / "ecar.json").write_text("\n".join(ecar_lines) + "\n", encoding="utf-8")

    sysmon_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n<Events>\n'
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><EventID>1</EventID><TimeCreated SystemTime=\"2024-05-29T16:26:40.4000000Z\"/>"
        "<EventRecordID>10</EventRecordID><Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        "<Computer>DC-01.example.local</Computer></System>"
        "<EventData>"
        '<Data Name="UtcTime">2024-05-29 16:26:40.400</Data>'
        '<Data Name="ProcessGuid">{99999999-9999-9999-9999-999999999999}</Data>'
        '<Data Name="ProcessId">500</Data>'
        '<Data Name="Image">C:\\Windows\\System32\\powershell.exe</Data>'
        '<Data Name="CommandLine">powershell.exe -enc SQBFAFgA</Data>'
        '<Data Name="ParentProcessId">100</Data>'
        '<Data Name="ParentImage">C:\\Windows\\System32\\cmd.exe</Data>'
        "</EventData></Event>\n</Events>\n"
    )
    (ddir / "DC-01.example.local" / "windows_event_sysmon.xml").write_text(sysmon_xml, encoding="utf-8")

    conn_line = json.dumps(
        {
            "ts": 1717000015.5,
            "uid": "C999",
            "id.orig_h": "10.20.10.10",
            "id.orig_p": 55000,
            "id.resp_h": "93.184.216.34",
            "id.resp_p": 443,
            "proto": "tcp",
            "duration": 1.2,
            "conn_state": "SF",
        }
    )
    (ddir / "SENSOR-NET-01" / "conn.json").write_text(conn_line + "\n", encoding="utf-8")

    ssl_line = json.dumps(
        {
            "ts": 1717000015.6,
            "uid": "C999",
            "id.orig_h": "10.20.10.10",
            "id.orig_p": 55000,
            "id.resp_h": "93.184.216.34",
            "id.resp_p": 443,
            "proto": "tcp",
            "server_name": "c2.example.org",
            "established": True,
        }
    )
    (ddir / "SENSOR-NET-01" / "ssl.json").write_text(ssl_line + "\n", encoding="utf-8")

    index_obj = {
        "pr-ecar-1": {"filepath": "data/DC-01.example.local/ecar.json", "linenumber": 1},
        "pr-ecar-2": {"filepath": "data/DC-01.example.local/ecar.json", "linenumber": 2},
        "pr-ecar-3": {"filepath": "data/DC-01.example.local/ecar.json", "linenumber": 3},
        "pr-sysmon-1": {"filepath": "data/DC-01.example.local/windows_event_sysmon.xml", "linenumber": 1},
        "pr-conn-1": {"filepath": "data/SENSOR-NET-01/conn.json", "linenumber": 1},
        "pr-ssl-1": {"filepath": "data/SENSOR-NET-01/ssl.json", "linenumber": 1},
    }
    (sdir / "Label_Index.json").write_text(json.dumps(index_obj, indent=2), encoding="utf-8")
    return sdir


def test_build_and_repository_end_to_end(tmp_path: Path) -> None:
    sdir = _make_mini_scenario(tmp_path)
    work = tmp_path / "work"
    report = build_scenario_db(sdir, work, enable_fts5=True, run_benchmark=True)

    assert report.status == "PUBLISHED"
    assert report.integrity_ok is True
    assert report.index_count == 6
    assert report.bound_count == 6
    assert report.retained_physical_ids == 6
    # ECAR + Sysmon 的 SPAWN 跨源合并为 1 条边，总边数为 5
    assert report.atomic_edges == 5
    assert Path(report.db_path).is_file()
    assert (work / "build_report.json").is_file()

    # 验证核心查询 EXPLAIN 全部命中索引（无 SCAN edges/edge_evidence/flows）
    for qname, details in report.explain_plans.items():
        joined = " ".join(details)
        assert "USING INDEX" in joined or "USING COVERING INDEX" in joined, f"{qname} 未命中索引: {details}"

    with ProvenanceRepository(Path(report.db_path)) as repo:
        # 只读模式应禁止写操作
        with pytest.raises(sqlite3.OperationalError):
            repo._conn.execute("DELETE FROM meta;")

        # 反向查证据：pr-ecar-1 与 pr-sysmon-1 均指向同一条 SPAWN 边
        e1 = repo.find_edges_by_physical_id("pr-ecar-1")
        e2 = repo.find_edges_by_physical_id("pr-sysmon-1")
        assert len(e1) == 1 and len(e2) == 1
        assert e1[0]["edge_id"] == e2[0]["edge_id"]

        spawn_edge = repo.get_edge(e1[0]["edge_id"])
        assert spawn_edge is not None
        assert spawn_edge["relation"] == "SPAWN"
        assert {ev["physical_id"] for ev in spawn_edge["evidence"]} == {"pr-ecar-1", "pr-sysmon-1"}

        # 查进程实体及别名
        proc = repo.get_entity(spawn_edge["object_id"])
        assert proc is not None
        assert proc["type"] == "PROCESS"
        assert proc["process"]["pid"] == 500
        assert len(proc["aliases"]) >= 2

        # 按主体查出边并测试游标分页 (limit=1)
        p1 = repo.find_by_subject(spawn_edge["object_id"], limit=1)
        assert len(p1["items"]) == 1
        assert p1["truncated"] is True
        assert p1["next_cursor"] is not None
        p2 = repo.find_by_subject(spawn_edge["object_id"], cursor=p1["next_cursor"], limit=1)
        assert len(p2["items"]) == 1
        assert p2["items"][0]["edge_id"] != p1["items"][0]["edge_id"]

        # 查跨源链接 (FILE_VERSION_CANDIDATE & SAME_FLOW)
        create_eid = repo.find_edges_by_physical_id("pr-ecar-2")[0]["edge_id"]
        links = repo.find_links(create_eid, direction="out")
        assert any(lk["link_type"] == "FILE_VERSION_CANDIDATE" for lk in links["items"])

        conn_eid = repo.find_edges_by_physical_id("pr-conn-1")[0]["edge_id"]
        flow_links = repo.find_links(conn_eid, direction="out")
        assert any(lk["link_type"] == "SAME_FLOW" for lk in flow_links["items"])

        # 查原文与截断保护
        raw_full = repo.get_raw_record("pr-ecar-1")
        assert raw_full is not None and raw_full["truncated"] is False
        raw_trunc = repo.get_raw_record("pr-ecar-1", max_bytes=32)
        assert raw_trunc is not None and raw_trunc["truncated"] is True

        # FTS5 搜索命令行与 SNI
        res_cmd = repo.search_edges("SQBFAFgA")
        assert len(res_cmd["items"]) == 1
        res_sni = repo.search_edges("c2.example.org")
        assert len(res_sni["items"]) == 1


def test_build_without_fts5_fallback_search(tmp_path: Path) -> None:
    sdir = _make_mini_scenario(tmp_path)
    work = tmp_path / "work_nofts"
    report = build_scenario_db(sdir, work, enable_fts5=False, run_benchmark=False)
    assert report.status == "PUBLISHED"
    assert report.fts5_enabled is False

    with ProvenanceRepository(Path(report.db_path)) as repo:
        res = repo.search_edges("SQBFAFgA")
        assert len(res["items"]) == 1
