"""C1 真实 LLM（glm-5.3-flash）多格式并发建库与端到端盲测集成测试。

完全脱离 A1—A3 场景（全新主机/用户/载荷/域名/IP/证书），覆盖 9 个独立多格式日志文件：
- Windows Sysmon XML（单遍 expat 流式解析）+ Windows Security XML + ECAR（跨源对齐合并）
- Zeek conn.json / ssl.json / x509.json（跨层 SAME_FLOW / SAME_FILE_TRANSFER 缝合）
- Linux syslog.log（login/PAM）+ bash_history + web_access.log + 良性运维背景噪声

验证：
1. max_workers=4 重复建库两次与 max_workers=1 建库产出 100% 一致的实体、边与 edge_id 顺序，且 100% 保留物理 ID；
2. 基于 C1 并发建库产物，真实调用 glm-5.3-flash 跑通 Stage 2—4 完整溯源、独立审计与官方评分契约校验（0 良性误报）。
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from scoring.score_predictions_v2 import parse_prediction, score_submission
from submission_agent.provenance.agents.model_client import ModelClient, has_required_model
from submission_agent.provenance.budget import BudgetManager
from submission_agent.provenance.config import AppConfig
from submission_agent.provenance.detection.engine import run_rule_detection
from submission_agent.provenance.detection.features import compute_edge_features
from submission_agent.provenance.storage.builder import build_scenario_db
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.workflow import run_scenario_workflow
from submission_agent.runner import validate_prediction


def _live_llm_ready() -> bool:
    return bool(
        os.environ.get("OPENAI_BASE_URL", "").strip()
        and os.environ.get("OPENAI_API_KEY", "").strip()
        and has_required_model()
    )


def _ps_b64(script: str) -> str:
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


def _build_blind_c1_scenario(tmp_path: Path) -> tuple[Path, dict[str, Any], set[str], set[str]]:
    """构造 9 文件多格式盲测场景 BLIND-C1-PAR（含真实跨源攻击链与多类企业良性噪声）。"""
    sc_dir = tmp_path / "BLIND-C1-PAR"
    data_dir = sc_dir / "data"
    win_host = "FIN-SRV-88.eu.internal"
    lnx_host = "EDGE-GW-05.eu.internal"
    sensor = "TAP-DMZ-02"

    (data_dir / win_host).mkdir(parents=True, exist_ok=True)
    (data_dir / lnx_host / "bash_history").mkdir(parents=True, exist_ok=True)
    (data_dir / sensor).mkdir(parents=True, exist_ok=True)

    base_ms = 1743000000000
    base_sec = base_ms / 1000.0

    def _iso(offset_sec: float) -> str:
        dt = datetime.fromtimestamp(base_sec + offset_sec, tz=UTC)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%f0Z")

    def _sysmon_utc(offset_sec: float) -> str:
        dt = datetime.fromtimestamp(base_sec + offset_sec, tz=UTC)
        return dt.strftime("%Y-%m-%d %H:%M:%S.") + f"{dt.microsecond // 1000:03d}"

    def _web_ts(offset_sec: float) -> str:
        dt = datetime.fromtimestamp(base_sec + offset_sec, tz=UTC)
        return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")
    idx_doc: dict[str, dict[str, Any]] = {}
    benign_pids: set[str] = set()
    attack_pids: set[str] = set()

    def reg(pid: str, rel: str, ln: int, *, is_attack: bool) -> None:
        idx_doc[pid] = {"filepath": f"data/{rel}", "linenumber": ln}
        if is_attack:
            attack_pids.add(pid)
        else:
            benign_pids.add(pid)

    # 1. Windows ECAR: 良性只读编码 PowerShell + 良性系统签名 DLL + 真实攻击链（下载载荷启动 -> 侧载 -> 外联 C2）
    benign_ps = _ps_b64("Get-Process | Select-Object Name, Id")
    ecar_rows = [
        {
            "timestamp_ms": base_ms,
            "id": "c1-ecar-ben-1",
            "hostname": "FIN-SRV-88",
            "object": "PROCESS",
            "action": "CREATE",
            "actorID": "uuid-ops-agent-800",
            "objectID": "uuid-ps-benign-901",
            "pid": 901,
            "ppid": 800,
            "principal": "EU\\svc_inventory",
            "properties": {
                "parent_image_path": r"C:\Program Files\InventoryAgent\agent.exe",
                "image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "command_line": f"powershell.exe -NoProfile -EncodedCommand {benign_ps}",
            },
        },
        {
            "timestamp_ms": base_ms + 2000,
            "id": "c1-ecar-ben-2",
            "hostname": "FIN-SRV-88",
            "object": "MODULE",
            "action": "LOAD",
            "actorID": "uuid-svchost-500",
            "objectID": "uuid-mod-sys-1",
            "pid": 500,
            "properties": {
                "image_path": r"C:\Windows\System32\svchost.exe",
                "file_path": r"C:\Windows\System32\cryptbase.dll",
                "signed": "true",
                "signature_status": "Valid",
            },
        },
        # 攻击步骤 1: explorer.exe 启动 Downloads 下恶意载荷（将与 Sysmon Event 1 跨源合并）
        {
            "timestamp_ms": base_ms + 30000,
            "id": "c1-ecar-atk-1",
            "hostname": "FIN-SRV-88",
            "object": "PROCESS",
            "action": "CREATE",
            "actorID": "uuid-explorer-1200",
            "objectID": "uuid-invoice-loader-4810",
            "pid": 4810,
            "ppid": 1200,
            "principal": "EU\\helena",
            "properties": {
                "parent_image_path": r"C:\Windows\explorer.exe",
                "image_path": r"C:\Users\helena\Downloads\audit_pack\invoice_sync.exe",
                "command_line": r'"C:\Users\helena\Downloads\audit_pack\invoice_sync.exe" --silent',
            },
        },
        # 攻击步骤 3: invoice_sync.exe 向公网 198.51.100.88:8443 建立外联（与 Zeek 同流缝合）
        {
            "timestamp_ms": base_ms + 33000,
            "id": "c1-ecar-atk-3",
            "hostname": "FIN-SRV-88",
            "object": "FLOW",
            "action": "CONNECT",
            "actorID": "uuid-invoice-loader-4810",
            "objectID": "uuid-c2-flow-4810",
            "pid": 4810,
            "principal": "EU\\helena",
            "properties": {
                "image_path": r"C:\Users\helena\Downloads\audit_pack\invoice_sync.exe",
                "src_ip": "10.90.4.22",
                "src_port": 54321,
                "dst_ip": "198.51.100.88",
                "dst_port": 8443,
                "protocol": "tcp",
                "direction": "outbound",
                "outcome": "success",
            },
        },
    ]
    ecar_rel = f"{win_host}/ecar.json"
    (data_dir / ecar_rel).write_text("\n".join(json.dumps(r) for r in ecar_rows) + "\n", encoding="utf-8")
    reg("pr-c1-ben-ps", ecar_rel, 1, is_attack=False)
    reg("pr-c1-ben-dll", ecar_rel, 2, is_attack=False)
    reg("pr-c1-atk-spawn-ecar", ecar_rel, 3, is_attack=True)
    reg("pr-c1-atk-conn-ecar", ecar_rel, 4, is_attack=True)

    # 2. Windows Sysmon XML: Event 1 (与 ECAR SPAWN 跨源合并) + Event 7 (未签名 HijackLibs version.dll 侧载)
    sysmon_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n<Events>\n'
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        "  <System>\n"
        '    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>\n'
        "    <EventID>1</EventID>\n"
        f'    <TimeCreated SystemTime="{_iso(30.3)}"/>\n'
        "    <EventRecordID>7001</EventRecordID>\n"
        '    <Execution ProcessID="1900" ThreadID="2100"/>\n'
        "    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>\n"
        f"    <Computer>{win_host}</Computer>\n"
        "  </System>\n"
        "  <EventData>\n"
        f'    <Data Name="UtcTime">{_sysmon_utc(30.3)}</Data>\n'
        '    <Data Name="ProcessGuid">{88881111-2222-3333-4444-555566664810}</Data>\n'
        '    <Data Name="ProcessId">4810</Data>\n'
        '    <Data Name="Image">C:\\Users\\helena\\Downloads\\audit_pack\\invoice_sync.exe</Data>\n'
        '    <Data Name="CommandLine">"C:\\Users\\helena\\Downloads\\audit_pack\\invoice_sync.exe" --silent</Data>\n'
        '    <Data Name="ParentProcessId">1200</Data>\n'
        '    <Data Name="ParentImage">C:\\Windows\\explorer.exe</Data>\n'
        '    <Data Name="User">EU\\helena</Data>\n'
        "  </EventData>\n"
        "</Event>\n"
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        "  <System>\n"
        '    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>\n'
        "    <EventID>7</EventID>\n"
        f'    <TimeCreated SystemTime="{_iso(31.2)}"/>\n'
        "    <EventRecordID>7002</EventRecordID>\n"
        '    <Execution ProcessID="1900" ThreadID="2100"/>\n'
        "    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>\n"
        f"    <Computer>{win_host}</Computer>\n"
        "  </System>\n"
        "  <EventData>\n"
        f'    <Data Name="UtcTime">{_sysmon_utc(31.2)}</Data>\n'
        '    <Data Name="ProcessGuid">{88881111-2222-3333-4444-555566664810}</Data>\n'
        '    <Data Name="ProcessId">4810</Data>\n'
        '    <Data Name="Image">C:\\Users\\helena\\Downloads\\audit_pack\\invoice_sync.exe</Data>\n'
        '    <Data Name="ImageLoaded">C:\\Users\\helena\\Downloads\\audit_pack\\version.dll</Data>\n'
        '    <Data Name="Signed">false</Data>\n'
        '    <Data Name="SignatureStatus">Unsigned</Data>\n'
        "  </EventData>\n"
        "</Event>\n"
        "</Events>\n"
    )
    sysmon_rel = f"{win_host}/windows_event_sysmon.xml"
    (data_dir / sysmon_rel).write_text(sysmon_xml, encoding="utf-8")
    reg("pr-c1-atk-spawn-sysmon", sysmon_rel, 1, is_attack=True)
    reg("pr-c1-atk-sideload-sysmon", sysmon_rel, 2, is_attack=True)

    # 3. Windows Security XML: 常规用户交互登录（背景上下文）
    sec_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n<Events>\n'
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        "  <System>\n"
        "    <EventID>4624</EventID>\n"
        f'    <TimeCreated SystemTime="{_iso(10.0)}"/>\n'
        "    <EventRecordID>8801</EventRecordID>\n"
        "    <Channel>Security</Channel>\n"
        f"    <Computer>{win_host}</Computer>\n"
        "  </System>\n"
        "  <EventData>\n"
        '    <Data Name="TargetUserName">helena</Data>\n'
        '    <Data Name="TargetDomainName">EU</Data>\n'
        '    <Data Name="TargetLogonId">0x9a20</Data>\n'
        '    <Data Name="LogonType">2</Data>\n'
        "  </EventData>\n"
        "</Event>\n"
        "</Events>\n"
    )
    sec_rel = f"{win_host}/windows_event_security.xml"
    (data_dir / sec_rel).write_text(sec_xml, encoding="utf-8")
    reg("pr-c1-ben-logon", sec_rel, 1, is_attack=False)

    # 4—6. Zeek conn.json / ssl.json / x509.json（与 ECAR 外联跨层缝合：无 SNI + 裸 IP 自签证书）
    conn_rel = f"{sensor}/conn.json"
    (data_dir / conn_rel).write_text(
        json.dumps(
            {
                "ts": base_sec + 33.05,
                "uid": "CC1ParFlow88",
                "id.orig_h": "10.90.4.22",
                "id.orig_p": 54321,
                "id.resp_h": "198.51.100.88",
                "id.resp_p": 8443,
                "proto": "tcp",
                "duration": 2.4,
                "conn_state": "SF",
                "orig_bytes": 1420,
                "resp_bytes": 9680,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    reg("pr-c1-atk-zeek-conn", conn_rel, 1, is_attack=True)

    ssl_rel = f"{sensor}/ssl.json"
    (data_dir / ssl_rel).write_text(
        json.dumps(
            {
                "ts": base_sec + 33.10,
                "uid": "CC1ParFlow88",
                "id.orig_h": "10.90.4.22",
                "id.orig_p": 54321,
                "id.resp_h": "198.51.100.88",
                "id.resp_p": 8443,
                "version": "TLSv12",
                "cipher": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "server_name": "",
                "established": True,
                "cert_chain_fuids": ["FC1ParCert88"],
                "validation_status": "self signed certificate",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    reg("pr-c1-atk-zeek-ssl", ssl_rel, 1, is_attack=True)

    x509_rel = f"{sensor}/x509.json"
    (data_dir / x509_rel).write_text(
        json.dumps(
            {
                "ts": base_sec + 33.15,
                "id": "FC1ParCert88",
                "fingerprint": "abcdef0123456789",
                "certificate.subject": "CN=198.51.100.88",
                "certificate.issuer": "CN=198.51.100.88",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    reg("pr-c1-atk-zeek-x509", x509_rel, 1, is_attack=True)

    # 7—9. Linux 主机良性背景：syslog (login/PAM) + bash_history + web_access.log
    syslog_rel = f"{lnx_host}/syslog.log"
    (data_dir / syslog_rel).write_text(
        f"<86>1 {_iso(15.0)} EDGE-GW-05 login 3201 - - "
        "pam_unix(login:session): session opened for user monitor(uid=1002) by LOGIN(uid=0)\n",
        encoding="utf-8",
    )
    reg("pr-c1-ben-syslog", syslog_rel, 1, is_attack=False)

    bash_rel = f"{lnx_host}/bash_history/monitor.bash_history"
    (data_dir / bash_rel).write_text("#1743000010\ndf -h\n", encoding="utf-8")
    reg("pr-c1-ben-bash", bash_rel, 1, is_attack=False)

    web_rel = f"{lnx_host}/web_access.log"
    (data_dir / web_rel).write_text(
        f'10.90.4.10 - - [{_web_ts(12.0)}] "GET /status HTTP/1.1" 200 128 "-" "HealthProbe/1.0"\n',
        encoding="utf-8",
    )
    reg("pr-c1-ben-web", web_rel, 1, is_attack=False)

    (sc_dir / "Label_Index.json").write_text(json.dumps(idx_doc, indent=2), encoding="utf-8")
    return sc_dir, idx_doc, attack_pids, benign_pids


def _dump_edges_and_entities(db_path: Path) -> tuple[list[Any], list[Any], list[Any]]:
    conn = sqlite3.connect(str(db_path))
    try:
        ents = conn.execute(
            "SELECT entity_id, type, canonical_key, display_name, host_id FROM entities ORDER BY entity_id;"
        ).fetchall()
        edges = conn.execute(
            "SELECT edge_id, relation, subject_id, object_id, start_us, attrs_json FROM edges ORDER BY edge_id;"
        ).fetchall()
        ev = conn.execute(
            "SELECT edge_id, physical_id, role FROM edge_evidence ORDER BY edge_id, physical_id;"
        ).fetchall()
        return ents, edges, ev
    finally:
        conn.close()


@pytest.mark.skipif(not _live_llm_ready(), reason="缺少真实 glm-5.3-flash 网关环境变量，跳过真实 LLM 测试")
def test_live_c1_parallel_multiformat_ingest_and_end_to_end_workflow(tmp_path: Path) -> None:
    """盲测场景 BLIND-C1-PAR：9 文件多进程并发确定性建库 + 真实 glm-5.3-flash 全链路溯源导出。"""
    sc_dir, idx_doc, attack_pids, benign_pids = _build_blind_c1_scenario(tmp_path)

    # 1. 多进程(4 workers)重复建库两次 + 单进程(1 worker)建库一次，核验 100% 确定性与 ID 保留
    work_w1 = tmp_path / "build_w1"
    work_w4_a = tmp_path / "build_w4_a"
    work_w4_b = tmp_path / "build_w4_b"

    rep_w1 = build_scenario_db(sc_dir, work_w1, enable_fts5=True, run_benchmark=False, max_workers=1)
    rep_w4_a = build_scenario_db(sc_dir, work_w4_a, enable_fts5=True, run_benchmark=False, max_workers=4)
    rep_w4_b = build_scenario_db(sc_dir, work_w4_b, enable_fts5=True, run_benchmark=False, max_workers=4)

    for rep in (rep_w1, rep_w4_a, rep_w4_b):
        assert rep.status == "PUBLISHED"
        assert rep.integrity_ok is True
        assert rep.bound_count == len(idx_doc)
        assert rep.retained_physical_ids == len(idx_doc)
        assert rep.missing_ids_count == 0
        assert rep.fts5_enabled is True

    snap_w1 = _dump_edges_and_entities(work_w1 / "provenance.sqlite")
    snap_w4_a = _dump_edges_and_entities(work_w4_a / "provenance.sqlite")
    snap_w4_b = _dump_edges_and_entities(work_w4_b / "provenance.sqlite")
    assert snap_w4_a == snap_w1
    assert snap_w4_b == snap_w1

    db_path = work_w4_a / "provenance.sqlite"

    # 验证 ECAR + Sysmon XML SPAWN 跨源精确合并且双物理 ID 均保留
    with ProvenanceRepository(db_path) as repo:
        e_ecar = repo.find_edges_by_physical_id("pr-c1-atk-spawn-ecar")
        e_sysmon = repo.find_edges_by_physical_id("pr-c1-atk-spawn-sysmon")
        assert len(e_ecar) == 1 and len(e_sysmon) == 1
        assert e_ecar[0]["edge_id"] == e_sysmon[0]["edge_id"]
        # 验证延迟构建的 FTS5 索引可命中单遍 XML 提取出的侧载 DLL 与命令
        assert repo.search_edges("invoice_sync.exe")["items"]

    # 2. 阶段 2 规则 + 特征 (v3)
    run_rule_detection(db_path, feature_version="v3", persist=True)
    compute_edge_features(db_path, feature_version="v3", persist=True, top_k_per_relation=0)

    # 3. 真实 glm-5.3-flash 全链路工作流（Seed -> Trace -> Audit -> Export）
    cfg = AppConfig()
    cfg.model.timeout_seconds = 60.0
    cfg.audit.max_feedback_rounds = 1
    budget = BudgetManager(cfg.budget, cfg.model, run_id="live_c1_par")
    client = ModelClient.from_env(cfg.model, budget, use_mock=False)
    assert client.is_available, f"模型不可用: {client.unavailable_reason}"

    pred_out = tmp_path / "answers" / "BLIND-C1-PAR" / "predict.json"
    run_db = tmp_path / "wf" / "run.sqlite"
    final_state = run_scenario_workflow(
        db_path,
        run_db,
        tmp_path / "wf" / "checkpoints.sqlite",
        model_client=client,
        run_id="live-c1-par-01",
        config=cfg,
        max_seed_candidates=12,
        max_trace_steps=8,
        remaining_calls=18,
        prediction_output_path=pred_out,
        valid_physical_ids=set(idx_doc.keys()),
    )
    print("LIVE_C1_PAR_STATS:", json.dumps(final_state.get("stats"), ensure_ascii=False))
    assert final_state["phase"] == "export_prediction"
    assert final_state["stats"]["usage_complete"] is True

    pred_doc = json.loads(pred_out.read_text(encoding="utf-8"))
    print("LIVE_C1_PAR_PRED:", json.dumps(pred_doc, ensure_ascii=False))
    validate_prediction(pred_doc, valid_ids=set(idx_doc.keys()))
    parse_prediction(pred_doc, ta_evidence_limit=3)

    exported = set(pred_doc["physical_id_set"])
    # 核心验证：攻击链（跨源 SPAWN、Sysmon DLL 侧载、跨层 C2 TLS/Cert）准确导出，良性 0 FP
    assert exported & {"pr-c1-atk-spawn-ecar", "pr-c1-atk-spawn-sysmon"}, f"missed initial spawn: {exported}"
    assert "pr-c1-atk-sideload-sysmon" in exported, f"missed Sysmon XML sideload: {exported}"
    assert exported & {"pr-c1-atk-conn-ecar", "pr-c1-atk-zeek-conn", "pr-c1-atk-zeek-ssl", "pr-c1-atk-zeek-x509"}, (
        f"missed C2 flow: {exported}"
    )
    assert not (exported & benign_pids), f"benign false positives exported: {exported & benign_pids}"

    # 离线对照官方 scorer 验证端到端得分
    gold_doc = {
        "ta_physical_ids": {
            "TA0002": ["pr-c1-atk-spawn-ecar", "pr-c1-atk-spawn-sysmon"],
            "TA0005": ["pr-c1-atk-sideload-sysmon"],
            "TA0011": ["pr-c1-atk-conn-ecar", "pr-c1-atk-zeek-conn", "pr-c1-atk-zeek-ssl", "pr-c1-atk-zeek-x509"],
        },
        "physical_id_set": sorted(attack_pids),
        "storyline_attack_steps": {
            "S1": ["pr-c1-atk-spawn-ecar", "pr-c1-atk-spawn-sysmon"],
            "S2": ["pr-c1-atk-sideload-sysmon"],
            "S3": ["pr-c1-atk-conn-ecar", "pr-c1-atk-zeek-conn", "pr-c1-atk-zeek-ssl", "pr-c1-atk-zeek-x509"],
        },
    }
    eval_res = score_submission(gold_doc, pred_doc, ta_evidence_limit=3)
    print("LIVE_C1_PAR_SCORE:", json.dumps(eval_res, ensure_ascii=False))
    assert eval_res["status"] == "ok"
    assert eval_res["overall_score_100"] >= 70.0

    with RunStore(run_db) as store:
        run_row = store.get_run("live-c1-par-01")
        assert run_row is not None
        assert int(run_row["budget"]["total_model_calls"]) == budget.get_scenario_ledger("BLIND-C1-PAR").model_calls
