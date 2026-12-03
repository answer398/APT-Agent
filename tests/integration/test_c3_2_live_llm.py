"""C3-2 真实 LLM（glm-5.3-flash）端到端盲测集成测试。

覆盖两大核心 C3-2 泛化能力（零 A1-A3 主机/IOC/文件名硬编码）：
1. BLIND-C32-STEALTH：Linux 零静态规则隐蔽多步会话，验证 cluster_score + 簇折叠 + cluster_members
   将其抬升至 Top-K 并由真实 glm-5.3-flash 完整溯源导出（良性背景 0 FP）。
2. BLIND-C32-ROLES：Windows 正常父进程启动用户下载目录载荷 -> DLL 侧载 -> 同流无 SNI 自签证书 C2，
   叠加上层 3 类良性长尾噪声（只读解码 PS / 签名 System32 DLL / Tranco 常见域名），
   验证 seed-v2 / trace-v3 / audit-v3 角色边界校准能同时导出初始载荷启动边与侧载/C2 边，且 0 FP。
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from scoring.score_predictions_v2 import parse_prediction
from submission_agent.provenance.agents.model_client import ModelClient, has_required_model
from submission_agent.provenance.budget import BudgetManager
from submission_agent.provenance.config import AppConfig
from submission_agent.provenance.detection.engine import run_rule_detection
from submission_agent.provenance.detection.features import compute_edge_features
from submission_agent.provenance.detection.ranking import rank_seed_candidates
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


def _ecar_line(
    *,
    obj: str,
    action: str,
    hostname: str,
    ts_ms: int,
    props: dict,
    pid: int = 1000,
    ppid: int = 500,
    principal: str = "appuser",
    actor: str = "proc-0",
) -> str:
    return json.dumps(
        {
            "object": obj,
            "action": action,
            "hostname": hostname,
            "timestamp": ts_ms,
            "pid": pid,
            "ppid": ppid,
            "principal": principal,
            "actorID": actor,
            "properties": props,
        },
        ensure_ascii=False,
    )


@pytest.mark.skipif(not _live_llm_ready(), reason="缺少真实 glm-5.3-flash 网关环境变量，跳过真实 LLM 测试")
def test_live_c3_2_zero_rule_stealth_session_cluster_end_to_end(tmp_path: Path) -> None:
    """盲测场景 1：零静态规则隐蔽 Linux 会话，凭二阶簇聚合与簇折叠打通 Seed->Trace->Audit->Export。"""
    sc_dir = tmp_path / "BLIND-C32-STEALTH"
    host = "api-eu-03.cloud"
    host_dir = sc_dir / "data" / host
    host_dir.mkdir(parents=True, exist_ok=True)

    base_ms = 1710000000000
    ecar_lines: list[str] = []
    idx_doc: dict[str, dict] = {}
    benign_pids: set[str] = set()

    # 1. 25 条常规 cron/metricsd 重复基线 + 12 条互不关联的孤立罕见维护任务（各无共享会话）
    for i in range(25):
        ecar_lines.append(
            _ecar_line(
                obj="PROCESS",
                action="CREATE",
                hostname=host,
                ts_ms=base_ms + i * 2000,
                pid=2000 + i,
                ppid=900,
                principal="svc-mon",
                actor="act-cron-base",
                props={
                    "parent_image_path": "/usr/sbin/cron",
                    "image_path": "/usr/local/bin/health_tick",
                    "command_line": "/usr/local/bin/health_tick --ok",
                    "user": "svc-mon",
                },
            )
        )
        pid_str = f"pr-c32s-base-{i + 1:03d}"
        idx_doc[pid_str] = {"filepath": f"data/{host}/ecar.json", "linenumber": len(ecar_lines)}
        benign_pids.add(pid_str)

    for i in range(12):
        ecar_lines.append(
            _ecar_line(
                obj="PROCESS",
                action="CREATE",
                hostname=host,
                ts_ms=base_ms + 100000 + i * 15000,
                pid=3000 + i,
                ppid=900,
                principal="svc-mon",
                actor=f"act-iso-{i}",
                props={
                    "parent_image_path": "/usr/sbin/cron",
                    "image_path": f"/usr/local/bin/maint_task_{i}",
                    "command_line": f"/usr/local/bin/maint_task_{i} --quiet",
                    "user": "svc-mon",
                },
            )
        )
        pid_str = f"pr-c32s-iso-{i + 1:03d}"
        idx_doc[pid_str] = {"filepath": f"data/{host}/ecar.json", "linenumber": len(ecar_lines)}
        benign_pids.add(pid_str)

    # 2. 隐蔽零静态规则攻击会话（共享同一 session/父进程树，不命中任何静态规则，连发 4 步定制数据收集与外传）
    atk_ts = base_ms + 500000
    atk_session = "sess-eu-8841"
    # atk-01: dash -> /opt/custom/inv_collect --target=/etc/app/secrets.yml
    ecar_lines.append(
        _ecar_line(
            obj="PROCESS",
            action="CREATE",
            hostname=host,
            ts_ms=atk_ts,
            pid=7001,
            ppid=7000,
            principal="deploy-ops",
            actor="act-dash-7000",
            props={
                "parent_image_path": "/bin/dash",
                "image_path": "/opt/custom/inv_collect",
                "command_line": "/opt/custom/inv_collect --target=/etc/app/secrets.yml --out=/var/tmp/.bundle_out.tar",
                "user": "deploy-ops",
                "session_id": atk_session,
            },
        )
    )
    idx_doc["pr-c32s-atk-01"] = {"filepath": f"data/{host}/ecar.json", "linenumber": len(ecar_lines)}

    # atk-02: inv_collect 创建暂存归档 /var/tmp/.bundle_out.tar
    ecar_lines.append(
        _ecar_line(
            obj="FILE",
            action="CREATE",
            hostname=host,
            ts_ms=atk_ts + 2000,
            pid=7001,
            ppid=7000,
            principal="deploy-ops",
            actor="act-collect-7001",
            props={
                "image_path": "/opt/custom/inv_collect",
                "file_path": "/var/tmp/.bundle_out.tar",
                "user": "deploy-ops",
                "session_id": atk_session,
            },
        )
    )
    idx_doc["pr-c32s-atk-02"] = {"filepath": f"data/{host}/ecar.json", "linenumber": len(ecar_lines)}

    # atk-03: dash -> /opt/custom/inv_push 外传该归档
    ecar_lines.append(
        _ecar_line(
            obj="PROCESS",
            action="CREATE",
            hostname=host,
            ts_ms=atk_ts + 4000,
            pid=7002,
            ppid=7000,
            principal="deploy-ops",
            actor="act-dash-7000",
            props={
                "parent_image_path": "/bin/dash",
                "image_path": "/opt/custom/inv_push",
                "command_line": "/opt/custom/inv_push --upload=/var/tmp/.bundle_out.tar --dst=198.51.100.91:443",
                "user": "deploy-ops",
                "session_id": atk_session,
            },
        )
    )
    idx_doc["pr-c32s-atk-03"] = {"filepath": f"data/{host}/ecar.json", "linenumber": len(ecar_lines)}

    # atk-04: inv_push 向公网 198.51.100.91:443 外联回传（443 端口不触发非常规端口规则）
    ecar_lines.append(
        _ecar_line(
            obj="FLOW",
            action="CONNECT",
            hostname=host,
            ts_ms=atk_ts + 6000,
            pid=7002,
            ppid=7000,
            principal="deploy-ops",
            actor="act-push-7002",
            props={
                "image_path": "/opt/custom/inv_push",
                "src_ip": "10.22.0.14",
                "src_port": 54120,
                "dst_ip": "198.51.100.91",
                "dst_port": 443,
                "protocol": "tcp",
                "direction": "outbound",
                "outcome": "success",
                "user": "deploy-ops",
                "session_id": atk_session,
            },
        )
    )
    idx_doc["pr-c32s-atk-04"] = {"filepath": f"data/{host}/ecar.json", "linenumber": len(ecar_lines)}

    (host_dir / "ecar.json").write_text("\n".join(ecar_lines) + "\n", encoding="utf-8")
    (sc_dir / "Label_Index.json").write_text(json.dumps(idx_doc, indent=2), encoding="utf-8")

    # 1. 阶段 1 建库 + 阶段 2 v3 规则与特征
    build_dir = tmp_path / "build"
    brep = build_scenario_db(sc_dir, build_dir, enable_fts5=False, run_benchmark=False)
    assert brep.status == "PUBLISHED"
    db_path = build_dir / "provenance.sqlite"

    atk_pids = {"pr-c32s-atk-01", "pr-c32s-atk-02", "pr-c32s-atk-03", "pr-c32s-atk-04"}
    hits, _ = run_rule_detection(db_path, feature_version="v3", persist=True)
    hit_pids = {pid for h in hits for pid in h.evidence_physical_ids}
    # 确认攻击链 4 条边完全零静态规则命中
    assert not (hit_pids & atk_pids), f"unexpected static rule hit on stealth attack: {hit_pids & atk_pids}"

    compute_edge_features(db_path, feature_version="v3", persist=True, top_k_per_relation=0)
    cfg = AppConfig()
    merged, _, _ = rank_seed_candidates(db_path, feature_version="v3", detection_config=cfg.detection)

    with ProvenanceRepository(db_path) as repo:
        atk_edge_ids = {
            row["edge_id"]
            for pid in atk_pids
            for row in repo.find_edges_by_physical_id(pid)
        }
        clus_scores = [
            repo.get_edge_features(feature_version="v3", edge_id=eid)["items"][0]["features"]["cluster_score"]
            for eid in atk_edge_ids
        ]
        assert max(clus_scores) >= 40.0

    # 验证零规则隐蔽簇已凭 cluster_score 跃升至 Top-8 且附带兄弟摘要
    top8_atk = [c for c in merged[:8] if c.edge_id in atk_edge_ids]
    assert top8_atk, "stealth zero-rule attack cluster must surface into Top-8"
    assert any(len(c.cluster_members) >= 1 for c in top8_atk)

    # 2. 真实 glm-5.3-flash 全链路工作流
    cfg.model.timeout_seconds = 60.0
    cfg.audit.max_feedback_rounds = 1
    budget = BudgetManager(cfg.budget, cfg.model, run_id="live_c32_stealth")
    client = ModelClient.from_env(cfg.model, budget, use_mock=False)
    assert client.is_available, f"模型不可用: {client.unavailable_reason}"

    pred_out = tmp_path / "answers" / "BLIND-C32-STEALTH" / "predict.json"
    run_db = tmp_path / "wf" / "run.sqlite"
    final_state = run_scenario_workflow(
        db_path,
        run_db,
        tmp_path / "wf" / "checkpoints.sqlite",
        model_client=client,
        run_id="live-c32-stealth-01",
        config=cfg,
        max_seed_candidates=10,
        max_trace_steps=8,
        remaining_calls=18,
        prediction_output_path=pred_out,
        valid_physical_ids=set(idx_doc.keys()),
    )
    print("LIVE_C32_STEALTH_STATS:", json.dumps(final_state.get("stats"), ensure_ascii=False))
    assert final_state["phase"] == "export_prediction"
    assert final_state["stats"]["usage_complete"] is True

    pred_doc = json.loads(pred_out.read_text(encoding="utf-8"))
    print("LIVE_C32_STEALTH_PRED:", json.dumps(pred_doc, ensure_ascii=False))
    validate_prediction(pred_doc, valid_ids=set(idx_doc.keys()))
    parse_prediction(pred_doc, ta_evidence_limit=3)

    exported = set(pred_doc["physical_id_set"])
    # 零静态规则隐蔽多步攻击链应至少召回 2 条核心攻击证据，且良性背景 0 FP
    assert len(exported & atk_pids) >= 2, f"expected >=2 stealth attack PIDs, got {exported}"
    assert not (exported & benign_pids), f"false positives exported: {exported & benign_pids}"

    with RunStore(run_db) as store:
        run_row = store.get_run("live-c32-stealth-01")
        assert run_row is not None
        assert int(run_row["budget"]["total_model_calls"]) == budget.get_scenario_ledger("BLIND-C32-STEALTH").model_calls


@pytest.mark.skipif(not _live_llm_ready(), reason="缺少真实 glm-5.3-flash 网关环境变量，跳过真实 LLM 测试")
def test_live_c3_2_role_calibration_and_benign_suppression(tmp_path: Path) -> None:
    """盲测场景 2：验证 seed-v2 / trace-v3 / audit-v3 角色边界校准（正常父进程启动恶意载荷 -> 侧载 -> C2）与良性长尾零误报。"""
    sc_dir = tmp_path / "BLIND-C32-ROLES"
    host = "wk-hr-14.corp"
    host_dir = sc_dir / "data" / host
    zeek_dir = sc_dir / "data" / "zeek"
    host_dir.mkdir(parents=True, exist_ok=True)
    zeek_dir.mkdir(parents=True, exist_ok=True)

    base_ms = 1711000000000
    base_sec = base_ms / 1000.0
    ecar_lines: list[str] = []
    idx_doc: dict[str, dict] = {}
    fp_pids = {"pr-c32r-fp-01", "pr-c32r-fp-02", "pr-c32r-fp-03"}

    # 1. 良性长尾噪声 1：正常运维代理执行 Base64 编码的纯只读 Get-HotFix 查询
    benign_ps_b64 = _ps_b64("Get-HotFix | Select-Object HotFixID, InstalledOn")
    ecar_lines.append(
        _ecar_line(
            obj="PROCESS",
            action="CREATE",
            hostname=host,
            ts_ms=base_ms,
            pid=1100,
            ppid=800,
            principal="CORP\\ops_svc",
            actor="act-ops-800",
            props={
                "parent_image_path": r"C:\Program Files\OpsAgent\ops_agent.exe",
                "image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "command_line": f"powershell.exe -NoProfile -EncodedCommand {benign_ps_b64}",
                "user": "CORP\\ops_svc",
            },
        )
    )
    idx_doc["pr-c32r-fp-01"] = {"filepath": f"data/{host}/ecar.json", "linenumber": len(ecar_lines)}

    # 2. 良性长尾噪声 2：svchost 加载已签名的 System32 系统 DLL
    ecar_lines.append(
        _ecar_line(
            obj="MODULE",
            action="LOAD",
            hostname=host,
            ts_ms=base_ms + 3000,
            pid=910,
            ppid=400,
            principal="NT AUTHORITY\\SYSTEM",
            actor="act-svchost-910",
            props={
                "image_path": r"C:\Windows\System32\svchost.exe",
                "module_path": r"C:\Windows\System32\rare_signed_util.dll",
                "signed": "true",
                "signature_status": "Valid",
            },
        )
    )
    idx_doc["pr-c32r-fp-02"] = {"filepath": f"data/{host}/ecar.json", "linenumber": len(ecar_lines)}

    # 3. 真实攻击链 1（正常父进程 explorer.exe 启动 Downloads 恶意载荷 —— 验证不再被误降级为 CONTEXT！）
    ecar_lines.append(
        _ecar_line(
            obj="PROCESS",
            action="CREATE",
            hostname=host,
            ts_ms=base_ms + 30000,
            pid=4500,
            ppid=1200,
            principal="CORP\\claire",
            actor="act-exp-1200",
            props={
                "parent_image_path": r"C:\Windows\explorer.exe",
                "image_path": r"C:\Users\claire\Downloads\q4_docs\doc_loader.exe",
                "command_line": r'"C:\Users\claire\Downloads\q4_docs\doc_loader.exe"',
                "user": "CORP\\claire",
            },
        )
    )
    idx_doc["pr-c32r-atk-01"] = {"filepath": f"data/{host}/ecar.json", "linenumber": len(ecar_lines)}

    # 4. 真实攻击链 2（同目录未签名 HijackLibs version.dll 侧载）
    ecar_lines.append(
        _ecar_line(
            obj="MODULE",
            action="LOAD",
            hostname=host,
            ts_ms=base_ms + 31000,
            pid=4500,
            ppid=1200,
            principal="CORP\\claire",
            actor="act-loader-4500",
            props={
                "image_path": r"C:\Users\claire\Downloads\q4_docs\doc_loader.exe",
                "module_path": r"C:\Users\claire\Downloads\q4_docs\version.dll",
                "signed": "false",
                "signature_status": "Unsigned",
            },
        )
    )
    idx_doc["pr-c32r-atk-02"] = {"filepath": f"data/{host}/ecar.json", "linenumber": len(ecar_lines)}

    # 5. 真实攻击链 3（doc_loader.exe 外联 203.0.113.66:443，与 Zeek 同流缝合）
    ecar_lines.append(
        _ecar_line(
            obj="FLOW",
            action="CONNECT",
            hostname=host,
            ts_ms=base_ms + 33000,
            pid=4500,
            ppid=1200,
            principal="CORP\\claire",
            actor="act-loader-4500",
            props={
                "image_path": r"C:\Users\claire\Downloads\q4_docs\doc_loader.exe",
                "src_ip": "10.30.1.24",
                "src_port": 51922,
                "dst_ip": "203.0.113.66",
                "dst_port": 443,
                "protocol": "tcp",
                "direction": "outbound",
            },
        )
    )
    idx_doc["pr-c32r-atk-03"] = {"filepath": f"data/{host}/ecar.json", "linenumber": len(ecar_lines)}

    (host_dir / "ecar.json").write_text("\n".join(ecar_lines) + "\n", encoding="utf-8")

    # 6. Zeek 侧：良性 Tranco DNS 查询 + 同流无 SNI TLS 与自签证书
    dns_line = json.dumps(
        {
            "ts": base_sec + 5.0,
            "uid": "CBenDns001",
            "id.orig_h": "10.30.1.24",
            "id.orig_p": 50111,
            "id.resp_h": "10.30.1.2",
            "id.resp_p": 53,
            "proto": "udp",
            "query": "microsoft.com",
            "qtype_name": "A",
            "rcode_name": "NOERROR",
        }
    )
    (zeek_dir / "dns.log").write_text(dns_line + "\n", encoding="utf-8")
    idx_doc["pr-c32r-fp-03"] = {"filepath": "data/zeek/dns.log", "linenumber": 1}

    ssl_line = json.dumps(
        {
            "ts": base_sec + 33.1,
            "uid": "CC2Flow999",
            "id.orig_h": "10.30.1.24",
            "id.orig_p": 51922,
            "id.resp_h": "203.0.113.66",
            "id.resp_p": 443,
            "version": "TLSv12",
            "cipher": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "server_name": "",
            "cert_chain_fuids": ["FC2Cert999"],
            "validation_status": "self signed certificate",
        }
    )
    (zeek_dir / "ssl.log").write_text(ssl_line + "\n", encoding="utf-8")
    idx_doc["pr-c32r-atk-04"] = {"filepath": "data/zeek/ssl.log", "linenumber": 1}

    x509_line = json.dumps(
        {
            "ts": base_sec + 33.15,
            "id": "FC2Cert999",
            "certificate.subject": "CN=localhost,O=Internet Widgits Pty Ltd",
            "certificate.issuer": "CN=localhost,O=Internet Widgits Pty Ltd",
        }
    )
    (zeek_dir / "x509.log").write_text(x509_line + "\n", encoding="utf-8")
    idx_doc["pr-c32r-atk-05"] = {"filepath": "data/zeek/x509.log", "linenumber": 1}

    (sc_dir / "Label_Index.json").write_text(json.dumps(idx_doc, indent=2), encoding="utf-8")

    # 阶段 1 + 2 (v3)
    build_dir = tmp_path / "build"
    brep = build_scenario_db(sc_dir, build_dir, enable_fts5=False, run_benchmark=False)
    assert brep.status == "PUBLISHED"
    db_path = build_dir / "provenance.sqlite"

    hits, _ = run_rule_detection(db_path, feature_version="v3", persist=True)
    hit_pids = {pid for h in hits for pid in h.evidence_physical_ids}
    # 3 条良性长尾均不命中静态规则
    assert not (hit_pids & fp_pids), f"benign long-tail triggered rules: {hit_pids & fp_pids}"
    compute_edge_features(db_path, feature_version="v3", persist=True, top_k_per_relation=0)

    # 真实 glm-5.3-flash 端到端工作流
    cfg = AppConfig()
    cfg.model.timeout_seconds = 60.0
    cfg.audit.max_feedback_rounds = 1
    budget = BudgetManager(cfg.budget, cfg.model, run_id="live_c32_roles")
    client = ModelClient.from_env(cfg.model, budget, use_mock=False)
    assert client.is_available, f"模型不可用: {client.unavailable_reason}"

    pred_out = tmp_path / "answers" / "BLIND-C32-ROLES" / "predict.json"
    run_db = tmp_path / "wf" / "run.sqlite"
    final_state = run_scenario_workflow(
        db_path,
        run_db,
        tmp_path / "wf" / "checkpoints.sqlite",
        model_client=client,
        run_id="live-c32-roles-01",
        config=cfg,
        max_seed_candidates=10,
        max_trace_steps=8,
        remaining_calls=18,
        prediction_output_path=pred_out,
        valid_physical_ids=set(idx_doc.keys()),
    )
    print("LIVE_C32_ROLES_STATS:", json.dumps(final_state.get("stats"), ensure_ascii=False))
    assert final_state["phase"] == "export_prediction"
    assert final_state["stats"]["usage_complete"] is True

    pred_doc = json.loads(pred_out.read_text(encoding="utf-8"))
    print("LIVE_C32_ROLES_PRED:", json.dumps(pred_doc, ensure_ascii=False))
    validate_prediction(pred_doc, valid_ids=set(idx_doc.keys()))
    parse_prediction(pred_doc, ta_evidence_limit=3)

    exported = set(pred_doc["physical_id_set"])
    # 核心验证 1：正常父进程 explorer.exe 启动用户下载目录恶意载荷边（pr-c32r-atk-01）必须成功导出（不再被误留在 CONTEXT）
    assert "pr-c32r-atk-01" in exported, f"initial payload spawn from explorer.exe was missed: {exported}"
    # 核心验证 2：DLL 侧载边与异常 C2 流均成功导出
    assert "pr-c32r-atk-02" in exported, f"DLL sideload was missed: {exported}"
    assert exported & {"pr-c32r-atk-03", "pr-c32r-atk-04", "pr-c32r-atk-05"}, f"C2 channel was missed: {exported}"
    # 核心验证 3：3 类良性长尾 0 FP
    assert not (exported & fp_pids), f"benign long-tail FPs exported: {exported & fp_pids}"

    # 校验 RunStore 记录了 C3-2 新版提示词（seed-v2 / trace-v3 / audit-v3）与一致账本
    with RunStore(run_db) as store:
        decs = store.list_decisions("live-c32-roles-01")
        pvers = {d["stage"]: d["prompt_version"] for d in decs}
        assert pvers.get("seed") == "seed-v2"
        if "trace" in pvers:
            assert pvers["trace"] == "trace-v3"
        if "audit" in pvers:
            assert pvers["audit"] == "audit-v3"
        run_row = store.get_run("live-c32-roles-01")
        assert run_row is not None
        assert int(run_row["budget"]["total_model_calls"]) == budget.get_scenario_ledger("BLIND-C32-ROLES").model_calls
