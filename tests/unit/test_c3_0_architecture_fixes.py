"""C3-0 确定性架构、工作流、审计与 Syslog 解析修复单元测试（纯通用合成数据，不依赖 A1—A3）。"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from submission_agent.provenance.agents.audit import (
    AuditAgent,
    AuditAgentIssue,
    AuditAgentOutput,
    AuditAttackStep,
)
from submission_agent.provenance.agents.model_client import (
    MockModelBackend,
    ModelClient,
    RawBackendReply,
)
from submission_agent.provenance.audit.deterministic import DeterministicAuditor
from submission_agent.provenance.audit.exporter import run_export_stage
from submission_agent.provenance.budget import BudgetManager
from submission_agent.provenance.config import FIXED_MODEL_NAME, AppConfig, AuditConfig, ModelConfig, TraceConfig
from submission_agent.provenance.ingestion.reader import RawRecord
from submission_agent.provenance.normalization.dedup import deduplicate_and_stitch
from submission_agent.provenance.normalization.entities import EntityRegistry
from submission_agent.provenance.normalization.parsers import parse_record
from submission_agent.provenance.storage.db import (
    create_secondary_indexes,
    init_schema,
    open_writer_connection,
    verify_and_finalize_db,
)
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.tracing.state_manager import (
    CausalLinkInput,
    MemberDecisionInput,
    TraceStateManager,
)
from submission_agent.provenance.workflow.nodes import WorkflowRuntime, make_nodes

SEC = 1_000_000
BASE_T = 1_740_000_000 * SEC


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _build_generic_c30_db(db_path: Path, *, num_extra_graphs: int = 16) -> set[str]:
    """构造通用盲测合成事实库：覆盖跨层网络流、文件版本边界、会话认证、损坏证据与 >12 子图场景。"""
    conn = open_writer_connection(db_path)
    init_schema(conn, enable_fts5=False)
    conn.executemany(
        "INSERT INTO meta(key, value) VALUES (?, ?);",
        [
            ("scenario_id", "BLIND-C30-UNIT"),
            ("build_id", "build-c30-unit"),
            ("fts5_enabled", "false"),
        ],
    )

    def add_ent(eid: int, etype: str, key: str, name: str, host_id: int | None = 1, attrs: dict | None = None) -> None:
        conn.execute(
            "INSERT INTO entities(entity_id, type, canonical_key, display_name, host_id, attrs_json) "
            "VALUES (?, ?, ?, ?, ?, ?);",
            (eid, etype, key, name, host_id, json.dumps(attrs or {})),
        )

    def add_proc(eid: int, pid: int, img: str, parent_id: int | None, start_us: int, end_us: int | None = None) -> None:
        add_ent(eid, "PROCESS", f"proc:1:{pid}:{eid}", img, 1, {"pid": pid})
        conn.execute(
            "INSERT INTO process_instances(entity_id, host_id, pid, start_us, end_us, image_key, parent_id, status) "
            "VALUES (?, 1, ?, ?, ?, ?, ?, 'RESOLVED');",
            (eid, pid, start_us, end_us, img.lower(), parent_id),
        )

    add_ent(1, "HOST", "host:srv-c30.internal", "srv-c30.internal", None)
    add_proc(2, 100, "launcher", None, BASE_T)
    add_proc(3, 200, "stage_runner", 2, BASE_T + 5 * SEC)
    add_proc(4, 200, "reused_pid_proc", 2, BASE_T + 500 * SEC)  # 同 PID 不同实例
    add_ent(5, "FILE", "file:1:/var/tmp/mod.so", "/var/tmp/mod.so", 1)
    add_ent(6, "SESSION", "sess:1:s-900:g1", "session:s-900", 1)
    add_ent(7, "USER", "user:1:ops", "ops", 1)
    # 主机侧 FLOW（无 Zeek UID）与 Zeek 侧 FLOW（同五元组，无 PROCESS 实体）
    add_ent(
        8,
        "FLOW",
        "flow:host:h1",
        "10.50.0.10:51234->198.51.100.77:8443",
        1,
        {"src_ip": "10.50.0.10", "src_port": 51234, "dst_ip": "198.51.100.77", "dst_port": 8443, "proto": "tcp"},
    )
    add_ent(9, "FLOW", "flow:zeek:s1:Cz1", "Cz1", None)
    add_ent(10, "FLOW", "flow:zeek:s1:Cz2", "Cz2", None)
    add_ent(11, "ENDPOINT", "ep:10.50.0.10:51234:tcp", "10.50.0.10:51234/tcp", None)
    add_ent(12, "ENDPOINT", "ep:198.51.100.77:8443:tcp", "198.51.100.77:8443/tcp", None)
    add_ent(13, "EVENT", "ev:tls:Cz1", "tls:Cz1", None)
    add_ent(14, "EVENT", "ev:tls:Cz2", "tls:Cz2", None)
    add_ent(15, "FILE", "file:1:/var/tmp/deleted.so", "/var/tmp/deleted.so", 1)

    conn.executemany(
        "INSERT INTO flows(flow_id, sensor, uid, src_ip, src_port, dst_ip, dst_port, proto, start_us, end_us, attrs_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}');",
        [
            (9, "s1", "Cz1", "10.50.0.10", 51234, "198.51.100.77", 8443, "tcp", BASE_T + 20 * SEC, BASE_T + 40 * SEC),
            (10, "s1", "Cz2", "10.50.0.99", 60000, "203.0.113.99", 443, "tcp", BASE_T + 20 * SEC, BASE_T + 40 * SEC),
        ],
    )
    conn.execute(
        "INSERT INTO file_versions(version_id, file_entity_id, version_index, start_us, last_write_us, deleted_us, evidence_ids_json) "
        "VALUES (1, 15, 1, ?, ?, ?, '[\"pr-c30-0110\"]');",
        (BASE_T + 5 * SEC, BASE_T + 5 * SEC, BASE_T + 15 * SEC),
    )

    # 核心边集合
    # 101: LOGIN (user 7 -> session 6)
    # 102: SPAWN (proc 2 -> proc 3, session_id=6)
    # 103: CREATE_FILE (proc 3 -> file 5)
    # 104: LOAD_MODULE (proc 3 -> file 5)
    # 105: CONNECT_ATTEMPT (proc 3 -> host flow 8, 5-tuple 10.50.0.10:51234->198.51.100.77:8443/tcp)
    # 106: NETWORK_CONNECT (Zeek ep 11 -> ep 12, flow_id=9, 无 PROCESS)
    # 107: TLS_HANDSHAKE (Zeek flow 9 -> ev 13, flow_id=9, 无 PROCESS)
    # 108: TLS_HANDSHAKE (Zeek flow 10 -> ev 14, flow_id=10, 冲突五元组)
    # 109: SPAWN (proc 2 -> proc 4, PID 复用不同实例)
    # 110: CREATE_FILE (proc 3 -> file 15, T+5s)
    # 111: LOAD_MODULE (proc 3 -> file 15, T+25s, 跨越 T+15s 的 DELETE_FILE 版本边界)
    # 112: WRITE_FILE 损坏证据（parse_status='ERROR', 越界路径）
    edges_spec: list[tuple[int, str, int, int, int, int | None, int | None, dict[str, Any], str, str]] = [
        (101, "LOGIN", 7, 6, BASE_T + 2 * SEC, 6, None, {}, "data/srv-c30/ecar.json", "OK"),
        (102, "SPAWN", 2, 3, BASE_T + 5 * SEC, 6, None, {"command_line": "stage_runner --fetch"}, "data/srv-c30/ecar.json", "OK"),
        (103, "CREATE_FILE", 3, 5, BASE_T + 10 * SEC, 6, None, {"file_path": "/var/tmp/mod.so"}, "data/srv-c30/ecar.json", "OK"),
        (104, "LOAD_MODULE", 3, 5, BASE_T + 15 * SEC, 6, None, {"file_path": "/var/tmp/mod.so"}, "data/srv-c30/ecar.json", "OK"),
        (
            105,
            "CONNECT_ATTEMPT",
            3,
            8,
            BASE_T + 20 * SEC,
            6,
            8,
            {"src_ip": "10.50.0.10", "src_port": 51234, "dst_ip": "198.51.100.77", "dst_port": 8443, "proto": "tcp"},
            "data/srv-c30/ecar.json",
            "OK",
        ),
        (
            106,
            "NETWORK_CONNECT",
            11,
            12,
            BASE_T + 20 * SEC,
            None,
            9,
            {"uid": "Cz1", "flow": {"src_ip": "10.50.0.10", "src_port": 51234, "dst_ip": "198.51.100.77", "dst_port": 8443, "proto": "tcp"}},
            "data/zeek/conn.json",
            "OK",
        ),
        (107, "TLS_HANDSHAKE", 9, 13, BASE_T + 21 * SEC, None, 9, {"uid": "Cz1", "established": True}, "data/zeek/ssl.json", "OK"),
        (108, "TLS_HANDSHAKE", 10, 14, BASE_T + 21 * SEC, None, 10, {"uid": "Cz2", "established": True}, "data/zeek/ssl.json", "OK"),
        (109, "SPAWN", 2, 4, BASE_T + 500 * SEC, None, None, {"command_line": "reused_pid_proc"}, "data/srv-c30/ecar.json", "OK"),
        (110, "CREATE_FILE", 3, 15, BASE_T + 5 * SEC, None, None, {"file_path": "/var/tmp/deleted.so"}, "data/srv-c30/ecar.json", "OK"),
        (111, "LOAD_MODULE", 3, 15, BASE_T + 25 * SEC, None, None, {"file_path": "/var/tmp/deleted.so"}, "data/srv-c30/ecar.json", "OK"),
        (112, "WRITE_FILE", 3, 5, BASE_T + 12 * SEC, None, None, {}, "../outside/bad.json", "ERROR"),
    ]

    # 额外独立边（200..200+num_extra_graphs-1）用于构造 >12 子图与 0 步噪声子图场景
    for idx in range(num_extra_graphs):
        eid = 200 + idx
        edges_spec.append(
            (
                eid,
                "READ_FILE",
                2,
                5,
                BASE_T + (100 + idx) * SEC,
                None,
                None,
                {"file_path": f"/var/log/item_{idx}.log"},
                "data/srv-c30/ecar.json",
                "OK",
            )
        )

    valid_pids: set[str] = set()
    for rec_idx, (eid, rel, subj, obj, ts, sess_id, flow_id, attrs, fp, pstatus) in enumerate(edges_spec, start=1):
        pid = f"pr-c30-{eid:04d}"
        raw_text = json.dumps({"edge": eid, "rel": rel}, separators=(",", ":"))
        conn.execute(
            "INSERT INTO raw_evidence(physical_id, filepath, record_index, source, host, observed_us, raw_text, raw_hash, parse_status) "
            "VALUES (?, ?, ?, ?, 'srv-c30.internal', ?, ?, ?, ?);",
            (pid, fp, rec_idx, "ZEEK" if fp.startswith("data/zeek/") else "ECAR", ts, raw_text, _sha(raw_text), pstatus),
        )
        conn.execute(
            "INSERT INTO edges(edge_id, relation, subject_id, object_id, start_us, end_us, observed_min_us, observed_max_us, "
            "precision_us, host_id, session_id, flow_id, outcome, resolution_status, attrs_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1000, 1, ?, ?, 'success', 'RESOLVED', ?);",
            (eid, rel, subj, obj, ts, ts, ts, ts, sess_id, flow_id, json.dumps(attrs)),
        )
        conn.execute(
            "INSERT INTO edge_evidence(edge_id, physical_id, role, match_strength, basis_json) "
            "VALUES (?, ?, 'DIRECT', 'EXACT', '{}');",
            (eid, pid),
        )
        conn.execute(
            "INSERT INTO edge_features(feature_version, edge_id, rule_score, rarity_score, context_score, rank_score, feature_json) "
            "VALUES ('v1', ?, 50.0, 50.0, 0.0, 50.0, '{}');",
            (eid,),
        )
        if pstatus == "OK":
            valid_pids.add(pid)

    # 事实库跨源缝合边：105 (ECAR CONNECT_ATTEMPT) --SAME_FLOW--> 106 (Zeek NETWORK_CONNECT) --SAME_FLOW--> 107 (Zeek TLS_HANDSHAKE)
    conn.executemany(
        "INSERT INTO edge_links(from_edge_id, to_edge_id, link_type, strength, basis_json) VALUES (?, ?, ?, ?, '{}');",
        [
            (105, 106, "SAME_FLOW", "STRONG"),
            (106, 107, "SAME_FLOW", "STRONG"),
        ],
    )

    conn.commit()
    create_secondary_indexes(conn)
    ok, errs = verify_and_finalize_db(conn)
    assert ok, errs
    conn.close()
    return valid_pids


def test_c30_1_unverified_seed_blocked_from_attack_and_promoted_on_causal_corroboration(tmp_path: Path) -> None:
    """C3-0 #1: SUSPICIOUS Seed 初始落盘为 DEFER 而非 ATTACK；孤立零因果 Seed 不导出，经 Trace 因果链证实后才晋升为 ATTACK。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    pred_path = tmp_path / "predict.json"
    valid_pids = _build_generic_c30_db(fact_db, num_extra_graphs=2)

    with ProvenanceRepository(fact_db) as repo, RunStore(run_db) as store:
        store.init_run(
            run_id="r-c30-1",
            scenario_id="BLIND-C30-UNIT",
            build_id="build-c30-unit",
            feature_version="v1",
            config_hash="cfg",
        )
        # 种子 1（200）：孤立无因果的 SUSPICIOUS 种子
        g_iso, _ = store.commit_seed_decision(
            run_id="r-c30-1",
            edge_id=200,
            verdict="SUSPICIOUS",
            confidence="HIGH",
            priority=92.0,
            hypothesis="isolated noisy seed",
            support_edge_ids=[],
            questions=[],
            reason="seed only",
            detection_basis={},
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v1",
            create_trace_tasks=True,
        )
        # 种子 2（104）：将在 Trace 阶段经有效因果链证实的 SUSPICIOUS 种子
        g_chain, tasks_chain = store.commit_seed_decision(
            run_id="r-c30-1",
            edge_id=104,
            verdict="SUSPICIOUS",
            confidence="HIGH",
            priority=95.0,
            hypothesis="module load from /var/tmp",
            support_edge_ids=[],
            questions=[],
            reason="seed suspicious",
            detection_basis={},
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v1",
            create_trace_tasks=True,
        )
        # 种子 3（201）：模拟旧版/异常库直接写了 ATTACK 但零因果且未经过 Trace/Audit 核验
        g_legacy, _ = store.commit_seed_decision(
            run_id="r-c30-1",
            edge_id=201,
            verdict="SUSPICIOUS",
            confidence="HIGH",
            priority=80.0,
            hypothesis="legacy direct attack",
            support_edge_ids=[],
            questions=[],
            reason="legacy seed",
            detection_basis={},
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v1",
            create_trace_tasks=True,
        )
        assert g_iso and g_chain and g_legacy

        # 刚提交 Seed 时，全部种子成员必须是 DEFER，绝不直接落盘为 ATTACK
        assert store.list_graph_members(g_iso)[0]["role"] == "DEFER"
        assert store.list_graph_members(g_chain)[0]["role"] == "DEFER"

        # 人为把 g_legacy 的 201 写回 stage=seed 的 ATTACK，验证 exporter.py 兜底拦截孤立零因果 Seed
        seed_dec_id = store.record_decision(
            run_id="r-c30-1",
            stage="seed",
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v1",
            input_refs={},
            output={},
            operation_key="seed:legacy:201",
        )
        with store._conn:  # noqa: SLF001
            store._conn.execute(  # noqa: SLF001
                "UPDATE graph_members SET role = 'ATTACK', decision_id = ? WHERE graph_id = ? AND edge_id = 201;",
                (seed_dec_id, g_legacy),
            )

        # Trace 证实 103 (CREATE_FILE) 为 ATTACK 并建立 STRONG 因果链 103 -> 104 -> 自动证实种子 104 为 ATTACK
        mgr = TraceStateManager(repo, store, run_id="r-c30-1")
        mgr.commit_step(
            task_id=tasks_chain[0],
            model=FIXED_MODEL_NAME,
            prompt_version="trace-v2",
            input_refs={},
            output_payload={},
            member_updates=[MemberDecisionInput(edge_id=103, role="ATTACK", confidence="HIGH", reason="dropped payload")],
            causal_links=[
                CausalLinkInput(
                    from_edge_id=103,
                    to_edge_id=104,
                    link_type="FILE_EXECUTION",
                    strength="STRONG",
                    evidence_ids=["pr-c30-0103", "pr-c30-0104"],
                    reason="created then loaded",
                )
            ],
            next_tasks=[],
        )
        chain_roles = {m["edge_id"]: m["role"] for m in store.list_graph_members(g_chain)}
        assert chain_roles[103] == "ATTACK"
        assert chain_roles[104] == "ATTACK"

    bundle = run_export_stage(
        fact_db,
        run_db,
        run_id="r-c30-1",
        valid_physical_ids=valid_pids,
        prediction_output_path=pred_path,
    )
    exported_ids = set(bundle.prediction.physical_id_set)
    assert "pr-c30-0103" in exported_ids
    assert "pr-c30-0104" in exported_ids
    assert "pr-c30-0200" not in exported_ids
    assert "pr-c30-0201" not in exported_ids
    assert bundle.attack_graph.prediction_summary["unverified_isolated_seeds_excluded"] == 1


def test_c30_2_and_3_audit_over_12_graphs_filters_reject_and_supports_promote_to_attack(tmp_path: Path) -> None:
    """C3-0 #2 & #3: 超过 12 个子图时优先排序+自动分批 100% 覆盖 ATTACK 图、过滤未引用 REJECT 防 NOOP、支持受控 PROMOTE_TO_ATTACK 并拦截硬错误晋升。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    pred_path = tmp_path / "predict.json"
    valid_pids = _build_generic_c30_db(fact_db, num_extra_graphs=16)

    cfg = AppConfig(audit=AuditConfig(graphs_per_batch=6, max_batches_per_round=4))
    budget = BudgetManager(cfg.budget, cfg.model)

    with ProvenanceRepository(fact_db) as repo, RunStore(run_db) as store:
        store.init_run(
            run_id="r-c30-23",
            scenario_id="BLIND-C30-UNIT",
            build_id="build-c30-unit",
            feature_version="v1",
            config_hash=cfg.config_hash(),
        )
        # 先创建 14 个低优先级噪声图（graph_id 1..14）
        noise_gids: list[int] = []
        for idx in range(14):
            gid, _ = store.commit_seed_decision(
                run_id="r-c30-23",
                edge_id=200 + idx,
                verdict="UNCERTAIN",
                confidence="LOW",
                priority=20.0 + idx * 0.1,
                hypothesis="low noise",
                support_edge_ids=[],
                questions=[],
                reason="noise",
                detection_basis={},
                model=FIXED_MODEL_NAME,
                prompt_version="seed-v1",
                create_trace_tasks=True,
            )
            assert gid is not None
            noise_gids.append(gid)

        # 第 15 号子图（落在旧逻辑 graphs[:12] 之外！）：含已确认 ATTACK 边 103、被误压在 CONTEXT 的直接攻击边 102、
        # 未引用的 REJECT 噪声边 215，以及带损坏证据的 DEFER 边 112
        g_core, t_core = store.commit_seed_decision(
            run_id="r-c30-23",
            edge_id=104,
            verdict="SUSPICIOUS",
            confidence="HIGH",
            priority=95.0,
            hypothesis="core attack graph beyond index 12",
            support_edge_ids=[],
            questions=[],
            reason="core seed",
            detection_basis={},
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v1",
            create_trace_tasks=True,
        )
        assert g_core is not None and g_core > 12
        mgr = TraceStateManager(repo, store, run_id="r-c30-23")
        mgr.commit_step(
            task_id=t_core[0],
            model=FIXED_MODEL_NAME,
            prompt_version="trace-v2",
            input_refs={},
            output_payload={},
            member_updates=[
                MemberDecisionInput(edge_id=102, role="CONTEXT", confidence="HIGH", reason="initial payload spawn"),
                MemberDecisionInput(edge_id=103, role="ATTACK", confidence="HIGH", reason="payload drop"),
                MemberDecisionInput(edge_id=215, role="REJECT", confidence="LOW", reason="unrelated log read"),
                MemberDecisionInput(edge_id=112, role="DEFER", confidence="LOW", reason="corrupted evidence"),
            ],
            causal_links=[
                CausalLinkInput(
                    from_edge_id=102,
                    to_edge_id=103,
                    link_type="PROCESS_ACTIVITY",
                    strength="STRONG",
                    evidence_ids=["pr-c30-0102", "pr-c30-0103"],
                    reason="spawned process dropped payload",
                ),
                CausalLinkInput(
                    from_edge_id=103,
                    to_edge_id=104,
                    link_type="FILE_EXECUTION",
                    strength="STRONG",
                    evidence_ids=["pr-c30-0103", "pr-c30-0104"],
                    reason="dropped payload loaded",
                ),
            ],
            next_tasks=[],
        )

        det_report = DeterministicAuditor(
            repo, store, run_id="r-c30-23", valid_physical_ids=valid_pids
        ).audit(audit_round=1)

        # 1) 验证独立载荷排序与 REJECT 过滤：第 15 号核心图必须排在首位，且未引用的 REJECT 边 215 被过滤掉
        dummy_client = ModelClient.from_env(cfg.model, budget, use_mock=True)
        agent = AuditAgent(
            repo=repo,
            run_store=store,
            model_client=dummy_client,
            config=cfg,
            run_id="r-c30-23",
            valid_physical_ids=valid_pids,
        )
        ordered, _, _, _, must_audit = agent._prioritize_graphs_for_audit(det_report)  # noqa: SLF001
        assert ordered[0]["graph_id"] == g_core
        assert g_core in must_audit

        payload, _, _, _ = agent.build_independent_payload(det_report, graphs_subset=ordered[:6])
        assert payload["graphs"][0]["graph_id"] == g_core
        g_core_member_ids = {m["edge_id"] for m in payload["graphs"][0]["members"]}
        assert {102, 103, 104} <= g_core_member_ids
        assert 215 not in g_core_member_ids  # 已 REJECT 且非硬错误/非因果端点，不送给 Audit 浪费配额

        # 2) 验证 apply_agent_output：合法 CONTEXT 边 102 晋升为 ATTACK 且同步 attack_steps；损坏边 112 被硬拦截
        _, allowed_gids, allowed_eids, allowed_pids = agent.build_independent_payload(det_report)
        agent_out = AuditAgentOutput(
            verdict="PARTIAL",
            summary="promote verified payload launch and block bad evidence",
            issues=[
                AuditAgentIssue(
                    type="PROMOTE_DIRECT_ATTACK",
                    severity="HIGH",
                    graph_id=g_core,
                    edge_ids=[102],
                    evidence_ids=["pr-c30-0102"],
                    reason="direct malicious payload execution",
                    action="PROMOTE_TO_ATTACK",
                ),
                AuditAgentIssue(
                    type="TRY_PROMOTE_CORRUPTED",
                    severity="HIGH",
                    graph_id=g_core,
                    edge_ids=[112],
                    evidence_ids=["pr-c30-0112"],
                    reason="should be blocked by raw evidence verifier",
                    action="PROMOTE_TO_ATTACK",
                ),
            ],
            attack_steps=[
                AuditAttackStep(
                    step_id="S1",
                    tactic="TA0002",
                    edge_ids=[102],
                    evidence_ids=["pr-c30-0102"],
                    confidence="HIGH",
                    description="malicious stage runner launch",
                ),
                AuditAttackStep(
                    step_id="S2",
                    tactic="TA0003",
                    edge_ids=[103, 104],
                    evidence_ids=["pr-c30-0103", "pr-c30-0104"],
                    confidence="HIGH",
                    description="payload drop and load",
                ),
            ],
        )
        dec_id = store.record_decision(
            run_id="r-c30-23",
            stage="audit_agent",
            model=FIXED_MODEL_NAME,
            prompt_version=agent.prompt_version,
            input_refs={},
            output={},
            operation_key="audit:test:r1",
        )
        apply_res = agent.apply_agent_output(
            det_report=det_report,
            agent_output=agent_out,
            allowed_graph_ids=allowed_gids,
            allowed_edge_ids=allowed_eids,
            allowed_physical_ids=allowed_pids,
            decision_id=dec_id,
            seen_requery_keys=set(),
            seen_reseed_keys=set(),
        )
        assert apply_res.promoted_to_attack == 1
        assert any(r["action"] == "PROMOTE_TO_ATTACK" and r.get("edge_id") == 112 for r in apply_res.rejected_actions)
        # 晋升的 102 的证据必须在同一轮 attack_steps 中保留（不被旧 det_report 剔除）
        s1_step = next(s for s in apply_res.attack_steps if s["step_id"] == "S1")
        assert s1_step["evidence_ids"] == ["pr-c30-0102"]

        roles_after = {m["edge_id"]: m["role"] for m in store.list_graph_members(g_core)}
        assert roles_after[102] == "ATTACK"
        assert roles_after[112] == "DEFER"

    # 3) 重新硬校验并导出：晋升后的 102 同时进入 ta_physical_ids 与 physical_id_set
    bundle = run_export_stage(
        fact_db,
        run_db,
        run_id="r-c30-23",
        valid_physical_ids=valid_pids,
        audit_attack_steps=apply_res.attack_steps,
        prediction_output_path=pred_path,
    )
    assert "pr-c30-0102" in bundle.prediction.physical_id_set
    assert "pr-c30-0102" in bundle.prediction.ta_physical_ids.get("TA0002", [])
    assert "pr-c30-0112" not in bundle.prediction.physical_id_set


def test_c30_4_cross_layer_causal_links_allowed_while_true_conflicts_blocked(tmp_path: Path) -> None:
    """C3-0 #4: 跨层连接（PROCESS_INITIATED_FLOW / SESSION_AUTH / FILE_EXECUTION）不再误报 INVALID_ENTITY；
    纯进程同实例冲突、五元组冲突与跨 DELETE_FILE 版本冲突仍精确拦截为硬错误。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    valid_pids = _build_generic_c30_db(fact_db, num_extra_graphs=1)

    with ProvenanceRepository(fact_db) as repo, RunStore(run_db) as store:
        # 场景 A：合法跨层链（LOGIN->SPAWN SESSION_AUTH, SPAWN->CREATE_FILE, CREATE_FILE->LOAD_MODULE FILE_EXECUTION,
        # CONNECT_ATTEMPT->TLS_HANDSHAKE PROCESS_INITIATED_FLOW 跨 2 跳 SAME_FLOW）
        store.init_run(
            run_id="r-c30-4-clean",
            scenario_id="BLIND-C30-UNIT",
            build_id="build-c30-unit",
            feature_version="v1",
            config_hash="cfg",
        )
        g_ok, t_ok = store.commit_seed_decision(
            run_id="r-c30-4-clean",
            edge_id=105,
            verdict="SUSPICIOUS",
            confidence="HIGH",
            priority=90.0,
            hypothesis="cross-layer chain",
            support_edge_ids=[],
            questions=[],
            reason="seed",
            detection_basis={},
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v1",
            create_trace_tasks=True,
        )
        assert g_ok is not None
        mgr_ok = TraceStateManager(repo, store, run_id="r-c30-4-clean")
        mgr_ok.commit_step(
            task_id=t_ok[0],
            model=FIXED_MODEL_NAME,
            prompt_version="trace-v2",
            input_refs={},
            output_payload={},
            member_updates=[
                MemberDecisionInput(edge_id=101, role="CONTEXT", confidence="HIGH", reason="session login"),
                MemberDecisionInput(edge_id=102, role="ATTACK", confidence="HIGH", reason="spawn in session"),
                MemberDecisionInput(edge_id=103, role="ATTACK", confidence="HIGH", reason="create file"),
                MemberDecisionInput(edge_id=104, role="ATTACK", confidence="HIGH", reason="load file"),
                MemberDecisionInput(edge_id=106, role="ATTACK", confidence="HIGH", reason="zeek conn"),
                MemberDecisionInput(edge_id=107, role="ATTACK", confidence="HIGH", reason="zeek tls"),
            ],
            causal_links=[
                CausalLinkInput(from_edge_id=101, to_edge_id=102, link_type="SESSION_AUTH", strength="STRONG", evidence_ids=["pr-c30-0101"]),
                CausalLinkInput(from_edge_id=103, to_edge_id=104, link_type="FILE_EXECUTION", strength="STRONG", evidence_ids=["pr-c30-0103"]),
                CausalLinkInput(from_edge_id=105, to_edge_id=106, link_type="PROCESS_INITIATED_FLOW", strength="STRONG", evidence_ids=["pr-c30-0105", "pr-c30-0106"]),
                CausalLinkInput(from_edge_id=105, to_edge_id=107, link_type="PROCESS_INITIATED_FLOW", strength="STRONG", evidence_ids=["pr-c30-0105", "pr-c30-0107"]),
            ],
            next_tasks=[],
        )
        rep_ok = DeterministicAuditor(repo, store, run_id="r-c30-4-clean", valid_physical_ids=valid_pids).audit()
        assert "INVALID_ENTITY" not in rep_ok.finding_counts
        assert "WEAK_LINK" not in rep_ok.finding_counts
        assert rep_ok.invalid_link_ids == []
        assert rep_ok.status in ("PASS", "PARTIAL")

        # 场景 B：三类真实硬错误必须继续拦截
        store.init_run(
            run_id="r-c30-4-bad",
            scenario_id="BLIND-C30-UNIT",
            build_id="build-c30-unit",
            feature_version="v1",
            config_hash="cfg",
        )
        g_bad, t_bad = store.commit_seed_decision(
            run_id="r-c30-4-bad",
            edge_id=105,
            verdict="SUSPICIOUS",
            confidence="HIGH",
            priority=90.0,
            hypothesis="bad links",
            support_edge_ids=[],
            questions=[],
            reason="seed",
            detection_basis={},
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v1",
            create_trace_tasks=True,
        )
        assert g_bad is not None
        mgr_bad = TraceStateManager(repo, store, run_id="r-c30-4-bad")
        mgr_bad.commit_step(
            task_id=t_bad[0],
            model=FIXED_MODEL_NAME,
            prompt_version="trace-v2",
            input_refs={},
            output_payload={},
            member_updates=[
                MemberDecisionInput(edge_id=108, role="ATTACK", confidence="HIGH", reason="wrong flow"),
                MemberDecisionInput(edge_id=109, role="ATTACK", confidence="HIGH", reason="reused pid"),
                MemberDecisionInput(edge_id=110, role="ATTACK", confidence="HIGH", reason="create deleted file"),
                MemberDecisionInput(edge_id=111, role="ATTACK", confidence="HIGH", reason="load after delete"),
            ],
            causal_links=[
                # 1) 冲突五元组跨层流连接（105 -> 108）
                CausalLinkInput(from_edge_id=105, to_edge_id=108, link_type="PROCESS_INITIATED_FLOW", strength="STRONG", evidence_ids=["pr-c30-0105"]),
                # 2) 纯进程同实例冲突（105 是 proc 3，109 是 proc 4）
                CausalLinkInput(from_edge_id=105, to_edge_id=109, link_type="PROCESS_LIFECYCLE", strength="STRONG", evidence_ids=["pr-c30-0105"]),
                # 3) 跨越 DELETE_FILE 版本边界（110 T+5s -> deleted T+15s -> 111 T+25s）
                CausalLinkInput(from_edge_id=110, to_edge_id=111, link_type="FILE_EXECUTION", strength="STRONG", evidence_ids=["pr-c30-0110"]),
            ],
            next_tasks=[],
        )
        rep_bad = DeterministicAuditor(repo, store, run_id="r-c30-4-bad", valid_physical_ids=valid_pids).audit()
        assert rep_bad.status == "FAILED"
        invalid_entity_findings = [f for f in rep_bad.findings if f.rule_id == "INVALID_ENTITY"]
        assert len(invalid_entity_findings) == 3
        assert len(rep_bad.invalid_link_ids) == 3


def test_c30_5_commit_audit_reseed_does_not_swallow_requery_step_expansion(tmp_path: Path) -> None:
    """C3-0 #5: 同轮同时触发 RESEED + REQUERY 且 trace_steps_done >= max_trace_steps 时，必须同步扩容 max_trace_steps。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    _build_generic_c30_db(fact_db, num_extra_graphs=1)

    cfg = AppConfig()
    budget = BudgetManager(cfg.budget, cfg.model)
    client = ModelClient.from_env(cfg.model, budget, use_mock=True)

    with ProvenanceRepository(fact_db) as repo, RunStore(run_db) as store:
        store.init_run(
            run_id="r-c30-5",
            scenario_id="BLIND-C30-UNIT",
            build_id="build-c30-unit",
            feature_version="v1",
            config_hash=cfg.config_hash(),
        )
        rt = WorkflowRuntime(
            db_path=fact_db,
            repo=repo,
            run_store=store,
            model_client=client,
            config=cfg,
            run_id="r-c30-5",
            max_trace_steps=40,
        )
        nodes = make_nodes(rt)
        res = nodes["commit_audit"](
            {
                "run_id": "r-c30-5",
                "audit_round": 0,
                "remaining_calls": 20,
                "trace_steps_done": 40,
                "max_trace_steps": 40,
                "stop_reason": "MAX_TRACE_STEPS_REACHED",
                "audit_agent_output": {
                    "status": "PARTIAL",
                    "stop_reason": "COMPLETE",
                    "skipped_model": False,
                    "removed_from_attack": 0,
                    "kept_as_context": 0,
                    "promoted_to_attack": 1,
                    "requery_enqueued": 3,
                    "reseed_requests": [{"pool": "NETWORK", "filters": {}, "dedup_key": "rs-1", "reason": "gap"}],
                },
            }
        )
        assert res["next_route"] == "seed"
        assert len(res["pending_reseed_requests"]) == 1
        # 必须同步扩容 max_trace_steps（40 + min(3 + 1*8, 14) = 51），而不是维持 40 导致回跳后立刻空转！
        assert res["max_trace_steps"] == 51
        assert res["stop_reason"] is None
        assert rt.last_audit_report is None  # promoted_to_attack > 0 必须失效缓存


def test_c30_6_trace_scheduler_prioritizes_audit_requery_and_core_chain_depth(tmp_path: Path) -> None:
    """C3-0 #6: Audit REQUERY 高优通道不被 0 步噪声图饿死（且不受单图限额阻断）；已建强因果链的核心图先获深挖配额。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    _build_generic_c30_db(fact_db, num_extra_graphs=6)

    with ProvenanceRepository(fact_db) as repo, RunStore(run_db) as store:
        store.init_run(
            run_id="r-c30-6",
            scenario_id="BLIND-C30-UNIT",
            build_id="build-c30-unit",
            feature_version="v1",
            config_hash="cfg",
        )
        # 创建 5 个 0 步低优噪声子图
        for idx in range(5):
            store.commit_seed_decision(
                run_id="r-c30-6",
                edge_id=200 + idx,
                verdict="UNCERTAIN",
                confidence="LOW",
                priority=30.0,
                hypothesis="noise",
                support_edge_ids=[],
                questions=[],
                reason="noise",
                detection_basis={},
                model=FIXED_MODEL_NAME,
                prompt_version="seed-v1",
                create_trace_tasks=True,
            )
        # 创建 1 个核心子图 g_core（edge 104），已执行 1 步并建立了强因果链 103 -> 104
        g_core, core_tasks = store.commit_seed_decision(
            run_id="r-c30-6",
            edge_id=104,
            verdict="SUSPICIOUS",
            confidence="HIGH",
            priority=90.0,
            hypothesis="core chain",
            support_edge_ids=[],
            questions=[],
            reason="core",
            detection_basis={},
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v1",
            create_trace_tasks=True,
        )
        assert g_core is not None
        mgr = TraceStateManager(
            repo,
            store,
            run_id="r-c30-6",
            config=TraceConfig(max_depth=6, max_tasks=50, core_graph_depth_quota=3),
            max_tasks_per_graph=2,
        )
        # g_core 第 1 步建立强因果链 103 -> 104
        first = mgr.pop_next_task()
        assert first is not None and first["graph_id"] == g_core
        mgr.commit_step(
            task_id=first["task_id"],
            model=FIXED_MODEL_NAME,
            prompt_version="trace-v2",
            input_refs={},
            output_payload={},
            member_updates=[MemberDecisionInput(edge_id=103, role="ATTACK", confidence="HIGH", reason="drop")],
            causal_links=[
                CausalLinkInput(
                    from_edge_id=103,
                    to_edge_id=104,
                    link_type="FILE_EXECUTION",
                    strength="STRONG",
                    evidence_ids=["pr-c30-0103"],
                    reason="drop then load",
                )
            ],
            next_tasks=[],
        )

        # 第 2 次弹出：虽然有 5 个 0 步噪声图，但 g_core 已建强因果链且 tasks_executed=1 < quota(3)，必须继续深挖 g_core！
        second = mgr.pop_next_task()
        assert second is not None and second["graph_id"] == g_core
        mgr.commit_step(
            task_id=second["task_id"],
            model=FIXED_MODEL_NAME,
            prompt_version="trace-v2",
            input_refs={},
            output_payload={},
            member_updates=[MemberDecisionInput(edge_id=105, role="ATTACK", confidence="HIGH", reason="c2")],
            causal_links=[],
            next_tasks=[],
        )
        # 此时 g_core tasks_executed=2 已达 max_tasks_per_graph=2；再注入 1 条 Audit 定向 REQUERY
        req_tid, req_err = mgr.enqueue_task(
            graph_id=g_core,
            anchor_edge_id=105,
            direction="forward",
            template="FLOW_CONTEXT",
            depth=1,
            priority=95.0,
            task_source="audit_requery",
        )
        assert req_tid is not None and req_err is None
        store.reactivate_graph_for_requery(run_id="r-c30-6", graph_id=g_core)

        # 第 3 次弹出：Audit REQUERY 高优通道必须立即出队，不被 5 个 0 步噪声图或 max_tasks_per_graph=2 饿死！
        third = mgr.pop_next_task()
        assert third is not None
        assert third["task_id"] == req_tid
        assert third["task_source"] == "audit_requery"


def test_c30_7a_syslog_login_pam_parsing_and_ecar_cross_source_dedup() -> None:
    """C3-0 #7a: parse_syslog 覆盖 login 与通用 pam_unix(<svc>:session/:auth)，并打通与 ECAR LOGIN/LOGOUT 跨源对齐。"""
    # 1) app_name="login" 的 pam_unix(login:session) 打开与关闭
    raw_open = RawRecord(
        filepath="data/srv-lnx-99/syslog.log",
        record_index=1,
        source="SYSLOG",
        raw_text="<86>1 2025-03-01T10:00:01.000000Z srv-lnx-99 login 4321 - - pam_unix(login:session): session opened for user alice(uid=1001) by LOGIN(uid=0)",
        physical_ids=["pr-sys-login-open"],
    )
    raw_close = RawRecord(
        filepath="data/srv-lnx-99/syslog.log",
        record_index=2,
        source="SYSLOG",
        raw_text="<86>1 2025-03-01T10:05:01.000000Z srv-lnx-99 login 4321 - - pam_unix(login:session): session closed for user alice",
        physical_ids=["pr-sys-login-close"],
    )
    # 2) 其他任意 PAM 服务（如 su）的通用 pam_unix(<svc>:session) 与认证失败
    raw_su_open = RawRecord(
        filepath="data/srv-lnx-99/syslog.log",
        record_index=3,
        source="SYSLOG",
        raw_text="<86>1 2025-03-01T10:02:00.000000Z srv-lnx-99 su 5555 - - pam_unix(su-l:session): session opened for user root(uid=0) by alice(uid=1001)",
        physical_ids=["pr-sys-su-open"],
    )
    raw_pam_fail = RawRecord(
        filepath="data/srv-lnx-99/syslog.log",
        record_index=4,
        source="SYSLOG",
        raw_text="<85>1 2025-03-01T10:00:00.000000Z srv-lnx-99 login 4321 - - pam_unix(login:auth): authentication failure; logname= uid=0 euid=0 tty=/dev/tty1 ruser= rhost=10.9.9.9 user=alice",
        physical_ids=["pr-sys-auth-fail"],
    )
    # 3) 同主机同用户在 1 秒内的 ECAR USER_SESSION/LOGIN 与 LOGOUT（应与 Syslog 跨源对齐合并并保留全部 physical_id）
    ecar_login_ts_ms = 1740823201500  # 2025-03-01T10:00:01.500Z
    ecar_logout_ts_ms = 1740823501400  # 2025-03-01T10:05:01.400Z
    raw_ecar_login = RawRecord(
        filepath="data/srv-lnx-99/ecar.json",
        record_index=1,
        source="ECAR",
        raw_text=json.dumps(
            {
                "id": "ecar-l1",
                "hostname": "srv-lnx-99",
                "timestamp_ms": ecar_login_ts_ms,
                "object": "USER_SESSION",
                "action": "LOGIN",
                "objectID": "ecar-sess-4321",
                "principal": "alice",
                "properties": {"outcome": "success", "session_id": "4321"},
            }
        ),
        physical_ids=["pr-ecar-login"],
    )
    raw_ecar_logout = RawRecord(
        filepath="data/srv-lnx-99/ecar.json",
        record_index=2,
        source="ECAR",
        raw_text=json.dumps(
            {
                "id": "ecar-l2",
                "hostname": "srv-lnx-99",
                "timestamp_ms": ecar_logout_ts_ms,
                "object": "USER_SESSION",
                "action": "LOGOUT",
                "objectID": "ecar-sess-4321",
                "principal": "alice",
                "properties": {"session_id": "4321"},
            }
        ),
        physical_ids=["pr-ecar-logout"],
    )

    c_open = parse_record(raw_open)
    c_close = parse_record(raw_close)
    c_su = parse_record(raw_su_open)
    c_fail = parse_record(raw_pam_fail)
    c_ecar_in = parse_record(raw_ecar_login)
    c_ecar_out = parse_record(raw_ecar_logout)

    assert c_open[0].relation == "LOGIN" and c_open[0].subject_hint["username"] == "alice"
    assert c_open[0].object_hint["type"] == "SESSION" and c_open[0].object_hint.get("session_id")
    assert c_close[0].relation == "LOGOUT" and c_close[0].subject_hint["type"] == "SESSION"
    assert c_su[0].relation == "LOGIN" and c_su[0].attributes["pam_service"] == "su-l"
    assert c_fail[0].relation == "LOGIN_FAILED" and c_fail[0].attributes["src_ip"] == "10.9.9.9"

    registry = EntityRegistry()
    resolved, _ = registry.resolve_all(
        [*c_open, *c_close, *c_su, *c_fail, *c_ecar_in, *c_ecar_out],
        scenario_id="BLIND-C30-PAM",
    )
    dedup = deduplicate_and_stitch(resolved, registry, scenario_id="BLIND-C30-PAM")
    assert dedup.report.physical_id_retention_rate == 1.0

    # 验证 SYSLOG pam_unix(login:session) 与 ECAR LOGIN/LOGOUT 均成功跨源合并并保留全部证据 ID
    login_edges = [e for e in dedup.edges if e.relation == "LOGIN"]
    logout_edges = [e for e in dedup.edges if e.relation == "LOGOUT"]
    merged_login = [
        e
        for e in login_edges
        if {"pr-ecar-login", "pr-sys-login-open"} <= {ev.physical_id for ev in e.evidence}
    ]
    merged_logout = [
        e
        for e in logout_edges
        if {"pr-ecar-logout", "pr-sys-login-close"} <= {ev.physical_id for ev in e.evidence}
    ]
    assert len(merged_login) == 1
    assert len(merged_logout) == 1
    # 合并后的 LOGIN 与 LOGOUT 绑定到同一 ECAR SESSION 实例
    assert merged_login[0].object_id == merged_logout[0].subject_id


def test_c30_7b_model_calls_count_aligned_with_retries_and_budget_ledger() -> None:
    """C3-0 #7b: ModelClient 内部重试产生的 api_calls 精确回传，与 BudgetManager 账本完全一致。"""
    cfg = AppConfig(model=ModelConfig(retries=1))
    budget = BudgetManager(cfg.budget, cfg.model)
    attempts = {"n": 0}

    def flaky_json(_msgs: list[dict[str, str]], _mt: int, _eff: str) -> RawBackendReply:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return RawBackendReply(content="{bad json", prompt_tokens=50, completion_tokens=10)
        return RawBackendReply(content='{"ok": true}', prompt_tokens=50, completion_tokens=12)

    client = ModelClient.from_env(cfg.model, budget, mock_backend=MockModelBackend(flaky_json))
    resp = client.complete_json(scenario="BLIND-CALLS", messages=[{"role": "user", "content": "hi"}])
    assert resp.ok is True
    assert resp.usage.api_calls == 2
    assert budget.get_scenario_ledger("BLIND-CALLS").model_calls == 2
