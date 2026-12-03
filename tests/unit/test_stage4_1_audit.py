"""阶段 4.1：通用盲测合成图上的确定性审计与证据级导出硬门槛。"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from submission_agent.provenance.agents.model_client import ModelClient
from submission_agent.provenance.audit.deterministic import DeterministicAuditor
from submission_agent.provenance.audit.evidence import RawEvidenceVerifier
from submission_agent.provenance.budget import BudgetManager
from submission_agent.provenance.config import AppConfig
from submission_agent.provenance.storage.db import (
    create_secondary_indexes,
    init_schema,
    open_writer_connection,
    verify_and_finalize_db,
)
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.workflow.nodes import WorkflowRuntime, make_nodes

SEC = 1_000_000
BASE_T = 1_730_000_000 * SEC
RUN_ID = "blind-audit-q7"


def _raw_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _build_blind_audit_db(db_path: Path) -> None:
    """包含 PID 复用、独立用户活动与坏证据，名称和语义均不来自训练场景。"""
    conn = open_writer_connection(db_path)
    init_schema(conn, enable_fts5=False)
    conn.executemany(
        "INSERT INTO meta(key, value) VALUES (?, ?);",
        [("scenario_id", "BLIND-AUDIT-Q7"), ("build_id", "build-audit-q7"), ("fts5_enabled", "false")],
    )

    def entity(eid: int, etype: str, name: str, host_id: int | None = 1) -> None:
        conn.execute(
            "INSERT INTO entities(entity_id, type, canonical_key, display_name, host_id, attrs_json) "
            "VALUES (?, ?, ?, ?, ?, '{}');",
            (eid, etype, f"{etype.lower()}:{name}", name, host_id),
        )

    entity(1, "HOST", "node-q7.internal", None)
    entity(2, "PROCESS", "daemon-old")
    entity(3, "PROCESS", "daemon-new")
    entity(4, "PROCESS", "launcher")
    entity(5, "USER", "root")
    entity(6, "FILE", "/var/tmp/shared.bin")
    entity(7, "FLOW", "10.8.0.7:40000->192.0.2.8:443")
    entity(8, "AUTH_ATTEMPT", "attempt-q7")
    entity(9, "COMMAND", "command-q7")
    entity(10, "FILE", "/var/tmp/other.dat")
    conn.executemany(
        "INSERT INTO process_instances(entity_id, host_id, pid, start_us, end_us, image_key, parent_id, status) "
        "VALUES (?, 1, ?, ?, ?, ?, 4, 'RESOLVED');",
        [
            (2, 77, BASE_T, BASE_T + 40 * SEC, "daemon-old",),
            (3, 77, BASE_T + 100 * SEC, None, "daemon-new"),
            (4, 300, BASE_T - 10 * SEC, None, "launcher"),
        ],
    )
    conn.execute(
        "INSERT INTO flows(flow_id, sensor, uid, src_ip, src_port, dst_ip, dst_port, proto, start_us, end_us) "
        "VALUES (7, 'sensor-q7', 'C-q7', '10.8.0.7', 40000, '192.0.2.8', 443, 'tcp', ?, ?);",
        (BASE_T, BASE_T + 200 * SEC),
    )

    edges = [
        (101, "SPAWN", 4, 2, BASE_T + SEC, None),
        (102, "CONNECT", 2, 7, BASE_T + 10 * SEC, 7),
        (103, "CONNECT", 3, 7, BASE_T + 110 * SEC, 7),
        (104, "WRITE_FILE", 4, 6, BASE_T + 20 * SEC, None),
        (105, "READ_FILE", 4, 6, BASE_T + 30 * SEC, None),
        (106, "SPAWN", 4, 3, BASE_T + 101 * SEC, None),
        (107, "AUTH_FAILURE", 5, 8, BASE_T + 5 * SEC, None),
        (108, "EXEC_COMMAND_OBSERVED", 5, 9, BASE_T + 6 * SEC, None),
        (109, "READ_FILE", 4, 10, BASE_T + 50 * SEC, None),
    ]
    for eid, relation, subject, obj, timestamp, flow_id in edges:
        physical_id = f"pr-q7-{eid:04d}"
        raw_text = json.dumps({"event": eid}, separators=(",", ":"))
        filepath = "../outside.json" if eid == 104 else "data/node-q7/events.json"
        parse_status = "ERROR" if eid == 104 else "OK"
        conn.execute(
            "INSERT INTO raw_evidence(physical_id, filepath, record_index, source, observed_us, "
            "raw_text, raw_hash, parse_status) VALUES (?, ?, ?, 'ECAR', ?, ?, ?, ?);",
            (physical_id, filepath, eid, timestamp, raw_text, _raw_hash(raw_text), parse_status),
        )
        conn.execute(
            "INSERT INTO edges(edge_id, relation, subject_id, object_id, start_us, end_us, "
            "observed_min_us, observed_max_us, precision_us, host_id, flow_id, outcome, "
            "resolution_status, attrs_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1000, 1, ?, "
            "'unknown', 'RESOLVED', '{}');",
            (eid, relation, subject, obj, timestamp, timestamp, timestamp, timestamp, flow_id),
        )
        conn.execute(
            "INSERT INTO edge_evidence(edge_id, physical_id, role, match_strength, basis_json) "
            "VALUES (?, ?, 'DIRECT', 'EXACT', '{}');",
            (eid, physical_id),
        )
        conn.execute(
            "INSERT INTO edge_features(feature_version, edge_id, rule_score, rarity_score, "
            "context_score, rank_score, feature_json) VALUES ('v1', ?, 0, 0, 0, 20, '{}');",
            (eid,),
        )
    conn.execute(
        "INSERT INTO rule_hits(feature_version, edge_id, rule_id, severity, detail_json) "
        "VALUES ('v1', 106, 'generic_unreviewed_pattern', 90, '{}');"
    )
    conn.commit()
    create_secondary_indexes(conn)
    verify_and_finalize_db(conn)
    conn.close()


def _new_run(store: RunStore, run_id: str = RUN_ID) -> None:
    store.init_run(
        run_id=run_id,
        scenario_id="BLIND-AUDIT-Q7",
        build_id="build-audit-q7",
        feature_version="v1",
        config_hash="generic-test",
    )


def _seed(
    store: RunStore,
    edge_id: int,
    *,
    questions: list[str] | None = None,
    confirm_attack: bool = False,
) -> tuple[int, list[int]]:
    graph_id, task_ids = store.commit_seed_decision(
        run_id=RUN_ID,
        edge_id=edge_id,
        verdict="SUSPICIOUS",
        confidence="MEDIUM",
        priority=50,
        hypothesis="generic hypothesis requiring validation",
        support_edge_ids=[],
        questions=questions or [],
        reason="synthetic audit fixture",
        detection_basis={},
        model="NONE",
        prompt_version="fixture",
        create_trace_tasks=True,
    )
    assert graph_id is not None
    if confirm_attack:
        # 阶段 4.1 确定性审计测试夹具：显式模拟该边已由 Trace/Audit 确认为 ATTACK 成员
        store.apply_audit_member_role(
            run_id=RUN_ID,
            graph_id=graph_id,
            edge_id=edge_id,
            new_role="ATTACK",
            reason="fixture confirmed attack edge",
        )
    return graph_id, task_ids


def _commit(
    store: RunStore,
    *,
    graph_id: int,
    task_id: int,
    members: list[dict[str, Any]] | None = None,
    links: list[dict[str, Any]] | None = None,
) -> None:
    store.commit_trace_step(
        run_id=RUN_ID,
        task_id=task_id,
        graph_id=graph_id,
        model="NONE",
        prompt_version="fixture",
        input_refs={},
        output_payload={},
        member_updates=members or [],
        causal_links=links or [],
        new_tasks=[],
        new_questions=[],
    )


def _link(source: int, target: int, link_type: str, evidence: list[str], strength: str = "STRONG") -> dict[str, Any]:
    return {
        "from_edge_id": source,
        "to_edge_id": target,
        "link_type": link_type,
        "strength": strength,
        "evidence_ids": evidence,
        "reason": "synthetic causal assertion",
    }


def _populate_problem_graphs(store: RunStore) -> None:
    g1, tasks1 = _seed(store, 101, questions=["verify the unresolved source"], confirm_attack=True)
    _commit(
        store,
        graph_id=g1,
        task_id=tasks1[0],
        members=[
            {"edge_id": 102, "role": "ATTACK", "confidence": "HIGH", "reason": "fixture"},
            {"edge_id": 103, "role": "CONTEXT", "confidence": "LOW", "reason": "fixture"},
        ],
        links=[
            _link(101, 102, "PROCESS_ACTIVITY", ["pr-q7-0101"]),
            _link(102, 101, "PROCESS_ACTIVITY", ["pr-q7-0102"]),
            _link(103, 102, "PROCESS_LIFECYCLE", ["pr-forged-not-an-index-id"]),
        ],
    )

    g2, tasks2 = _seed(store, 107, confirm_attack=True)
    _commit(
        store,
        graph_id=g2,
        task_id=tasks2[0],
        members=[{"edge_id": 108, "role": "ATTACK", "confidence": "LOW", "reason": "fixture"}],
        links=[_link(107, 108, "USER_COOCCURRENCE", ["pr-q7-0107"], strength="WEAK")],
    )

    g3, tasks3 = _seed(store, 104, confirm_attack=True)
    _commit(
        store,
        graph_id=g3,
        task_id=tasks3[0],
        members=[{"edge_id": 99999, "role": "ATTACK", "confidence": "HIGH", "reason": "missing edge"}],
    )
    _seed(store, 109, confirm_attack=True)
    store.update_run_status(RUN_ID, status="PARTIAL", stop_reason="BUDGET_EXHAUSTED")


def test_deterministic_audit_all_hard_checks_and_export_whitelist(tmp_path: Path, monkeypatch: Any) -> None:
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    _build_blind_audit_db(fact_db)
    valid_ids = {f"pr-q7-{eid:04d}" for eid in (101, 102, 103, 104, 105, 106, 107, 108)}

    with ProvenanceRepository(fact_db) as repo, RunStore(run_db) as store:
        _new_run(store)
        _populate_problem_graphs(store)

        # 模拟旧版本/异常运行库读出重复成员，审计应去重并留下发现。
        original_list_members = store.list_graph_members

        def with_duplicate(graph_id: int, *, roles: list[str] | None = None) -> list[dict[str, Any]]:
            rows = original_list_members(graph_id, roles=roles)
            return [rows[0], *rows] if rows else rows

        monkeypatch.setattr(store, "list_graph_members", with_duplicate)
        auditor = DeterministicAuditor(
            repo,
            store,
            run_id=RUN_ID,
            valid_physical_ids=valid_ids,
        )
        report = auditor.audit(audit_round=3)
        expected_rules = {
            "INVALID_EVIDENCE",
            "INVALID_ENTITY",
            "TIME_CONFLICT",
            "WEAK_LINK",
            "DUPLICATE_MEMBER",
            "DISCONNECTED_COMPONENT",
            "CAUSAL_CYCLE",
            "OPEN_QUESTION",
            "BUDGET_EXHAUSTED",
        }
        assert expected_rules <= set(report.finding_counts)
        assert report.status == "FAILED"
        assert report.deterministic_only is True
        assert report.independent_agent_status == "NOT_IMPLEMENTED"

        # 同 PID 的不同生命周期不能被 PROCESS_LIFECYCLE 当成同一实例。
        identity = next(
            finding
            for finding in report.findings
            if finding.rule_id == "INVALID_ENTITY" and finding.facts.get("link_type") == "PROCESS_LIFECYCLE"
        )
        assert identity.facts["from_process_ids"] == [3]
        assert identity.facts["to_process_ids"] == [2]
        assert any(f.rule_id == "TIME_CONFLICT" for f in report.findings)
        assert any(f.rule_id == "WEAK_LINK" and f.action == "MARK_UNRESOLVED" for f in report.findings)
        assert any(f.rule_id == "OPEN_QUESTION" and f.action == "RESEED" and 106 in f.edge_ids for f in report.findings)

        assert report.exportable_physical_ids(101) == ["pr-q7-0101"]
        assert report.exportable_physical_ids(104) == []
        assert report.exportable_physical_ids(109) == []
        assert "pr-q7-0104" in report.blocked_physical_ids
        assert "pr-q7-0109" in report.blocked_physical_ids
        assert "pr-forged-not-an-index-id" in report.blocked_physical_ids
        assert 99999 in report.blocked_edge_ids

        # 同轮重放幂等替换发现，不重复插入 deterministic decision。
        issue_count = len(store.list_audit_issues(RUN_ID, audit_round=3))
        replay = auditor.audit(audit_round=3)
        assert len(store.list_audit_issues(RUN_ID, audit_round=3)) == issue_count
        assert len(store.list_decisions(RUN_ID, stage="audit_tools")) == 1
        assert replay.finding_counts == report.finding_counts

        raw_verifier = RawEvidenceVerifier(repo, valid_physical_ids=valid_ids)
        assert raw_verifier.verify_edge_reference(102, "pr-q7-0101").valid is False
        assert raw_verifier.verify("pr-not-present").valid is False

        # 直接走正式导出节点：任何未通过白名单的证据都不会进入 predict.json。
        cfg = AppConfig()
        client = ModelClient.from_env(cfg.model, BudgetManager(cfg.budget, cfg.model), use_mock=True)
        output = tmp_path / "predict.json"
        runtime = WorkflowRuntime(
            db_path=fact_db,
            repo=repo,
            run_store=store,
            model_client=client,
            config=cfg,
            run_id=RUN_ID,
            prediction_output_path=output,
            valid_physical_ids=valid_ids,
            last_audit_report=report,
        )
        result = make_nodes(runtime)["export_prediction"](
            {"run_id": RUN_ID, "audit_round": 3, "stop_reason": "BUDGET_EXHAUSTED", "stats": {}}
        )
        prediction = json.loads(output.read_text(encoding="utf-8"))
        assert set(prediction) == {"ta_physical_ids", "physical_id_set"}
        assert "pr-q7-0101" in prediction["physical_id_set"]
        assert "pr-q7-0104" not in prediction["physical_id_set"]
        assert "pr-q7-0109" not in prediction["physical_id_set"]
        assert "pr-forged-not-an-index-id" not in prediction["physical_id_set"]
        assert result["stats"]["invalid_evidence_blocked"] >= 3


def test_clean_generic_graph_passes_without_tactic_completeness_assumption(tmp_path: Path) -> None:
    """合法短链不要求凑齐任何 ATT&CK 战术，也不因独立日志未入图而误判。"""
    fact_db = tmp_path / "provenance.sqlite"
    _build_blind_audit_db(fact_db)
    # 干净图测试不涉及候选池，因此清掉唯一的高危候选覆盖发现。
    with sqlite3.connect(fact_db) as conn:
        conn.execute("DELETE FROM rule_hits;")
        conn.commit()

    with ProvenanceRepository(fact_db) as repo, RunStore(tmp_path / "run.sqlite") as store:
        _new_run(store)
        graph_id, task_ids = _seed(store, 101, confirm_attack=True)
        _commit(
            store,
            graph_id=graph_id,
            task_id=task_ids[0],
            members=[{"edge_id": 102, "role": "ATTACK", "confidence": "HIGH", "reason": "fixture"}],
            links=[_link(101, 102, "PROCESS_ACTIVITY", ["pr-q7-0101"])],
        )
        _commit(store, graph_id=graph_id, task_id=task_ids[1])
        report = DeterministicAuditor(repo, store, run_id=RUN_ID).audit()
        assert report.status == "PASS"
        assert report.findings == []
        assert report.exportable_evidence_total == 2
        assert report.attack_edges_total == 2
