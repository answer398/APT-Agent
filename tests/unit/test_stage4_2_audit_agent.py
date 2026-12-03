"""阶段 4.2：独立 Audit Agent、受控图更新、反馈去重与预算保护单元测试（通用盲测场景）。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from submission_agent.provenance.agents.audit import AuditAgent
from submission_agent.provenance.agents.model_client import MockModelBackend, ModelClient
from submission_agent.provenance.audit.deterministic import DeterministicAuditor
from submission_agent.provenance.budget import BudgetManager
from submission_agent.provenance.config import AppConfig
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.workflow import run_scenario_workflow
from tests.unit.test_stage3_3_trace_agent import _build_blind_multi_branch_db
from tests.unit.test_stage4_1_audit import RUN_ID, _build_blind_audit_db, _new_run, _populate_problem_graphs


def _make_client(handler: Any) -> ModelClient:
    cfg = AppConfig()
    budget = BudgetManager(cfg.budget, cfg.model)
    return ModelClient.from_env(cfg.model, budget, mock_backend=MockModelBackend(handler))


def test_audit_agent_remove_fp_keep_context_requery_and_reseed_loop(tmp_path: Path) -> None:
    """验证完整闭环：首轮审计删除误判 + 降级上下文 + 发起 REQUERY，二轮发起 RESEED，重复请求被去重，不死循环。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    ckpt_db = tmp_path / "checkpoints.sqlite"
    pred_out = tmp_path / "predict.json"
    _build_blind_multi_branch_db(fact_db)

    audit_call_count = 0
    seen_reseed_edges: list[int] = []

    def _handler(messages: list[dict[str, str]], max_tokens: int, effort: str) -> dict[str, Any]:
        nonlocal audit_call_count
        payload = json.loads(messages[-1]["content"])

        # 独立 Audit Agent 请求
        if "deterministic_findings" in payload:
            audit_call_count += 1
            graphs = payload["graphs"]
            g1_id = graphs[0]["graph_id"]
            if audit_call_count == 1:
                # 第 1 轮：移除无关 cron_backup(106)、将父进程启动(101)保留为上下文、对 104 发起前因 REQUERY
                # 同时故意附带一条重复 REQUERY，检验同轮去重
                return {
                    "verdict": "PARTIAL",
                    "summary": "剔除误判并补查 104 前因",
                    "issues": [
                        {
                            "type": "FALSE_POSITIVE",
                            "severity": "MEDIUM",
                            "graph_id": None,
                            "edge_ids": [106],
                            "evidence_ids": ["pr-x99-0106"],
                            "reason": "routine backup write",
                            "action": "REMOVE_FROM_ATTACK",
                            "query": {},
                        },
                        {
                            "type": "MISSING_PREDECESSOR",
                            "severity": "MEDIUM",
                            "graph_id": g1_id,
                            "edge_ids": [104],
                            "evidence_ids": [],
                            "reason": "need file history for 104",
                            "action": "REQUERY",
                            "query": {
                                "graph_id": g1_id,
                                "anchor_edge_id": 104,
                                "direction": "backward",
                                "template": "FILE_HISTORY",
                            },
                        },
                        {
                            "type": "DUPLICATE_REQUERY",
                            "severity": "LOW",
                            "graph_id": g1_id,
                            "edge_ids": [104],
                            "evidence_ids": [],
                            "reason": "duplicate same requery should be deduped",
                            "action": "REQUERY",
                            "query": {
                                "graph_id": g1_id,
                                "anchor_edge_id": 104,
                                "direction": "backward",
                                "template": "FILE_HISTORY",
                            },
                        },
                    ],
                    "attack_steps": [],
                    "unresolved_questions": ["need to confirm dropper source"],
                }

            if audit_call_count == 2:
                # 第 2 轮：发起定向 RESEED（扩大 NETWORK 池），并故意重复发起上一轮 REQUERY 验证跨轮去重
                return {
                    "verdict": "PARTIAL",
                    "summary": "补筛网络池未检查候选",
                    "issues": [
                        {
                            "type": "DUPLICATE_REQUERY_ACROSS_ROUND",
                            "severity": "LOW",
                            "graph_id": g1_id,
                            "edge_ids": [104],
                            "evidence_ids": [],
                            "reason": "repeat requery from round 1",
                            "action": "REQUERY",
                            "query": {
                                "graph_id": g1_id,
                                "anchor_edge_id": 104,
                                "direction": "backward",
                                "template": "FILE_HISTORY",
                            },
                        },
                        {
                            "type": "UNCOVERED_NETWORK",
                            "severity": "MEDIUM",
                            "graph_id": None,
                            "edge_ids": [],
                            "evidence_ids": [],
                            "reason": "check uncovered network candidates",
                            "action": "RESEED",
                            "query": {"pool": "NETWORK"},
                        },
                    ],
                    "attack_steps": [],
                    "unresolved_questions": [],
                }

            # 第 3 轮（已达 max_feedback_rounds=2）：即便再次请求 RESEED 也不再回跳，直接导出
            return {
                "verdict": "PASS",
                "summary": "核心链条已核验完成",
                "issues": [
                    {
                        "type": "CONFIRM_SEED_ATTACK",
                        "severity": "HIGH",
                        "graph_id": g1_id,
                        "edge_ids": [104],
                        "evidence_ids": ["pr-x99-0104"],
                        "reason": "verified suspicious module load after tracing dropped file",
                        "action": "PROMOTE_TO_ATTACK",
                        "query": {},
                    },
                    {
                        "type": "RESEED_AFTER_LIMIT",
                        "severity": "LOW",
                        "graph_id": None,
                        "edge_ids": [],
                        "evidence_ids": [],
                        "reason": "should not loop past max_feedback_rounds",
                        "action": "RESEED",
                        "query": {"pool": "EXECUTION"},
                    },
                    {
                        "type": "OPEN_NOTE",
                        "severity": "LOW",
                        "graph_id": g1_id,
                        "edge_ids": [104],
                        "evidence_ids": [],
                        "reason": "upstream origin outside log window",
                        "action": "MARK_UNRESOLVED",
                        "query": {},
                    },
                ],
                "attack_steps": [
                    {
                        "step_id": "S1",
                        "tactic": "TA0002",
                        "edge_ids": [103, 104],
                        "evidence_ids": ["pr-x99-0103", "pr-x99-0104"],
                        "confidence": "HIGH",
                        "description": "payload dropped and loaded",
                    }
                ],
                "unresolved_questions": ["initial entry vector outside capture"],
            }

        if "merge_proposals" in payload:
            return {"judgments": []}

        # Trace 请求
        if "anchor_edge" in payload:
            cands = payload.get("candidates") or []
            decisions = []
            for c in cands[:3]:
                if c["edge_id"] == 103:
                    decisions.append(
                        {"edge_id": 103, "verdict": "ACCEPT_ATTACK", "confidence": "HIGH", "reason": "payload drop"}
                    )
                elif c["edge_id"] == 102:
                    decisions.append(
                        {"edge_id": 102, "verdict": "ACCEPT_CONTEXT", "confidence": "MEDIUM", "reason": "parent shell"}
                    )
            return {
                "decisions": decisions,
                "causal_links": [],
                "next_queries": [],
                "unresolved_questions": [],
            }

        # Seed 请求（包含首轮与定向 RESEED）
        cands = payload.get("candidates") or []
        decisions = []
        for c in cands:
            eid = c["edge_id"]
            if audit_call_count >= 2:
                seen_reseed_edges.append(eid)
            is_sus = eid in (104, 106, 105)
            decisions.append(
                {
                    "edge_id": eid,
                    "verdict": "SUSPICIOUS" if is_sus else "BENIGN",
                    "confidence": "HIGH" if is_sus else "LOW",
                    "reason": "initial candidate",
                    "support_edge_ids": [],
                    "hypothesis": "check chain" if is_sus else None,
                    "questions": [],
                    "context_queries": [],
                }
            )
        return {"decisions": decisions}

    cfg = AppConfig()
    cfg.seed.batch_size = 2
    cfg.audit.max_feedback_rounds = 2
    client = _make_client(_handler)

    # 首轮只给 2 个候选（使 NETWORK 边 105 留作后续定向 RESEED 发现），但先让 104 和 106 进入首轮
    final_state = run_scenario_workflow(
        fact_db,
        run_db,
        ckpt_db,
        model_client=client,
        run_id="wf-audit-loop-01",
        config=cfg,
        max_seed_candidates=6,
        max_trace_steps=2,
        prediction_output_path=pred_out,
    )

    assert final_state["phase"] == "export_prediction"
    assert final_state["audit_round"] >= 2
    assert final_state["audit_round"] <= cfg.audit.max_feedback_rounds + 1
    assert len(final_state["audit_history"]) == final_state["audit_round"]
    assert final_state["stats"]["audit_model_calls"] == audit_call_count

    # 独立 audit.json 已保存到工作目录
    audit_json = Path(final_state["audit_report_path"])
    assert audit_json.is_file()
    audit_data = json.loads(audit_json.read_text(encoding="utf-8"))
    assert audit_data["run_id"] == "wf-audit-loop-01"
    assert audit_data["prompt_version"] == "audit-v3"

    # 被 REMOVE_FROM_ATTACK 移除的 106 不得进入 predict.json，但事实库原文完整保留
    pred = json.loads(pred_out.read_text(encoding="utf-8"))
    assert "pr-x99-0106" not in pred["physical_id_set"]
    assert "pr-x99-0104" in pred["physical_id_set"]

    with ProvenanceRepository(fact_db) as repo:
        assert repo.get_edge(106) is not None
        assert repo.get_raw_record("pr-x99-0106") is not None


def test_audit_agent_cannot_override_hard_errors_and_handles_budget_exhaustion(tmp_path: Path) -> None:
    """确定性硬错误不可被模型 PASS 覆盖；预算为 0 时跳过模型并标记 PARTIAL/FAILED。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    _build_blind_audit_db(fact_db)
    valid_ids = {f"pr-q7-{eid:04d}" for eid in (101, 102, 103, 104, 105, 106, 107, 108)}

    # 模型故意返回 PASS 并尝试 ACCEPT 被阻断的坏边 104，以及一条合法 KEEP_CONTEXT(107)
    def _try_override_handler(messages: list[dict[str, str]], max_tokens: int, effort: str) -> dict[str, Any]:
        return {
            "verdict": "PASS",
            "summary": "attempt to override deterministic hard error",
            "issues": [
                {
                    "type": "TRY_ACCEPT_BLOCKED",
                    "severity": "HIGH",
                    "graph_id": None,
                    "edge_ids": [104],
                    "evidence_ids": ["pr-q7-0104"],
                    "reason": "should be rejected by hard error guard",
                    "action": "ACCEPT",
                    "query": {},
                },
                {
                    "type": "DOWNGRADE_WEAK",
                    "severity": "MEDIUM",
                    "graph_id": None,
                    "edge_ids": [107],
                    "evidence_ids": ["pr-q7-0107"],
                    "reason": "keep auth failure as context only",
                    "action": "KEEP_CONTEXT",
                    "query": {},
                },
            ],
            "attack_steps": [],
            "unresolved_questions": [],
        }

    cfg = AppConfig()
    client = _make_client(_try_override_handler)

    with ProvenanceRepository(fact_db) as repo, RunStore(run_db) as store:
        _new_run(store)
        _populate_problem_graphs(store)

        det = DeterministicAuditor(repo, store, run_id=RUN_ID, valid_physical_ids=valid_ids).audit(audit_round=1)
        assert det.status == "FAILED"

        agent = AuditAgent(repo=repo, run_store=store, model_client=client, config=cfg, run_id=RUN_ID)
        audit_file = tmp_path / "audit_override.json"
        rec, apply_res = agent.run_audit_round(
            det_report=det,
            remaining_calls=5,
            seen_requery_keys=set(),
            seen_reseed_keys=set(),
            output_path=audit_file,
        )
        assert apply_res.hard_error_override_blocked is True
        assert rec.status == "FAILED"
        assert apply_res.kept_as_context == 1
        assert any(r["action"] == "ACCEPT" for r in apply_res.rejected_actions)
        assert audit_file.is_file()

        # 验证 107 已被降级为 CONTEXT
        g2_members = {
            m["edge_id"]: m["role"]
            for g in store.list_graphs(RUN_ID)
            for m in store.list_graph_members(int(g["graph_id"]))
        }
        assert g2_members[107] == "CONTEXT"

        # 预算耗尽（remaining_calls=0）：不调用模型，保留确定性结果与未决问题
        audit_budget_file = tmp_path / "audit_budget.json"
        rec_zero, apply_zero = agent.run_audit_round(
            det_report=det,
            remaining_calls=0,
            seen_requery_keys=set(),
            seen_reseed_keys=set(),
            output_path=audit_budget_file,
        )
        assert rec_zero.skipped_model is True
        assert rec_zero.model_calls == 0
        assert rec_zero.stop_reason == "BUDGET_EXHAUSTED"
        assert rec_zero.status == "FAILED"
        assert apply_zero.verdict_from_model is None
        assert audit_budget_file.is_file()
