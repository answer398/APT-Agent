"""阶段 3.4：LangGraph 工作流骨架、条件路由、断点恢复、空候选与预算耗尽单元测试。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from submission_agent.provenance.agents.model_client import MockModelBackend, ModelClient
from submission_agent.provenance.budget import BudgetManager
from submission_agent.provenance.config import AppConfig
from submission_agent.provenance.storage.db import (
    create_secondary_indexes,
    init_schema,
    open_writer_connection,
    verify_and_finalize_db,
)
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.workflow import run_scenario_workflow
from tests.unit.test_stage3_3_trace_agent import _build_blind_multi_branch_db


def _make_workflow_mock_client() -> ModelClient:
    """通用动态 Mock 后端：按 Seed / Trace / Merge payload 结构自动返回合法决策。"""

    def _handler(messages: list[dict[str, str]], max_tokens: int, effort: str) -> dict[str, Any]:
        payload = json.loads(messages[-1]["content"])
        if "deterministic_findings" in payload:
            return {
                "verdict": "PARTIAL",
                "summary": "mock audit accepted verified attack edges",
                "issues": [],
                "attack_steps": [],
                "unresolved_questions": [],
            }
        if "merge_proposals" in payload:
            return {
                "judgments": [
                    {
                        "source_graph_id": p["source_graph_id"],
                        "target_graph_id": p["target_graph_id"],
                        "decision": "MERGE",
                        "reason": p["reason"],
                    }
                    for p in payload["merge_proposals"]
                ]
            }
        if "anchor_edge" in payload:
            cands = payload.get("candidates") or []
            anchor = payload["anchor_edge"]
            direction = payload["task"]["direction"]
            decisions = []
            links = []
            for c in cands[:4]:
                verdict = "ACCEPT_ATTACK" if c["risk_score"] >= 70.0 else "ACCEPT_CONTEXT"
                decisions.append(
                    {
                        "edge_id": c["edge_id"],
                        "verdict": verdict,
                        "confidence": "HIGH",
                        "reason": c["relation_reason"],
                    }
                )
                if direction == "backward" and c["time_relation"] in ("BEFORE", "SIMULTANEOUS", "OVERLAP"):
                    links.append(
                        {
                            "from_edge_id": c["edge_id"],
                            "to_edge_id": anchor["edge_id"],
                            "type": c["causal_role"],
                            "strength": c["identity_strength"],
                            "evidence_ids": c["evidence_physical_ids"][:1],
                            "reason": c["relation_reason"],
                        }
                    )
                elif direction == "forward" and c["time_relation"] in ("AFTER", "SIMULTANEOUS", "OVERLAP"):
                    links.append(
                        {
                            "from_edge_id": anchor["edge_id"],
                            "to_edge_id": c["edge_id"],
                            "type": c["causal_role"],
                            "strength": c["identity_strength"],
                            "evidence_ids": anchor["evidence_physical_ids"][:1],
                            "reason": c["relation_reason"],
                        }
                    )
            return {
                "decisions": decisions,
                "causal_links": links,
                "next_queries": [],
                "unresolved_questions": [],
            }

        # Seed batch
        cands = payload.get("candidates") or []
        decisions = []
        for c in cands:
            is_sus = c["edge_id"] in (104, 105)
            decisions.append(
                {
                    "edge_id": c["edge_id"],
                    "verdict": "SUSPICIOUS" if is_sus else "BENIGN",
                    "confidence": "HIGH" if is_sus else "MEDIUM",
                    "reason": "suspicious payload activity" if is_sus else "routine background",
                    "support_edge_ids": [],
                    "hypothesis": "payload execution chain" if is_sus else None,
                    "questions": ["trace cause and effect"] if is_sus else [],
                    "context_queries": [],
                }
            )
        return {"decisions": decisions}

    cfg = AppConfig()
    budget = BudgetManager(cfg.budget, cfg.model)
    return ModelClient.from_env(cfg.model, budget, mock_backend=MockModelBackend(_handler))


def _build_empty_fact_db(db_path: Path) -> None:
    conn = open_writer_connection(db_path)
    init_schema(conn, enable_fts5=False)
    conn.executemany(
        "INSERT INTO meta(key, value) VALUES (?, ?);",
        [("scenario_id", "BLIND-EMPTY"), ("build_id", "build-empty"), ("fts5_enabled", "false")],
    )
    conn.commit()
    create_secondary_indexes(conn)
    verify_and_finalize_db(conn)
    conn.close()


def test_workflow_end_to_end_and_checkpoint_resume(tmp_path: Path) -> None:
    """先在 trace_agent 前中断，再通过 resume=True 恢复至导出结束，不重复写入边。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    ckpt_db = tmp_path / "checkpoints.sqlite"
    pred_out = tmp_path / "predict.json"
    _build_blind_multi_branch_db(fact_db)

    cfg = AppConfig()
    client = _make_workflow_mock_client()

    # 1) 第一次运行：在 trace_agent 节点前主动中断，模拟异常退出
    paused_state = run_scenario_workflow(
        fact_db,
        run_db,
        ckpt_db,
        model_client=client,
        run_id="wf-resume-01",
        config=cfg,
        max_seed_candidates=6,
        max_trace_steps=10,
        prediction_output_path=pred_out,
        interrupt_before=["trace_agent"],
    )
    assert paused_state["phase"] == "retrieve_context"
    assert paused_state.get("current_task_id") is not None
    assert not pred_out.exists()

    # 2) 使用相同 run_id 断点恢复：应继续执行并完成导出，且不重复调用 seed 或重复添加成员
    final_state = run_scenario_workflow(
        fact_db,
        run_db,
        ckpt_db,
        model_client=client,
        run_id="wf-resume-01",
        config=cfg,
        max_seed_candidates=6,
        max_trace_steps=10,
        prediction_output_path=pred_out,
        resume=True,
    )
    assert final_state["phase"] == "export_prediction"
    assert final_state["audit_status"] in ("PASS", "PARTIAL", "FAILED")
    assert final_state["audit_round"] == 1
    assert final_state["stats"]["audit_model_calls"] == 1
    assert pred_out.is_file()

    pred_data = json.loads(pred_out.read_text(encoding="utf-8"))
    assert set(pred_data.keys()) == {"ta_physical_ids", "physical_id_set"}
    assert len(pred_data["physical_id_set"]) >= 2

    with RunStore(run_db) as store:
        # 验证 seed 决策只记录一次，未因恢复重跑
        seed_decs = store.list_decisions("wf-resume-01", stage="seed")
        assert len(seed_decs) == 1
        # 验证图成员无重复
        for g in store.list_graphs("wf-resume-01"):
            if g["status"] != "MERGED":
                members = store.list_graph_members(int(g["graph_id"]))
                eids = [m["edge_id"] for m in members]
                assert len(eids) == len(set(eids))


def test_workflow_empty_candidates_and_budget_exhausted(tmp_path: Path) -> None:
    """空候选场景与零调用预算场景均能安全收敛至合法导出，不死循环。"""
    empty_db = tmp_path / "empty.sqlite"
    _build_empty_fact_db(empty_db)
    cfg = AppConfig()
    client = _make_workflow_mock_client()

    pred_empty = tmp_path / "pred_empty.json"
    st_empty = run_scenario_workflow(
        empty_db,
        tmp_path / "run_empty.sqlite",
        tmp_path / "ckpt_empty.sqlite",
        model_client=client,
        run_id="wf-empty",
        config=cfg,
        prediction_output_path=pred_empty,
    )
    assert st_empty["phase"] == "export_prediction"
    assert json.loads(pred_empty.read_text(encoding="utf-8")) == {
        "ta_physical_ids": {},
        "physical_id_set": [],
    }

    # 非空库但 remaining_calls=0：跳过模型调用直接走 audit 桩并导出
    fact_db = tmp_path / "fact.sqlite"
    _build_blind_multi_branch_db(fact_db)
    pred_zero = tmp_path / "pred_zero.json"
    st_zero = run_scenario_workflow(
        fact_db,
        tmp_path / "run_zero.sqlite",
        tmp_path / "ckpt_zero.sqlite",
        model_client=client,
        run_id="wf-zero-budget",
        config=cfg,
        remaining_calls=0,
        prediction_output_path=pred_zero,
    )
    assert st_zero["phase"] == "export_prediction"
    assert st_zero["stop_reason"] == "BUDGET_EXHAUSTED"
    assert st_zero["stats"]["total_model_calls"] == 0
    assert pred_zero.is_file()
