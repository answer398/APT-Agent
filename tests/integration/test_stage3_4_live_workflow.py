"""阶段 3.4：使用真实 glm-5.3-flash 网关验证 LangGraph 端到端工作流与断点恢复。"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from submission_agent.provenance.agents.model_client import ModelClient, has_required_model
from submission_agent.provenance.budget import BudgetManager
from submission_agent.provenance.config import AppConfig
from submission_agent.provenance.workflow import run_scenario_workflow
from tests.unit.test_stage3_3_trace_agent import _build_blind_multi_branch_db


def _live_llm_ready() -> bool:
    return bool(
        os.environ.get("OPENAI_BASE_URL", "").strip()
        and os.environ.get("OPENAI_API_KEY", "").strip()
        and has_required_model()
    )


@pytest.mark.skipif(not _live_llm_ready(), reason="需要通过 scripts/with_env.sh 注入真实 glm-5.3-flash 环境变量")
def test_live_glm53_flash_langgraph_workflow_and_resume(tmp_path: Path) -> None:
    """在通用盲测合成场景上通过真实 glm-5.3-flash 跑通 Seed -> 中断 -> Resume -> Trace -> Export。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    ckpt_db = tmp_path / "checkpoints.sqlite"
    pred_out = tmp_path / "predict.json"
    _build_blind_multi_branch_db(fact_db)

    cfg = AppConfig()
    cfg.model.timeout_seconds = 60.0
    cfg.seed.batch_size = 6
    budget = BudgetManager(cfg.budget, cfg.model)
    client = ModelClient.from_env(cfg.model, budget, use_mock=False)
    assert client.is_available, f"模型不可用: {client.unavailable_reason}"

    # 第一段：跑完 Seed 并在进入 pop_trace_task 前中断
    paused = run_scenario_workflow(
        fact_db,
        run_db,
        ckpt_db,
        model_client=client,
        run_id="live-wf-blind-01",
        config=cfg,
        max_seed_candidates=6,
        max_trace_steps=4,
        prediction_output_path=pred_out,
        interrupt_before=["pop_trace_task"],
    )
    assert paused["phase"] == "commit_seeds"
    assert not pred_out.exists()

    # 第二段：断点恢复继续跑 Trace + 确定性 Audit Tools + Export（独立 Agent 留待 4.2）
    final_state = run_scenario_workflow(
        fact_db,
        run_db,
        ckpt_db,
        model_client=client,
        run_id="live-wf-blind-01",
        config=cfg,
        max_seed_candidates=6,
        max_trace_steps=4,
        prediction_output_path=pred_out,
        resume=True,
    )
    print("LIVE_WORKFLOW_STATS:", json.dumps(final_state.get("stats"), ensure_ascii=False))
    assert final_state["phase"] == "export_prediction"
    assert final_state["audit_status"] in ("PASS", "PARTIAL", "FAILED")
    assert final_state["stats"]["audit_model_calls"] >= 1
    assert pred_out.is_file()

    pred = json.loads(pred_out.read_text(encoding="utf-8"))
    assert set(pred.keys()) == {"ta_physical_ids", "physical_id_set"}
    assert final_state["stats"]["usage_complete"] is True
    assert final_state["stats"]["total_model_calls"] >= 1
