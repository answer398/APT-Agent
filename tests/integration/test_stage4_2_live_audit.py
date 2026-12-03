"""阶段 4.2：使用真实 glm-5.3-flash 网关验证独立 Audit Agent 与工作流反馈闭环（通用盲测场景）。"""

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
def test_live_glm53_flash_independent_audit_and_feedback_loop(tmp_path: Path) -> None:
    """在脱离 A1—A3 的通用盲测场景上，用真实 glm-5.3-flash 跑通 Seed -> Trace -> 独立 Audit -> Export。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    ckpt_db = tmp_path / "checkpoints.sqlite"
    pred_out = tmp_path / "predict.json"
    _build_blind_multi_branch_db(fact_db)

    cfg = AppConfig()
    cfg.model.timeout_seconds = 60.0
    cfg.seed.batch_size = 6
    cfg.audit.max_feedback_rounds = 1
    budget = BudgetManager(cfg.budget, cfg.model)
    client = ModelClient.from_env(cfg.model, budget, use_mock=False)
    assert client.is_available, f"模型不可用: {client.unavailable_reason}"

    final_state = run_scenario_workflow(
        fact_db,
        run_db,
        ckpt_db,
        model_client=client,
        run_id="live-audit-blind-s42",
        config=cfg,
        max_seed_candidates=6,
        max_trace_steps=4,
        remaining_calls=12,
        prediction_output_path=pred_out,
    )
    print("LIVE_AUDIT_STATS:", json.dumps(final_state.get("stats"), ensure_ascii=False))
    print("LIVE_AUDIT_HISTORY:", json.dumps(final_state.get("audit_history"), ensure_ascii=False))

    assert final_state["phase"] == "export_prediction"
    assert final_state["audit_status"] in ("PASS", "PARTIAL", "FAILED")
    assert final_state["stats"]["audit_model_calls"] >= 1
    assert final_state["stats"]["usage_complete"] is True
    assert pred_out.is_file()

    audit_path = Path(final_state["audit_report_path"])
    assert audit_path.is_file()
    audit_data = json.loads(audit_path.read_text(encoding="utf-8"))
    assert audit_data["model"] == "glm-5.3-flash"
    assert audit_data["prompt_version"] == "audit-v3"
    assert audit_data["skipped_model"] is False
    assert set(json.loads(pred_out.read_text(encoding="utf-8")).keys()) == {"ta_physical_ids", "physical_id_set"}
