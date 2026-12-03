"""阶段 4.3 真实 glm-5.3-flash 端到端集成测试（通用盲测场景 + 官方评分器验收）。"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from scoring.score_predictions_v2 import parse_prediction, score_submission
from submission_agent.provenance.agents.model_client import ModelClient
from submission_agent.provenance.budget import BudgetManager
from submission_agent.provenance.config import FIXED_MODEL_NAME, AppConfig
from submission_agent.provenance.workflow import run_scenario_workflow
from submission_agent.runner import validate_prediction
from tests.unit.test_stage3_3_trace_agent import _build_blind_multi_branch_db


def _has_live_llm_env() -> bool:
    return bool(os.environ.get("OPENAI_BASE_URL") and os.environ.get("OPENAI_API_KEY"))


@pytest.mark.skipif(not _has_live_llm_env(), reason="未配置真实 LLM 环境变量（OPENAI_BASE_URL / OPENAI_API_KEY）")
def test_live_glm53_flash_stage4_3_storyline_and_strict_export(tmp_path: Path) -> None:
    """使用真实 glm-5.3-flash 在通用盲测场景 BLIND-X99 完成 2->3->4.1->4.2->4.3 导出并通过官方评分器校验。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    ckpt_db = tmp_path / "checkpoints.sqlite"
    pred_path = tmp_path / "answers" / "BLIND-X99" / "predict.json"

    _build_blind_multi_branch_db(fact_db)
    valid_ids = {f"pr-x99-{i:04d}" for i in range(101, 108)}

    cfg = AppConfig()
    cfg.audit.max_feedback_rounds = 1
    cfg.model.timeout_seconds = 60.0
    budget = BudgetManager(cfg.budget, cfg.model, run_id="live_s43")
    client = ModelClient.from_env(cfg.model, budget)
    assert client.is_available, f"真实模型不可用: {client.unavailable_reason}"

    final_state = run_scenario_workflow(
        fact_db,
        run_db,
        ckpt_db,
        model_client=client,
        run_id="live_s43_export",
        config=cfg,
        max_seed_candidates=8,
        max_trace_steps=6,
        remaining_calls=12,
        prediction_output_path=pred_path,
        valid_physical_ids=valid_ids,
    )

    assert pred_path.is_file()
    pred_doc = json.loads(pred_path.read_text(encoding="utf-8"))
    assert set(pred_doc.keys()) == {"ta_physical_ids", "physical_id_set"}

    # 官方 validate_prediction 与官方 scorer 解析严格通过
    validate_prediction(pred_doc, valid_ids=valid_ids)
    parsed = parse_prediction(pred_doc, ta_evidence_limit=3)
    assert parsed.duplicate_physical_ids_ignored == 0
    assert parsed.ta_extra_evidence_ignored == 0
    for _tactic, ids in pred_doc["ta_physical_ids"].items():
        assert 1 <= len(ids) <= 3

    # 内部产物 attack_graph.json 和 audit.json 均落在工作目录，而非答案目录
    attack_graph_path = Path(final_state["attack_graph_path"])
    audit_path = Path(final_state["audit_report_path"])
    assert attack_graph_path.is_file()
    assert audit_path.is_file()
    assert attack_graph_path.parent != pred_path.parent
    assert audit_path.parent != pred_path.parent

    ag_doc = json.loads(attack_graph_path.read_text(encoding="utf-8"))
    assert ag_doc["scenario_id"] == "BLIND-X99"
    assert isinstance(ag_doc["storyline_attack_steps"], list)

    # 官方评分器对盲测真值打分（测试仅在断言侧构造盲测真值，运行态从未接触）
    blind_gold = {
        "ta_physical_ids": {
            "TA0002": ["pr-x99-0102", "pr-x99-0103"],
            "TA0011": ["pr-x99-0105"],
        },
        "physical_id_set": ["pr-x99-0102", "pr-x99-0103", "pr-x99-0104", "pr-x99-0105"],
        "storyline_attack_steps": {
            "S1": ["pr-x99-0102", "pr-x99-0103"],
            "S2": ["pr-x99-0104"],
            "S3": ["pr-x99-0105"],
        },
    }
    report = score_submission(blind_gold, pred_doc, ta_evidence_limit=3)
    assert report["status"] == "ok"
    assert report["overall_score_100"] >= 0.0

    stats = final_state["stats"]
    assert stats["total_model_calls"] >= 2
    assert stats["usage_complete"] is True
    assert budget.committed_cost_cny() > 0.0
    print(
        f"LIVE_S43_EXPORT_STATS: model={FIXED_MODEL_NAME} "
        f"pred={json.dumps(pred_doc, ensure_ascii=False)} "
        f"score={report['overall_score_100']:.2f} "
        f"stats={json.dumps(stats, ensure_ascii=False)}"
    )
