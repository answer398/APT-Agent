"""阶段 3.3：使用真实 glm-5.3-flash 网关的端到端溯源集成测试（通用盲测场景，不依赖 A1—A3）。"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from submission_agent.provenance.agents.model_client import ModelClient, has_required_model
from submission_agent.provenance.agents.trace import run_trace_stage
from submission_agent.provenance.budget import BudgetManager
from submission_agent.provenance.config import AppConfig, FIXED_MODEL_NAME
from submission_agent.provenance.storage.run_store import RunStore
from tests.unit.test_stage3_3_trace_agent import _build_blind_multi_branch_db


def _live_llm_ready() -> bool:
    return bool(
        os.environ.get("OPENAI_BASE_URL", "").strip()
        and os.environ.get("OPENAI_API_KEY", "").strip()
        and has_required_model()
    )


@pytest.mark.skipif(not _live_llm_ready(), reason="需要通过 scripts/with_env.sh 注入真实 glm-5.3-flash 环境变量")
def test_live_glm53_flash_trace_on_blind_scenario(tmp_path: Path) -> None:
    """对未知盲测合成场景调用真实 glm-5.3-flash 完成前因后果追踪，验证攻击/上下文区分与合法证据。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    _build_blind_multi_branch_db(fact_db)

    cfg = AppConfig()
    cfg.model.timeout_seconds = 60.0
    budget = BudgetManager(cfg.budget, cfg.model)
    client = ModelClient.from_env(cfg.model, budget, use_mock=False)
    assert client.is_available, f"模型不可用: {client.unavailable_reason}"

    with RunStore(run_db) as store:
        store.init_run(
            run_id="live-blind-x99",
            scenario_id="BLIND-X99",
            build_id="build-x99",
            feature_version="v1",
            config_hash=cfg.config_hash(),
        )
        g1, _ = store.commit_seed_decision(
            run_id="live-blind-x99",
            edge_id=104,
            verdict="SUSPICIOUS",
            confidence="HIGH",
            priority=90.0,
            hypothesis="suspicious shared object loaded from /var/tmp",
            support_edge_ids=[],
            questions=["who created /var/tmp/.cache.so and what happened after?"],
            reason="unusual module load from /var/tmp",
            detection_basis={},
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v1",
            create_trace_tasks=True,
        )
        g2, _ = store.commit_seed_decision(
            run_id="live-blind-x99",
            edge_id=106,
            verdict="UNCERTAIN",
            confidence="LOW",
            priority=30.0,
            hypothesis="scheduled backup write",
            support_edge_ids=[],
            questions=["is cron_backup benign?"],
            reason="low priority check",
            detection_basis={},
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v1",
            create_trace_tasks=True,
        )
        assert g1 is not None and g2 is not None

    summary = run_trace_stage(
        fact_db,
        run_db,
        model_client=client,
        run_id="live-blind-x99",
        config=cfg,
        max_steps=6,
    )
    print("LIVE_TRACE_SUMMARY:", summary.to_dict())

    assert summary.model == FIXED_MODEL_NAME
    assert summary.model_calls >= 2
    assert summary.usage_complete is True
    assert summary.prompt_tokens > 0 and summary.completion_tokens > 0
    assert summary.stop_reason in ("COMPLETE", "MAX_STEPS_REACHED")
    assert summary.added_members >= 2

    with RunStore(run_db) as store:
        g1_members = {m["edge_id"]: m["role"] for m in store.list_graph_members(g1)}
        # 必须从 104 追到前因 103 (CREATE_FILE) 和后果 105 (CONNECT)，且不把无关进程 106 混入 g1
        assert 103 in g1_members
        assert 105 in g1_members
        assert 106 not in g1_members
        # 无关子图 g2 不得与 g1 合并
        assert store.resolve_canonical_graph_id(g2) != store.resolve_canonical_graph_id(g1)
        # 所有因果边均通过时序与证据校验
        links = store.list_causal_links(g1)
        assert len(links) >= 1
        for lk in links:
            assert lk["from_edge_id"] != lk["to_edge_id"]
            assert lk["evidence_ids"]
