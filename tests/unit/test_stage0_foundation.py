"""阶段 0 单元测试：配置、预算账本、模型适配、脱敏与环境校验。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import BaseModel, ValidationError

from submission_agent.provenance.agents.model_client import (
    MockModelBackend,
    ModelClient,
    RawBackendReply,
    parse_allowed_models,
)
from submission_agent.provenance.budget import BudgetExhaustedError, BudgetManager
from submission_agent.provenance.cli import build_parser, check_environment
from submission_agent.provenance.config import (
    FIXED_MODEL_NAME,
    AppConfig,
    BudgetConfig,
    ModelConfig,
    load_config,
)
from submission_agent.provenance.metrics import redact_secrets
from submission_agent.provenance.models import Prediction


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_load_default_config_and_env_cap() -> None:
    cfg = load_config(env={})
    assert cfg.model.name == FIXED_MODEL_NAME
    assert cfg.budget.global_hard_cost_cny == 20.0
    assert cfg.budget.global_hard_wall_seconds == 3600.0

    # 本地环境变量只能降低限额，不能提高硬限
    capped = load_config(
        env={"PROVENANCE_BUDGET_CNY": "2.86", "PROVENANCE_DEADLINE_SECONDS": "514"}
    )
    assert capped.budget.global_hard_cost_cny == pytest.approx(2.86)
    assert capped.budget.global_soft_cost_cny < 2.86
    assert capped.budget.global_hard_wall_seconds == pytest.approx(514.0)
    assert capped.budget.global_soft_wall_seconds < 514.0

    over = load_config(
        env={"PROVENANCE_BUDGET_CNY": "999", "PROVENANCE_DEADLINE_SECONDS": "99999"}
    )
    assert over.budget.global_hard_cost_cny == 20.0
    assert over.budget.global_hard_wall_seconds == 3600.0


def test_model_config_rejects_non_fixed_model() -> None:
    with pytest.raises(ValidationError):
        ModelConfig(name="gpt-4o")  # type: ignore[arg-type]


def test_parse_allowed_models() -> None:
    assert parse_allowed_models('["glm-5.3-flash"]') == ["glm-5.3-flash"]
    assert parse_allowed_models('"glm-5.3-flash"') == ["glm-5.3-flash"]
    assert parse_allowed_models('["other-model"]') == ["other-model"]
    assert parse_allowed_models("") == []


def test_budget_reserve_settle_and_missing_usage() -> None:
    clock = FakeClock()
    cfg = AppConfig(
        budget=BudgetConfig(
            global_hard_cost_cny=1.0,
            global_soft_cost_cny=0.5,
            global_hard_wall_seconds=100.0,
            global_soft_wall_seconds=80.0,
        )
    )
    bm = BudgetManager(cfg.budget, cfg.model, clock=clock)

    res = bm.reserve("S1", estimated_cost_cny=0.1)
    assert bm.committed_cost_cny() == pytest.approx(0.1)
    # 100k prompt (0.08) + 10k completion (0.028) = 0.108
    actual = bm.settle(res, prompt_tokens=100_000, completion_tokens=10_000, reasoning_tokens=3000)
    assert actual == pytest.approx(0.108)
    ledger = bm.get_scenario_ledger("S1")
    assert ledger.usage_complete is True
    assert ledger.reasoning_tokens == 3000

    # 缺失 usage 时保守保留预估额度，并标记 usage_complete=False
    res2 = bm.reserve("S1", estimated_cost_cny=0.2)
    bm.settle(res2, prompt_tokens=None, completion_tokens=None, usage_complete=False)
    ledger2 = bm.get_scenario_ledger("S1")
    assert ledger2.usage_complete is False
    assert ledger2.estimated_cost_cny == pytest.approx(0.2)
    assert bm.committed_cost_cny() == pytest.approx(0.308)

    # 超出软费用上限拒绝预留
    with pytest.raises(BudgetExhaustedError):
        bm.reserve("S1", estimated_cost_cny=0.3)

    # 超过全局软截止时间拒绝预留
    clock.advance(85.0)
    with pytest.raises(BudgetExhaustedError):
        bm.reserve("S1", estimated_cost_cny=0.01)


class _DummyDecision(BaseModel):
    verdict: str
    score: int


def test_model_client_mock_structured_json_and_secret_redaction() -> None:
    clock = FakeClock()
    cfg = AppConfig()
    bm = BudgetManager(cfg.budget, cfg.model, clock=clock)
    backend = MockModelBackend(lambda msgs, mt, eff: {"verdict": "SUSPICIOUS", "score": 80})
    client = ModelClient.from_env(cfg.model, bm, mock_backend=backend)

    resp = client.complete_json(
        scenario="A1",
        messages=[{"role": "user", "content": "check edge 1"}],
        schema=_DummyDecision,
    )
    assert resp.ok is True
    assert resp.model == FIXED_MODEL_NAME
    assert resp.parsed == {"verdict": "SUSPICIOUS", "score": 80}
    assert backend.calls[0]["reasoning_effort"] == "low"

    # 缺少固定模型时确定性降级，不换模型
    degraded_client = ModelClient.from_env(
        cfg.model,
        bm,
        env={
            "OPENAI_BASE_URL": "http://localhost:8000",
            "OPENAI_API_KEY": "sk-secret123456",
            "OPENAI_MODEL": '["other"]',
        },
    )
    assert degraded_client.is_available is False
    d_resp = degraded_client.complete_json(
        scenario="A1",
        messages=[{"role": "user", "content": "hi"}],
    )
    assert d_resp.ok is False and d_resp.degraded is True

    # 异常日志脱敏不泄露 API key
    failing_backend = MockModelBackend(
        lambda msgs, mt, eff: (_ for _ in ()).throw(RuntimeError("401 sk-live-abcdef1234567890"))
    )
    fail_client = ModelClient.from_env(cfg.model, bm, mock_backend=failing_backend)
    f_resp = fail_client.complete_json(scenario="A1", messages=[{"role": "user", "content": "x"}])
    assert f_resp.ok is False
    assert "sk-live-abcdef1234567890" not in (f_resp.error or "")
    assert "[REDACTED]" in redact_secrets("Authorization: Bearer tok_1234567890abcdef")


def test_model_client_handles_invalid_json_and_429() -> None:
    clock = FakeClock()
    cfg = AppConfig(model=ModelConfig(retries=1))
    bm = BudgetManager(cfg.budget, cfg.model, clock=clock)
    attempts = {"n": 0}

    def flaky_handler(msgs, mt, eff):
        attempts["n"] += 1
        if attempts["n"] == 1:
            return RawBackendReply(content="not-valid-json", prompt_tokens=10, completion_tokens=5)
        return RawBackendReply(
            content=json.dumps({"verdict": "BENIGN", "score": 5}),
            prompt_tokens=10,
            completion_tokens=8,
        )

    client = ModelClient.from_env(cfg.model, bm, mock_backend=MockModelBackend(flaky_handler))
    resp = client.complete_json(
        scenario="A1",
        messages=[{"role": "user", "content": "test"}],
        schema=_DummyDecision,
    )
    assert resp.ok is True
    assert resp.parsed == {"verdict": "BENIGN", "score": 5}
    assert resp.usage.api_calls == 2
    assert bm.get_scenario_ledger("A1").model_calls == 2


def test_model_client_wire_model_allowlist() -> None:
    clock = FakeClock()
    cfg = AppConfig()
    bm = BudgetManager(cfg.budget, cfg.model, clock=clock)
    base_env = {
        "OPENAI_BASE_URL": "http://localhost:8000/v1",
        "OPENAI_API_KEY": "sk-test-key",
        "OPENAI_MODEL": '["glm-5.3-flash"]',
    }

    # 默认未配置 PROVENANCE_WIRE_MODEL 时严格使用精确模型名 glm-5.3-flash
    default_client = ModelClient.from_env(cfg.model, bm, env=base_env)
    assert default_client.is_available is True
    assert default_client.wire_model == FIXED_MODEL_NAME

    # 显式允许厂商前缀 z-ai/glm-5.3-flash（通过 PROVENANCE_WIRE_MODEL 或 OPENAI_MODEL 中的同模型前缀）
    prefixed_client = ModelClient.from_env(
        cfg.model,
        bm,
        env={**base_env, "PROVENANCE_WIRE_MODEL": "z-ai/glm-5.3-flash"},
    )
    assert prefixed_client.is_available is True
    assert prefixed_client.wire_model == "z-ai/glm-5.3-flash"

    env_vendor_only = ModelClient.from_env(
        cfg.model,
        bm,
        env={**base_env, "OPENAI_MODEL": "z-ai/glm-5.3-flash"},
    )
    assert env_vendor_only.is_available is True
    assert env_vendor_only.wire_model == "z-ai/glm-5.3-flash"

    # 若 OPENAI_MODEL 同时包含精确名与前缀名，默认优先精确名 glm-5.3-flash
    both_models = ModelClient.from_env(
        cfg.model,
        bm,
        env={**base_env, "OPENAI_MODEL": '["z-ai/glm-5.3-flash", "glm-5.3-flash"]'},
    )
    assert both_models.is_available is True
    assert both_models.wire_model == FIXED_MODEL_NAME

    # 线协议使用 z-ai/glm-5.3-flash，但响应逻辑模型名仍固定上报 glm-5.3-flash
    mock_backend = MockModelBackend(lambda msgs, mt, eff: {"verdict": "BENIGN", "score": 1})
    wired_mock = ModelClient(cfg.model, bm, backend=mock_backend, wire_model="z-ai/glm-5.3-flash")
    resp = wired_mock.complete_json(scenario="S1", messages=[{"role": "user", "content": "ping"}])
    assert resp.ok is True
    assert resp.model == FIXED_MODEL_NAME
    assert mock_backend.calls[0]["model"] == "z-ai/glm-5.3-flash"

    # 严格拒绝切换为任何其他模型
    rejected_client = ModelClient.from_env(
        cfg.model,
        bm,
        env={**base_env, "PROVENANCE_WIRE_MODEL": "gpt-4o"},
    )
    assert rejected_client.is_available is False
    assert "PROVENANCE_WIRE_MODEL" in (rejected_client.unavailable_reason or "")

    with pytest.raises(ValueError):
        ModelClient(cfg.model, bm, backend=mock_backend, wire_model="deepseek-v4.1-flash")


def test_prediction_strict_contract() -> None:
    pred = Prediction.model_validate(
        {
            "ta_physical_ids": {"TA0002": ["id1", "id2", "id3", "id4"]},
            "physical_id_set": ["id1", "id1", "id5"],
        }
    )
    assert pred.ta_physical_ids == {"TA0002": ["id1", "id2", "id3"]}
    assert pred.physical_id_set == ["id1", "id5"]
    pred.validate_membership({"id1", "id2", "id3", "id5"})

    with pytest.raises(ValueError):
        pred.validate_membership({"id1", "id2"})

    with pytest.raises(ValidationError):
        Prediction.model_validate(
            {"ta_physical_ids": {}, "physical_id_set": [], "storyline_attack_steps": []}
        )


def test_environment_and_cli_help(tmp_path: Path) -> None:
    report = check_environment()
    assert report["foreign_keys"] is True
    assert report["json1"] is True
    assert report["langgraph_sqlite_checkpointer"] is True
    assert report["model"] == FIXED_MODEL_NAME

    parser = build_parser()
    help_text = parser.format_help()
    assert "check-env" in help_text
    assert "run" in help_text
