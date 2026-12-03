"""统一模型调用器：固定 glm-5.3-flash，接入全局预算，支持 Mock 与真实网关。"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, Protocol, TypeVar

from openai import OpenAI
from pydantic import BaseModel, ValidationError

from submission_agent.provenance.budget import BudgetExhaustedError, BudgetManager
from submission_agent.provenance.config import FIXED_MODEL_NAME, ModelConfig
from submission_agent.provenance.metrics import redact_secrets
from submission_agent.provenance.models import ModelResponse, ModelUsage

SchemaT = TypeVar("SchemaT", bound=BaseModel)
ReasoningEffort = Literal["low", "medium", "high", "max"]
ALLOWED_REASONING_EFFORTS = frozenset({"low", "medium", "high", "max"})
VENDOR_PREFIXED_MODEL_NAME = f"z-ai/{FIXED_MODEL_NAME}"
ALLOWED_WIRE_MODELS = frozenset({FIXED_MODEL_NAME, VENDOR_PREFIXED_MODEL_NAME})


def parse_allowed_models(raw_value: str | None) -> list[str]:
    """解析 OPENAI_MODEL（支持 JSON 数组字符串或合法 JSON 单字符串）。"""
    if raw_value is None:
        return []
    text = raw_value.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return [text]
    if isinstance(parsed, str):
        return [parsed] if parsed.strip() else []
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, str) and item.strip()]
    return []


def resolve_wire_model(env: Mapping[str, str] | None = None) -> tuple[str | None, str | None]:
    """解析固定模型的线协议名（严格白名单：glm-5.3-flash 或厂商前缀 z-ai/glm-5.3-flash）。"""
    environ = os.environ if env is None else env
    allowed = parse_allowed_models(environ.get("OPENAI_MODEL"))
    override = environ.get("PROVENANCE_WIRE_MODEL", "").strip()
    if override:
        if override not in ALLOWED_WIRE_MODELS:
            allowed_str = ", ".join(sorted(ALLOWED_WIRE_MODELS))
            return None, f"PROVENANCE_WIRE_MODEL 仅允许 [{allowed_str}]，拒绝 {override!r}"
        if not any(model in ALLOWED_WIRE_MODELS for model in allowed):
            return None, f"OPENAI_MODEL 未包含固定模型 {FIXED_MODEL_NAME}"
        return override, None

    if FIXED_MODEL_NAME in allowed:
        return FIXED_MODEL_NAME, None
    if VENDOR_PREFIXED_MODEL_NAME in allowed:
        return VENDOR_PREFIXED_MODEL_NAME, None
    return None, f"OPENAI_MODEL 未包含固定模型 {FIXED_MODEL_NAME}"


def has_required_model(env: Mapping[str, str] | None = None) -> bool:
    wire_model, err = resolve_wire_model(env)
    return wire_model is not None and err is None


def estimate_prompt_tokens(messages: list[dict[str, str]]) -> int:
    """保守估算输入 token（按字符数上界估算，兼容中英文混合文本）。"""
    total_chars = sum(len(str(m.get("content", ""))) + len(str(m.get("role", ""))) + 8 for m in messages)
    return max(16, int(total_chars * 1.2) + 64)


@dataclass
class RawBackendReply:
    content: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    reasoning_tokens: int | None = None
    usage_complete: bool = True


class ModelBackend(Protocol):
    def complete(
        self,
        *,
        model: str,
        messages: list[dict[str, str]],
        max_tokens: int,
        reasoning_effort: ReasoningEffort,
        temperature: float,
        timeout_seconds: float,
    ) -> RawBackendReply: ...


class OpenAICompatibleBackend:
    """基于官方 OpenAI Python SDK 的兼容网关后端，禁用 SDK 自动重试。"""

    def __init__(self, base_url: str, api_key: str) -> None:
        self._api_key = api_key
        # max_retries=0：重试完全由 ModelClient 控制，确保每次重试重新预留预算。
        self._client = OpenAI(base_url=base_url, api_key=api_key, max_retries=0)

    def complete(
        self,
        *,
        model: str,
        messages: list[dict[str, str]],
        max_tokens: int,
        reasoning_effort: ReasoningEffort,
        temperature: float,
        timeout_seconds: float,
    ) -> RawBackendReply:
        response = self._client.chat.completions.create(
            model=model,
            messages=messages,  # type: ignore[arg-type]
            max_tokens=max_tokens,
            temperature=temperature,
            extra_body={"reasoning_effort": reasoning_effort},
            timeout=timeout_seconds,
        )
        content = ""
        if response.choices:
            msg = response.choices[0].message
            content = (msg.content or "") if msg is not None else ""

        usage = getattr(response, "usage", None)
        if usage is None:
            return RawBackendReply(content=content, usage_complete=False)

        prompt_tokens = getattr(usage, "prompt_tokens", None)
        completion_tokens = getattr(usage, "completion_tokens", None)
        reasoning_tokens: int | None = None
        details = getattr(usage, "completion_tokens_details", None)
        if details is not None:
            reasoning_tokens = getattr(details, "reasoning_tokens", None)

        complete = isinstance(prompt_tokens, int) and isinstance(completion_tokens, int)
        return RawBackendReply(
            content=content,
            prompt_tokens=prompt_tokens if isinstance(prompt_tokens, int) else None,
            completion_tokens=completion_tokens if isinstance(completion_tokens, int) else None,
            reasoning_tokens=reasoning_tokens if isinstance(reasoning_tokens, int) else None,
            usage_complete=complete,
        )


class MockModelBackend:
    """本地开发与单测用的确定性 Mock 后端，可注入自定义回调模拟异常与响应。"""

    def __init__(
        self,
        handler: Callable[[list[dict[str, str]], int, ReasoningEffort], RawBackendReply | dict[str, Any] | str]
        | None = None,
    ) -> None:
        self._handler = handler
        self.calls: list[dict[str, Any]] = []

    def complete(
        self,
        *,
        model: str,
        messages: list[dict[str, str]],
        max_tokens: int,
        reasoning_effort: ReasoningEffort,
        temperature: float,
        timeout_seconds: float,
    ) -> RawBackendReply:
        self.calls.append(
            {
                "model": model,
                "messages": messages,
                "max_tokens": max_tokens,
                "reasoning_effort": reasoning_effort,
                "temperature": temperature,
                "timeout_seconds": timeout_seconds,
            }
        )
        if self._handler is not None:
            out = self._handler(messages, max_tokens, reasoning_effort)
            if isinstance(out, RawBackendReply):
                return out
            if isinstance(out, dict):
                text = json.dumps(out, ensure_ascii=False)
                return RawBackendReply(
                    content=text,
                    prompt_tokens=estimate_prompt_tokens(messages),
                    completion_tokens=max(8, len(text) // 2),
                    reasoning_tokens=4,
                    usage_complete=True,
                )
            text = str(out)
            return RawBackendReply(
                content=text,
                prompt_tokens=estimate_prompt_tokens(messages),
                completion_tokens=max(8, len(text) // 2),
                reasoning_tokens=4,
                usage_complete=True,
            )
        default_payload = json.dumps({"status": "ok", "decisions": []}, ensure_ascii=False)
        return RawBackendReply(
            content=default_payload,
            prompt_tokens=estimate_prompt_tokens(messages),
            completion_tokens=20,
            reasoning_tokens=4,
            usage_complete=True,
        )


def _extract_json_text(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if len(lines) >= 3 and lines[-1].strip() == "```":
            return "\n".join(lines[1:-1]).strip()
    return stripped


class ModelClient:
    """统一模型调用入口：严格固定模型名、接入预算预留与结算、脱敏错误。"""

    def __init__(
        self,
        model_config: ModelConfig,
        budget: BudgetManager,
        backend: ModelBackend | None = None,
        *,
        available: bool = True,
        unavailable_reason: str | None = None,
        wire_model: str = FIXED_MODEL_NAME,
    ) -> None:
        if model_config.name != FIXED_MODEL_NAME:
            raise ValueError(f"模型名称必须固定为 {FIXED_MODEL_NAME}")
        if wire_model not in ALLOWED_WIRE_MODELS:
            raise ValueError(f"线协议模型名称仅允许 {sorted(ALLOWED_WIRE_MODELS)}，收到 {wire_model!r}")
        self._config = model_config
        self._budget = budget
        self._backend = backend
        self._available = available and backend is not None
        self._unavailable_reason = unavailable_reason
        self._wire_model = wire_model

    @classmethod
    def from_env(
        cls,
        model_config: ModelConfig,
        budget: BudgetManager,
        env: Mapping[str, str] | None = None,
        *,
        use_mock: bool = False,
        mock_backend: MockModelBackend | None = None,
    ) -> ModelClient:
        if use_mock or mock_backend is not None:
            return cls(
                model_config=model_config,
                budget=budget,
                backend=mock_backend or MockModelBackend(),
                available=True,
            )

        environ = os.environ if env is None else env
        base_url = environ.get("OPENAI_BASE_URL", "").strip()
        api_key = environ.get("OPENAI_API_KEY", "").strip()

        wire_model, wire_err = resolve_wire_model(environ)
        if wire_err is not None or wire_model is None:
            return cls(
                model_config=model_config,
                budget=budget,
                backend=None,
                available=False,
                unavailable_reason=wire_err or f"OPENAI_MODEL 未包含固定模型 {FIXED_MODEL_NAME}",
            )
        if not base_url or not api_key:
            return cls(
                model_config=model_config,
                budget=budget,
                backend=None,
                available=False,
                unavailable_reason="OPENAI_BASE_URL 或 OPENAI_API_KEY 未设置",
            )
        return cls(
            model_config=model_config,
            budget=budget,
            backend=OpenAICompatibleBackend(base_url=base_url, api_key=api_key),
            available=True,
            wire_model=wire_model,
        )

    @property
    def is_available(self) -> bool:
        return self._available

    @property
    def unavailable_reason(self) -> str | None:
        return self._unavailable_reason

    @property
    def wire_model(self) -> str:
        return self._wire_model

    def complete_json(
        self,
        *,
        scenario: str,
        messages: list[dict[str, str]],
        max_tokens: int = 1024,
        reasoning_effort: ReasoningEffort | None = None,
        schema: type[SchemaT] | None = None,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
    ) -> ModelResponse:
        """发起结构化 JSON 调用；失败或预算不足时返回确定性降级响应。"""
        effort: ReasoningEffort = reasoning_effort or self._config.reasoning_effort
        if effort not in ALLOWED_REASONING_EFFORTS:
            raise ValueError(f"非法的 reasoning_effort: {effort!r}")

        if not self._available or self._backend is None:
            return ModelResponse(
                model=FIXED_MODEL_NAME,
                ok=False,
                degraded=True,
                error=self._unavailable_reason or "模型后端不可用",
            )

        est_prompt = estimate_prompt_tokens(messages)
        est_cost = self._budget.estimate_call_cost_cny(est_prompt, max_tokens)
        attempts = 1 + self._config.retries
        last_error: str | None = None
        acc_prompt = 0
        acc_completion = 0
        acc_reasoning = 0
        acc_cost = 0.0
        acc_est_cost = 0.0
        acc_usage_complete = True
        acc_api_calls = 0
        any_usage = False

        def _make_usage() -> ModelUsage:
            return ModelUsage(
                prompt_tokens=acc_prompt if any_usage else None,
                completion_tokens=acc_completion if any_usage else None,
                reasoning_tokens=acc_reasoning if any_usage else None,
                usage_complete=acc_usage_complete,
                cost_cny=round(acc_cost, 6),
                estimated_cost_cny=round(acc_est_cost, 6),
                api_calls=acc_api_calls,
            )

        for _ in range(attempts):
            timeout = self._budget.effective_timeout(self._config.timeout_seconds, scenario_deadline)
            if timeout <= 0.0:
                return ModelResponse(
                    model=FIXED_MODEL_NAME,
                    usage=_make_usage(),
                    ok=False,
                    degraded=True,
                    error="剩余时间不足，已跳过模型调用",
                )

            try:
                reservation = self._budget.reserve(
                    scenario=scenario,
                    estimated_cost_cny=est_cost,
                    scenario_deadline=scenario_deadline,
                    scenario_cost_cap=scenario_cost_cap,
                )
            except BudgetExhaustedError as exc:
                return ModelResponse(
                    model=FIXED_MODEL_NAME,
                    usage=_make_usage(),
                    ok=False,
                    degraded=True,
                    error=str(exc),
                )
            acc_api_calls += 1

            try:
                reply = self._backend.complete(
                    model=self._wire_model,
                    messages=messages,
                    max_tokens=max_tokens,
                    reasoning_effort=effort,
                    temperature=self._config.temperature,
                    timeout_seconds=timeout,
                )
            except Exception as exc:
                settled_est = self._budget.settle(
                    reservation,
                    prompt_tokens=None,
                    completion_tokens=None,
                    usage_complete=False,
                )
                acc_est_cost += settled_est
                acc_usage_complete = False
                any_usage = True
                last_error = redact_secrets(f"{type(exc).__name__}: {exc}")
                continue

            settled_cost = self._budget.settle(
                reservation,
                prompt_tokens=reply.prompt_tokens,
                completion_tokens=reply.completion_tokens,
                reasoning_tokens=reply.reasoning_tokens,
                usage_complete=reply.usage_complete,
            )
            any_usage = True
            if reply.prompt_tokens is not None:
                acc_prompt += reply.prompt_tokens
            if reply.completion_tokens is not None:
                acc_completion += reply.completion_tokens
            if reply.reasoning_tokens is not None:
                acc_reasoning += reply.reasoning_tokens
            if reply.usage_complete:
                acc_cost += settled_cost
            else:
                acc_est_cost += settled_cost
                acc_usage_complete = False

            usage = _make_usage()

            try:
                raw_json = _extract_json_text(reply.content)
                parsed_obj = json.loads(raw_json)
                if not isinstance(parsed_obj, dict):
                    raise ValueError("模型输出 JSON 顶层必须为对象")
                if schema is not None:
                    validated = schema.model_validate(parsed_obj)
                    parsed_obj = validated.model_dump(mode="json")
                return ModelResponse(
                    model=FIXED_MODEL_NAME,
                    content=reply.content,
                    parsed=parsed_obj,
                    usage=usage,
                    ok=True,
                    degraded=False,
                )
            except (json.JSONDecodeError, ValidationError, ValueError) as exc:
                last_error = redact_secrets(f"模型输出解析失败: {exc}")
                continue

        return ModelResponse(
            model=FIXED_MODEL_NAME,
            usage=ModelUsage(
                prompt_tokens=acc_prompt if any_usage and acc_usage_complete else None,
                completion_tokens=acc_completion if any_usage and acc_usage_complete else None,
                reasoning_tokens=acc_reasoning if any_usage and acc_usage_complete else None,
                usage_complete=acc_usage_complete,
                cost_cny=round(acc_cost, 6),
                estimated_cost_cny=round(acc_est_cost, 6),
                api_calls=acc_api_calls,
            ),
            ok=False,
            degraded=True,
            error=last_error or "模型调用失败",
        )
