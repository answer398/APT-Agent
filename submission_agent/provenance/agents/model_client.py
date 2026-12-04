"""统一模型调用器：固定 glm-5.3-flash，接入全局预算，支持 Mock 与真实网关。"""

from __future__ import annotations

import json
import os
import random
import threading
import time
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
    finish_reason: str | None = None


class ModelBackend(Protocol):
    def complete(
        self,
        *,
        model: str,
        messages: list[dict[str, str]],
        max_tokens: int | None,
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
        max_tokens: int | None,
        reasoning_effort: ReasoningEffort,
        temperature: float,
        timeout_seconds: float,
    ) -> RawBackendReply:
        create_kwargs: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "extra_body": {"reasoning_effort": reasoning_effort},
            "timeout": timeout_seconds,
        }
        if max_tokens is not None and max_tokens > 0:
            create_kwargs["max_tokens"] = max_tokens
        response = self._client.chat.completions.create(**create_kwargs)
        content = ""
        finish_reason: str | None = None
        if response.choices:
            choice0 = response.choices[0]
            msg = choice0.message
            content = (msg.content or "") if msg is not None else ""
            raw_finish_reason = getattr(choice0, "finish_reason", None)
            if isinstance(raw_finish_reason, str) and raw_finish_reason.strip():
                finish_reason = raw_finish_reason.strip().lower()

        usage = getattr(response, "usage", None)
        if usage is None:
            return RawBackendReply(
                content=content,
                usage_complete=False,
                finish_reason=finish_reason,
            )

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
            finish_reason=finish_reason,
        )


class MockModelBackend:
    """本地开发与单测用的确定性 Mock 后端，支持多线程并发与自定义异常/响应注入。"""

    def __init__(
        self,
        handler: Callable[
            [list[dict[str, str]], int | None, ReasoningEffort],
            RawBackendReply | dict[str, Any] | str,
        ]
        | None = None,
    ) -> None:
        self._handler = handler
        self._lock = threading.Lock()
        self.calls: list[dict[str, Any]] = []

    def complete(
        self,
        *,
        model: str,
        messages: list[dict[str, str]],
        max_tokens: int | None,
        reasoning_effort: ReasoningEffort,
        temperature: float,
        timeout_seconds: float,
    ) -> RawBackendReply:
        with self._lock:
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


def _extract_retry_after_seconds(exc: Exception) -> float | None:
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None) if response is not None else None
    if headers is None:
        return None
    raw = headers.get("retry-after") or headers.get("Retry-After")
    if raw is None:
        return None
    try:
        val = float(str(raw).strip())
    except ValueError:
        return None
    return val if val > 0.0 else None


def _classify_backend_exception(exc: Exception) -> tuple[bool, bool, float | None]:
    """分类底层请求异常，返回 (is_retryable, is_rate_limit, retry_after_seconds)。"""
    status_code = getattr(exc, "status_code", None)
    if status_code is None:
        response = getattr(exc, "response", None)
        status_code = getattr(response, "status_code", None) if response is not None else None
    exc_name = type(exc).__name__.lower()
    msg_low = str(exc).lower()
    retry_after = _extract_retry_after_seconds(exc)

    if (
        status_code == 429
        or "ratelimit" in exc_name
        or "rate limit" in msg_low
        or "too many requests" in msg_low
        or "429" in msg_low
    ):
        return True, True, retry_after

    if isinstance(status_code, int) and status_code in (400, 401, 403, 404, 422):
        return False, False, None
    if any(tok in exc_name for tok in ("authenticationerror", "permissiondenied", "badrequest", "notfound")):
        return False, False, None

    if (
        isinstance(status_code, int)
        and status_code in (408, 409, 500, 502, 503, 504)
        or isinstance(exc, (TimeoutError, ConnectionError))
        or any(tok in exc_name for tok in ("timeout", "connection", "internalserver"))
        or any(tok in msg_low for tok in ("timed out", "timeout", "502", "503", "504", "connection"))
    ):
        return True, False, retry_after

    return True, False, retry_after


def is_fatal_stop_error(err: str | None) -> bool:
    """区分全局/场景级致命停止（预算耗尽、截止时间、模型不可用）与单批瞬态错误（429/单次超时/解析失败）。"""
    if not err:
        return False
    low = err.lower()
    if any(
        tok in err
        for tok in ("预算", "配额不足", "调用上限", "剩余时间不足", "时间预算已耗尽", "不可用")
    ):
        return True
    return any(tok in low for tok in ("budget", "deadline", "unavailable"))


class ModelClient:
    """统一模型调用入口：严格固定模型名、接入预算预留与结算、线程安全 429 退避与脱敏错误。"""

    def __init__(
        self,
        model_config: ModelConfig,
        budget: BudgetManager,
        backend: ModelBackend | None = None,
        *,
        available: bool = True,
        unavailable_reason: str | None = None,
        wire_model: str = FIXED_MODEL_NAME,
        sleep_fn: Callable[[float], None] | None = None,
        clock_fn: Callable[[], float] | None = None,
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
        self._sleep = sleep_fn or time.sleep
        self._clock = clock_fn or time.monotonic
        self._rate_limit_lock = threading.Lock()
        self._rate_limit_until = 0.0

    @classmethod
    def from_env(
        cls,
        model_config: ModelConfig,
        budget: BudgetManager,
        env: Mapping[str, str] | None = None,
        *,
        use_mock: bool = False,
        mock_backend: MockModelBackend | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        clock_fn: Callable[[], float] | None = None,
    ) -> ModelClient:
        if use_mock or mock_backend is not None:
            return cls(
                model_config=model_config,
                budget=budget,
                backend=mock_backend or MockModelBackend(),
                available=True,
                sleep_fn=sleep_fn,
                clock_fn=clock_fn,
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
                sleep_fn=sleep_fn,
                clock_fn=clock_fn,
            )
        if not base_url or not api_key:
            return cls(
                model_config=model_config,
                budget=budget,
                backend=None,
                available=False,
                unavailable_reason="OPENAI_BASE_URL 或 OPENAI_API_KEY 未设置",
                sleep_fn=sleep_fn,
                clock_fn=clock_fn,
            )
        return cls(
            model_config=model_config,
            budget=budget,
            backend=OpenAICompatibleBackend(base_url=base_url, api_key=api_key),
            available=True,
            wire_model=wire_model,
            sleep_fn=sleep_fn,
            clock_fn=clock_fn,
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

    def _compute_backoff_seconds(
        self,
        attempt_idx: int,
        *,
        is_rate_limit: bool,
        retry_after: float | None,
    ) -> float:
        base = float(self._config.backoff_base_seconds)
        cap = float(self._config.backoff_max_seconds)
        if cap <= 0.0 or (base <= 0.0 and retry_after is None):
            return 0.0
        if retry_after is not None and retry_after > 0.0:
            delay = min(cap, retry_after)
        else:
            factor = 1.5 if is_rate_limit else 1.0
            delay = min(cap, base * factor * (2**attempt_idx))
        jitter = random.uniform(0.0, min(0.25 * max(base, 0.2), 0.5)) if delay > 0.0 else 0.0
        return min(cap, delay + jitter)

    def _wait_if_rate_limited(self, scenario_deadline: float | None) -> bool:
        """若并发同伴刚触发 429 冷却期，在剩余时间允许前提下短暂退避，避免连环限流。"""
        with self._rate_limit_lock:
            wait_sec = self._rate_limit_until - self._clock()
        if wait_sec <= 0.0:
            return True
        remaining = self._budget.effective_timeout(
            max(self._config.timeout_seconds, wait_sec + 5.0),
            scenario_deadline,
        )
        if remaining <= wait_sec + 1.0:
            return False
        self._sleep(wait_sec)
        return True

    def complete_json(
        self,
        *,
        scenario: str,
        messages: list[dict[str, str]],
        max_tokens: int | None = None,
        reasoning_effort: ReasoningEffort | None = None,
        schema: type[SchemaT] | None = None,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
    ) -> ModelResponse:
        """发起结构化 JSON 调用；默认不设客户端 max_tokens 截断上限，429/瞬时超时按指数退避重试。"""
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
        cur_max_tokens: int | None = max(64, int(max_tokens)) if max_tokens is not None else None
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

        for attempt_idx in range(attempts):
            if not self._wait_if_rate_limited(scenario_deadline):
                return ModelResponse(
                    model=FIXED_MODEL_NAME,
                    usage=_make_usage(),
                    ok=False,
                    degraded=True,
                    error="剩余时间不足（限流退避后将越过截止时间），已跳过模型调用",
                )

            timeout = self._budget.effective_timeout(self._config.timeout_seconds, scenario_deadline)
            if timeout <= 0.0:
                return ModelResponse(
                    model=FIXED_MODEL_NAME,
                    usage=_make_usage(),
                    ok=False,
                    degraded=True,
                    error="剩余时间不足，已跳过模型调用",
                )

            est_output_tokens = cur_max_tokens if cur_max_tokens is not None else 2048
            est_cost = self._budget.estimate_call_cost_cny(est_prompt, est_output_tokens)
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
                    max_tokens=cur_max_tokens,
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
                is_retryable, is_rate_limit, retry_after = _classify_backend_exception(exc)
                if not is_retryable or attempt_idx >= attempts - 1:
                    break
                delay = self._compute_backoff_seconds(
                    attempt_idx,
                    is_rate_limit=is_rate_limit,
                    retry_after=retry_after,
                )
                if delay > 0.0:
                    if is_rate_limit:
                        with self._rate_limit_lock:
                            self._rate_limit_until = max(
                                self._rate_limit_until, self._clock() + delay
                            )
                    rem_after = self._budget.effective_timeout(
                        max(self._config.timeout_seconds, delay + 5.0),
                        scenario_deadline,
                    )
                    if rem_after <= delay + 1.0:
                        break
                    self._sleep(delay)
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
                truncated = reply.finish_reason == "length" or (
                    cur_max_tokens is not None
                    and reply.completion_tokens is not None
                    and reply.completion_tokens >= cur_max_tokens - 16
                )
                if truncated:
                    last_error = redact_secrets(
                        f"模型输出因 max_tokens={cur_max_tokens} 截断导致解析失败: {exc}"
                    )
                    if cur_max_tokens is not None:
                        # 显式上限触发截断时，重试直接解除客户端 max_tokens 限制
                        cur_max_tokens = None
                        continue
                    break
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
