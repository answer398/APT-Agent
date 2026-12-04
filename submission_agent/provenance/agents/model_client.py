"""统一模型调用器：固定 glm-5.3-flash，接入全局预算，支持 Mock 与真实网关。"""

from __future__ import annotations

import json
import os
import random
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, Protocol, TypeVar

from openai import OpenAI
from pydantic import BaseModel, ValidationError

from submission_agent.provenance.budget import BudgetExhaustedError, BudgetManager
from submission_agent.provenance.config import (
    FIXED_MODEL_NAME,
    MODEL_CATALOG,
    ModelConfig,
    ModelSpec,
)
from submission_agent.provenance.metrics import redact_secrets
from submission_agent.provenance.models import ModelResponse, ModelUsage

SchemaT = TypeVar("SchemaT", bound=BaseModel)
ReasoningEffort = Literal["none", "off", "low", "medium", "high", "max"]
ModelStage = Literal["default", "seed", "trace", "audit", "ta_tagger", "investigate", "investigate_complex"]
ALLOWED_REASONING_EFFORTS = frozenset({"none", "off", "low", "medium", "high", "max"})
VENDOR_PREFIXED_MODEL_NAME = f"z-ai/{FIXED_MODEL_NAME}"
ALLOWED_WIRE_MODELS = frozenset(
    {
        alias
        for spec in MODEL_CATALOG.values()
        for alias in spec.wire_aliases
    }
    | {
        alias.lower()
        for spec in MODEL_CATALOG.values()
        for alias in spec.wire_aliases
    }
)
_ALIAS_TO_CANONICAL: dict[str, str] = {
    alias.lower(): spec.canonical_name
    for spec in MODEL_CATALOG.values()
    for alias in spec.wire_aliases
}


def canonicalize_wire_model(wire_name: str) -> str | None:
    """将线协议模型名（含厂商前缀）规范化为比赛官方模型名；非白名单返回 None。"""
    return _ALIAS_TO_CANONICAL.get(wire_name.strip().lower())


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


def resolve_available_models(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """从 OPENAI_MODEL 解析本次运行可用的规范模型名 -> 精确线协议名映射（同模型同时含裸名与前缀名时优先精确裸名）。"""
    environ = os.environ if env is None else env
    allowed = parse_allowed_models(environ.get("OPENAI_MODEL"))
    resolved: dict[str, str] = {}
    for raw_name in allowed:
        clean = raw_name.strip()
        canon = canonicalize_wire_model(clean)
        if canon is None:
            continue
        if canon not in resolved or (clean.lower() == canon.lower() and resolved[canon].lower() != canon.lower()):
            resolved[canon] = clean
    override = environ.get("PROVENANCE_WIRE_MODEL", "").strip()
    if override:
        canon = canonicalize_wire_model(override)
        if canon is not None and canon in resolved:
            resolved[canon] = override
    return resolved


def resolve_wire_model(env: Mapping[str, str] | None = None) -> tuple[str | None, str | None]:
    """解析默认主线协议模型名（优先 glm-5.3-flash，兼容多模型目录与厂商前缀）。"""
    environ = os.environ if env is None else env
    allowed = parse_allowed_models(environ.get("OPENAI_MODEL"))
    available = resolve_available_models(environ)
    override = environ.get("PROVENANCE_WIRE_MODEL", "").strip()
    if override:
        canon = canonicalize_wire_model(override)
        if canon is None:
            return None, f"PROVENANCE_WIRE_MODEL 不在允许白名单内，拒绝 {override!r}"
        if not any(canonicalize_wire_model(m) == canon for m in allowed):
            return None, f"OPENAI_MODEL 未包含模型 {canon}"
        return override, None

    if FIXED_MODEL_NAME in available:
        return available[FIXED_MODEL_NAME], None
    for fallback_canon in ("deepseek-v4.1-flash", "glm-5.3", "hy4-flash", "hy4", "deepseek-v4-pro"):
        if fallback_canon in available:
            return available[fallback_canon], None
    return None, f"OPENAI_MODEL 未包含任何支持的比赛模型（需要 {FIXED_MODEL_NAME} 等）"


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
    """基于官方 OpenAI Python SDK 的兼容网关后端，禁用 SDK 自动重试，支持 JSON mode 自动降级。"""

    def __init__(self, base_url: str, api_key: str) -> None:
        self._api_key = api_key
        # max_retries=0：重试完全由 ModelClient 控制，确保每次重试重新预留预算。
        self._client = OpenAI(base_url=base_url, api_key=api_key, max_retries=0)
        self._json_mode_lock = threading.Lock()
        self._no_json_mode: set[str] = set()
        self._effort_override: dict[tuple[str, str], str] = {}

    def _use_json_mode(self, model: str) -> bool:
        with self._json_mode_lock:
            return model not in self._no_json_mode

    def _disable_json_mode(self, model: str) -> None:
        with self._json_mode_lock:
            self._no_json_mode.add(model)

    def _resolve_effort(self, model: str, effort: str) -> str:
        with self._json_mode_lock:
            return self._effort_override.get((model, effort), effort)

    def _record_effort_override(self, model: str, requested: str, fallback: str) -> None:
        with self._json_mode_lock:
            self._effort_override[(model, requested)] = fallback

    @staticmethod
    def _is_reasoning_effort_rejected(exc: Exception) -> bool:
        status_code = getattr(exc, "status_code", None)
        if status_code is None:
            resp = getattr(exc, "response", None)
            status_code = getattr(resp, "status_code", None) if resp is not None else None
        exc_name = type(exc).__name__.lower()
        msg_low = str(exc).lower()
        if status_code not in (400, 422) and "badrequest" not in exc_name:
            return False
        return any(
            tok in msg_low
            for tok in ("reasoning_effort", "invalid option", "expected one of", "turn thinking off")
        )

    @staticmethod
    def _is_json_mode_unsupported(exc: Exception) -> bool:
        status_code = getattr(exc, "status_code", None)
        if status_code is None:
            resp = getattr(exc, "response", None)
            status_code = getattr(resp, "status_code", None) if resp is not None else None
        exc_name = type(exc).__name__.lower()
        msg_low = str(exc).lower()
        if status_code not in (400, 422) and "badrequest" not in exc_name:
            return False
        return any(
            tok in msg_low
            for tok in ("response_format", "json_object", "json mode", "unsupported", "not support")
        )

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
        use_json_mode = self._use_json_mode(model)
        eff = self._resolve_effort(model, reasoning_effort)
        create_kwargs: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "extra_body": {"reasoning_effort": eff},
            "timeout": timeout_seconds,
        }
        if use_json_mode:
            create_kwargs["response_format"] = {"type": "json_object"}
        if max_tokens is not None and max_tokens > 0:
            create_kwargs["max_tokens"] = max_tokens

        # 自动兼容不同网关的关闭思考参数（比赛平台用 "none"，部分聚合网关用 "off"，均不支持时退回 "low"）
        # 以及不支持 response_format=json_object 的网关降级。
        response = None
        for _ in range(4):
            try:
                response = self._client.chat.completions.create(**create_kwargs)
                break
            except Exception as exc:
                if use_json_mode and self._is_json_mode_unsupported(exc):
                    self._disable_json_mode(model)
                    use_json_mode = False
                    create_kwargs.pop("response_format", None)
                    continue
                if self._is_reasoning_effort_rejected(exc) and eff in ("none", "off"):
                    next_eff = "off" if eff == "none" else "low"
                    self._record_effort_override(model, reasoning_effort, next_eff)
                    eff = next_eff
                    create_kwargs["extra_body"] = {"reasoning_effort": eff}
                    continue
                raise
        assert response is not None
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


_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.IGNORECASE | re.DOTALL)
_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*\n(.*?)\n```", re.IGNORECASE | re.DOTALL)


def _extract_json_text(text: str) -> str:
    """从模型输出中稳健提取顶层 JSON 对象文本（剥离 <think> 块、围栏及前后解释性文字，但不从截断外层中误拆内层对象）。"""
    cleaned = _THINK_BLOCK_RE.sub("", text).strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if len(lines) >= 3 and lines[-1].strip() == "```":
            cleaned = "\n".join(lines[1:-1]).strip()
    else:
        fence_match = _CODE_FENCE_RE.search(cleaned)
        if fence_match:
            fenced = fence_match.group(1).strip()
            if fenced.startswith("{"):
                cleaned = fenced

    if not cleaned:
        return cleaned

    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return cleaned
    except json.JSONDecodeError:
        pass

    start = cleaned.find("{")
    if start < 0:
        return cleaned

    decoder = json.JSONDecoder()
    # 若文本本身以 '{' 开头，仅允许从首字符完整解码（允许尾部多余说明），严禁从截断外层 JSON 中误提内层字典。
    if start == 0:
        try:
            obj, end = decoder.raw_decode(cleaned, 0)
            if isinstance(obj, dict):
                return cleaned[:end]
        except json.JSONDecodeError:
            return cleaned
        return cleaned

    # 前导存在自然语言说明时，依次尝试顶层 '{' 解码，取跨度最大的合法顶层对象。
    best_span: str | None = None
    pos = start
    while pos >= 0 and pos < len(cleaned):
        try:
            obj, end = decoder.raw_decode(cleaned, pos)
            if isinstance(obj, dict):
                candidate = cleaned[pos:end]
                if best_span is None or len(candidate) > len(best_span):
                    best_span = candidate
                pos = cleaned.find("{", end)
                continue
        except json.JSONDecodeError:
            pass
        pos = cleaned.find("{", pos + 1)

    return best_span if best_span is not None else cleaned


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
    """统一模型调用入口：支持多模型按阶段分层调度（Seed/Trace 极速降思考 + Audit/TA 旗舰提精）、按模型单价精确结算、线程安全 429 退避与脱敏错误。"""

    def __init__(
        self,
        model_config: ModelConfig,
        budget: BudgetManager,
        backend: ModelBackend | None = None,
        *,
        available: bool = True,
        unavailable_reason: str | None = None,
        wire_model: str = FIXED_MODEL_NAME,
        available_models: dict[str, str] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        if model_config.name != FIXED_MODEL_NAME:
            raise ValueError(f"模型名称必须固定为 {FIXED_MODEL_NAME}")
        if canonicalize_wire_model(wire_model) is None:
            raise ValueError(f"线协议模型名称不在允许白名单内，收到 {wire_model!r}")
        self._config = model_config
        self._budget = budget
        self._backend = backend
        self._available = available and backend is not None
        self._unavailable_reason = unavailable_reason
        self._wire_model = wire_model
        if available_models is not None:
            self._available_models = {
                k: v for k, v in available_models.items() if k in MODEL_CATALOG and v
            }
        else:
            canon = canonicalize_wire_model(wire_model) or FIXED_MODEL_NAME
            self._available_models = {canon: wire_model}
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
        available_models: dict[str, str] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        clock_fn: Callable[[], float] | None = None,
    ) -> ModelClient:
        if use_mock or mock_backend is not None:
            return cls(
                model_config=model_config,
                budget=budget,
                backend=mock_backend or MockModelBackend(),
                available=True,
                available_models=available_models,
                sleep_fn=sleep_fn,
                clock_fn=clock_fn,
            )

        environ = os.environ if env is None else env
        base_url = environ.get("OPENAI_BASE_URL", "").strip()
        api_key = environ.get("OPENAI_API_KEY", "").strip()

        wire_model, wire_err = resolve_wire_model(environ)
        resolved_map = resolve_available_models(environ)
        if wire_err is not None or wire_model is None or not resolved_map:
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
            available_models=resolved_map,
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

    @property
    def available_models(self) -> dict[str, str]:
        return dict(self._available_models)

    def _build_stage_candidates(
        self,
        *,
        stage: ModelStage,
        scenario: str,
        scenario_cost_cap: float | None,
        est_prompt: int,
        est_output: int,
        requested_effort: ReasoningEffort | None,
    ) -> list[tuple[str, str, ReasoningEffort, float, float]]:
        """按阶段与实时预算生成有序候选模型列表 [(canonical, wire, effort, in_rate, out_rate), ...]。"""

        def _entry(canon: str, prefer_no_think: bool) -> tuple[str, str, ReasoningEffort, float, float] | None:
            wire = self._available_models.get(canon)
            spec: ModelSpec | None = MODEL_CATALOG.get(canon)
            if not wire or spec is None:
                return None
            if requested_effort is not None:
                eff: ReasoningEffort = requested_effort
            elif prefer_no_think and spec.supports_no_thinking:
                eff = "none"
            else:
                eff = self._config.reasoning_effort
            # 硬保护：不支持关闭思考的模型（glm-5.3 / glm-5.3-flash 等）绝不传 none/off
            if eff in ("none", "off") and not spec.supports_no_thinking:
                eff = "low"
            return (canon, wire, eff, spec.input_cny_per_million, spec.output_cny_per_million)

        # 未启用分层路由、默认兼容调用或仅有一个模型时，沿用主模型
        if not self._config.enable_tiered_routing or stage == "default" or len(self._available_models) <= 1:
            primary_canon = canonicalize_wire_model(self._wire_model) or FIXED_MODEL_NAME
            item = _entry(primary_canon, prefer_no_think=False)
            if item is not None:
                return [item]
            return [
                (
                    FIXED_MODEL_NAME,
                    self._wire_model,
                    requested_effort or self._config.reasoning_effort,
                    self._config.input_cny_per_million,
                    self._config.output_cny_per_million,
                )
            ]

        sc_rem = self._budget.scenario_remaining_cost_cny(scenario, scenario_cost_cap)
        g_rem = self._budget.remaining_soft_cost_cny()
        ordered: list[tuple[str, str, ReasoningEffort, float, float]] = []
        seen: set[str] = set()

        def _add(canon: str, *, prefer_no_think: bool) -> None:
            if canon in seen:
                return
            ent = _entry(canon, prefer_no_think=prefer_no_think)
            if ent is not None:
                seen.add(canon)
                ordered.append(ent)

        if stage in ("seed", "trace"):
            # Seed/Trace 优先用支持关闭思考（reasoning_effort="none"）的 deepseek-v4.1-flash 提速 3-5x；
            # 若预算偏紧则平滑降级到最省钱的 glm-5.3-flash。
            ds_spec = MODEL_CATALOG["deepseek-v4.1-flash"]
            ds_est = self._budget.estimate_call_cost_cny(
                est_prompt,
                min(est_output, 1200),
                input_cny_per_million=ds_spec.input_cny_per_million,
                output_cny_per_million=ds_spec.output_cny_per_million,
            )
            min_sc = float(self._config.fast_stage_min_scenario_budget_cny)
            if (
                "deepseek-v4.1-flash" in self._available_models
                and sc_rem >= max(min_sc, ds_est * 1.5)
                and g_rem >= 1.5
            ):
                _add("deepseek-v4.1-flash", prefer_no_think=True)
            _add("glm-5.3-flash", prefer_no_think=False)
            _add("deepseek-v4.1-flash", prefer_no_think=True)
            _add("hy4-flash", prefer_no_think=False)
        elif stage in ("investigate", "investigate_complex"):
            # V6 自主调查官：默认使用开启思考（reasoning_effort="low"）的 deepseek-v4.1-flash；
            # 高复杂度多主机场景（investigate_complex）在预算充裕时优先旗舰 glm-5.3，紧张时平滑回落 deepseek-v4.1-flash -> glm-5.3-flash。
            if stage == "investigate_complex" and "glm-5.3" in self._available_models:
                glm_spec = MODEL_CATALOG["glm-5.3"]
                glm_est = self._budget.estimate_call_cost_cny(
                    est_prompt,
                    min(est_output, 2000),
                    input_cny_per_million=glm_spec.input_cny_per_million,
                    output_cny_per_million=glm_spec.output_cny_per_million,
                )
                if (
                    sc_rem >= max(0.55, glm_est + 0.25)
                    and g_rem >= float(self._config.flagship_investigator_min_global_budget_cny)
                ):
                    _add("glm-5.3", prefer_no_think=False)
            ds_spec = MODEL_CATALOG["deepseek-v4.1-flash"]
            ds_est = self._budget.estimate_call_cost_cny(
                est_prompt,
                min(est_output, 1600),
                input_cny_per_million=ds_spec.input_cny_per_million,
                output_cny_per_million=ds_spec.output_cny_per_million,
            )
            min_sc = float(self._config.fast_stage_min_scenario_budget_cny)
            if (
                "deepseek-v4.1-flash" in self._available_models
                and sc_rem >= max(min_sc, ds_est * 1.5)
                and g_rem >= 1.5
            ):
                _add("deepseek-v4.1-flash", prefer_no_think=False)
            _add("glm-5.3-flash", prefer_no_think=False)
            _add("deepseek-v4.1-flash", prefer_no_think=False)
            _add("hy4-flash", prefer_no_think=False)
        elif stage in ("audit", "ta_tagger"):
            # Audit / TA Tagger 是去误报与定战术的决胜环节，预算充裕时优先旗舰 glm-5.3，
            # 预算不足或上游故障时平滑降级 deepseek-v4.1-flash -> glm-5.3-flash。
            glm_spec = MODEL_CATALOG["glm-5.3"]
            glm_est = self._budget.estimate_call_cost_cny(
                est_prompt,
                min(est_output, 2400 if stage == "audit" else 1400),
                input_cny_per_million=glm_spec.input_cny_per_million,
                output_cny_per_million=glm_spec.output_cny_per_million,
            )
            if stage == "audit":
                # 为后续 TA Tagger 留出至少 ¥0.10 缓冲
                sc_ok = sc_rem >= max(float(self._config.flagship_audit_min_scenario_budget_cny), glm_est + 0.10)
                g_ok = g_rem >= float(self._config.flagship_min_global_budget_cny)
            else:
                sc_ok = sc_rem >= (glm_est + 0.01)
                g_ok = g_rem >= max(1.0, float(self._config.flagship_min_global_budget_cny) * 0.5)
            if "glm-5.3" in self._available_models and sc_ok and g_ok:
                _add("glm-5.3", prefer_no_think=False)
            # 若旗舰不可用或预算不够，先尝试 deepseek-v4.1-flash（low 思考），再兜底 glm-5.3-flash
            ds_spec = MODEL_CATALOG["deepseek-v4.1-flash"]
            ds_est = self._budget.estimate_call_cost_cny(
                est_prompt,
                min(est_output, 2000),
                input_cny_per_million=ds_spec.input_cny_per_million,
                output_cny_per_million=ds_spec.output_cny_per_million,
            )
            if "deepseek-v4.1-flash" in self._available_models and sc_rem >= ds_est + 0.01 and g_rem >= 0.5:
                _add("deepseek-v4.1-flash", prefer_no_think=False)
            _add("glm-5.3-flash", prefer_no_think=False)
            _add("deepseek-v4.1-flash", prefer_no_think=False)
            _add("hy4-flash", prefer_no_think=False)

        if not ordered:
            primary_canon = canonicalize_wire_model(self._wire_model) or FIXED_MODEL_NAME
            _add(primary_canon, prefer_no_think=False)
        return ordered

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
        stage: ModelStage = "default",
    ) -> ModelResponse:
        """发起结构化 JSON 调用；支持按阶段多模型分层路由、精确单价结算、超短超时拦截与跨模型平滑降级。"""
        if reasoning_effort is not None and reasoning_effort not in ALLOWED_REASONING_EFFORTS:
            raise ValueError(f"非法的 reasoning_effort: {reasoning_effort!r}")

        if not self._available or self._backend is None:
            return ModelResponse(
                model=FIXED_MODEL_NAME,
                ok=False,
                degraded=True,
                error=self._unavailable_reason or "模型后端不可用",
            )

        est_prompt = estimate_prompt_tokens(messages)
        cur_max_tokens: int | None = max(64, int(max_tokens)) if max_tokens is not None else None
        est_output_hint = cur_max_tokens if cur_max_tokens is not None else 2048
        plan = self._build_stage_candidates(
            stage=stage,
            scenario=scenario,
            scenario_cost_cap=scenario_cost_cap,
            est_prompt=est_prompt,
            est_output=est_output_hint,
            requested_effort=reasoning_effort,
        )
        # 最多尝试主选模型 + 1 次跨模型降级（避免故障雪崩）
        active_plan = plan[:2]

        last_error: str | None = None
        last_model_name = active_plan[0][0] if active_plan else FIXED_MODEL_NAME
        acc_prompt = 0
        acc_completion = 0
        acc_reasoning = 0
        acc_cost = 0.0
        acc_est_cost = 0.0
        acc_usage_complete = True
        acc_api_calls = 0
        any_usage = False
        is_http_backend = isinstance(self._backend, OpenAICompatibleBackend)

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

        for plan_idx, (canon_name, wire_name, effort, in_rate, out_rate) in enumerate(active_plan):
            last_model_name = canon_name
            attempts = (1 + self._config.retries) if plan_idx == 0 else 1
            local_max_tokens = cur_max_tokens
            for attempt_idx in range(attempts):
                if not self._wait_if_rate_limited(scenario_deadline):
                    return ModelResponse(
                        model=canon_name,
                        usage=_make_usage(),
                        ok=False,
                        degraded=True,
                        error="剩余时间不足（限流退避后将越过截止时间），已跳过模型调用",
                    )

                timeout = self._budget.effective_timeout(self._config.timeout_seconds, scenario_deadline)
                if timeout <= 0.0:
                    return ModelResponse(
                        model=canon_name,
                        usage=_make_usage(),
                        ok=False,
                        degraded=True,
                        error="剩余时间不足，已跳过模型调用",
                    )
                # 真实 HTTP 网关拦截必败的超短剩余超时（如 rto=0.8s），避免发出注定截断的孤儿请求
                if is_http_backend and self._config.min_viable_timeout_seconds > 0.0:
                    if effort in ("none", "off"):
                        min_viab = min(10.0, float(self._config.min_viable_timeout_seconds))
                    elif stage in ("audit", "ta_tagger", "investigate", "investigate_complex"):
                        min_viab = max(14.0, float(self._config.min_viable_timeout_seconds))
                    else:
                        min_viab = max(16.0, float(self._config.min_viable_timeout_seconds))
                    if timeout < min_viab:
                        return ModelResponse(
                            model=canon_name,
                            usage=_make_usage(),
                            ok=False,
                            degraded=True,
                            error=f"剩余时间不足（{timeout:.1f}s < 最小可用超时 {min_viab:.1f}s），已跳过模型调用",
                        )

                est_output_tokens = local_max_tokens if local_max_tokens is not None else 2048
                est_cost = self._budget.estimate_call_cost_cny(
                    est_prompt,
                    est_output_tokens,
                    input_cny_per_million=in_rate,
                    output_cny_per_million=out_rate,
                )
                try:
                    reservation = self._budget.reserve(
                        scenario=scenario,
                        estimated_cost_cny=est_cost,
                        scenario_deadline=scenario_deadline,
                        scenario_cost_cap=scenario_cost_cap,
                        input_cny_per_million=in_rate,
                        output_cny_per_million=out_rate,
                    )
                except BudgetExhaustedError as exc:
                    last_error = str(exc)
                    # 若是高价模型费用不足且还有更便宜的备选模型，平滑降级到下一候选
                    if plan_idx < len(active_plan) - 1 and ("费用" in last_error or "配额" in last_error):
                        break
                    return ModelResponse(
                        model=canon_name,
                        usage=_make_usage(),
                        ok=False,
                        degraded=True,
                        error=last_error,
                    )
                acc_api_calls += 1

                t_call_start = self._clock()
                try:
                    reply = self._backend.complete(
                        model=wire_name,
                        messages=messages,
                        max_tokens=local_max_tokens,
                        reasoning_effort=effort,
                        temperature=self._config.temperature,
                        timeout_seconds=timeout,
                    )
                except Exception as exc:
                    waited_sec = max(0.0, self._clock() - t_call_start)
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
                    is_timeout_exc = (
                        isinstance(exc, TimeoutError)
                        or "timeout" in type(exc).__name__.lower()
                        or "timed out" in str(exc).lower()
                        or "timeout" in str(exc).lower()
                    )
                    if is_timeout_exc and not is_rate_limit and waited_sec >= 60.0:
                        rem_next = self._budget.effective_timeout(
                            self._config.timeout_seconds, scenario_deadline
                        )
                        if rem_next < timeout * 1.15:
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
                        model=canon_name,
                        content=reply.content,
                        parsed=parsed_obj,
                        usage=usage,
                        ok=True,
                        degraded=False,
                    )
                except (json.JSONDecodeError, ValidationError, ValueError) as exc:
                    truncated = reply.finish_reason == "length" or (
                        local_max_tokens is not None
                        and reply.completion_tokens is not None
                        and reply.completion_tokens >= local_max_tokens - 16
                    )
                    if truncated:
                        last_error = redact_secrets(
                            f"模型输出因 max_tokens={local_max_tokens} 截断导致解析失败: {exc}"
                        )
                        if local_max_tokens is not None:
                            local_max_tokens = None
                            continue
                        if attempt_idx < attempts - 1:
                            local_max_tokens = 12288
                            continue
                        break
                    last_error = redact_secrets(f"模型输出解析失败: {exc}")
                    continue

        return ModelResponse(
            model=last_model_name,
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
