"""PROVENANCE_METRICS 契约输出与脱敏日志工具。"""

from __future__ import annotations

import json
import os
import re
import sys
from typing import IO, Any

from submission_agent.provenance.models import ScenarioResult

METRICS_PREFIX = "PROVENANCE_METRICS "
_SECRET_PATTERNS = (
    re.compile(r"(sk-[A-Za-z0-9_\-]{8,})"),
    re.compile(r"(Bearer\s+[A-Za-z0-9._\-]{8,})", re.IGNORECASE),
    re.compile(r"(api[_-]?key\s*[=:]\s*['\"]?)([^\s'\"]{6,})", re.IGNORECASE),
)


def redact_secrets(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """移除日志文本中可能泄露的 API key 或密钥片段。"""
    sanitized = text
    env_key = os.environ.get("OPENAI_API_KEY", "").strip()
    secrets = [s for s in (*extra_secrets, env_key) if s and len(s) >= 6]
    for secret in secrets:
        sanitized = sanitized.replace(secret, "[REDACTED]")
    sanitized = _SECRET_PATTERNS[0].sub("[REDACTED]", sanitized)
    sanitized = _SECRET_PATTERNS[1].sub("Bearer [REDACTED]", sanitized)
    sanitized = _SECRET_PATTERNS[2].sub(r"\1[REDACTED]", sanitized)
    return sanitized


def format_metrics_line(result: ScenarioResult) -> str:
    """按 e2e_train.py 契约构造单行 PROVENANCE_METRICS JSON。"""
    payload: dict[str, Any] = {
        "scenario": result.scenario,
        "model": result.model,
        "status": result.status,
        "elapsed_seconds": round(max(0.0, result.elapsed_seconds), 4),
        "stage_seconds": {
            stage: round(max(0.0, float(result.stage_seconds.get(stage, 0.0))), 4)
            for stage in ("ingest", "seed", "trace", "audit")
        },
        "model_calls": int(result.model_calls),
        "input_tokens": result.input_tokens,
        "output_tokens": result.output_tokens,
        "reasoning_tokens": result.reasoning_tokens,
        "usage_complete": bool(result.usage_complete),
        "stop_reason": result.stop_reason,
    }
    if result.estimated_cost_cny is not None:
        payload["estimated_cost_cny"] = round(max(0.0, result.estimated_cost_cny), 6)
    return METRICS_PREFIX + json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def emit_metrics(result: ScenarioResult, stream: IO[str] | None = None) -> str:
    line = redact_secrets(format_metrics_line(result))
    target = sys.stderr if stream is None else stream
    print(line, file=target, flush=True)
    return line
