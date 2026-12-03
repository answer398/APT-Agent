"""核心数据结构与严格输出契约。"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

if TYPE_CHECKING:
    from submission_agent.provenance.agents.model_client import ModelClient
    from submission_agent.provenance.budget import BudgetManager
    from submission_agent.provenance.config import AppConfig

TACTIC_RE = re.compile(r"^TA\d{4}$")
TA_EVIDENCE_LIMIT = 3


class Prediction(BaseModel):
    """官方 predict.json 两字段严格契约，禁止任何额外顶层字段。"""

    model_config = ConfigDict(extra="forbid")

    ta_physical_ids: dict[str, list[str]] = Field(default_factory=dict)
    physical_id_set: list[str] = Field(default_factory=list)

    @field_validator("ta_physical_ids", mode="before")
    @classmethod
    def _normalize_ta_map(cls, value: Any) -> dict[str, list[str]]:
        if not isinstance(value, dict):
            raise ValueError("ta_physical_ids 必须为字典")
        normalized: dict[str, list[str]] = {}
        for tactic, raw_ids in value.items():
            if not isinstance(tactic, str) or not TACTIC_RE.fullmatch(tactic):
                raise ValueError(f"非法 ATT&CK tactic ID: {tactic!r}")
            items = [raw_ids] if isinstance(raw_ids, str) else raw_ids
            if not isinstance(items, list) or not items:
                raise ValueError(f"{tactic} 的证据列表不能为空")
            deduped: list[str] = []
            seen: set[str] = set()
            for item in items:
                if not isinstance(item, str) or not item.strip() or item != item.strip():
                    raise ValueError(f"{tactic} 包含非法 physical_id: {item!r}")
                if item not in seen:
                    seen.add(item)
                    deduped.append(item)
                if len(deduped) >= TA_EVIDENCE_LIMIT:
                    break
            normalized[tactic] = deduped
        return normalized

    @field_validator("physical_id_set", mode="before")
    @classmethod
    def _normalize_id_set(cls, value: Any) -> list[str]:
        if not isinstance(value, list):
            raise ValueError("physical_id_set 必须为列表")
        deduped: list[str] = []
        seen: set[str] = set()
        for item in value:
            if not isinstance(item, str) or not item.strip() or item != item.strip():
                raise ValueError(f"physical_id_set 包含非法 physical_id: {item!r}")
            if item not in seen:
                seen.add(item)
                deduped.append(item)
        return deduped

    def validate_membership(self, valid_ids: set[str]) -> None:
        """校验所有输出 ID 均属于当前场景 Label_Index。"""
        for tactic, ids in self.ta_physical_ids.items():
            for pid in ids:
                if pid not in valid_ids:
                    raise ValueError(f"{tactic} 引用了不属于当前索引的 ID: {pid!r}")
        for pid in self.physical_id_set:
            if pid not in valid_ids:
                raise ValueError(f"physical_id_set 引用了不属于当前索引的 ID: {pid!r}")

    def to_output_dict(self) -> dict[str, Any]:
        return {
            "ta_physical_ids": self.ta_physical_ids,
            "physical_id_set": self.physical_id_set,
        }


def empty_prediction() -> Prediction:
    return Prediction(ta_physical_ids={}, physical_id_set=[])


class ModelUsage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    reasoning_tokens: int | None = None
    usage_complete: bool = True
    cost_cny: float = 0.0
    estimated_cost_cny: float = 0.0
    api_calls: int = 0


class ModelResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model: str
    content: str = ""
    parsed: dict[str, Any] | None = None
    usage: ModelUsage = Field(default_factory=ModelUsage)
    ok: bool = True
    degraded: bool = False
    error: str | None = None


@dataclass(frozen=True)
class ScenarioContext:
    """单场景运行上下文，显式传递路径、工作目录与共享预算，避免全局状态串场景。"""

    name: str
    index_path: Path
    data_dir: Path
    work_dir: Path
    answer_path: Path
    run_id: str
    config: AppConfig
    budget: BudgetManager
    model_client: ModelClient


@dataclass
class ScenarioResult:
    """单场景执行结果，用于写出快照和上报 PROVENANCE_METRICS。"""

    scenario: str
    prediction: Prediction
    model: str
    status: str = "COMPLETE"
    stop_reason: str = "COMPLETE"
    elapsed_seconds: float = 0.0
    stage_seconds: dict[str, float] = field(
        default_factory=lambda: {"ingest": 0.0, "seed": 0.0, "trace": 0.0, "audit": 0.0}
    )
    model_calls: int = 0
    input_tokens: int | None = 0
    output_tokens: int | None = 0
    reasoning_tokens: int | None = 0
    usage_complete: bool = True
    estimated_cost_cny: float | None = None
    error: str | None = None
    has_valid_snapshot: bool = True
