"""阶段 1.2：统一观测候选模型 ObservationCandidate。"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ObservationCandidate(BaseModel):
    """单条原始记录经 Source Adapter 解析后的规范化观测候选。

    解析器不做跨源合并，只负责提取规范字段、线索提示与原始证据绑定。
    """

    model_config = ConfigDict(extra="forbid")

    source: str
    native_key: str | None = None
    observed_us: int | None = None
    start_us: int | None = None
    end_us: int | None = None
    precision_us: int | None = None
    relation: str
    host_key: str | None = None
    subject_hint: dict[str, Any] = Field(default_factory=dict)
    object_hint: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)
    attributes: dict[str, Any] = Field(default_factory=dict)
    outcome: Literal["success", "failure", "unknown"] = "unknown"
    physical_ids: list[str] = Field(default_factory=list)
    parse_status: Literal["OK", "PARTIAL", "ERROR"] = "OK"
    warnings: list[str] = Field(default_factory=list)
