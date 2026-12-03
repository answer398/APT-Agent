"""阶段 3.1：关系约束因果检索的数据模型。"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

IdentityStrength = Literal["STRONG", "MEDIUM", "WEAK"]
TimeRelation = Literal[
    "BEFORE",
    "AFTER",
    "OVERLAP",
    "SIMULTANEOUS",
    "UNKNOWN_TIME",
    "OUT_OF_ORDER",
]
FactKind = Literal["OBSERVED_FACT", "INFERRED_LINK"]
EvidenceStrength = Literal["DIRECT", "CORROBORATING", "ENRICHMENT", "DERIVED", "NONE"]
TraceDirection = Literal["backward", "forward", "both", "context"]


class CausalCandidate(BaseModel):
    """单条因果检索候选边，显式区分已观测事实与推断连接。"""

    model_config = ConfigDict(extra="forbid")

    edge_id: int
    relation: str
    subject_id: int
    subject_name: str | None = None
    subject_type: str | None = None
    object_id: int
    object_name: str | None = None
    object_type: str | None = None
    start_us: int | None = None
    end_us: int | None = None
    precision_us: int | None = None
    host_id: int | None = None
    user_id: int | None = None
    session_id: int | None = None
    flow_id: int | None = None
    outcome: str = "unknown"
    resolution_status: str = "RESOLVED"
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence_physical_ids: list[str] = Field(default_factory=list)
    evidence_count: int = 0

    direction: TraceDirection
    template: str
    causal_role: str
    fact_or_inferred: FactKind
    identity_strength: IdentityStrength
    time_relation: TimeRelation
    time_delta_seconds: float | None = None
    relation_reason: str
    evidence_strength: EvidenceStrength = "NONE"
    risk_score: float = 0.0
    hub_penalty: float = 0.0
    priority_score: float = 0.0
    is_strong_anchor: bool = False
    link_type: str | None = None
    warnings: list[str] = Field(default_factory=list)


class RetrievalResponse(BaseModel):
    """受控图检索工具的标准分页响应。"""

    model_config = ConfigDict(extra="forbid")

    query_id: str
    template: str
    direction: TraceDirection
    anchor_edge_id: int | None = None
    entity_id: int | None = None
    items: list[CausalCandidate] = Field(default_factory=list)
    next_cursor: str | None = None
    truncated: bool = False
    total_before_limit: int = 0
    warnings: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
