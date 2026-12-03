"""阶段 4.1：确定性审计的数据结构。"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

AUDIT_CHECK_VERSION = "audit-tools-v1"

AuditStatus = Literal["PASS", "PARTIAL", "FAILED"]
AuditAction = Literal[
    "REMOVE_FROM_ATTACK",
    "KEEP_CONTEXT",
    "PROMOTE_TO_ATTACK",
    "REQUERY",
    "RESEED",
    "ACCEPT",
    "MARK_UNRESOLVED",
]
AuditSeverity = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


class AuditFinding(BaseModel):
    """一条可持久化、可定向补查的确定性审计发现。"""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    severity: AuditSeverity
    action: AuditAction
    graph_id: int | None = None
    edge_ids: list[int] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    entity_ids: list[int] = Field(default_factory=list)
    link_ids: list[int] = Field(default_factory=list)
    facts: dict[str, Any] = Field(default_factory=dict)
    reason: str
    query: dict[str, Any] = Field(default_factory=dict)
    hard_error: bool = False
    blocks_export: bool = False


class EvidenceDecision(BaseModel):
    """攻击边证据能否进入当前自动导出投影的硬校验结果。"""

    model_config = ConfigDict(extra="forbid")

    edge_id: int
    physical_id: str
    role: str = ""
    exportable: bool
    reasons: list[str] = Field(default_factory=list)
    filepath: str | None = None
    record_index: int | None = None
    source: str | None = None
    parse_status: str | None = None


class RawEvidenceVerification(BaseModel):
    """原始记录定位、索引归属、路径与完整性验证结果。"""

    model_config = ConfigDict(extra="forbid")

    physical_id: str
    valid: bool
    reasons: list[str] = Field(default_factory=list)
    filepath: str | None = None
    record_index: int | None = None
    source: str | None = None
    parse_status: str | None = None


class AuditReport(BaseModel):
    """一次确定性审计报告；不代表阶段 4.2 的独立语义审计已完成。"""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    run_id: str
    build_id: str
    check_version: str = AUDIT_CHECK_VERSION
    audit_round: int = 1
    status: AuditStatus
    deterministic_only: bool = True
    independent_agent_status: str = "NOT_IMPLEMENTED"
    stop_reason: str | None = None
    graphs_total: int = 0
    attack_edges_total: int = 0
    causal_links_total: int = 0
    checked_evidence_total: int = 0
    exportable_evidence_total: int = 0
    finding_counts: dict[str, int] = Field(default_factory=dict)
    findings: list[AuditFinding] = Field(default_factory=list)
    evidence_decisions: list[EvidenceDecision] = Field(default_factory=list)
    blocked_edge_ids: list[int] = Field(default_factory=list)
    blocked_physical_ids: list[str] = Field(default_factory=list)
    invalid_link_ids: list[int] = Field(default_factory=list)
    unresolved_link_ids: list[int] = Field(default_factory=list)
    elapsed_seconds: float = 0.0

    def exportable_physical_ids(self, edge_id: int) -> list[str]:
        """返回某条攻击边上通过全部硬校验的证据，未审计证据默认不返回。"""
        return [
            item.physical_id
            for item in self.evidence_decisions
            if item.edge_id == int(edge_id) and item.exportable
        ]

    def to_summary(self, *, max_ids: int = 30) -> dict[str, Any]:
        """供 LangGraph checkpoint 使用的紧凑摘要，不复制完整报告。"""
        return {
            "check_version": self.check_version,
            "status": self.status,
            "deterministic_only": self.deterministic_only,
            "independent_agent_status": self.independent_agent_status,
            "graphs_total": self.graphs_total,
            "attack_edges_total": self.attack_edges_total,
            "causal_links_total": self.causal_links_total,
            "checked_evidence_total": self.checked_evidence_total,
            "exportable_evidence_total": self.exportable_evidence_total,
            "finding_counts": self.finding_counts,
            "blocked_edge_ids": self.blocked_edge_ids[:max_ids],
            "blocked_physical_ids": self.blocked_physical_ids[:max_ids],
            "blocked_physical_id_total": len(self.blocked_physical_ids),
            "invalid_link_ids": self.invalid_link_ids[:max_ids],
            "unresolved_link_ids": self.unresolved_link_ids[:max_ids],
            "elapsed_seconds": self.elapsed_seconds,
        }
