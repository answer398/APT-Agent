"""阶段 1.4：Atomic Edge、证据映射、跨源关联边与高频聚合数据模型。"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

EvidenceRole = Literal["DIRECT", "CORROBORATING", "ENRICHMENT", "DERIVED"]
LinkStrength = Literal["STRONG", "WEAK", "AMBIGUOUS"]


@dataclass(frozen=True)
class MatchScore:
    """跨源同次行为匹配的可解释评分。"""

    total: float
    time_delta_us: int
    identity_strength: float
    attribute_agreement: float
    ambiguity: float = 0.0
    basis: dict[str, Any] = field(default_factory=dict)


@dataclass
class EdgeEvidence:
    """边与原始 Physical ID 的证据映射（所有有效 ID 必须保留）。"""

    edge_id: int
    physical_id: str
    role: EvidenceRole = "DIRECT"
    match_strength: str = "EXACT"
    basis: dict[str, Any] = field(default_factory=dict)


@dataclass
class AtomicEdge:
    """去重后的单次真实行为实例（对应 SQLite edges 表）。"""

    edge_id: int
    relation: str
    subject_id: int
    object_id: int
    start_us: int | None
    end_us: int | None
    observed_min_us: int | None
    observed_max_us: int | None
    precision_us: int | None
    host_id: int | None
    user_id: int | None
    session_id: int | None
    flow_id: int | None
    outcome: str
    resolution_status: str
    attrs: dict[str, Any] = field(default_factory=dict)
    observation_indices: list[int] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    evidence: list[EdgeEvidence] = field(default_factory=list)


@dataclass
class EdgeLink:
    """跨源事实关联或歧义链接（对应 SQLite edge_links 表）。"""

    from_edge_id: int
    to_edge_id: int
    link_type: str
    strength: LinkStrength
    basis: dict[str, Any] = field(default_factory=dict)


@dataclass
class EdgeGroup:
    """高频可逆统计聚合组（对应 SQLite edge_groups + group_members 表）。"""

    group_id: int
    signature: str
    relation: str
    bucket_us: int
    first_us: int | None
    last_us: int | None
    occurrence_count: int
    member_edge_ids: list[int] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)


@dataclass
class RelationDedupStats:
    """单个关系的去重与匹配统计。"""

    relation: str
    observations_in: int = 0
    atomic_edges_out: int = 0
    merged_observations: int = 0
    ambiguity_pairs: int = 0
    conflict_rejections: int = 0
    avg_time_delta_us: float | None = None
    max_time_delta_us: int | None = None


@dataclass
class DedupReport:
    """阶段 1.4 原始重复、跨源去重、缝合与聚合质量报告。"""

    scenario_id: str
    observations_in: int = 0
    raw_duplicates_collapsed: int = 0
    deduped_observations: int = 0
    atomic_edges: int = 0
    cross_source_merged_obs: int = 0
    total_edge_evidence: int = 0
    retained_physical_ids: int = 0
    expected_physical_ids: int = 0
    physical_id_retention_rate: float = 0.0
    edge_links_total: int = 0
    edge_links_by_type: dict[str, int] = field(default_factory=dict)
    edge_groups_total: int = 0
    grouped_edges_total: int = 0
    atomic_compression_ratio: float = 0.0
    group_compression_ratio: float = 0.0
    by_relation: dict[str, dict[str, Any]] = field(default_factory=dict)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def write_json(self, output_path: Path) -> None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = output_path.with_suffix(output_path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        tmp.replace(output_path)


@dataclass
class DedupResult:
    """阶段 1.4 完整输出包（供阶段 1.5 SQLite 批量落库消费）。"""

    edges: list[AtomicEdge]
    links: list[EdgeLink]
    groups: list[EdgeGroup]
    report: DedupReport
