"""阶段 1.2—1.4：字段规范化、观测候选模型、统一 Parser、实体解析与行为去重缝合。"""

from submission_agent.provenance.normalization.dedup import (
    CrossSourceMatcher,
    build_default_matchers,
    dedup_scenario,
    deduplicate_and_stitch,
)
from submission_agent.provenance.normalization.dedup_models import (
    AtomicEdge,
    DedupReport,
    DedupResult,
    EdgeEvidence,
    EdgeGroup,
    EdgeLink,
    MatchScore,
    RelationDedupStats,
)
from submission_agent.provenance.normalization.entities import (
    EntityRegistry,
    EntityResolutionReport,
    resolve_scenario_entities,
)
from submission_agent.provenance.normalization.entity_models import (
    EntityAlias,
    EntityRecord,
    FileVersion,
    IpLease,
    ProcessInstance,
    ResolutionResult,
    ResolutionStatus,
    ResolvedObservation,
    SessionInstance,
)
from submission_agent.provenance.normalization.models import ObservationCandidate
from submission_agent.provenance.normalization.parsers import (
    ParseReport,
    parse_record,
    parse_scenario_report,
)

__all__ = [
    "AtomicEdge",
    "CrossSourceMatcher",
    "DedupReport",
    "DedupResult",
    "EdgeEvidence",
    "EdgeGroup",
    "EdgeLink",
    "EntityAlias",
    "EntityRecord",
    "EntityRegistry",
    "EntityResolutionReport",
    "FileVersion",
    "IpLease",
    "MatchScore",
    "ObservationCandidate",
    "ParseReport",
    "ProcessInstance",
    "RelationDedupStats",
    "ResolutionResult",
    "ResolutionStatus",
    "ResolvedObservation",
    "SessionInstance",
    "build_default_matchers",
    "dedup_scenario",
    "deduplicate_and_stitch",
    "parse_record",
    "parse_scenario_report",
    "resolve_scenario_entities",
]
