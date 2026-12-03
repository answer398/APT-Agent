"""阶段 3：前因后果溯源模块（关系约束检索、队列与图状态、Trace Agent）。"""

from submission_agent.provenance.tracing.models import (
    CausalCandidate,
    EvidenceStrength,
    FactKind,
    IdentityStrength,
    RetrievalResponse,
    TimeRelation,
    TraceDirection,
)
from submission_agent.provenance.tracing.retrieval import CausalRetriever
from submission_agent.provenance.tracing.state_manager import (
    CausalLinkInput,
    CommitStepResult,
    MemberDecisionInput,
    MergeProposal,
    NextTaskInput,
    TraceStateManager,
)
from submission_agent.provenance.tracing.templates import (
    ALL_TEMPLATES,
    TEMPLATE_CROSS_HOST_AUTH,
    TEMPLATE_FILE_HISTORY,
    TEMPLATE_FLOW_CONTEXT,
    TEMPLATE_NEIGHBORS_FALLBACK,
    TEMPLATE_PROCESS_ACCESS,
    TEMPLATE_PROCESS_HISTORY,
    TEMPLATE_REGISTRY_HISTORY,
    TEMPLATE_SESSION_ACTIVITY,
    get_default_templates,
    is_valid_template,
)

__all__ = [
    "ALL_TEMPLATES",
    "CausalCandidate",
    "CausalLinkInput",
    "CausalRetriever",
    "CommitStepResult",
    "EvidenceStrength",
    "FactKind",
    "IdentityStrength",
    "MemberDecisionInput",
    "MergeProposal",
    "NextTaskInput",
    "RetrievalResponse",
    "TEMPLATE_CROSS_HOST_AUTH",
    "TEMPLATE_FILE_HISTORY",
    "TEMPLATE_FLOW_CONTEXT",
    "TEMPLATE_NEIGHBORS_FALLBACK",
    "TEMPLATE_PROCESS_ACCESS",
    "TEMPLATE_PROCESS_HISTORY",
    "TEMPLATE_REGISTRY_HISTORY",
    "TEMPLATE_SESSION_ACTIVITY",
    "TimeRelation",
    "TraceDirection",
    "TraceStateManager",
    "get_default_templates",
    "is_valid_template",
]
