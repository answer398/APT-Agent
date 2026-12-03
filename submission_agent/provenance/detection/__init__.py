"""阶段 2：攻击种子筛选（规则检测、稀有度特征、多池排名与 Seed Agent）。"""

from submission_agent.provenance.detection.engine import (
    DEFAULT_RULES_PATH,
    load_ruleset,
    run_rule_detection,
)
from submission_agent.provenance.detection.external_kb import (
    DEFAULT_EXTERNAL_RULES_PATH,
    ExternalRuleEngine,
    load_external_rule_engine,
)
from submission_agent.provenance.detection.features import (
    FeatureRunReport,
    RelationFeatureSummary,
    build_behavior_signature,
    compute_edge_features,
    infer_host_role,
)
from submission_agent.provenance.detection.models import (
    RuleDefinition,
    RuleEvalStats,
    RuleHit,
    RuleRunReport,
    RuleSetConfig,
)
from submission_agent.provenance.detection.ranking import (
    POOL_ORDER,
    PoolCoverageStats,
    RankingReport,
    SeedCandidate,
    get_seed_candidates,
    rank_seed_candidates,
)

__all__ = [
    "DEFAULT_EXTERNAL_RULES_PATH",
    "DEFAULT_RULES_PATH",
    "ExternalRuleEngine",
    "POOL_ORDER",
    "FeatureRunReport",
    "PoolCoverageStats",
    "RankingReport",
    "RelationFeatureSummary",
    "RuleDefinition",
    "RuleEvalStats",
    "RuleHit",
    "RuleRunReport",
    "RuleSetConfig",
    "SeedCandidate",
    "build_behavior_signature",
    "compute_edge_features",
    "get_seed_candidates",
    "infer_host_role",
    "load_external_rule_engine",
    "load_ruleset",
    "rank_seed_candidates",
    "run_rule_detection",
]
