"""阶段 2.1：通用规则检测数据模型。"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

RuleFamily = Literal[
    "EXECUTION",
    "FILE_CONFIG",
    "PROCESS_ACCESS",
    "NETWORK",
    "AUTH",
    "WEB_MAIL",
    "PATTERN",
]


class RuleDefinition(BaseModel):
    """单条通用检测规则定义（从 YAML 加载，禁止任意 eval）。"""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    version: int = Field(default=1, ge=1)
    family: RuleFamily
    relation: list[str] = Field(min_length=1)
    required_fields: list[str] = Field(default_factory=list)
    context_fields: list[str] = Field(default_factory=list)
    condition: dict[str, Any] | None = None
    matcher: str | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)
    severity: int = Field(ge=1, le=100)
    rationale: str = Field(min_length=1)
    enabled: bool = True


class RuleSetConfig(BaseModel):
    """规则集顶层配置。"""

    model_config = ConfigDict(extra="forbid")

    ruleset_version: str = "v1"
    rules: list[RuleDefinition] = Field(default_factory=list)


@dataclass
class RuleHit:
    """单条规则命中记录（完整可解释，可追溯到原始证据）。"""

    feature_version: str
    rule_id: str
    rule_version: int
    family: str
    anchor_edge_id: int
    severity: int
    rationale: str
    support_edge_ids: list[int] = field(default_factory=list)
    matched_fields: dict[str, Any] = field(default_factory=dict)
    time_delta_seconds: float | None = None
    missing_fields: list[str] = field(default_factory=list)
    evidence_physical_ids: list[str] = field(default_factory=list)

    def detail_dict(self) -> dict[str, Any]:
        return {
            "rule_version": self.rule_version,
            "family": self.family,
            "rationale": self.rationale,
            "support_edge_ids": self.support_edge_ids,
            "matched_fields": self.matched_fields,
            "time_delta_seconds": self.time_delta_seconds,
            "missing_fields": self.missing_fields,
            "evidence_physical_ids": self.evidence_physical_ids,
        }


@dataclass
class RuleEvalStats:
    """单条规则在场景上的评估统计。"""

    rule_id: str
    rule_version: int
    family: str
    severity: int
    applicable_relations: list[str]
    evaluated_edges: int = 0
    not_applicable_count: int = 0
    hit_count: int = 0
    elapsed_ms: float = 0.0


@dataclass
class RuleRunReport:
    """阶段 2.1 规则检测运行报告。"""

    scenario_id: str
    build_id: str
    ruleset_version: str
    feature_version: str
    total_rules: int
    enabled_rules: int
    total_hits: int
    distinct_hit_edges: int
    hits_by_family: dict[str, int] = field(default_factory=dict)
    rule_stats: list[RuleEvalStats] = field(default_factory=list)
    persisted: bool = False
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
