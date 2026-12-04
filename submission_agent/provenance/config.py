"""系统配置模型与加载逻辑。

所有硬约束遵循比赛契约：全局硬限 20 元 / 3600 秒不可提高，模型固定 glm-5.3-flash。
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

FIXED_MODEL_NAME = "glm-5.3-flash"
HARD_COST_CAP_CNY = 20.0
HARD_WALL_CAP_SECONDS = 3600.0
DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "configs" / "default.yaml"


@dataclass(frozen=True)
class ModelSpec:
    """比赛平台官方模型规格表（价格与思考控制严格对齐 README.md 第 10 节）。"""

    canonical_name: str
    wire_aliases: tuple[str, ...]
    input_cny_per_million: float
    output_cny_per_million: float
    supports_no_thinking: bool
    default_effort: str


# 官方平台模型与本地网关常见厂商前缀映射（按精确别名大小写不敏感匹配 OPENAI_MODEL）
MODEL_CATALOG: dict[str, ModelSpec] = {
    "glm-5.3-flash": ModelSpec(
        canonical_name="glm-5.3-flash",
        wire_aliases=("glm-5.3-flash", "z-ai/glm-5.3-flash", "zai-org/glm-5.3-flash"),
        input_cny_per_million=0.8,
        output_cny_per_million=2.8,
        supports_no_thinking=False,
        default_effort="low",
    ),
    "glm-5.3": ModelSpec(
        canonical_name="glm-5.3",
        wire_aliases=("glm-5.3", "zai-org/glm-5.3", "z-ai/glm-5.3"),
        input_cny_per_million=8.0,
        output_cny_per_million=28.0,
        supports_no_thinking=False,
        default_effort="low",
    ),
    "deepseek-v4.1-flash": ModelSpec(
        canonical_name="deepseek-v4.1-flash",
        wire_aliases=("deepseek-v4.1-flash", "deepseek/deepseek-v4.1-flash"),
        input_cny_per_million=2.0,
        output_cny_per_million=8.0,
        supports_no_thinking=True,
        default_effort="none",
    ),
    "deepseek-v4-pro": ModelSpec(
        canonical_name="deepseek-v4-pro",
        wire_aliases=("deepseek-v4-pro", "deepseek/deepseek-v4-pro"),
        input_cny_per_million=9.0,
        output_cny_per_million=27.0,
        supports_no_thinking=False,
        default_effort="low",
    ),
    "hy4": ModelSpec(
        canonical_name="hy4",
        wire_aliases=("hy4", "tencent/hy4"),
        input_cny_per_million=6.0,
        output_cny_per_million=18.0,
        supports_no_thinking=False,
        default_effort="low",
    ),
    "hy4-flash": ModelSpec(
        canonical_name="hy4-flash",
        wire_aliases=("hy4-flash", "tencent/hy4-flash"),
        input_cny_per_million=0.5,
        output_cny_per_million=2.0,
        supports_no_thinking=False,
        default_effort="low",
    ),
}


class StorageConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    batch_size: int = Field(default=5000, ge=100, le=100000)
    busy_timeout_ms: int = Field(default=5000, ge=100, le=60000)
    ingest_workers: int = Field(default=0, ge=0, le=16)

    def resolved_ingest_workers(self) -> int:
        """返回阶段 1 文件级并发解析 worker 数（0 表示自动按 min(4, cpu_count) 确定）。"""
        if self.ingest_workers > 0:
            return self.ingest_workers
        return min(4, os.cpu_count() or 2)


class NormalizationConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    group_window_seconds: int = Field(default=300, ge=1)
    allow_ambiguous_merge: bool = False


class DetectionWeights(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule: float = Field(default=0.4, ge=0.0, le=1.0)
    rarity: float = Field(default=0.3, ge=0.0, le=1.0)
    context: float = Field(default=0.3, ge=0.0, le=1.0)


class DetectionConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    feature_version: str = "v3"
    enable_external_kb: bool = True
    pool_limits: dict[str, int] = Field(
        default_factory=lambda: {
            "HIGH_RULE": 50,
            "EXECUTION": 50,
            "FILE_CONFIG": 50,
            "NETWORK": 50,
            "AUTH": 30,
            "PATTERN": 50,
            "EXPLORE": 20,
        }
    )
    group_representative_limit: int = Field(default=3, ge=1)
    signature_representative_limit: int = Field(default=2, ge=1)
    domain_rarity_quota_fraction: float = Field(default=0.5, ge=0.0, le=1.0)
    rule_frequency_pivot: int = Field(default=6, ge=1)
    weights: DetectionWeights = Field(default_factory=DetectionWeights)


class SeedConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    batch_size: int = Field(default=8, ge=1, le=50)
    max_context_rounds: int = Field(default=2, ge=0, le=10)
    max_active_graphs: int = Field(default=6, ge=1, le=100)
    max_concurrency: int = Field(default=4, ge=1, le=8)


class TraceConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    initial_depth: int = Field(default=3, ge=1, le=12)
    max_depth: int = Field(default=6, ge=1, le=12)
    neighbor_limit: int = Field(default=25, ge=1, le=50)
    prompt_candidate_limit: int = Field(default=16, ge=1, le=50)
    weak_window_seconds: int = Field(default=300, ge=1)
    max_tasks: int = Field(default=200, ge=1)
    stagnation_rounds: int = Field(default=2, ge=1)
    core_graph_depth_quota: int = Field(default=4, ge=1, le=20)
    max_concurrency: int = Field(default=4, ge=1, le=8)

    @model_validator(mode="after")
    def _check_depth(self) -> TraceConfig:
        if self.initial_depth > self.max_depth:
            raise ValueError("initial_depth 不得大于 max_depth")
        return self


class AuditConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_feedback_rounds: int = Field(default=1, ge=0, le=10)
    raw_max_bytes: int = Field(default=4 * 1024 * 1024, ge=1024, le=16 * 1024 * 1024)
    max_evidence_per_edge: int = Field(default=1000, ge=1, le=100000)
    max_coverage_candidates: int = Field(default=5000, ge=1, le=100000)
    graphs_per_batch: int = Field(default=8, ge=1, le=50)
    max_batches_per_round: int = Field(default=6, ge=1, le=20)
    max_concurrency: int = Field(default=4, ge=1, le=6)


class ExportConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ta_evidence_limit: int = Field(default=3, ge=1, le=3)
    min_ta_step_confidence: Literal["LOW", "MEDIUM", "HIGH"] = "MEDIUM"
    max_physical_ids_per_edge: int = Field(default=5, ge=1, le=100)
    include_corroborating_evidence: bool = True
    corroborating_max_per_edge: int = Field(default=2, ge=0, le=20)
    enable_llm_ta_tagger: bool = False


class BudgetConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    global_hard_cost_cny: float = Field(default=HARD_COST_CAP_CNY, gt=0.0, le=HARD_COST_CAP_CNY)
    global_soft_cost_cny: float = Field(default=18.0, gt=0.0, le=HARD_COST_CAP_CNY)
    global_hard_wall_seconds: float = Field(
        default=HARD_WALL_CAP_SECONDS, gt=0.0, le=HARD_WALL_CAP_SECONDS
    )
    global_soft_wall_seconds: float = Field(
        default=3450.0, gt=0.0, le=HARD_WALL_CAP_SECONDS
    )
    second_pass_fraction: float = Field(default=0.15, ge=0.0, le=0.5)
    scenario_cost_elastic_factor: float = Field(default=1.0, ge=1.0, le=3.0)
    parallel_scenarios: int = Field(default=1, ge=1, le=6)
    ingest_concurrency: int = Field(default=1, ge=1, le=4)
    cleanup_build_db: bool = Field(default=False)
    max_scenario_wall_seconds: float = Field(default=720.0, ge=30.0, le=3600.0)
    max_model_calls_per_scenario: int = Field(default=40, ge=0)
    graph_recursion_limit: int = Field(default=1500, ge=10)
    # C2 子阶段时间护栏（设计文档 11.2 节 25%/50%/25%，强制预留 Audit 窗口与调用配额）
    seed_time_fraction: float = Field(default=0.25, gt=0.0, lt=1.0)
    trace_time_fraction: float = Field(default=0.50, gt=0.0, lt=1.0)
    audit_time_fraction: float = Field(default=0.25, gt=0.0, lt=1.0)
    min_audit_reserve_seconds: float = Field(default=90.0, ge=0.0, le=1800.0)
    max_audit_reserve_fraction: float = Field(default=0.40, gt=0.0, lt=0.8)
    min_call_headroom_seconds: float = Field(default=18.0, ge=0.0, le=60.0)
    audit_reserved_calls: int = Field(default=4, ge=0, le=20)

    @model_validator(mode="after")
    def _check_soft_limits(self) -> BudgetConfig:
        if self.global_soft_cost_cny > self.global_hard_cost_cny:
            raise ValueError("global_soft_cost_cny 不得超过 global_hard_cost_cny")
        if self.global_soft_wall_seconds > self.global_hard_wall_seconds:
            raise ValueError("global_soft_wall_seconds 不得超过 global_hard_wall_seconds")
        total_frac = self.seed_time_fraction + self.trace_time_fraction + self.audit_time_fraction
        if total_frac > 1.0 + 1e-6:
            raise ValueError(
                f"seed/trace/audit 时间份额之和不得超过 1.0，当前={total_frac:.4f}"
            )
        if self.max_audit_reserve_fraction < self.audit_time_fraction - 1e-6:
            raise ValueError("max_audit_reserve_fraction 不得小于 audit_time_fraction")
        return self


class ModelConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Literal["glm-5.3-flash"] = FIXED_MODEL_NAME
    reasoning_effort: Literal["low", "medium", "high", "max"] = "low"
    input_cny_per_million: float = Field(default=0.8, ge=0.0)
    output_cny_per_million: float = Field(default=2.8, ge=0.0)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    timeout_seconds: float = Field(default=30.0, gt=0.0)
    retries: int = Field(default=1, ge=0, le=5)
    backoff_base_seconds: float = Field(default=1.0, ge=0.0, le=30.0)
    backoff_max_seconds: float = Field(default=12.0, ge=0.0, le=60.0)
    enable_tiered_routing: bool = True
    min_viable_timeout_seconds: float = Field(default=12.0, ge=0.0, le=60.0)
    flagship_audit_min_scenario_budget_cny: float = Field(default=0.25, ge=0.0, le=20.0)
    flagship_min_global_budget_cny: float = Field(default=2.0, ge=0.0, le=20.0)
    flagship_investigator_min_global_budget_cny: float = Field(default=6.0, ge=0.0, le=20.0)
    fast_stage_min_scenario_budget_cny: float = Field(default=0.18, ge=0.0, le=20.0)


class WorkflowConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["investigative", "legacy"] = "investigative"
    investigator_max_turns: int = Field(default=8, ge=2, le=16)
    investigator_max_tools_per_turn: int = Field(default=6, ge=1, le=10)
    auditor_max_verify_rounds: int = Field(default=2, ge=0, le=5)
    panorama_max_chars: int = Field(default=26000, ge=4000, le=45000)


class AppConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    config_version: str = "v1"
    schema_version: str = "v1"
    parser_version: str = "v1"
    workflow: WorkflowConfig = Field(default_factory=WorkflowConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    normalization: NormalizationConfig = Field(default_factory=NormalizationConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    seed: SeedConfig = Field(default_factory=SeedConfig)
    trace: TraceConfig = Field(default_factory=TraceConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    export: ExportConfig = Field(default_factory=ExportConfig)
    budget: BudgetConfig = Field(default_factory=BudgetConfig)
    model: ModelConfig = Field(default_factory=ModelConfig)

    def config_hash(self) -> str:
        payload = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _parse_positive_float(raw: str | None) -> float | None:
    if raw is None or not raw.strip():
        return None
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"无效的数值环境变量: {raw!r}") from exc
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"数值环境变量必须为正数: {raw!r}")
    return value


def load_config(
    path: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> AppConfig:
    """加载 YAML 配置并应用本地环境变量限额（只降不升）。"""
    config_path = path or DEFAULT_CONFIG_PATH
    raw_data: dict = {}
    if config_path.is_file():
        loaded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        if loaded is not None:
            if not isinstance(loaded, dict):
                raise ValueError(f"配置文件顶层必须为字典: {config_path}")
            raw_data = loaded

    cfg = AppConfig.model_validate(raw_data)
    environ = os.environ if env is None else env

    local_budget = _parse_positive_float(environ.get("PROVENANCE_BUDGET_CNY"))
    if local_budget is not None:
        soft_ratio = cfg.budget.global_soft_cost_cny / cfg.budget.global_hard_cost_cny
        effective_hard = min(cfg.budget.global_hard_cost_cny, local_budget)
        effective_soft = min(effective_hard, round(effective_hard * soft_ratio, 6))
        cfg.budget.global_hard_cost_cny = effective_hard
        cfg.budget.global_soft_cost_cny = effective_soft

    local_deadline = _parse_positive_float(environ.get("PROVENANCE_DEADLINE_SECONDS"))
    if local_deadline is not None:
        soft_ratio = cfg.budget.global_soft_wall_seconds / cfg.budget.global_hard_wall_seconds
        effective_hard = min(cfg.budget.global_hard_wall_seconds, local_deadline)
        effective_soft = min(effective_hard, round(effective_hard * soft_ratio, 6))
        cfg.budget.global_hard_wall_seconds = effective_hard
        cfg.budget.global_soft_wall_seconds = effective_soft

    raw_parallel = (environ.get("PROVENANCE_PARALLEL_SCENARIOS") or "").strip()
    if raw_parallel:
        try:
            par = int(raw_parallel)
        except ValueError as exc:
            raise ValueError(f"无效的 PROVENANCE_PARALLEL_SCENARIOS: {raw_parallel!r}") from exc
        cfg.budget.parallel_scenarios = max(1, min(6, par))

    raw_wf_mode = (environ.get("PROVENANCE_WORKFLOW_MODE") or "").strip().lower()
    if raw_wf_mode:
        if raw_wf_mode not in ("investigative", "legacy"):
            raise ValueError(f"无效的 PROVENANCE_WORKFLOW_MODE: {raw_wf_mode!r}")
        cfg.workflow.mode = raw_wf_mode  # type: ignore[assignment]

    return cfg
