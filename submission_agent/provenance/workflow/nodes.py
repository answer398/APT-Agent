"""阶段 3.4 + C2：LangGraph 工作流节点实现（受控并发 Seed/Trace/Audit + 25/50/25 子阶段时间护栏 + 单写入者幂等提交）。"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.provenance.agents.audit import AuditAgent, AuditApplyResult, AuditRunRecord
from submission_agent.provenance.agents.model_client import ModelClient, is_fatal_stop_error
from submission_agent.provenance.agents.seed import SeedAgent, SeedRunSummary
from submission_agent.provenance.agents.ta_tagger import TaTaggerAgent, TaTaggerRunRecord
from submission_agent.provenance.agents.trace import (
    _VERDICT_TO_ROLE,
    TraceAgent,
    TraceRunSummary,
    TraceStepOutput,
)
from submission_agent.provenance.audit.deterministic import (
    DeterministicAuditor,
    write_audit_report_atomic,
)
from submission_agent.provenance.audit.exporter import (
    StorylineExporter,
    write_json_atomic,
    write_prediction_snapshot_safe,
)
from submission_agent.provenance.audit.models import AuditReport
from submission_agent.provenance.config import FIXED_MODEL_NAME, AppConfig, BudgetConfig
from submission_agent.provenance.detection.ranking import SeedCandidate, rank_seed_candidates
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.tracing.models import RetrievalResponse
from submission_agent.provenance.tracing.state_manager import (
    CausalLinkInput,
    MemberDecisionInput,
    NextTaskInput,
    TraceStateManager,
)
from submission_agent.provenance.workflow.state import RunState


@dataclass(frozen=True)
class StageTimeGuardrails:
    """单场景阶段 2—4 子阶段时间护栏（设计文档 11.2 节 25%/50%/25%，硬性保障 Audit 窗口）。"""

    workflow_start: float
    scenario_deadline: float
    total_available_seconds: float
    audit_reserve_seconds: float
    seed_deadline: float
    trace_deadline: float
    feedback_deadline: float
    seed_headroom_seconds: float
    trace_headroom_seconds: float

    def to_dict(self) -> dict[str, float]:
        return {
            "total_available_seconds": round(self.total_available_seconds, 3),
            "seed_window_seconds": round(max(0.0, self.seed_deadline - self.workflow_start), 3),
            "trace_cutoff_seconds": round(max(0.0, self.trace_deadline - self.workflow_start), 3),
            "audit_reserve_seconds": round(self.audit_reserve_seconds, 3),
            "feedback_cutoff_seconds": round(max(0.0, self.feedback_deadline - self.workflow_start), 3),
            "seed_headroom_seconds": round(self.seed_headroom_seconds, 3),
            "trace_headroom_seconds": round(self.trace_headroom_seconds, 3),
        }


def compute_stage_time_guardrails(
    workflow_start: float,
    scenario_deadline: float,
    budget_cfg: BudgetConfig,
) -> StageTimeGuardrails:
    """按 25%/50%/25% 拆分单场景可用模型时间，并在剩余时间允许时为 Audit 硬性预留 >= 90 秒。"""
    total_avail = max(0.0, float(scenario_deadline) - float(workflow_start))
    seed_frac = float(budget_cfg.seed_time_fraction)
    trace_frac = float(budget_cfg.trace_time_fraction)
    audit_frac = float(budget_cfg.audit_time_fraction)
    min_audit_sec = float(budget_cfg.min_audit_reserve_seconds)
    max_audit_frac = max(audit_frac, float(budget_cfg.max_audit_reserve_fraction))

    # 硬性预留至少 audit_frac（25%），当剩余时间允许时保障 >= min_audit_reserve_seconds（90s），
    # 同时受 max_audit_frac（40%）封顶，防止极紧场景下把 Seed/Trace 压到不足 1 次调用。
    audit_reserve = max(
        total_avail * audit_frac,
        min(min_audit_sec, total_avail * max_audit_frac),
    )
    audit_reserve = min(audit_reserve, total_avail)
    non_audit = max(0.0, total_avail - audit_reserve)

    seed_ratio = seed_frac / max(seed_frac + trace_frac, 1e-6)
    seed_window = min(total_avail * seed_frac, non_audit * min(0.50, seed_ratio * 1.25))
    seed_deadline = min(workflow_start + seed_window, scenario_deadline - audit_reserve)
    trace_deadline = scenario_deadline - audit_reserve

    # Audit 首轮完成后的反馈回路（RESEED/REQUERY）仍须为后续复审 + TA Tagger 保留充足独立窗口（>=65s）
    feedback_audit_reserve = min(audit_reserve, max(min(65.0, audit_reserve), audit_reserve * 0.68))
    feedback_deadline = min(scenario_deadline, max(trace_deadline, scenario_deadline - feedback_audit_reserve))

    # 仅在剩余子阶段时间足以完成一次完整模型调用（默认 >= 18s，紧张窗口按非 Audit 时间 12% 缩放）时启动新波次，
    # 避免在临近子阶段截止线时发出注定中途超时的请求污染 usage_complete，同时杜绝紧窗口下 Trace 被 headroom 数学跳过。
    eff_headroom = min(float(budget_cfg.min_call_headroom_seconds), non_audit * 0.12)
    seed_headroom = eff_headroom
    trace_headroom = eff_headroom
    return StageTimeGuardrails(
        workflow_start=workflow_start,
        scenario_deadline=scenario_deadline,
        total_available_seconds=total_avail,
        audit_reserve_seconds=audit_reserve,
        seed_deadline=seed_deadline,
        trace_deadline=trace_deadline,
        feedback_deadline=feedback_deadline,
        seed_headroom_seconds=seed_headroom,
        trace_headroom_seconds=trace_headroom,
    )


@dataclass
class WorkflowRuntime:
    """单次场景工作流运行时上下文（不序列化进 LangGraph checkpoint）。"""

    db_path: Path
    repo: ProvenanceRepository
    run_store: RunStore
    model_client: ModelClient
    config: AppConfig
    run_id: str
    feature_version: str = "v1"
    max_seed_candidates: int = 32
    max_trace_steps: int = 24
    scenario_deadline: float | None = None
    scenario_cost_cap: float | None = None
    prediction_output_path: Path | None = None
    valid_physical_ids: set[str] | None = None
    clock: Callable[[], float] = field(default=time.monotonic)
    guardrails: StageTimeGuardrails | None = None

    # 运行期缓存（按需重建，支持 resume 后透明恢复）
    seed_candidates_cache: list[SeedCandidate] = field(default_factory=list)
    seed_cand_by_id: dict[int, SeedCandidate] = field(default_factory=dict)
    last_retrieval: RetrievalResponse | None = None
    last_retrievals: dict[int, RetrievalResponse] = field(default_factory=dict)
    seed_summary: SeedRunSummary | None = None
    trace_summary: TraceRunSummary | None = None
    last_audit_report: AuditReport | None = None
    last_audit_record: AuditRunRecord | None = None
    last_audit_apply: AuditApplyResult | None = None
    stage_seconds: dict[str, float] = field(
        default_factory=lambda: {"seed": 0.0, "trace": 0.0, "audit": 0.0}
    )
    _seed_agent: SeedAgent | None = None
    _trace_agent: TraceAgent | None = None
    _auditor: DeterministicAuditor | None = None
    _audit_agent: AuditAgent | None = None

    def __post_init__(self) -> None:
        if self.scenario_deadline is not None and self.guardrails is None:
            self.guardrails = compute_stage_time_guardrails(
                self.clock(),
                self.scenario_deadline,
                self.config.budget,
            )

    def get_auditor(self) -> DeterministicAuditor:
        if self._auditor is None:
            self._auditor = DeterministicAuditor(
                self.repo,
                self.run_store,
                run_id=self.run_id,
                config=self.config.audit,
                feature_version=self.feature_version,
                valid_physical_ids=self.valid_physical_ids,
            )
        return self._auditor

    def get_audit_agent(self) -> AuditAgent:
        if self._audit_agent is None:
            self._audit_agent = AuditAgent(
                repo=self.repo,
                run_store=self.run_store,
                model_client=self.model_client,
                config=self.config,
                run_id=self.run_id,
                feature_version=self.feature_version,
                valid_physical_ids=self.valid_physical_ids,
            )
        return self._audit_agent

    def get_seed_agent(self) -> SeedAgent:
        if self._seed_agent is None:
            self._seed_agent = SeedAgent(
                repo=self.repo,
                run_store=self.run_store,
                model_client=self.model_client,
                config=self.config,
                run_id=self.run_id,
                scenario_id=self.repo.meta.get("scenario_id", "unknown"),
            )
        return self._seed_agent

    def get_trace_agent(self) -> TraceAgent:
        if self._trace_agent is None:
            self._trace_agent = TraceAgent(
                repo=self.repo,
                run_store=self.run_store,
                model_client=self.model_client,
                config=self.config,
                run_id=self.run_id,
                feature_version=self.feature_version,
            )
        return self._trace_agent

    def get_state_manager(self) -> TraceStateManager:
        return self.get_trace_agent().state_manager

    def ensure_seed_candidates(self) -> list[SeedCandidate]:
        if not self.seed_candidates_cache:
            cands, _, _ = rank_seed_candidates(
                self.db_path,
                feature_version=self.feature_version,
                detection_config=self.config.detection,
            )
            self.seed_candidates_cache = cands[: self.max_seed_candidates]
            self.seed_cand_by_id = {c.edge_id: c for c in self.seed_candidates_cache}
        return self.seed_candidates_cache

    def fetch_reseed_candidates(
        self,
        reseed_req: dict[str, Any],
        *,
        exclude_edge_ids: set[int],
        limit: int,
    ) -> list[SeedCandidate]:
        """按审计或失陷主机时间窗关联提出的定向条件拉取未研判的新候选，不覆盖初始排名记录。"""
        preselected = reseed_req.get("preselected_edge_ids")
        if isinstance(preselected, list) and preselected:
            picked: list[SeedCandidate] = []
            for raw_eid in preselected:
                eid = int(raw_eid)
                if eid in exclude_edge_ids:
                    continue
                cand = self.seed_cand_by_id.get(eid)
                if cand is not None:
                    picked.append(cand)
                    if len(picked) >= limit:
                        break
            if picked:
                return picked

        pool = str(reseed_req.get("pool") or "ALL").upper()
        filters = dict(reseed_req.get("filters") or {})
        merged, by_pool, _ = rank_seed_candidates(
            self.db_path,
            feature_version=self.feature_version,
            detection_config=self.config.detection,
            filters=filters or None,
        )
        source_list = by_pool.get(pool, merged) if pool != "ALL" else merged
        picked = []
        for c in source_list:
            if c.edge_id in exclude_edge_ids:
                continue
            self.seed_cand_by_id[c.edge_id] = c
            picked.append(c)
            if len(picked) >= limit:
                break
        return picked

    def discover_compromised_host_reseeds(
        self,
        *,
        seen_reseed_keys: set[str],
        window_seconds: int = 7200,
        max_candidates_per_host: int = 6,
    ) -> list[dict[str, Any]]:
        """通用失陷主机时间窗关联：对 Audit 确认含 ATTACK 边的主机，定向排查同主机同时间窗内
        未覆盖的高稀有度+高聚集异常行为簇（桥接同一失陷主机上无直接父子边的并行攻击链）。"""
        graphs = [
            g
            for g in self.run_store.list_graphs(self.run_id)
            if str(g.get("status") or "") not in ("MERGED", "AUDIT_REJECTED")
        ]
        confirmed_attack_eids: set[int] = set()
        all_graph_eids: set[int] = set()
        for g in graphs:
            for m in self.run_store.list_graph_members(int(g["graph_id"])):
                eid = int(m["edge_id"])
                all_graph_eids.add(eid)
                if str(m["role"]) == "ATTACK":
                    confirmed_attack_eids.add(eid)
        if not confirmed_attack_eids:
            return []

        edges_map = self.repo.get_edges_batch(sorted(all_graph_eids), include_evidence=False)
        host_windows: dict[int, list[int]] = {}
        traced_proc_ids: set[int] = set()
        for eid, ed in edges_map.items():
            if ed.get("subject_id") is not None:
                traced_proc_ids.add(int(ed["subject_id"]))
            if ed.get("object_id") is not None:
                traced_proc_ids.add(int(ed["object_id"]))
            if eid in confirmed_attack_eids and ed.get("host_id") is not None and ed.get("start_us") is not None:
                host_windows.setdefault(int(ed["host_id"]), []).append(int(ed["start_us"]))

        if not host_windows:
            return []

        already_seeded = {int(s["edge_id"]) for s in self.run_store.list_seeds(self.run_id)}
        exclude_eids = already_seeded | all_graph_eids
        win_us = int(window_seconds) * 1_000_000
        target_rels = ["SPAWN", "EXEC_COMMAND_OBSERVED", "CREATE_FILE", "WRITE_FILE", "LOAD_MODULE"]

        reseed_reqs: list[dict[str, Any]] = []
        for hid in sorted(host_windows):
            rkey = f"host_corr:{hid}"
            if rkey in seen_reseed_keys:
                continue
            ts_list = host_windows[hid]
            t_start = min(ts_list) - win_us
            t_end = max(ts_list) + win_us
            merged, _, _ = rank_seed_candidates(
                self.db_path,
                feature_version=self.feature_version,
                detection_config=self.config.detection,
                filters={
                    "host_id": hid,
                    "time_range": (t_start, t_end),
                    "relations": target_rels,
                    "exclude_edge_ids": exclude_eids,
                },
            )
            high_signal: list[SeedCandidate] = []
            for c in merged:
                if c.edge_id in exclude_eids:
                    continue
                if c.subject_id in traced_proc_ids and c.object_id in traced_proc_ids:
                    continue
                if c.rarity_score >= 92.0 and (c.cluster_score >= 45.0 or c.rule_score >= 55.0):
                    self.seed_cand_by_id[c.edge_id] = c
                    high_signal.append(c)
                    if len(high_signal) >= max_candidates_per_host:
                        break
            if high_signal:
                seen_reseed_keys.add(rkey)
                reseed_reqs.append(
                    {
                        "pool": "ALL",
                        "filters": {
                            "host_id": hid,
                            "time_range": (t_start, t_end),
                            "relations": target_rels,
                        },
                        "dedup_key": rkey,
                        "reason": f"失陷主机 host_id={hid} 同时间窗未覆盖高稀有度异常行为簇关联排查",
                        "preselected_edge_ids": [c.edge_id for c in high_signal],
                    }
                )
        return reseed_reqs

    def ensure_summaries(self) -> tuple[SeedRunSummary, TraceRunSummary]:
        meta = self.repo.meta
        if self.seed_summary is None:
            self.seed_summary = SeedRunSummary(
                scenario_id=meta.get("scenario_id", "unknown"),
                run_id=self.run_id,
                build_id=meta.get("build_id", "unknown"),
                model=FIXED_MODEL_NAME,
                prompt_version=self.get_seed_agent().prompt_version,
            )
        if self.trace_summary is None:
            self.trace_summary = TraceRunSummary(
                scenario_id=meta.get("scenario_id", "unknown"),
                run_id=self.run_id,
                build_id=meta.get("build_id", "unknown"),
                model=FIXED_MODEL_NAME,
                prompt_version=self.get_trace_agent().prompt_version,
            )
        return self.seed_summary, self.trace_summary

    def deadline_exceeded(self) -> bool:
        return self.scenario_deadline is not None and self.clock() >= self.scenario_deadline

    def effective_seed_deadline(self, audit_round: int, *, is_first_wave: bool = False) -> float | None:
        if self.guardrails is None:
            return self.scenario_deadline
        g = self.guardrails
        if audit_round == 0:
            if is_first_wave:
                # 首波 Seed 在绝不越过 trace_deadline（不侵占 Audit 窗口）的前提下，给予充足在途超时（最高 95s），
                # 同时严格在 trace_deadline 之前保留至少 max(trace_headroom + 6s, non_audit * 0.35) 给 Trace 阶段，
                # 彻底消除紧张窗口下 Seed 吃干非审计时间导致 Trace 0 步跳过的缺陷。
                non_audit = max(0.0, g.trace_deadline - g.workflow_start)
                trace_reserve = min(
                    non_audit * 0.45,
                    max(g.trace_headroom_seconds + 6.0, non_audit * 0.35),
                )
                max_first_wave = max(g.seed_deadline - g.workflow_start, non_audit - trace_reserve)
                cap_first_wave = min(95.0, max_first_wave)
                return min(
                    g.trace_deadline,
                    max(g.seed_deadline, g.workflow_start + cap_first_wave),
                )
            return g.seed_deadline
        return g.feedback_deadline

    def seed_deadline_exceeded(self, audit_round: int, *, has_evaluated_any: bool) -> bool:
        if self.guardrails is None:
            return self.deadline_exceeded()
        g = self.guardrails
        now = self.clock()
        if audit_round == 0:
            if not has_evaluated_any:
                return now >= g.trace_deadline
            return now >= g.seed_deadline or (g.seed_deadline - now) < g.seed_headroom_seconds
        return now >= g.feedback_deadline or (g.feedback_deadline - now) < g.trace_headroom_seconds

    def effective_trace_deadline(self, audit_round: int) -> float | None:
        if self.guardrails is None:
            return self.scenario_deadline
        return self.guardrails.trace_deadline if audit_round == 0 else self.guardrails.feedback_deadline

    def trace_deadline_exceeded(self, audit_round: int) -> bool:
        if self.guardrails is None:
            return self.deadline_exceeded()
        dl = self.effective_trace_deadline(audit_round)
        if dl is None:
            return False
        now = self.clock()
        return now >= dl or (dl - now) < self.guardrails.trace_headroom_seconds

    def feedback_deadline_exceeded(self) -> bool:
        if self.guardrails is None:
            return self.deadline_exceeded()
        now = self.clock()
        return (
            now >= self.guardrails.feedback_deadline
            or (self.guardrails.feedback_deadline - now) < self.guardrails.trace_headroom_seconds
        )

    def compute_audit_call_reserve(self, initial_remaining_calls: int, audit_round: int) -> int:
        """为独立 Audit Agent 预留的最低调用次数，防止 Seed/Trace 耗尽全部调用导致 Audit 被跳过。"""
        if initial_remaining_calls <= 1:
            return 0
        max_reserve = int(self.config.budget.audit_reserved_calls)
        if max_reserve <= 0:
            return 0
        if audit_round == 0:
            return min(max_reserve, max(1, initial_remaining_calls // 5))
        return min(max_reserve, 2, max(1, initial_remaining_calls // 6))

    def available_non_audit_calls(
        self,
        remaining_calls: int,
        initial_remaining_calls: int,
        audit_round: int,
    ) -> int:
        reserve = self.compute_audit_call_reserve(initial_remaining_calls, audit_round)
        return max(0, int(remaining_calls) - reserve)


def make_nodes(rt: WorkflowRuntime) -> dict[str, Any]:
    """基于绑定运行时构建全部 12 个工作流节点。"""

    def init_run(state: RunState) -> dict[str, Any]:
        meta = rt.repo.meta
        scenario_id = state.get("scenario_id") or meta.get("scenario_id", "unknown")
        build_id = state.get("build_id") or meta.get("build_id", "unknown")
        rt.run_store.init_run(
            run_id=rt.run_id,
            scenario_id=scenario_id,
            build_id=build_id,
            feature_version=rt.feature_version,
            config_hash=rt.config.config_hash(),
        )
        # 启动或恢复时先清理未提交的 RUNNING 任务
        rec = rt.get_state_manager().recover()
        rt.ensure_summaries()
        rt.ensure_seed_candidates()

        warnings = list(state.get("warnings") or [])
        if rec["requeued"] or rec["finalized"]:
            warnings.append(f"恢复中断任务: requeued={rec['requeued']}, finalized={rec['finalized']}")

        remaining = state.get("remaining_calls")
        if remaining is None:
            remaining = rt.config.budget.max_model_calls_per_scenario
        initial_remaining = state.get("initial_remaining_calls")
        if initial_remaining is None:
            initial_remaining = remaining

        return {
            "run_id": rt.run_id,
            "scenario_id": scenario_id,
            "build_id": build_id,
            "feature_version": rt.feature_version,
            "phase": "init",
            "seed_cursor": state.get("seed_cursor") or {"offset": 0, "batch_index": 0},
            "current_seed_batches": list(state.get("current_seed_batches") or []),
            "current_task_ids": list(state.get("current_task_ids") or []),
            "audit_round": int(state.get("audit_round") or 0),
            "audit_requery_keys": list(state.get("audit_requery_keys") or []),
            "audit_reseed_keys": list(state.get("audit_reseed_keys") or []),
            "pending_reseed_requests": list(state.get("pending_reseed_requests") or []),
            "audit_history": list(state.get("audit_history") or []),
            "audit_attack_steps": list(state.get("audit_attack_steps") or []),
            "initial_remaining_calls": int(initial_remaining),
            "remaining_calls": int(remaining),
            "trace_steps_done": int(state.get("trace_steps_done") or 0),
            "max_trace_steps": int(state.get("max_trace_steps") or rt.max_trace_steps),
            "warnings": warnings,
            "stats": dict(state.get("stats") or {}),
        }

    def rank_and_fetch_seeds(state: RunState) -> dict[str, Any]:
        candidates = rt.ensure_seed_candidates()
        cursor = dict(state.get("seed_cursor") or {"offset": 0, "batch_index": 0})
        offset = int(cursor.get("offset", 0))
        batch_index = int(cursor.get("batch_index", 0))
        audit_round = int(state.get("audit_round") or 0)
        remaining = int(state.get("remaining_calls", 0))
        initial_remaining = int(
            state.get("initial_remaining_calls")
            if state.get("initial_remaining_calls") is not None
            else remaining
        )
        pending_reseeds = list(state.get("pending_reseed_requests") or [])
        warnings = list(state.get("warnings") or [])

        # 全局/单场景硬预算或硬截止线：不再取新种子，直接转入 audit 保护导出
        if rt.deadline_exceeded() or remaining <= 0:
            return {
                "phase": "seed_fetch",
                "current_seed_batch_ids": [],
                "current_seed_batches": [],
                "pending_reseed_requests": [],
                "stop_reason": "BUDGET_EXHAUSTED" if remaining <= 0 else "DEADLINE_REACHED",
                "next_route": "audit",
            }

        # 保留 Audit 调用配额：若剩余调用已达 Audit 预留线，停止 Seed 直接进入 Audit
        avail_seed_calls = rt.available_non_audit_calls(remaining, initial_remaining, audit_round)
        if avail_seed_calls <= 0:
            warnings.append("Seed 阶段达到 Audit 调用配额预留线，直接转入独立 Audit Agent")
            return {
                "phase": "seed_fetch",
                "current_seed_batch_ids": [],
                "current_seed_batches": [],
                "pending_reseed_requests": [],
                "warnings": warnings,
                "stop_reason": state.get("stop_reason") or "AUDIT_CALL_RESERVE_REACHED",
                "next_route": "audit",
            }

        # 子阶段时间护栏（25%/50%/25%）：Seed 超出子阶段时间份额后，优雅转入 Trace 或 Audit
        has_evaluated_any = offset > 0 or batch_index > 0
        if rt.seed_deadline_exceeded(audit_round, has_evaluated_any=has_evaluated_any):
            has_tasks = bool(rt.run_store.list_trace_tasks(rt.run_id, status="PENDING"))
            can_trace = has_tasks and not rt.trace_deadline_exceeded(audit_round)
            warnings.append(
                "Seed 阶段达到子阶段时间护栏，转入 " + ("Trace 阶段" if can_trace else "独立 Audit Agent")
            )
            return {
                "phase": "seed_fetch",
                "current_seed_batch_ids": [],
                "current_seed_batches": [],
                "pending_reseed_requests": [],
                "warnings": warnings,
                "stop_reason": (
                    state.get("stop_reason")
                    if can_trace
                    else (state.get("stop_reason") or "TRACE_TIME_GUARDRAIL")
                ),
                "next_route": "trace" if can_trace else "audit",
            }

        batch_size = rt.config.seed.batch_size
        wave_limit = min(max(1, int(rt.config.seed.max_concurrency)), avail_seed_calls)

        # 优先消费审计提出的定向 RESEED 条件（同波次最多并发 wave_limit 批，跨批排除重复边）
        if pending_reseeds:
            already_seeded = {int(s["edge_id"]) for s in rt.run_store.list_seeds(rt.run_id)}
            wave_batches: list[dict[str, Any]] = []
            next_b_idx = batch_index
            while pending_reseeds and len(wave_batches) < wave_limit:
                req = pending_reseeds.pop(0)
                reseed_batch = rt.fetch_reseed_candidates(
                    req,
                    exclude_edge_ids=already_seeded,
                    limit=batch_size,
                )
                if reseed_batch:
                    eids = [c.edge_id for c in reseed_batch]
                    already_seeded.update(eids)
                    wave_batches.append(
                        {"batch_index": next_b_idx, "edge_ids": eids, "from_reseed": True}
                    )
                    next_b_idx += 1
            if wave_batches:
                cursor["from_reseed"] = True
                flat_ids = [eid for b in wave_batches for eid in b["edge_ids"]]
                return {
                    "phase": "seed_fetch",
                    "seed_cursor": cursor,
                    "pending_reseed_requests": pending_reseeds,
                    "current_seed_batch_ids": flat_ids,
                    "current_seed_batches": wave_batches,
                    "seed_batch_output": None,
                    "next_route": "seed",
                }
            # 所有定向 RESEED 条件均无新增未研判候选
            has_tasks = bool(rt.run_store.list_trace_tasks(rt.run_id, status="PENDING"))
            return {
                "phase": "seed_fetch",
                "pending_reseed_requests": [],
                "current_seed_batch_ids": [],
                "current_seed_batches": [],
                "next_route": "trace" if has_tasks else "audit",
            }

        cursor["from_reseed"] = False
        wave_batches = []
        cur_off = offset
        next_b_idx = batch_index
        while len(wave_batches) < wave_limit and cur_off < len(candidates):
            batch = candidates[cur_off : cur_off + batch_size]
            if not batch:
                break
            wave_batches.append(
                {
                    "batch_index": next_b_idx,
                    "edge_ids": [c.edge_id for c in batch],
                    "from_reseed": False,
                }
            )
            cur_off += len(batch)
            next_b_idx += 1

        if not wave_batches:
            has_tasks = bool(rt.run_store.list_trace_tasks(rt.run_id, status="PENDING"))
            return {
                "phase": "seed_fetch",
                "seed_cursor": cursor,
                "current_seed_batch_ids": [],
                "current_seed_batches": [],
                "next_route": "trace" if has_tasks else "audit",
            }

        flat_ids = [eid for b in wave_batches for eid in b["edge_ids"]]
        return {
            "phase": "seed_fetch",
            "seed_cursor": cursor,
            "current_seed_batch_ids": flat_ids,
            "current_seed_batches": wave_batches,
            "seed_batch_output": None,
            "next_route": "seed",
        }

    def seed_agent(state: RunState) -> dict[str, Any]:
        cursor = dict(state.get("seed_cursor") or {"offset": 0, "batch_index": 0})
        wave_batches = list(state.get("current_seed_batches") or [])
        if not wave_batches:
            legacy_ids = list(state.get("current_seed_batch_ids") or [])
            if legacy_ids:
                wave_batches = [
                    {
                        "batch_index": int(cursor.get("batch_index", 0)),
                        "edge_ids": legacy_ids,
                        "from_reseed": bool(cursor.get("from_reseed", False)),
                    }
                ]
        if not wave_batches:
            return {"phase": "seed_agent", "seed_batch_output": {"skipped": True}}

        rt.ensure_seed_candidates()
        seed_sum, _ = rt.ensure_summaries()
        audit_round = int(state.get("audit_round") or 0)
        is_first_wave = int(cursor.get("offset", 0)) == 0 and int(cursor.get("batch_index", 0)) == 0
        seed_deadline = rt.effective_seed_deadline(audit_round, is_first_wave=is_first_wave)

        batch_pairs: list[tuple[int, list[SeedCandidate]]] = []
        for b in wave_batches:
            b_idx = int(b["batch_index"])
            cands = [rt.seed_cand_by_id[eid] for eid in b["edge_ids"] if eid in rt.seed_cand_by_id]
            batch_pairs.append((b_idx, cands))

        t_seed = time.monotonic()
        before_calls = seed_sum.model_calls
        before_pt = seed_sum.prompt_tokens
        before_ct = seed_sum.completion_tokens
        before_rt = seed_sum.reasoning_tokens
        before_cost = seed_sum.cost_cny

        committed = rt.get_seed_agent().evaluate_batches_concurrent(
            batch_pairs,
            summary=seed_sum,
            db_path=rt.db_path,
            max_workers=rt.config.seed.max_concurrency,
            scenario_deadline=seed_deadline,
            scenario_cost_cap=rt.scenario_cost_cap,
        )
        rt.stage_seconds["seed"] = round(rt.stage_seconds.get("seed", 0.0) + (time.monotonic() - t_seed), 4)

        used_calls = seed_sum.model_calls - before_calls
        remaining = max(0, int(state.get("remaining_calls", 0)) - used_calls)
        prev_stats = dict(state.get("stats") or {})
        updated_stats = {
            **prev_stats,
            "seed_model_calls": int(prev_stats.get("seed_model_calls", 0)) + used_calls,
            "prompt_tokens": int(prev_stats.get("prompt_tokens", 0)) + (seed_sum.prompt_tokens - before_pt),
            "completion_tokens": int(prev_stats.get("completion_tokens", 0)) + (seed_sum.completion_tokens - before_ct),
            "reasoning_tokens": int(prev_stats.get("reasoning_tokens", 0)) + (seed_sum.reasoning_tokens - before_rt),
            "cost_cny": round(float(prev_stats.get("cost_cny", 0.0)) + (seed_sum.cost_cny - before_cost), 6),
            "usage_complete": bool(prev_stats.get("usage_complete", True)) and seed_sum.usage_complete,
        }
        # 清零 seed_sum 增量，避免 export_prediction 重复累加
        seed_sum.model_calls = before_calls
        seed_sum.prompt_tokens = before_pt
        seed_sum.completion_tokens = before_ct
        seed_sum.reasoning_tokens = before_rt
        seed_sum.cost_cny = before_cost

        all_replayed = bool(committed) and all(res.idempotent_replay for res, _ in committed)
        fatal_err: str | None = None
        nonfatal_errs: list[str] = []
        total_decisions = 0
        total_evaluated = 0
        for res, decs in committed:
            total_evaluated += len(res.candidates)
            total_decisions += len(decs)
            if res.stop_err:
                if res.is_fatal_stop and fatal_err is None:
                    fatal_err = res.stop_err
                elif not res.is_fatal_stop:
                    nonfatal_errs.append(f"batch {res.batch_index}: {res.stop_err}")

        return {
            "phase": "seed_agent",
            "remaining_calls": remaining,
            "stats": updated_stats,
            "seed_batch_output": {
                "idempotent_replay": all_replayed,
                "batches_count": len(wave_batches),
                "evaluated": total_evaluated,
                "decisions_count": total_decisions,
                "stop_err": fatal_err,
                "nonfatal_errors": nonfatal_errs,
            },
        }

    def commit_seeds(state: RunState) -> dict[str, Any]:
        cursor = dict(state.get("seed_cursor") or {"offset": 0, "batch_index": 0})
        wave_batches = list(state.get("current_seed_batches") or [])
        if not wave_batches:
            legacy_ids = list(state.get("current_seed_batch_ids") or [])
            if legacy_ids:
                wave_batches = [
                    {
                        "batch_index": int(cursor.get("batch_index", 0)),
                        "edge_ids": legacy_ids,
                        "from_reseed": bool(cursor.get("from_reseed", False)),
                    }
                ]

        non_reseed_count = sum(len(b["edge_ids"]) for b in wave_batches if not b.get("from_reseed"))
        all_from_reseed = bool(wave_batches) and all(bool(b.get("from_reseed")) for b in wave_batches)
        offset = int(cursor.get("offset", 0)) + non_reseed_count
        batch_index = int(cursor.get("batch_index", 0)) + len(wave_batches)
        new_cursor = {"offset": offset, "batch_index": batch_index, "from_reseed": False}

        out = dict(state.get("seed_batch_output") or {})
        stop_err = out.get("stop_err")
        nonfatal_errors = list(out.get("nonfatal_errors") or [])
        remaining = int(state.get("remaining_calls", 0))
        initial_remaining = int(
            state.get("initial_remaining_calls")
            if state.get("initial_remaining_calls") is not None
            else remaining
        )
        audit_round = int(state.get("audit_round") or 0)
        candidates = rt.ensure_seed_candidates()
        pending_reseeds = list(state.get("pending_reseed_requests") or [])

        warnings = list(state.get("warnings") or [])
        for nf in nonfatal_errors:
            warnings.append(f"Seed 单批降级（已保留其余批次结果）: {nf}")
        if stop_err:
            warnings.append(f"Seed 波次中止: {stop_err}")

        has_tasks = bool(rt.run_store.list_trace_tasks(rt.run_id, status="PENDING"))

        # 致命预算/全局时间截止：优先保底进入 Audit
        if rt.deadline_exceeded() or remaining <= 0 or (stop_err and is_fatal_stop_error(str(stop_err))):
            # 若仅因 Seed 子阶段护栏截止（未越过 trace_deadline 且非全局费用耗尽），仍可继续 Trace
            only_substage_timeout = (
                bool(stop_err)
                and ("时间不足" in str(stop_err) or "时间预算" in str(stop_err))
                and not rt.deadline_exceeded()
                and not rt.trace_deadline_exceeded(audit_round)
                and remaining > rt.compute_audit_call_reserve(initial_remaining, audit_round)
            )
            if only_substage_timeout and has_tasks:
                return {
                    "phase": "commit_seeds",
                    "seed_cursor": new_cursor,
                    "current_seed_batch_ids": [],
                    "current_seed_batches": [],
                    "warnings": warnings,
                    "next_route": "trace",
                }
            stop_reason = (
                "DEADLINE_REACHED"
                if rt.deadline_exceeded()
                else ("TRACE_TIME_GUARDRAIL" if rt.trace_deadline_exceeded(audit_round) else "BUDGET_EXHAUSTED")
            )
            return {
                "phase": "commit_seeds",
                "seed_cursor": new_cursor,
                "current_seed_batch_ids": [],
                "current_seed_batches": [],
                "stop_reason": stop_reason,
                "warnings": warnings,
                "next_route": "audit",
            }

        avail_calls = rt.available_non_audit_calls(remaining, initial_remaining, audit_round)
        if avail_calls <= 0:
            warnings.append("Seed 完成后已达 Audit 调用配额预留线，转入独立 Audit Agent")
            return {
                "phase": "commit_seeds",
                "seed_cursor": new_cursor,
                "current_seed_batch_ids": [],
                "current_seed_batches": [],
                "stop_reason": state.get("stop_reason") or "AUDIT_CALL_RESERVE_REACHED",
                "warnings": warnings,
                "next_route": "audit",
            }

        has_more_seeds = bool(pending_reseeds) or (not all_from_reseed and offset < len(candidates))
        if has_more_seeds and not rt.seed_deadline_exceeded(audit_round, has_evaluated_any=True):
            return {
                "phase": "commit_seeds",
                "seed_cursor": new_cursor,
                "current_seed_batch_ids": [],
                "current_seed_batches": [],
                "warnings": warnings,
                "next_route": "seed",
            }

        if has_more_seeds:
            warnings.append("Seed 阶段达到子阶段时间护栏，结束剩余候选拉取并进入下一阶段")

        if has_tasks and not rt.trace_deadline_exceeded(audit_round):
            return {
                "phase": "commit_seeds",
                "seed_cursor": new_cursor,
                "current_seed_batch_ids": [],
                "current_seed_batches": [],
                "warnings": warnings,
                "next_route": "trace",
            }

        return {
            "phase": "commit_seeds",
            "seed_cursor": new_cursor,
            "current_seed_batch_ids": [],
            "current_seed_batches": [],
            "stop_reason": (
                state.get("stop_reason")
                if not has_tasks
                else (state.get("stop_reason") or "TRACE_TIME_GUARDRAIL")
            ),
            "warnings": warnings,
            "next_route": "audit",
        }

    def pop_trace_task(state: RunState) -> dict[str, Any]:
        remaining = int(state.get("remaining_calls", 0))
        initial_remaining = int(
            state.get("initial_remaining_calls")
            if state.get("initial_remaining_calls") is not None
            else remaining
        )
        audit_round = int(state.get("audit_round") or 0)
        steps_done = int(state.get("trace_steps_done", 0))
        max_steps = int(state.get("max_trace_steps", rt.max_trace_steps))
        warnings = list(state.get("warnings") or [])
        _, trace_sum = rt.ensure_summaries()

        if rt.deadline_exceeded():
            return {
                "phase": "pop_trace_task",
                "current_task_id": None,
                "current_task_ids": [],
                "stop_reason": "DEADLINE_REACHED",
                "next_route": "audit",
            }
        if rt.trace_deadline_exceeded(audit_round):
            warnings.append("Trace 阶段达到子阶段时间护栏（已为 Audit 硬性预留窗口），转入独立审计")
            return {
                "phase": "pop_trace_task",
                "current_task_id": None,
                "current_task_ids": [],
                "stop_reason": state.get("stop_reason") or "TRACE_TIME_GUARDRAIL",
                "warnings": warnings,
                "next_route": "audit",
            }
        if remaining <= 0:
            return {
                "phase": "pop_trace_task",
                "current_task_id": None,
                "current_task_ids": [],
                "stop_reason": "BUDGET_EXHAUSTED",
                "next_route": "audit",
            }

        avail_trace_calls = rt.available_non_audit_calls(remaining, initial_remaining, audit_round)
        if avail_trace_calls <= 0:
            warnings.append("Trace 阶段达到 Audit 调用配额预留线，转入独立审计")
            return {
                "phase": "pop_trace_task",
                "current_task_id": None,
                "current_task_ids": [],
                "stop_reason": state.get("stop_reason") or "AUDIT_CALL_RESERVE_REACHED",
                "warnings": warnings,
                "next_route": "audit",
            }
        if steps_done >= max_steps:
            return {
                "phase": "pop_trace_task",
                "current_task_id": None,
                "current_task_ids": [],
                "stop_reason": state.get("stop_reason") or "MAX_TRACE_STEPS_REACHED",
                "next_route": "audit",
            }

        pop_k = min(
            max(1, int(rt.config.trace.max_concurrency)),
            max(1, max_steps - steps_done),
            avail_trace_calls,
        )
        tasks = rt.get_state_manager().pop_next_tasks(limit=pop_k)
        if not tasks:
            # 溯源队列自然清空：尝试一次子图合并核验（仅在未触碰 Trace 子阶段护栏且仍有可用配额时）
            prev_stats = dict(state.get("stats") or {})
            updated_stats = prev_stats
            if avail_trace_calls > 0 and not rt.trace_deadline_exceeded(audit_round):
                t_merge = time.monotonic()
                before_calls = trace_sum.model_calls
                before_pt = trace_sum.prompt_tokens
                before_ct = trace_sum.completion_tokens
                before_rt = trace_sum.reasoning_tokens
                before_cost = trace_sum.cost_cny
                rt.get_trace_agent().verify_and_apply_merges(
                    trace_sum,
                    scenario_deadline=rt.effective_trace_deadline(audit_round),
                    scenario_cost_cap=rt.scenario_cost_cap,
                )
                rt.stage_seconds["trace"] = round(
                    rt.stage_seconds.get("trace", 0.0) + (time.monotonic() - t_merge), 4
                )
                used_calls = trace_sum.model_calls - before_calls
                remaining = max(0, remaining - used_calls)
                if used_calls > 0:
                    updated_stats = {
                        **prev_stats,
                        "trace_model_calls": int(prev_stats.get("trace_model_calls", 0)) + used_calls,
                        "prompt_tokens": int(prev_stats.get("prompt_tokens", 0)) + (trace_sum.prompt_tokens - before_pt),
                        "completion_tokens": int(prev_stats.get("completion_tokens", 0))
                        + (trace_sum.completion_tokens - before_ct),
                        "reasoning_tokens": int(prev_stats.get("reasoning_tokens", 0))
                        + (trace_sum.reasoning_tokens - before_rt),
                        "cost_cny": round(float(prev_stats.get("cost_cny", 0.0)) + (trace_sum.cost_cny - before_cost), 6),
                        "usage_complete": bool(prev_stats.get("usage_complete", True)) and trace_sum.usage_complete,
                    }
                    trace_sum.model_calls = before_calls
                    trace_sum.prompt_tokens = before_pt
                    trace_sum.completion_tokens = before_ct
                    trace_sum.reasoning_tokens = before_rt
                    trace_sum.cost_cny = before_cost
            return {
                "phase": "pop_trace_task",
                "current_task_id": None,
                "current_task_ids": [],
                "remaining_calls": remaining,
                "stats": updated_stats,
                "next_route": "audit",
            }

        task_ids = [int(t["task_id"]) for t in tasks]
        return {
            "phase": "pop_trace_task",
            "current_task_id": task_ids[0],
            "current_graph_id": int(tasks[0]["graph_id"]),
            "current_task_ids": task_ids,
            "current_candidate_ids": [],
            "current_query_id": None,
            "trace_step_output": None,
            "trace_batch_outputs": None,
            "next_route": "retrieve",
        }

    def retrieve_context(state: RunState) -> dict[str, Any]:
        task_ids = list(state.get("current_task_ids") or [])
        if not task_ids and state.get("current_task_id") is not None:
            task_ids = [int(state["current_task_id"])]
        if not task_ids:
            rt.last_retrieval = None
            rt.last_retrievals.clear()
            return {"phase": "retrieve_context", "current_candidate_ids": [], "current_query_id": None}

        tasks: list[dict[str, Any]] = []
        for tid in task_ids:
            t = rt.run_store.get_trace_task(int(tid))
            if t is not None:
                tasks.append(t)
        if not tasks:
            rt.last_retrieval = None
            rt.last_retrievals.clear()
            return {"phase": "retrieve_context", "current_candidate_ids": [], "current_query_id": None}

        t_ret = time.monotonic()
        retrievals = rt.get_trace_agent().retrieve_tasks_concurrent(
            tasks,
            db_path=rt.db_path,
            max_workers=rt.config.trace.max_concurrency,
        )
        rt.stage_seconds["trace"] = round(rt.stage_seconds.get("trace", 0.0) + (time.monotonic() - t_ret), 4)
        rt.last_retrievals = retrievals
        first_ret = retrievals.get(int(tasks[0]["task_id"]))
        rt.last_retrieval = first_ret
        if first_ret is None:
            return {"phase": "retrieve_context", "current_candidate_ids": [], "current_query_id": None}

        prompt_lim = max(1, min(rt.config.trace.prompt_candidate_limit, len(first_ret.items)))
        cand_ids = [c.edge_id for c in first_ret.items[:prompt_lim]]
        return {
            "phase": "retrieve_context",
            "current_candidate_ids": cand_ids,
            "current_query_id": first_ret.query_id,
        }

    def trace_agent_node(state: RunState) -> dict[str, Any]:
        task_ids = list(state.get("current_task_ids") or [])
        if not task_ids and state.get("current_task_id") is not None:
            task_ids = [int(state["current_task_id"])]
        if not task_ids:
            return {
                "phase": "trace_agent",
                "trace_step_output": {"status": "NO_TASK"},
                "trace_batch_outputs": [],
            }

        _, trace_sum = rt.ensure_summaries()
        mgr = rt.get_state_manager()
        audit_round = int(state.get("audit_round") or 0)
        trace_deadline = rt.effective_trace_deadline(audit_round)

        # 主线程预检幂等键并读取每个互不相同子图的只读摘要，工作线程绝不接触 RunStore
        outputs_by_tid: dict[int, dict[str, Any]] = {}
        active_items: list[tuple[dict[str, Any], dict[str, Any], RetrievalResponse | None]] = []

        for tid in task_ids:
            op_key = f"trace:task:{int(tid)}"
            if rt.run_store.has_decision_operation(rt.run_id, op_key) is not None:
                outputs_by_tid[tid] = {"task_id": tid, "status": "IDEMPOTENT_REPLAY"}
                continue
            task = rt.run_store.get_trace_task(int(tid))
            if task is None:
                outputs_by_tid[tid] = {"task_id": tid, "status": "MISSING_TASK"}
                continue
            graph_id = rt.run_store.resolve_canonical_graph_id(int(task["graph_id"]))
            graph_summary = mgr.get_graph_summary(graph_id)
            preloaded = rt.last_retrievals.get(int(tid))
            if preloaded is None and len(task_ids) == 1:
                preloaded = rt.last_retrieval
            active_items.append((task, graph_summary, preloaded))

        used_calls = 0
        delta_pt = 0
        delta_ct = 0
        delta_rt = 0
        delta_cost = 0.0
        wave_usage_complete = True

        if active_items:
            t_tr = time.monotonic()
            work_results = rt.get_trace_agent().execute_tasks_concurrent(
                active_items,
                scenario_id=trace_sum.scenario_id,
                db_path=rt.db_path,
                max_workers=rt.config.trace.max_concurrency,
                scenario_deadline=trace_deadline,
                scenario_cost_cap=rt.scenario_cost_cap,
            )
            rt.stage_seconds["trace"] = round(
                rt.stage_seconds.get("trace", 0.0) + (time.monotonic() - t_tr), 4
            )
            for wr in work_results:
                used_calls += wr.model_calls
                delta_pt += wr.prompt_tokens
                delta_ct += wr.completion_tokens
                delta_rt += wr.reasoning_tokens
                delta_cost = round(delta_cost + wr.cost_cny, 6)
                if not wr.usage_complete:
                    wave_usage_complete = False
                if wr.status == "OK" and wr.parsed is not None:
                    outputs_by_tid[wr.task_id] = {
                        "task_id": wr.task_id,
                        "status": "OK",
                        "query_id": wr.query_id,
                        "template": wr.template,
                        "allowed_edge_ids": wr.allowed_edge_ids,
                        "candidate_edge_ids": wr.candidate_edge_ids,
                        "parsed": wr.parsed.model_dump(mode="json"),
                        "warnings": wr.warnings,
                    }
                elif wr.status == "EMPTY_CANDIDATES":
                    outputs_by_tid[wr.task_id] = {
                        "task_id": wr.task_id,
                        "status": "EMPTY_CANDIDATES",
                        "query_id": wr.query_id,
                        "warnings": wr.warnings,
                    }
                else:
                    outputs_by_tid[wr.task_id] = {
                        "task_id": wr.task_id,
                        "status": wr.status,
                        "error": wr.error or "model_failed",
                        "is_fatal_stop": wr.is_fatal_stop,
                        "warnings": wr.warnings,
                    }

        ordered_outputs = [outputs_by_tid[tid] for tid in task_ids if tid in outputs_by_tid]
        remaining = max(0, int(state.get("remaining_calls", 0)) - used_calls)
        prev_stats = dict(state.get("stats") or {})
        updated_stats = {
            **prev_stats,
            "trace_model_calls": int(prev_stats.get("trace_model_calls", 0)) + used_calls,
            "prompt_tokens": int(prev_stats.get("prompt_tokens", 0)) + delta_pt,
            "completion_tokens": int(prev_stats.get("completion_tokens", 0)) + delta_ct,
            "reasoning_tokens": int(prev_stats.get("reasoning_tokens", 0)) + delta_rt,
            "cost_cny": round(float(prev_stats.get("cost_cny", 0.0)) + delta_cost, 6),
            "usage_complete": bool(prev_stats.get("usage_complete", True)) and wave_usage_complete,
        }

        return {
            "phase": "trace_agent",
            "remaining_calls": remaining,
            "stats": updated_stats,
            "trace_step_output": ordered_outputs[0] if ordered_outputs else {"status": "NO_TASK"},
            "trace_batch_outputs": ordered_outputs,
        }

    def commit_trace(state: RunState) -> dict[str, Any]:
        batch_outputs = list(state.get("trace_batch_outputs") or [])
        if not batch_outputs and state.get("current_task_id") is not None:
            single = dict(state.get("trace_step_output") or {})
            single.setdefault("task_id", int(state["current_task_id"]))
            batch_outputs = [single]

        steps_done = int(state.get("trace_steps_done", 0))
        if not batch_outputs:
            return {"phase": "commit_trace", "trace_steps_done": steps_done}

        _, trace_sum = rt.ensure_summaries()
        mgr = rt.get_state_manager()
        audit_round = int(state.get("audit_round") or 0)
        warnings = list(state.get("warnings") or [])
        stop_reason = state.get("stop_reason")

        for out in batch_outputs:
            task_id = out.get("task_id")
            if task_id is None:
                continue
            status = out.get("status")
            if out.get("warnings"):
                warnings.extend(out["warnings"])

            task = rt.run_store.get_trace_task(int(task_id))
            anchor_eid = int(task["anchor_edge_id"]) if task else 0

            if status == "IDEMPOTENT_REPLAY":
                steps_done += 1
                continue

            if status == "EMPTY_CANDIDATES":
                trace_sum.tasks_processed += 1
                trace_sum.tasks_skipped_empty += 1
                mgr.commit_step(
                    task_id=int(task_id),
                    model=FIXED_MODEL_NAME,
                    prompt_version=rt.get_trace_agent().prompt_version,
                    input_refs={"anchor_edge_id": anchor_eid, "query_id": out.get("query_id"), "candidates": []},
                    output_payload={"skipped_reason": "NO_CANDIDATES"},
                    member_updates=[],
                    causal_links=[],
                    next_tasks=[],
                    new_questions=[],
                )
                steps_done += 1
                continue

            if status != "OK":
                err = str(out.get("error") or status or "unknown_error")
                mgr.fail_task(int(task_id), reason=err)
                trace_sum.tasks_processed += 1
                trace_sum.tasks_failed += 1
                warnings.append(f"trace task_id={task_id} 失败: {err}")
                if rt.deadline_exceeded():
                    stop_reason = "DEADLINE_REACHED"
                elif rt.trace_deadline_exceeded(audit_round):
                    stop_reason = stop_reason or "TRACE_TIME_GUARDRAIL"
                elif bool(out.get("is_fatal_stop")) or (
                    "预算" in err or "budget" in err.lower() or "配额" in err or "上限" in err
                ):
                    stop_reason = "BUDGET_EXHAUSTED"
                steps_done += 1
                continue

            parsed = TraceStepOutput.model_validate(out["parsed"])
            trace_sum.tasks_processed += 1
            member_updates = []
            for dec in parsed.decisions:
                trace_sum.verdict_counts[dec.verdict] = trace_sum.verdict_counts.get(dec.verdict, 0) + 1
                member_updates.append(
                    MemberDecisionInput(
                        edge_id=dec.edge_id,
                        role=_VERDICT_TO_ROLE[dec.verdict],
                        confidence=dec.confidence,
                        reason=dec.reason,
                    )
                )
            causal_links = [
                CausalLinkInput(
                    from_edge_id=lk.from_edge_id,
                    to_edge_id=lk.to_edge_id,
                    link_type=lk.type,
                    strength=lk.strength,
                    evidence_ids=lk.evidence_ids,
                    reason=lk.reason,
                )
                for lk in parsed.causal_links
            ]
            next_tasks = [
                NextTaskInput(
                    anchor_edge_id=nq.anchor_edge_id,
                    direction=nq.direction,
                    template=nq.template,
                    entity_id=nq.entity_id,
                    time_start_us=nq.time_start_us,
                    time_end_us=nq.time_end_us,
                    cursor=nq.cursor,
                )
                for nq in parsed.next_queries[:3]
            ]

            commit_res = mgr.commit_step(
                task_id=int(task_id),
                model=FIXED_MODEL_NAME,
                prompt_version=rt.get_trace_agent().prompt_version,
                input_refs={
                    "anchor_edge_id": anchor_eid,
                    "direction": task["direction"] if task else "",
                    "template": out.get("template", "AUTO"),
                    "query_id": out.get("query_id"),
                    "candidate_edge_ids": out.get("candidate_edge_ids") or [],
                },
                output_payload=parsed.model_dump(mode="json"),
                member_updates=member_updates,
                causal_links=causal_links,
                next_tasks=next_tasks,
                new_questions=parsed.unresolved_questions[:5],
                allowed_edge_ids=set(out.get("allowed_edge_ids") or []),
            )
            trace_sum.added_members += commit_res.added_members
            trace_sum.added_links += commit_res.added_links
            trace_sum.enqueued_tasks += commit_res.enqueued_tasks
            if commit_res.warnings:
                warnings.extend(commit_res.warnings)
            steps_done += 1

        # 实时确定性子图自动合并：每波 Trace 提交后，立即合并共享精确已确认 ATTACK 原子边的重叠子图，
        # 消除多锚点重复溯源同一条攻击链的冗余 LLM 调用与 Audit 膨胀。
        live_merges = mgr.find_merge_proposals()
        for prop in live_merges:
            mres = mgr.merge_graphs(
                prop.source_graph_id,
                prop.target_graph_id,
                reason=prop.reason,
            )
            if mres.get("merged"):
                trace_sum.graphs_merged += 1

        rt.last_retrievals.clear()
        return {
            "phase": "commit_trace",
            "current_task_id": None,
            "current_task_ids": [],
            "trace_step_output": None,
            "trace_batch_outputs": None,
            "trace_steps_done": steps_done,
            "stop_reason": stop_reason,
            "warnings": warnings,
        }

    def audit_tools(state: RunState) -> dict[str, Any]:
        """阶段 4.1：确定性审计并持久化发现，供后续独立 Audit Agent 与导出白名单使用。"""
        t_aud = time.monotonic()
        next_round = int(state.get("audit_round") or 0) + 1
        report = rt.get_auditor().audit(
            audit_round=next_round,
            stop_reason=state.get("stop_reason"),
            persist=True,
        )
        rt.last_audit_report = report
        report_path = rt.run_store.db_path.parent / "audit_tools.json"
        write_audit_report_atomic(report_path, report)
        rt.stage_seconds["audit"] = round(rt.stage_seconds.get("audit", 0.0) + (time.monotonic() - t_aud), 4)
        summary = report.to_summary()
        summary["report_path"] = str(report_path)
        return {
            "phase": "audit_tools",
            "audit_status": f"TOOLS_{report.status}",
            "audit_summary": summary,
        }

    def audit_agent(state: RunState) -> dict[str, Any]:
        """阶段 4.2：独立 Audit Agent 核验与受控应用（独立上下文，不继承 Trace 自由文本）。"""
        t_aud = time.monotonic()
        next_round = int(state.get("audit_round") or 0) + 1
        det_report = rt.last_audit_report
        if det_report is None or det_report.audit_round != next_round:
            det_report = rt.get_auditor().audit(
                audit_round=next_round,
                stop_reason=state.get("stop_reason"),
                persist=False,
            )
            rt.last_audit_report = det_report

        remaining = int(state.get("remaining_calls", 0))
        seen_requery = set(state.get("audit_requery_keys") or [])
        seen_reseed = set(state.get("audit_reseed_keys") or [])
        audit_json_path = rt.run_store.db_path.parent / "audit.json"

        record, apply_res = rt.get_audit_agent().run_audit_round(
            det_report=det_report,
            remaining_calls=remaining,
            seen_requery_keys=seen_requery,
            seen_reseed_keys=seen_reseed,
            scenario_deadline=rt.scenario_deadline,
            scenario_cost_cap=rt.scenario_cost_cap,
            output_path=audit_json_path,
            clock=rt.clock,
        )
        rt.stage_seconds["audit"] = round(rt.stage_seconds.get("audit", 0.0) + (time.monotonic() - t_aud), 4)
        rt.last_audit_record = record
        rt.last_audit_apply = apply_res

        new_remaining = max(0, remaining - record.model_calls)
        prev_stats = dict(state.get("stats") or {})
        updated_stats = {
            **prev_stats,
            "audit_model_calls": int(prev_stats.get("audit_model_calls", 0)) + record.model_calls,
            "prompt_tokens": int(prev_stats.get("prompt_tokens", 0)) + record.prompt_tokens,
            "completion_tokens": int(prev_stats.get("completion_tokens", 0)) + record.completion_tokens,
            "reasoning_tokens": int(prev_stats.get("reasoning_tokens", 0)) + record.reasoning_tokens,
            "cost_cny": round(float(prev_stats.get("cost_cny", 0.0)) + record.cost_cny, 6),
            "usage_complete": bool(prev_stats.get("usage_complete", True)) and record.usage_complete,
        }

        warnings = list(state.get("warnings") or [])
        warnings.extend(record.warnings)

        return {
            "phase": "audit_agent",
            "remaining_calls": new_remaining,
            "stats": updated_stats,
            "warnings": warnings,
            "audit_report_path": str(audit_json_path),
            "audit_requery_keys": sorted(seen_requery),
            "audit_reseed_keys": sorted(seen_reseed),
            "audit_attack_steps": apply_res.attack_steps or list(state.get("audit_attack_steps") or []),
            "audit_agent_output": {
                "status": record.status,
                "stop_reason": record.stop_reason,
                "skipped_model": record.skipped_model,
                "summary": record.summary,
                "removed_from_attack": apply_res.removed_from_attack,
                "kept_as_context": apply_res.kept_as_context,
                "promoted_to_attack": apply_res.promoted_to_attack,
                "marked_unresolved": apply_res.marked_unresolved,
                "accepted_issues": apply_res.accepted_issues,
                "requery_enqueued": apply_res.requery_enqueued,
                "reseed_requests": apply_res.reseed_requests,
                "hard_error_override_blocked": apply_res.hard_error_override_blocked,
                "rejected_actions": apply_res.rejected_actions,
            },
        }

    def commit_audit(state: RunState) -> dict[str, Any]:
        """提交审计轮次并根据去重结果、反馈上限和预算决定是否回跳 seed/trace 或导出。"""
        audit_round = int(state.get("audit_round") or 0) + 1
        remaining = int(state.get("remaining_calls", 0))
        initial_remaining = int(
            state.get("initial_remaining_calls")
            if state.get("initial_remaining_calls") is not None
            else remaining
        )
        max_feedback = rt.config.audit.max_feedback_rounds
        out = dict(state.get("audit_agent_output") or {})
        reseed_reqs = list(out.get("reseed_requests") or [])
        requery_enqueued = int(out.get("requery_enqueued", 0))
        removed = int(out.get("removed_from_attack", 0))
        kept_ctx = int(out.get("kept_as_context", 0))
        promoted = int(out.get("promoted_to_attack", 0))

        # 若审计修改了图成员角色（删边、降级上下文或晋升攻击），失效缓存使导出阶段重新执行确定性硬校验
        if removed > 0 or kept_ctx > 0 or promoted > 0:
            rt.last_audit_report = None

        fb_audit_reserve = rt.compute_audit_call_reserve(initial_remaining, audit_round)
        can_feedback = (
            audit_round <= max_feedback
            and remaining > fb_audit_reserve
            and not rt.deadline_exceeded()
            and not rt.feedback_deadline_exceeded()
            and not bool(out.get("skipped_model", False))
        )

        next_route = "export"
        pending_reseeds: list[dict[str, Any]] = []
        max_trace_steps = int(state.get("max_trace_steps", rt.max_trace_steps))
        steps_done = int(state.get("trace_steps_done", 0))

        seen_reseed_keys = set(state.get("audit_reseed_keys") or [])
        if can_feedback:
            # 失陷主机同时间窗高稀有度异常簇自动关联：仅在审计确认了失陷主机且存在未覆盖高信号簇时触发
            host_corr_reseeds = rt.discover_compromised_host_reseeds(
                seen_reseed_keys=seen_reseed_keys,
            )
            if host_corr_reseeds:
                reseed_reqs = [*host_corr_reseeds, *reseed_reqs]

        # C3-0: 无论本轮是 RESEED、REQUERY 还是两者同时触发，均同步为后续追踪留出受控步数增量，
        # 避免 RESEED 吞掉 REQUERY 步数扩容导致回跳后在 pop_trace_task 立即空转折返 Audit。
        if can_feedback and (reseed_reqs or requery_enqueued > 0):
            needed_extra = min(requery_enqueued + len(reseed_reqs) * 8, 14)
            remaining_step_budget = max(0, max_trace_steps - steps_done)
            if remaining_step_budget < needed_extra:
                max_trace_steps = steps_done + needed_extra
            if reseed_reqs:
                next_route = "seed"
                pending_reseeds = reseed_reqs
            else:
                next_route = "trace"

        history = list(state.get("audit_history") or [])
        history.append(
            {
                "audit_round": audit_round,
                "status": out.get("status", "PARTIAL"),
                "removed_from_attack": removed,
                "kept_as_context": kept_ctx,
                "promoted_to_attack": promoted,
                "requery_enqueued": requery_enqueued,
                "reseed_queued": len(pending_reseeds),
                "next_route": next_route,
                "stop_reason": out.get("stop_reason"),
            }
        )

        audit_status = str(out.get("status") or state.get("audit_status") or "PARTIAL")
        stop_reason = state.get("stop_reason")
        if next_route in ("seed", "trace") and stop_reason == "MAX_TRACE_STEPS_REACHED":
            stop_reason = None
        if next_route == "export" and not stop_reason and out.get("stop_reason") not in (None, "COMPLETE"):
            stop_reason = str(out["stop_reason"])

        return {
            "phase": "commit_audit",
            "audit_round": audit_round,
            "audit_status": audit_status,
            "audit_history": history,
            "audit_reseed_keys": sorted(seen_reseed_keys),
            "pending_reseed_requests": pending_reseeds,
            "max_trace_steps": max_trace_steps,
            "stop_reason": stop_reason,
            "next_route": next_route,
        }

    def export_prediction(state: RunState) -> dict[str, Any]:
        """阶段 4.3：组织内部攻击故事线、独立选择 TA Top-3 与物理 ID 集合并原子写出两字段快照。"""
        seed_sum, trace_sum = rt.ensure_summaries()
        stop_reason = state.get("stop_reason") or "COMPLETE"
        run_status = "COMPLETE" if stop_reason == "COMPLETE" else "PARTIAL"

        report = rt.last_audit_report
        if report is None:
            # 崩溃后若直接从 export 重放，或审计修改了图成员角色，必须重新硬校验而不能信任旧缓存。
            report = rt.get_auditor().audit(
                audit_round=max(1, int(state.get("audit_round") or 1)),
                stop_reason=stop_reason,
                persist=False,
            )
            rt.last_audit_report = report

        effective_attack_steps = list(state.get("audit_attack_steps") or [])
        ta_rec: TaTaggerRunRecord | None = None
        if rt.config.export.enable_llm_ta_tagger and rt.model_client is not None and rt.model_client.is_available:
            t_ta0 = time.monotonic()
            tagger = TaTaggerAgent(
                repo=rt.repo,
                run_store=rt.run_store,
                model_client=rt.model_client,
                config=rt.config,
                run_id=rt.run_id,
                valid_physical_ids=rt.valid_physical_ids,
            )
            ta_out_path = rt.run_store.db_path.parent / "ta_tagger.json"
            ta_rec, tagged_steps = tagger.run(
                det_report=report,
                audit_attack_steps=effective_attack_steps,
                remaining_calls=max(1, int(state.get("remaining_calls", 1))),
                scenario_deadline=rt.scenario_deadline,
                scenario_cost_cap=rt.scenario_cost_cap,
                output_path=ta_out_path,
            )
            rt.stage_seconds["audit"] = rt.stage_seconds.get("audit", 0.0) + (time.monotonic() - t_ta0)
            if tagged_steps:
                effective_attack_steps = tagged_steps

        audit_out = dict(state.get("audit_agent_output") or {})
        audit_stop_upper = str(audit_out.get("stop_reason") or "").upper()
        audit_degraded = (
            bool(audit_out.get("skipped_model", False))
            or audit_stop_upper.startswith("AUDIT_MODEL_ERROR")
            or (
                rt.last_audit_record is not None
                and (
                    rt.last_audit_record.skipped_model
                    or str(rt.last_audit_record.stop_reason or "")
                    .upper()
                    .startswith("AUDIT_MODEL_ERROR")
                )
            )
        )

        exporter = StorylineExporter(
            rt.repo,
            rt.run_store,
            run_id=rt.run_id,
            config=rt.config.export,
            valid_physical_ids=rt.valid_physical_ids,
        )
        bundle = exporter.build_export_bundle(
            det_report=report,
            audit_attack_steps=effective_attack_steps,
            audit_status=str(state.get("audit_status") or report.status),
            stop_reason=stop_reason,
            persist_selected=True,
            allow_degraded_seed_fallback=audit_degraded,
        )

        attack_graph_path = rt.run_store.db_path.parent / "attack_graph.json"
        write_json_atomic(attack_graph_path, bundle.attack_graph.model_dump(mode="json"))

        exported_path: str | None = None
        if rt.prediction_output_path is not None:
            write_prediction_snapshot_safe(
                rt.prediction_output_path,
                bundle.prediction,
                valid_physical_ids=rt.valid_physical_ids,
                ta_evidence_limit=rt.config.export.ta_evidence_limit,
            )
            exported_path = str(rt.prediction_output_path)

        prev_stats = dict(state.get("stats") or {})
        seed_calls = int(prev_stats.get("seed_model_calls", 0)) + seed_sum.model_calls
        trace_calls = int(prev_stats.get("trace_model_calls", 0)) + trace_sum.model_calls
        audit_calls = int(prev_stats.get("audit_model_calls", 0))
        ta_calls = int(ta_rec.model_calls) if ta_rec is not None else 0
        ta_in_tok = int(ta_rec.prompt_tokens) if ta_rec is not None else 0
        ta_out_tok = int(ta_rec.completion_tokens) if ta_rec is not None else 0
        ta_reas_tok = int(ta_rec.reasoning_tokens) if ta_rec is not None else 0
        ta_cost = float(ta_rec.cost_cny) if ta_rec is not None else 0.0
        ta_usage_ok = bool(ta_rec.usage_complete) if ta_rec is not None else True
        pred_summary = bundle.attack_graph.prediction_summary
        stats = {
            "seed_model_calls": seed_calls,
            "trace_model_calls": trace_calls,
            "audit_model_calls": audit_calls,
            "ta_tagger_model_calls": ta_calls,
            "total_model_calls": seed_calls + trace_calls + audit_calls + ta_calls,
            "prompt_tokens": (
                int(prev_stats.get("prompt_tokens", 0))
                + seed_sum.prompt_tokens
                + trace_sum.prompt_tokens
                + ta_in_tok
            ),
            "completion_tokens": (
                int(prev_stats.get("completion_tokens", 0))
                + seed_sum.completion_tokens
                + trace_sum.completion_tokens
                + ta_out_tok
            ),
            "reasoning_tokens": (
                int(prev_stats.get("reasoning_tokens", 0))
                + seed_sum.reasoning_tokens
                + trace_sum.reasoning_tokens
                + ta_reas_tok
            ),
            "cost_cny": round(
                float(prev_stats.get("cost_cny", 0.0)) + seed_sum.cost_cny + trace_sum.cost_cny + ta_cost,
                6,
            ),
            "usage_complete": (
                bool(prev_stats.get("usage_complete", True))
                and seed_sum.usage_complete
                and trace_sum.usage_complete
                and ta_usage_ok
            ),
            "attack_edges": int(pred_summary.get("confirmed_attack_edges", 0)),
            "predicted_physical_ids": len(bundle.prediction.physical_id_set),
            "predicted_ta_count": len(bundle.prediction.ta_physical_ids),
            "predicted_ta_evidence": sum(len(v) for v in bundle.prediction.ta_physical_ids.values()),
            "storyline_steps_count": len(bundle.attack_graph.storyline_attack_steps),
            "trace_steps_done": int(state.get("trace_steps_done", 0)),
            "audit_rounds": int(state.get("audit_round", 0)),
            "audit_status": str(state.get("audit_status") or report.status),
            "audit_findings": sum(report.finding_counts.values()),
            "invalid_evidence_blocked": len(report.blocked_physical_ids),
            "stage_seconds": {
                "seed": round(rt.stage_seconds.get("seed", 0.0), 4),
                "trace": round(rt.stage_seconds.get("trace", 0.0), 4),
                "audit": round(rt.stage_seconds.get("audit", 0.0), 4),
            },
            "time_guardrails": rt.guardrails.to_dict() if rt.guardrails is not None else None,
        }
        rt.run_store.update_run_status(
            rt.run_id,
            status=run_status,
            stop_reason=stop_reason,
            budget_info=stats,
        )
        return {
            "phase": "export_prediction",
            "stop_reason": stop_reason,
            "exported_prediction_path": exported_path,
            "attack_graph_path": str(attack_graph_path),
            "stats": stats,
        }

    return {
        "init_run": init_run,
        "rank_and_fetch_seeds": rank_and_fetch_seeds,
        "seed_agent": seed_agent,
        "commit_seeds": commit_seeds,
        "pop_trace_task": pop_trace_task,
        "retrieve_context": retrieve_context,
        "trace_agent": trace_agent_node,
        "commit_trace": commit_trace,
        "audit_tools": audit_tools,
        "audit_agent": audit_agent,
        "commit_audit": commit_audit,
        "export_prediction": export_prediction,
    }
