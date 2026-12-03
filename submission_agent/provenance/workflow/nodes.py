"""阶段 3.4：LangGraph 工作流节点实现（连接阶段 2—4 工具与 Agent，所有写操作经 RunStore 幂等提交）。"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.provenance.agents.audit import AuditAgent, AuditApplyResult, AuditRunRecord
from submission_agent.provenance.agents.model_client import ModelClient
from submission_agent.provenance.agents.seed import SeedAgent, SeedRunSummary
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
from submission_agent.provenance.config import FIXED_MODEL_NAME, AppConfig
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
    max_seed_candidates: int = 48
    max_trace_steps: int = 40
    scenario_deadline: float | None = None
    scenario_cost_cap: float | None = None
    prediction_output_path: Path | None = None
    valid_physical_ids: set[str] | None = None

    # 运行期缓存（按需重建，支持 resume 后透明恢复）
    seed_candidates_cache: list[SeedCandidate] = field(default_factory=list)
    seed_cand_by_id: dict[int, SeedCandidate] = field(default_factory=dict)
    last_retrieval: RetrievalResponse | None = None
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
        """按审计提出的定向条件拉取未研判的新候选，不覆盖初始排名记录。"""
        pool = str(reseed_req.get("pool") or "ALL").upper()
        filters = dict(reseed_req.get("filters") or {})
        merged, by_pool, _ = rank_seed_candidates(
            self.db_path,
            feature_version=self.feature_version,
            detection_config=self.config.detection,
            filters=filters or None,
        )
        source_list = by_pool.get(pool, merged) if pool != "ALL" else merged
        picked: list[SeedCandidate] = []
        for c in source_list:
            if c.edge_id in exclude_edge_ids:
                continue
            self.seed_cand_by_id[c.edge_id] = c
            picked.append(c)
            if len(picked) >= limit:
                break
        return picked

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
        return self.scenario_deadline is not None and time.monotonic() >= self.scenario_deadline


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

        return {
            "run_id": rt.run_id,
            "scenario_id": scenario_id,
            "build_id": build_id,
            "feature_version": rt.feature_version,
            "phase": "init",
            "seed_cursor": state.get("seed_cursor") or {"offset": 0, "batch_index": 0},
            "audit_round": int(state.get("audit_round") or 0),
            "audit_requery_keys": list(state.get("audit_requery_keys") or []),
            "audit_reseed_keys": list(state.get("audit_reseed_keys") or []),
            "pending_reseed_requests": list(state.get("pending_reseed_requests") or []),
            "audit_history": list(state.get("audit_history") or []),
            "audit_attack_steps": list(state.get("audit_attack_steps") or []),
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
        remaining = int(state.get("remaining_calls", 0))
        pending_reseeds = list(state.get("pending_reseed_requests") or [])

        # 预算或时间不足时不再取新种子，直接转入 trace 或 audit
        if rt.deadline_exceeded() or remaining <= 0:
            has_tasks = bool(rt.run_store.list_trace_tasks(rt.run_id, status="PENDING"))
            return {
                "phase": "seed_fetch",
                "current_seed_batch_ids": [],
                "pending_reseed_requests": [],
                "stop_reason": "BUDGET_EXHAUSTED" if remaining <= 0 else "DEADLINE_REACHED",
                "next_route": "audit" if (rt.deadline_exceeded() or remaining <= 0 or not has_tasks) else "trace",
            }

        batch_size = rt.config.seed.batch_size

        # 优先消费审计提出的定向 RESEED 条件（排除已研判过的边，避免重复提交模型）
        if pending_reseeds:
            already_seeded = {int(s["edge_id"]) for s in rt.run_store.list_seeds(rt.run_id)}
            while pending_reseeds:
                req = pending_reseeds.pop(0)
                reseed_batch = rt.fetch_reseed_candidates(
                    req,
                    exclude_edge_ids=already_seeded,
                    limit=batch_size,
                )
                if reseed_batch:
                    cursor["from_reseed"] = True
                    return {
                        "phase": "seed_fetch",
                        "seed_cursor": cursor,
                        "pending_reseed_requests": pending_reseeds,
                        "current_seed_batch_ids": [c.edge_id for c in reseed_batch],
                        "seed_batch_output": None,
                        "next_route": "seed",
                    }
            # 所有定向 RESEED 条件均无新增未研判候选
            has_tasks = bool(rt.run_store.list_trace_tasks(rt.run_id, status="PENDING"))
            return {
                "phase": "seed_fetch",
                "pending_reseed_requests": [],
                "current_seed_batch_ids": [],
                "next_route": "trace" if has_tasks else "audit",
            }

        cursor["from_reseed"] = False
        batch = candidates[offset : offset + batch_size]
        if not batch:
            has_tasks = bool(rt.run_store.list_trace_tasks(rt.run_id, status="PENDING"))
            return {
                "phase": "seed_fetch",
                "seed_cursor": cursor,
                "current_seed_batch_ids": [],
                "next_route": "trace" if has_tasks else "audit",
            }

        return {
            "phase": "seed_fetch",
            "seed_cursor": cursor,
            "current_seed_batch_ids": [c.edge_id for c in batch],
            "seed_batch_output": None,
            "next_route": "seed",
        }

    def seed_agent(state: RunState) -> dict[str, Any]:
        batch_ids = list(state.get("current_seed_batch_ids") or [])
        if not batch_ids:
            return {"phase": "seed_agent", "seed_batch_output": {"skipped": True}}

        rt.ensure_seed_candidates()
        seed_sum, _ = rt.ensure_summaries()
        cursor = dict(state.get("seed_cursor") or {"offset": 0, "batch_index": 0})
        batch_index = int(cursor.get("batch_index", 0))
        op_key = f"seed:batch:{batch_index}:{','.join(str(eid) for eid in batch_ids)}"

        # 幂等保护：若该批次已提交 decision，恢复重放时不再重复调用模型
        if rt.run_store.has_decision_operation(rt.run_id, op_key) is not None:
            return {
                "phase": "seed_agent",
                "seed_batch_output": {"idempotent_replay": True, "batch_index": batch_index},
            }

        batch_cands = [rt.seed_cand_by_id[eid] for eid in batch_ids if eid in rt.seed_cand_by_id]
        t_seed = time.monotonic()
        before_calls = seed_sum.model_calls
        before_pt = seed_sum.prompt_tokens
        before_ct = seed_sum.completion_tokens
        before_rt = seed_sum.reasoning_tokens
        before_cost = seed_sum.cost_cny
        decisions, stop_err = rt.get_seed_agent().evaluate_batch(
            batch_cands,
            batch_index=batch_index,
            summary=seed_sum,
            scenario_deadline=rt.scenario_deadline,
            scenario_cost_cap=rt.scenario_cost_cap,
        )
        rt.stage_seconds["seed"] = round(rt.stage_seconds.get("seed", 0.0) + (time.monotonic() - t_seed), 4)
        used_calls = seed_sum.model_calls - before_calls
        remaining = max(0, int(state.get("remaining_calls", 0)) - used_calls)
        seed_sum.batches_processed += 1
        seed_sum.total_candidates_evaluated += len(batch_cands)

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

        return {
            "phase": "seed_agent",
            "remaining_calls": remaining,
            "stats": updated_stats,
            "seed_batch_output": {
                "idempotent_replay": False,
                "batch_index": batch_index,
                "evaluated": len(batch_cands),
                "decisions_count": len(decisions),
                "stop_err": stop_err,
            },
        }

    def commit_seeds(state: RunState) -> dict[str, Any]:
        batch_ids = list(state.get("current_seed_batch_ids") or [])
        cursor = dict(state.get("seed_cursor") or {"offset": 0, "batch_index": 0})
        from_reseed = bool(cursor.get("from_reseed", False))
        offset = int(cursor.get("offset", 0)) + (0 if from_reseed else len(batch_ids))
        batch_index = int(cursor.get("batch_index", 0)) + (1 if batch_ids else 0)
        new_cursor = {"offset": offset, "batch_index": batch_index, "from_reseed": False}

        out = dict(state.get("seed_batch_output") or {})
        stop_err = out.get("stop_err")
        remaining = int(state.get("remaining_calls", 0))
        candidates = rt.ensure_seed_candidates()
        pending_reseeds = list(state.get("pending_reseed_requests") or [])

        warnings = list(state.get("warnings") or [])
        if stop_err:
            warnings.append(f"Seed 批次 {batch_index - 1} 中止: {stop_err}")

        if stop_err or rt.deadline_exceeded() or remaining <= 0:
            has_tasks = bool(rt.run_store.list_trace_tasks(rt.run_id, status="PENDING"))
            stop_reason = "DEADLINE_REACHED" if rt.deadline_exceeded() else "BUDGET_EXHAUSTED"
            return {
                "phase": "commit_seeds",
                "seed_cursor": new_cursor,
                "current_seed_batch_ids": [],
                "stop_reason": stop_reason,
                "warnings": warnings,
                "next_route": "audit" if (rt.deadline_exceeded() or remaining <= 0 or not has_tasks) else "trace",
            }

        if pending_reseeds or (not from_reseed and offset < len(candidates)):
            return {
                "phase": "commit_seeds",
                "seed_cursor": new_cursor,
                "current_seed_batch_ids": [],
                "warnings": warnings,
                "next_route": "seed",
            }

        has_tasks = bool(rt.run_store.list_trace_tasks(rt.run_id, status="PENDING"))
        return {
            "phase": "commit_seeds",
            "seed_cursor": new_cursor,
            "current_seed_batch_ids": [],
            "warnings": warnings,
            "next_route": "trace" if has_tasks else "audit",
        }

    def pop_trace_task(state: RunState) -> dict[str, Any]:
        remaining = int(state.get("remaining_calls", 0))
        steps_done = int(state.get("trace_steps_done", 0))
        max_steps = int(state.get("max_trace_steps", rt.max_trace_steps))
        _, trace_sum = rt.ensure_summaries()

        if rt.deadline_exceeded():
            return {
                "phase": "pop_trace_task",
                "current_task_id": None,
                "stop_reason": "DEADLINE_REACHED",
                "next_route": "audit",
            }
        if remaining <= 0:
            return {
                "phase": "pop_trace_task",
                "current_task_id": None,
                "stop_reason": "BUDGET_EXHAUSTED",
                "next_route": "audit",
            }
        if steps_done >= max_steps:
            return {
                "phase": "pop_trace_task",
                "current_task_id": None,
                "stop_reason": state.get("stop_reason") or "MAX_TRACE_STEPS_REACHED",
                "next_route": "audit",
            }

        task = rt.get_state_manager().pop_next_task()
        if task is None:
            # 溯源队列自然清空：尝试一次子图合并核验（若仍有预算）
            prev_stats = dict(state.get("stats") or {})
            updated_stats = prev_stats
            if remaining > 0 and not rt.deadline_exceeded():
                before_calls = trace_sum.model_calls
                before_pt = trace_sum.prompt_tokens
                before_ct = trace_sum.completion_tokens
                before_rt = trace_sum.reasoning_tokens
                before_cost = trace_sum.cost_cny
                rt.get_trace_agent().verify_and_apply_merges(
                    trace_sum,
                    scenario_deadline=rt.scenario_deadline,
                    scenario_cost_cap=rt.scenario_cost_cap,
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
                "remaining_calls": remaining,
                "stats": updated_stats,
                "next_route": "audit",
            }

        return {
            "phase": "pop_trace_task",
            "current_task_id": int(task["task_id"]),
            "current_graph_id": int(task["graph_id"]),
            "current_candidate_ids": [],
            "current_query_id": None,
            "trace_step_output": None,
            "next_route": "retrieve",
        }

    def retrieve_context(state: RunState) -> dict[str, Any]:
        task_id = state.get("current_task_id")
        if task_id is None:
            rt.last_retrieval = None
            return {"phase": "retrieve_context", "current_candidate_ids": [], "current_query_id": None}

        task = rt.run_store.get_trace_task(int(task_id))
        if task is None:
            rt.last_retrieval = None
            return {"phase": "retrieve_context", "current_candidate_ids": [], "current_query_id": None}

        t_ret = time.monotonic()
        retrieval = rt.get_trace_agent().retrieve_for_task(task)
        rt.stage_seconds["trace"] = round(rt.stage_seconds.get("trace", 0.0) + (time.monotonic() - t_ret), 4)
        rt.last_retrieval = retrieval
        prompt_lim = max(1, min(rt.config.trace.prompt_candidate_limit, len(retrieval.items)))
        cand_ids = [c.edge_id for c in retrieval.items[:prompt_lim]]
        return {
            "phase": "retrieve_context",
            "current_candidate_ids": cand_ids,
            "current_query_id": retrieval.query_id,
        }

    def trace_agent_node(state: RunState) -> dict[str, Any]:
        task_id = state.get("current_task_id")
        if task_id is None:
            return {"phase": "trace_agent", "trace_step_output": {"status": "NO_TASK"}}

        op_key = f"trace:task:{int(task_id)}"
        if rt.run_store.has_decision_operation(rt.run_id, op_key) is not None:
            return {
                "phase": "trace_agent",
                "trace_step_output": {"status": "IDEMPOTENT_REPLAY"},
            }

        task = rt.run_store.get_trace_task(int(task_id))
        if task is None:
            return {"phase": "trace_agent", "trace_step_output": {"status": "MISSING_TASK"}}

        anchor_eid = int(task["anchor_edge_id"])
        anchor_edge = rt.repo.get_edge(anchor_eid)
        if anchor_edge is None:
            return {"phase": "trace_agent", "trace_step_output": {"status": "MISSING_ANCHOR"}}

        # 若恢复后 rt.last_retrieval 为空，重新执行确定性检索
        retrieval = rt.last_retrieval
        if retrieval is None or retrieval.anchor_edge_id != anchor_eid:
            retrieval = rt.get_trace_agent().retrieve_for_task(task)
            rt.last_retrieval = retrieval

        if not retrieval.items:
            return {
                "phase": "trace_agent",
                "trace_step_output": {"status": "EMPTY_CANDIDATES", "query_id": retrieval.query_id},
            }

        _, trace_sum = rt.ensure_summaries()
        mgr = rt.get_state_manager()
        graph_id = rt.run_store.resolve_canonical_graph_id(int(task["graph_id"]))
        graph_summary = mgr.get_graph_summary(graph_id)
        prompt_lim = max(1, min(rt.config.trace.prompt_candidate_limit, len(retrieval.items)))
        prompt_candidates = retrieval.items[:prompt_lim]
        allowed_eids = (
            {c.edge_id for c in prompt_candidates}
            | set(graph_summary["attack_edge_ids"])
            | set(graph_summary["context_edge_ids"])
            | set(graph_summary.get("defer_edge_ids") or [])
            | {anchor_eid}
        )

        t_tr = time.monotonic()
        before_calls = trace_sum.model_calls
        before_pt = trace_sum.prompt_tokens
        before_ct = trace_sum.completion_tokens
        before_rt = trace_sum.reasoning_tokens
        before_cost = trace_sum.cost_cny
        parsed, ok, err = rt.get_trace_agent()._call_trace_model_with_repair(
            task=task,
            anchor_edge=anchor_edge,
            retrieval=retrieval,
            prompt_candidates=prompt_candidates,
            graph_summary=graph_summary,
            allowed_edge_ids=allowed_eids,
            summary=trace_sum,
            scenario_deadline=rt.scenario_deadline,
            scenario_cost_cap=rt.scenario_cost_cap,
        )
        rt.stage_seconds["trace"] = round(rt.stage_seconds.get("trace", 0.0) + (time.monotonic() - t_tr), 4)
        used_calls = trace_sum.model_calls - before_calls
        remaining = max(0, int(state.get("remaining_calls", 0)) - used_calls)
        prev_stats = dict(state.get("stats") or {})
        updated_stats = {
            **prev_stats,
            "trace_model_calls": int(prev_stats.get("trace_model_calls", 0)) + used_calls,
            "prompt_tokens": int(prev_stats.get("prompt_tokens", 0)) + (trace_sum.prompt_tokens - before_pt),
            "completion_tokens": int(prev_stats.get("completion_tokens", 0)) + (trace_sum.completion_tokens - before_ct),
            "reasoning_tokens": int(prev_stats.get("reasoning_tokens", 0)) + (trace_sum.reasoning_tokens - before_rt),
            "cost_cny": round(float(prev_stats.get("cost_cny", 0.0)) + (trace_sum.cost_cny - before_cost), 6),
            "usage_complete": bool(prev_stats.get("usage_complete", True)) and trace_sum.usage_complete,
        }
        trace_sum.model_calls = before_calls
        trace_sum.prompt_tokens = before_pt
        trace_sum.completion_tokens = before_ct
        trace_sum.reasoning_tokens = before_rt
        trace_sum.cost_cny = before_cost

        if not ok or parsed is None:
            return {
                "phase": "trace_agent",
                "remaining_calls": remaining,
                "stats": updated_stats,
                "trace_step_output": {
                    "status": "FAILED",
                    "error": err or "model_failed",
                },
            }

        return {
            "phase": "trace_agent",
            "remaining_calls": remaining,
            "stats": updated_stats,
            "trace_step_output": {
                "status": "OK",
                "query_id": retrieval.query_id,
                "template": retrieval.template,
                "allowed_edge_ids": sorted(allowed_eids),
                "candidate_edge_ids": [c.edge_id for c in prompt_candidates],
                "parsed": parsed.model_dump(mode="json"),
            },
        }

    def commit_trace(state: RunState) -> dict[str, Any]:
        task_id = state.get("current_task_id")
        steps_done = int(state.get("trace_steps_done", 0))
        if task_id is None:
            return {"phase": "commit_trace", "trace_steps_done": steps_done}

        _, trace_sum = rt.ensure_summaries()
        mgr = rt.get_state_manager()
        out = dict(state.get("trace_step_output") or {})
        status = out.get("status")
        warnings = list(state.get("warnings") or [])
        stop_reason = state.get("stop_reason")

        task = rt.run_store.get_trace_task(int(task_id))
        anchor_eid = int(task["anchor_edge_id"]) if task else 0

        if status == "IDEMPOTENT_REPLAY":
            return {
                "phase": "commit_trace",
                "current_task_id": None,
                "trace_step_output": None,
                "trace_steps_done": steps_done + 1,
            }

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
            return {
                "phase": "commit_trace",
                "current_task_id": None,
                "trace_step_output": None,
                "trace_steps_done": steps_done + 1,
            }

        if status != "OK":
            err = str(out.get("error") or status or "unknown_error")
            mgr.fail_task(int(task_id), reason=err)
            trace_sum.tasks_processed += 1
            trace_sum.tasks_failed += 1
            warnings.append(f"trace task_id={task_id} 失败: {err}")
            if "预算" in err or "budget" in err.lower() or "时间不足" in err or "deadline" in err.lower():
                stop_reason = "BUDGET_EXHAUSTED"
            return {
                "phase": "commit_trace",
                "current_task_id": None,
                "trace_step_output": None,
                "trace_steps_done": steps_done + 1,
                "stop_reason": stop_reason,
                "warnings": warnings,
            }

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

        return {
            "phase": "commit_trace",
            "current_task_id": None,
            "trace_step_output": None,
            "trace_steps_done": steps_done + 1,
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

        can_feedback = (
            audit_round <= max_feedback
            and remaining > 0
            and not rt.deadline_exceeded()
            and not bool(out.get("skipped_model", False))
        )

        next_route = "export"
        pending_reseeds: list[dict[str, Any]] = []
        max_trace_steps = int(state.get("max_trace_steps", rt.max_trace_steps))
        steps_done = int(state.get("trace_steps_done", 0))

        # C3-0: 无论本轮是 RESEED、REQUERY 还是两者同时触发，均同步为后续追踪留出受控步数增量，
        # 避免 RESEED 吞掉 REQUERY 步数扩容导致回跳后在 pop_trace_task 立即空转折返 Audit。
        if can_feedback and (reseed_reqs or requery_enqueued > 0):
            needed_extra = min(requery_enqueued + len(reseed_reqs) * 2, 8)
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

        exporter = StorylineExporter(
            rt.repo,
            rt.run_store,
            run_id=rt.run_id,
            config=rt.config.export,
            valid_physical_ids=rt.valid_physical_ids,
        )
        bundle = exporter.build_export_bundle(
            det_report=report,
            audit_attack_steps=list(state.get("audit_attack_steps") or []),
            audit_status=str(state.get("audit_status") or report.status),
            stop_reason=stop_reason,
            persist_selected=True,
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
        pred_summary = bundle.attack_graph.prediction_summary
        stats = {
            "seed_model_calls": seed_calls,
            "trace_model_calls": trace_calls,
            "audit_model_calls": audit_calls,
            "total_model_calls": seed_calls + trace_calls + audit_calls,
            "prompt_tokens": int(prev_stats.get("prompt_tokens", 0)) + seed_sum.prompt_tokens + trace_sum.prompt_tokens,
            "completion_tokens": (
                int(prev_stats.get("completion_tokens", 0))
                + seed_sum.completion_tokens
                + trace_sum.completion_tokens
            ),
            "reasoning_tokens": (
                int(prev_stats.get("reasoning_tokens", 0))
                + seed_sum.reasoning_tokens
                + trace_sum.reasoning_tokens
            ),
            "cost_cny": round(float(prev_stats.get("cost_cny", 0.0)) + seed_sum.cost_cny + trace_sum.cost_cny, 6),
            "usage_complete": (
                bool(prev_stats.get("usage_complete", True))
                and seed_sum.usage_complete
                and trace_sum.usage_complete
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
