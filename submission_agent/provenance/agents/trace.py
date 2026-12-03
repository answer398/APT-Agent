"""阶段 3.3：Trace Agent（双向因果研判、严格校验修复、受控图提交与子图合并验证）。"""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from submission_agent.provenance.agents.model_client import ModelClient
from submission_agent.provenance.config import FIXED_MODEL_NAME, AppConfig, load_config
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.tracing.models import CausalCandidate, RetrievalResponse
from submission_agent.provenance.tracing.retrieval import CausalRetriever
from submission_agent.provenance.tracing.state_manager import (
    CausalLinkInput,
    MemberDecisionInput,
    NextTaskInput,
    TraceStateManager,
)
from submission_agent.provenance.tracing.templates import ALL_TEMPLATES

PROMPT_PATH = Path(__file__).resolve().parent / "prompts" / "trace.md"
_PROMPT_VERSION_RE = re.compile(r"prompt_version:\s*([A-Za-z0-9_.-]+)")

TraceVerdictType = Literal["ACCEPT_ATTACK", "ACCEPT_CONTEXT", "REJECT", "DEFER"]
ConfidenceType = Literal["HIGH", "MEDIUM", "LOW"]
StrengthType = Literal["STRONG", "MEDIUM", "WEAK"]
DirectionType = Literal["backward", "forward", "both"]

_VERDICT_TO_ROLE: dict[TraceVerdictType, str] = {
    "ACCEPT_ATTACK": "ATTACK",
    "ACCEPT_CONTEXT": "CONTEXT",
    "REJECT": "REJECT",
    "DEFER": "DEFER",
}


class TraceEdgeDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    edge_id: int
    verdict: TraceVerdictType
    confidence: ConfidenceType = "MEDIUM"
    reason: str = Field(min_length=1)

    @field_validator("reason")
    @classmethod
    def _strip_reason(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("reason 不能为空")
        return cleaned


class TraceCausalLink(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_edge_id: int
    to_edge_id: int
    type: str = Field(min_length=1)
    strength: StrengthType = "MEDIUM"
    evidence_ids: list[str] = Field(default_factory=list)
    reason: str = Field(min_length=1)

    @model_validator(mode="before")
    @classmethod
    def _normalize_link_keys(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        data = dict(value)
        if "type" not in data and "link_type" in data:
            data["type"] = data.pop("link_type")
        return data

    @field_validator("evidence_ids", mode="before")
    @classmethod
    def _dedup_evidence(cls, v: Any) -> list[str]:
        if v is None:
            return []
        if not isinstance(v, list):
            raise ValueError("evidence_ids 必须为列表")
        out: list[str] = []
        seen: set[str] = set()
        for item in v:
            s = str(item).strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
        return out


class TraceNextQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    anchor_edge_id: int
    direction: DirectionType
    template: str = "AUTO"
    entity_id: int | None = None
    time_start_us: int | None = None
    time_end_us: int | None = None
    cursor: str | None = None

    @field_validator("template")
    @classmethod
    def _check_template(cls, v: str) -> str:
        cleaned = v.strip().upper()
        if cleaned != "AUTO" and cleaned not in ALL_TEMPLATES:
            raise ValueError(f"不支持的 template: {v!r}")
        return cleaned


class TraceStepOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decisions: list[TraceEdgeDecision] = Field(default_factory=list)
    causal_links: list[TraceCausalLink] = Field(default_factory=list)
    next_queries: list[TraceNextQuery] = Field(default_factory=list)
    unresolved_questions: list[str] = Field(default_factory=list)


class MergeJudgmentItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_graph_id: int
    target_graph_id: int
    decision: Literal["MERGE", "KEEP_SEPARATE"]
    reason: str = Field(min_length=1)


class MergeBatchOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    judgments: list[MergeJudgmentItem] = Field(default_factory=list)


@dataclass
class TraceRunSummary:
    scenario_id: str
    run_id: str
    build_id: str
    model: str
    prompt_version: str
    tasks_processed: int = 0
    tasks_skipped_empty: int = 0
    tasks_failed: int = 0
    model_calls: int = 0
    added_members: int = 0
    added_links: int = 0
    enqueued_tasks: int = 0
    graphs_merged: int = 0
    verdict_counts: dict[str, int] = field(default_factory=dict)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0
    cost_cny: float = 0.0
    usage_complete: bool = True
    stop_reason: str = "COMPLETE"
    elapsed_seconds: float = 0.0
    warnings: list[str] = field(default_factory=list)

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


def load_trace_prompt() -> tuple[str, str]:
    text = PROMPT_PATH.read_text(encoding="utf-8").strip()
    m = _PROMPT_VERSION_RE.search(text)
    version = m.group(1) if m else "trace-v1"
    return text, version


def _format_anchor_for_prompt(edge: dict[str, Any], repo: ProvenanceRepository) -> dict[str, Any]:
    ents = repo.get_entities_batch([edge["subject_id"], edge["object_id"]])
    subj = ents.get(edge["subject_id"])
    obj = ents.get(edge["object_id"])
    attrs = {}
    for k, v in (edge.get("attrs") or {}).items():
        if v is None or v == "":
            continue
        attrs[k] = (v[:240] + "...[truncated]") if isinstance(v, str) and len(v) > 240 else v
    return {
        "edge_id": edge["edge_id"],
        "relation": edge["relation"],
        "subject": {
            "id": edge["subject_id"],
            "type": subj["type"] if subj else None,
            "name": (subj["display_name"] or subj["canonical_key"]) if subj else None,
        },
        "object": {
            "id": edge["object_id"],
            "type": obj["type"] if obj else None,
            "name": (obj["display_name"] or obj["canonical_key"]) if obj else None,
        },
        "start_us": edge.get("start_us"),
        "end_us": edge.get("end_us"),
        "host_id": edge.get("host_id"),
        "outcome": edge.get("outcome"),
        "attrs": attrs,
        "evidence_physical_ids": [ev["physical_id"] for ev in (edge.get("evidence") or [])[:6]],
    }


def _format_candidate_for_prompt(c: CausalCandidate) -> dict[str, Any]:
    return {
        "edge_id": c.edge_id,
        "relation": c.relation,
        "subject": {"id": c.subject_id, "type": c.subject_type, "name": c.subject_name},
        "object": {"id": c.object_id, "type": c.object_type, "name": c.object_name},
        "start_us": c.start_us,
        "outcome": c.outcome,
        "attrs": c.attrs,
        "evidence_physical_ids": c.evidence_physical_ids[:4],
        "causal_role": c.causal_role,
        "fact_or_inferred": c.fact_or_inferred,
        "identity_strength": c.identity_strength,
        "time_relation": c.time_relation,
        "time_delta_seconds": c.time_delta_seconds,
        "relation_reason": c.relation_reason,
        "risk_score": c.risk_score,
        "priority_score": c.priority_score,
        "warnings": c.warnings,
    }


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    text = raw_text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise
        parsed = json.loads(text[start : end + 1])
    if not isinstance(parsed, dict):
        raise ValueError("模型输出必须为 JSON 对象")
    return parsed


class TraceAgent:
    """阶段 3.3：基于关系约束检索候选的双向溯源 Agent 与子图合并校验器。"""

    def __init__(
        self,
        *,
        repo: ProvenanceRepository,
        run_store: RunStore,
        model_client: ModelClient,
        config: AppConfig,
        run_id: str,
        feature_version: str | None = None,
    ) -> None:
        self._repo = repo
        self._run_store = run_store
        self._client = model_client
        self._config = config
        self._run_id = run_id
        self._feature_version = feature_version or config.detection.feature_version
        self._retriever = CausalRetriever(
            repo, config=config.trace, feature_version=self._feature_version
        )
        self._state_mgr = TraceStateManager(
            repo, run_store, run_id=run_id, config=config.trace
        )
        self._system_prompt, self._prompt_version = load_trace_prompt()

    @property
    def prompt_version(self) -> str:
        return self._prompt_version

    @property
    def state_manager(self) -> TraceStateManager:
        return self._state_mgr

    def retrieve_for_task(self, task: dict[str, Any]) -> RetrievalResponse:
        """执行单条 trace_task 对应的关系约束检索（纯确定性工具）。"""
        anchor_eid = int(task["anchor_edge_id"])
        direction = str(task["direction"])
        template_raw = str(task.get("template") or "AUTO")
        template = None if template_raw == "AUTO" else template_raw
        t_start = task.get("time_start_us")
        t_end = task.get("time_end_us")
        time_range = (t_start, t_end) if (t_start is not None or t_end is not None) else None
        cursor = task.get("cursor")
        limit = self._config.trace.neighbor_limit

        if direction == "backward":
            return self._retriever.get_predecessors(
                anchor_eid, template=template, time_range=time_range, cursor=cursor, limit=limit
            )
        return self._retriever.get_successors(
            anchor_eid, template=template, time_range=time_range, cursor=cursor, limit=limit
        )

    def process_single_task(
        self,
        task: dict[str, Any],
        summary: TraceRunSummary,
        *,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
    ) -> tuple[bool, str | None]:
        """对已弹出的单条 trace_task 执行检索、LLM 研判、校验修复与原子提交。"""
        task_id = int(task["task_id"])
        graph_id = self._run_store.resolve_canonical_graph_id(int(task["graph_id"]))
        anchor_eid = int(task["anchor_edge_id"])
        anchor_edge = self._repo.get_edge(anchor_eid)
        if anchor_edge is None:
            self._state_mgr.fail_task(task_id, reason=f"anchor_edge_id={anchor_eid} 不存在")
            summary.tasks_failed += 1
            return True, None

        retrieval = self.retrieve_for_task(task)
        summary.tasks_processed += 1

        # 若无合法候选边，不浪费 LLM 调用，直接原子提交空步以推进停滞计数与任务完成
        if not retrieval.items:
            summary.tasks_skipped_empty += 1
            self._state_mgr.commit_step(
                task_id=task_id,
                model=FIXED_MODEL_NAME,
                prompt_version=self._prompt_version,
                input_refs={"anchor_edge_id": anchor_eid, "query_id": retrieval.query_id, "candidates": []},
                output_payload={"skipped_reason": "NO_CANDIDATES"},
                member_updates=[],
                causal_links=[],
                next_tasks=[],
                new_questions=[],
            )
            return True, None

        graph_summary = self._state_mgr.get_graph_summary(graph_id)
        existing_eids = (
            set(graph_summary["attack_edge_ids"])
            | set(graph_summary["context_edge_ids"])
            | set(graph_summary.get("defer_edge_ids") or [])
            | {anchor_eid}
        )
        prompt_limit = max(1, min(self._config.trace.prompt_candidate_limit, len(retrieval.items)))
        prompt_candidates = retrieval.items[:prompt_limit]
        candidate_eids = {c.edge_id for c in prompt_candidates}
        allowed_eids = candidate_eids | existing_eids

        parsed, ok, err = self._call_trace_model_with_repair(
            task=task,
            anchor_edge=anchor_edge,
            retrieval=retrieval,
            prompt_candidates=prompt_candidates,
            graph_summary=graph_summary,
            allowed_edge_ids=allowed_eids,
            summary=summary,
            scenario_deadline=scenario_deadline,
            scenario_cost_cap=scenario_cost_cap,
        )
        if not ok or parsed is None:
            # 模型失败或预算耗尽：将任务标记失败（或终止），不伪造决策
            self._state_mgr.fail_task(task_id, reason=err or "model_failed")
            summary.tasks_failed += 1
            summary.warnings.append(f"task_id={task_id} 失败: {err}")
            is_budget = bool(err and ("budget" in err.lower() or "deadline" in err.lower() or "额度" in err or "超时" in err))
            return (not is_budget), err

        # 转换为 TraceStateManager 输入并执行硬校验与原子提交
        member_updates: list[MemberDecisionInput] = []
        for dec in parsed.decisions:
            summary.verdict_counts[dec.verdict] = summary.verdict_counts.get(dec.verdict, 0) + 1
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

        commit_res = self._state_mgr.commit_step(
            task_id=task_id,
            model=FIXED_MODEL_NAME,
            prompt_version=self._prompt_version,
            input_refs={
                "anchor_edge_id": anchor_eid,
                "direction": task["direction"],
                "template": retrieval.template,
                "query_id": retrieval.query_id,
                "candidate_edge_ids": sorted(candidate_eids),
            },
            output_payload=parsed.model_dump(mode="json"),
            member_updates=member_updates,
            causal_links=causal_links,
            next_tasks=next_tasks,
            new_questions=parsed.unresolved_questions[:5],
            allowed_edge_ids=allowed_eids,
        )
        summary.added_members += commit_res.added_members
        summary.added_links += commit_res.added_links
        summary.enqueued_tasks += commit_res.enqueued_tasks
        if commit_res.warnings:
            summary.warnings.extend(commit_res.warnings)
        return True, None

    def verify_and_apply_merges(
        self,
        summary: TraceRunSummary,
        *,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
    ) -> int:
        """检查共享攻击边的子图合并提案，经 LLM 验证后事务合并。"""
        proposals = self._state_mgr.find_merge_proposals()
        if not proposals:
            return 0

        payload_proposals: list[dict[str, Any]] = []
        for p in proposals:
            src_sum = self._state_mgr.get_graph_summary(p.source_graph_id)
            dst_sum = self._state_mgr.get_graph_summary(p.target_graph_id)
            payload_proposals.append(
                {
                    "source_graph_id": p.source_graph_id,
                    "target_graph_id": p.target_graph_id,
                    "shared_attack_edge_ids": p.shared_attack_edge_ids,
                    "reason": p.reason,
                    "source_graph": {
                        "seed_edge_id": src_sum["seed_edge_id"],
                        "attack_edge_ids": src_sum["attack_edge_ids"][:15],
                        "open_questions": src_sum["open_questions"][:5],
                    },
                    "target_graph": {
                        "seed_edge_id": dst_sum["seed_edge_id"],
                        "attack_edge_ids": dst_sum["attack_edge_ids"][:15],
                        "open_questions": dst_sum["open_questions"][:5],
                    },
                }
            )

        merge_system = (
            "你是攻击子图合并核验模块。仅当两个子图共享明确攻击行为且属于同一攻击活动时返回 MERGE；"
            "若仅为巧合或独立攻击活动则返回 KEEP_SEPARATE。严格输出单个 JSON 对象："
            '{"judgments":[{"source_graph_id":2,"target_graph_id":1,"decision":"MERGE","reason":"..."}]}'
        )
        messages = [
            {"role": "system", "content": merge_system},
            {
                "role": "user",
                "content": json.dumps({"merge_proposals": payload_proposals}, ensure_ascii=False),
            },
        ]

        res = self._client.complete_json(
            scenario=summary.scenario_id,
            messages=messages,
            max_tokens=800,
            schema=MergeBatchOutput,
            scenario_deadline=scenario_deadline,
            scenario_cost_cap=scenario_cost_cap,
        )
        summary.model_calls += int(res.usage.api_calls)
        self._accumulate_usage(summary, res)
        if not res.ok or not res.parsed:
            summary.warnings.append(f"子图合并验证模型调用失败: {res.error}")
            return 0

        try:
            parsed = MergeBatchOutput.model_validate(res.parsed)
        except Exception as exc:  # noqa: BLE001
            summary.warnings.append(f"子图合并验证输出解析失败: {exc}")
            return 0

        valid_pairs = {(p.source_graph_id, p.target_graph_id): p for p in proposals}
        merged_count = 0
        for item in parsed.judgments:
            key = (item.source_graph_id, item.target_graph_id)
            if key not in valid_pairs:
                continue
            if item.decision == "MERGE":
                m_res = self._state_mgr.merge_graphs(
                    item.source_graph_id, item.target_graph_id, reason=item.reason
                )
                if m_res.get("merged"):
                    merged_count += 1
        summary.graphs_merged += merged_count
        return merged_count

    def run(
        self,
        *,
        max_steps: int | None = None,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
    ) -> TraceRunSummary:
        """串行公平轮询执行溯源队列直到队列为空、达到步数/预算上限或全部停滞。"""
        t0 = time.perf_counter()
        meta = self._repo.meta
        summary = TraceRunSummary(
            scenario_id=meta.get("scenario_id", "unknown"),
            run_id=self._run_id,
            build_id=meta.get("build_id", "unknown"),
            model=FIXED_MODEL_NAME,
            prompt_version=self._prompt_version,
        )

        # 启动前先做崩溃恢复
        self._state_mgr.recover()

        step_limit = max_steps if max_steps is not None else self._config.trace.max_tasks
        steps = 0
        while steps < step_limit:
            if scenario_deadline is not None and time.monotonic() >= scenario_deadline:
                summary.stop_reason = "DEADLINE_REACHED"
                break

            task = self._state_mgr.pop_next_task()
            if task is None:
                summary.stop_reason = "COMPLETE"
                break

            steps += 1
            cont, err = self.process_single_task(
                task,
                summary,
                scenario_deadline=scenario_deadline,
                scenario_cost_cap=scenario_cost_cap,
            )
            if not cont:
                summary.stop_reason = "BUDGET_EXHAUSTED"
                if err:
                    summary.warnings.append(err)
                break
        else:
            if self._run_store.list_trace_tasks(self._run_id, status="PENDING"):
                summary.stop_reason = "MAX_STEPS_REACHED"

        # 若未超预算，检查并验证子图合并提案
        if summary.stop_reason not in ("BUDGET_EXHAUSTED", "DEADLINE_REACHED"):
            self.verify_and_apply_merges(
                summary,
                scenario_deadline=scenario_deadline,
                scenario_cost_cap=scenario_cost_cap,
            )

        summary.elapsed_seconds = round(time.perf_counter() - t0, 3)
        return summary

    def _call_trace_model_with_repair(
        self,
        *,
        task: dict[str, Any],
        anchor_edge: dict[str, Any],
        retrieval: RetrievalResponse,
        prompt_candidates: list[CausalCandidate],
        graph_summary: dict[str, Any],
        allowed_edge_ids: set[int],
        summary: TraceRunSummary,
        scenario_deadline: float | None,
        scenario_cost_cap: float | None,
    ) -> tuple[TraceStepOutput | None, bool, str | None]:
        user_payload = {
            "task": {
                "task_id": task["task_id"],
                "graph_id": graph_summary["graph_id"],
                "direction": task["direction"],
                "template": retrieval.template,
                "depth": task["depth"],
                "max_depth": self._config.trace.max_depth,
            },
            "anchor_edge": _format_anchor_for_prompt(anchor_edge, self._repo),
            "graph_summary": {
                "seed_edge_id": graph_summary["seed_edge_id"],
                "seed_verdict": graph_summary.get("seed_verdict") or "",
                "attack_edge_ids": graph_summary["attack_edge_ids"][:20],
                "context_edge_ids": graph_summary["context_edge_ids"][:20],
                "defer_edge_ids": (graph_summary.get("defer_edge_ids") or [])[:20],
                "open_questions": graph_summary["open_questions"][:6],
            },
            "candidates": [_format_candidate_for_prompt(c) for c in prompt_candidates],
        }
        messages: list[dict[str, str]] = [
            {"role": "system", "content": self._system_prompt},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
        ]

        last_err: str | None = None
        for attempt in range(2):
            res = self._client.complete_json(
                scenario=summary.scenario_id,
                messages=messages,
                max_tokens=1600,
                schema=TraceStepOutput,
                scenario_deadline=scenario_deadline,
                scenario_cost_cap=scenario_cost_cap,
            )
            summary.model_calls += int(res.usage.api_calls)
            self._accumulate_usage(summary, res)

            if not res.ok or not res.parsed:
                return None, False, res.error or "model_call_failed"

            try:
                parsed = TraceStepOutput.model_validate(res.parsed)
            except Exception as exc:  # noqa: BLE001
                last_err = f"schema 校验失败: {exc}"
                if attempt == 0:
                    messages.append({"role": "assistant", "content": res.content[:1500]})
                    messages.append(
                        {
                            "role": "user",
                            "content": f"你的输出未通过严格 JSON Schema 校验：{exc}。请修复并仅输出合法 JSON 对象。",
                        }
                    )
                    continue
                return None, False, last_err

            # 检查是否存在编造的 edge_id
            bad_eids: set[int] = set()
            for dec in parsed.decisions:
                if dec.edge_id not in allowed_edge_ids:
                    bad_eids.add(dec.edge_id)
            for lk in parsed.causal_links:
                if lk.from_edge_id not in allowed_edge_ids:
                    bad_eids.add(lk.from_edge_id)
                if lk.to_edge_id not in allowed_edge_ids:
                    bad_eids.add(lk.to_edge_id)
            for nq in parsed.next_queries:
                if nq.anchor_edge_id not in allowed_edge_ids:
                    bad_eids.add(nq.anchor_edge_id)

            if bad_eids:
                last_err = f"引用了未提供的非法 edge_id: {sorted(bad_eids)}"
                if attempt == 0:
                    messages.append({"role": "assistant", "content": res.content[:1500]})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"校验错误：输出中包含不在允许集合中的 edge_id={sorted(bad_eids)}。"
                                f"仅允许引用 {sorted(allowed_edge_ids)[:40]} 中的 ID。请修正并重新输出合法 JSON。"
                            ),
                        }
                    )
                    continue
                # 二次仍含非法 ID 时过滤掉非法项，保留合法部分
                parsed.decisions = [d for d in parsed.decisions if d.edge_id in allowed_edge_ids]
                parsed.causal_links = [
                    lk
                    for lk in parsed.causal_links
                    if lk.from_edge_id in allowed_edge_ids and lk.to_edge_id in allowed_edge_ids
                ]
                parsed.next_queries = [
                    nq for nq in parsed.next_queries if nq.anchor_edge_id in allowed_edge_ids
                ]
                summary.warnings.append(f"task_id={task['task_id']} 修复后仍剔除非法 edge_id: {sorted(bad_eids)}")

            return parsed, True, None

        return None, False, last_err or "unknown_trace_error"

    @staticmethod
    def _accumulate_usage(summary: TraceRunSummary, res: Any) -> None:
        usage = getattr(res, "usage", None)
        if usage is None:
            return
        if usage.prompt_tokens is not None:
            summary.prompt_tokens += int(usage.prompt_tokens)
        if usage.completion_tokens is not None:
            summary.completion_tokens += int(usage.completion_tokens)
        if usage.reasoning_tokens is not None:
            summary.reasoning_tokens += int(usage.reasoning_tokens)
        summary.cost_cny = round(summary.cost_cny + float(usage.cost_cny or 0.0), 6)
        if not usage.usage_complete:
            summary.usage_complete = False


def run_trace_stage(
    db_path: Path,
    run_db_path: Path,
    *,
    model_client: ModelClient,
    run_id: str,
    config: AppConfig | None = None,
    feature_version: str | None = None,
    max_steps: int | None = None,
    scenario_deadline: float | None = None,
    scenario_cost_cap: float | None = None,
    output_summary_path: Path | None = None,
) -> TraceRunSummary:
    """运行阶段 3.3 溯源闭环并可选写出 JSON 摘要。"""
    cfg = config or load_config()
    with ProvenanceRepository(db_path, busy_timeout_ms=cfg.storage.busy_timeout_ms) as repo:
        with RunStore(run_db_path, busy_timeout_ms=cfg.storage.busy_timeout_ms) as run_store:
            agent = TraceAgent(
                repo=repo,
                run_store=run_store,
                model_client=model_client,
                config=cfg,
                run_id=run_id,
                feature_version=feature_version,
            )
            summary = agent.run(
                max_steps=max_steps,
                scenario_deadline=scenario_deadline,
                scenario_cost_cap=scenario_cost_cap,
            )
    if output_summary_path is not None:
        summary.write_json(output_summary_path)
    return summary
