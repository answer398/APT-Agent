"""阶段 2.4：Seed Agent（结构化候选研判、受限上下文补查与 run.sqlite 种子任务写入）。"""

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
from submission_agent.provenance.detection.ranking import SeedCandidate, rank_seed_candidates
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.tools.readonly import ALLOWED_SEED_TOOLS, ReadOnlyToolExecutor

PROMPT_PATH = Path(__file__).resolve().parent / "prompts" / "seed.md"
_PROMPT_VERSION_RE = re.compile(r"prompt_version:\s*([A-Za-z0-9_.-]+)")

VerdictType = Literal["SUSPICIOUS", "BENIGN", "NEED_CONTEXT", "UNCERTAIN"]
ConfidenceType = Literal["HIGH", "MEDIUM", "LOW"]


class ContextQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: Literal[
        "get_edge",
        "get_entity",
        "get_evidence",
        "get_raw_record",
        "get_neighbors",
        "get_flow_context",
        "expand_group",
    ]
    params: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _normalize_query_shape(cls, value: Any) -> Any:
        """兼容模型输出的扁平工具调用（如 {type/name/tool, flow_id, limit}），仍严格限制工具白名单。"""
        if not isinstance(value, dict):
            return value
        data = dict(value)
        tool_name = data.pop("tool", None) or data.pop("name", None) or data.pop("type", None)
        params = data.pop("params", None)
        if params is None:
            params = data.pop("arguments", None)
        if not isinstance(params, dict):
            params = {}
        # 剩余顶层参数归并进 params
        for k, v in list(data.items()):
            params.setdefault(k, v)
        return {"tool": tool_name, "params": params}


class SeedDecisionItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    edge_id: int
    verdict: VerdictType
    confidence: ConfidenceType = "MEDIUM"
    reason: str = Field(min_length=1)
    support_edge_ids: list[int] = Field(default_factory=list)
    hypothesis: str | None = None
    questions: list[str] = Field(default_factory=list)
    context_queries: list[ContextQuery] = Field(default_factory=list)

    @field_validator("reason")
    @classmethod
    def _strip_reason(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("reason 不能为空")
        return cleaned

    @field_validator("support_edge_ids", mode="before")
    @classmethod
    def _dedup_support(cls, v: Any) -> list[int]:
        if v is None:
            return []
        if not isinstance(v, list):
            raise ValueError("support_edge_ids 必须为列表")
        seen: set[int] = set()
        out: list[int] = []
        for item in v:
            iv = int(item)
            if iv not in seen:
                seen.add(iv)
                out.append(iv)
        return out


class SeedBatchOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decisions: list[SeedDecisionItem] = Field(default_factory=list)


@dataclass
class SeedRunSummary:
    scenario_id: str
    run_id: str
    build_id: str
    model: str
    prompt_version: str
    total_candidates_evaluated: int = 0
    batches_processed: int = 0
    model_calls: int = 0
    context_tool_calls: int = 0
    verdict_counts: dict[str, int] = field(default_factory=dict)
    created_graphs: int = 0
    created_trace_tasks: int = 0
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


def load_seed_prompt() -> tuple[str, str]:
    """加载 Seed Agent 系统提示词及 prompt_version。"""
    text = PROMPT_PATH.read_text(encoding="utf-8").strip()
    m = _PROMPT_VERSION_RE.search(text)
    version = m.group(1) if m else "seed-v1"
    return text, version


def _format_candidate_for_prompt(c: SeedCandidate) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "edge_id": c.edge_id,
        "relation": c.relation,
        "subject": {"id": c.subject_id, "name": c.subject_name},
        "object": {"id": c.object_id, "name": c.object_name},
        "host": {"id": c.host_id, "name": c.host_name},
        "user_id": c.user_id,
        "start_us": c.start_us,
        "outcome": c.outcome,
        "pools": c.pools,
        "scores": {
            "rank": c.rank_score,
            "rule": c.rule_score,
            "rarity": c.rarity_score,
            "context": c.context_score,
            "cluster": c.cluster_score,
        },
        "rule_ids": c.rule_ids,
        "signature": c.signature,
        "group_id": c.group_id,
        "group_occurrences": c.group_occurrence_count,
        "evidence_count": c.evidence_count,
        "attrs": c.key_attrs,
    }
    if c.cluster_key:
        payload["cluster_key"] = c.cluster_key
        payload["cluster_distinct_sigs"] = c.cluster_distinct_sigs
        payload["cluster_distinct_rels"] = c.cluster_distinct_rels
    if c.cluster_members:
        payload["cluster_members"] = c.cluster_members
    return payload


def _validate_batch_decisions(
    parsed: SeedBatchOutput,
    *,
    expected_edge_ids: set[int],
    allowed_support_ids: set[int],
) -> tuple[dict[int, SeedDecisionItem], list[str]]:
    """校验模型输出是否覆盖全部批次候选且未引用任何非法 edge_id。"""
    errors: list[str] = []
    valid_map: dict[int, SeedDecisionItem] = {}

    for dec in parsed.decisions:
        if dec.edge_id not in expected_edge_ids:
            errors.append(f"引用了不属于本批次的 edge_id={dec.edge_id}")
            continue
        bad_supports = [sid for sid in dec.support_edge_ids if sid not in allowed_support_ids]
        if bad_supports:
            errors.append(f"edge_id={dec.edge_id} 的 support_edge_ids 包含未出现过的非法 ID: {bad_supports}")
            continue
        valid_map[dec.edge_id] = dec

    missing = sorted(expected_edge_ids - set(valid_map.keys()))
    if missing:
        errors.append(f"遗漏了对以下候选边的决策: {missing}")

    return valid_map, errors


class SeedAgent:
    """攻击种子研判 Agent：分批调用固定模型，支持受限上下文补查并将决策写入 run.sqlite。"""

    def __init__(
        self,
        *,
        model_client: ModelClient,
        repo: ProvenanceRepository,
        run_store: RunStore,
        config: AppConfig | None = None,
        run_id: str,
        scenario_id: str,
    ) -> None:
        self._client = model_client
        self._repo = repo
        self._run_store = run_store
        self._config = config or load_config()
        self._run_id = run_id
        self._scenario_id = scenario_id
        self._system_prompt, self._prompt_version = load_seed_prompt()
        self._tools = ReadOnlyToolExecutor(
            repo,
            run_store,
            run_id=run_id,
            stage="seed",
        )

    @property
    def prompt_version(self) -> str:
        return self._prompt_version

    def _call_model_with_repair(
        self,
        *,
        candidates: list[SeedCandidate],
        context_bundle: list[dict[str, Any]],
        allowed_support_ids: set[int],
        round_idx: int,
        summary: SeedRunSummary,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
    ) -> tuple[dict[int, SeedDecisionItem], bool, str | None]:
        """调用模型并校验 ID 合法性；若存在格式或非法 ID 问题，执行至多 1 次定向修复调用。"""
        expected_ids = {c.edge_id for c in candidates}
        user_payload = {
            "round": round_idx,
            "allow_need_context": round_idx < self._config.seed.max_context_rounds,
            "candidates": [_format_candidate_for_prompt(c) for c in candidates],
            "context_results": context_bundle,
            "allowed_edge_ids": sorted(allowed_support_ids),
        }
        messages: list[dict[str, str]] = [
            {"role": "system", "content": self._system_prompt},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
        ]

        # 输出上限：每条候选预留 ~160 tokens（含 reasoning 空间），并设合理上下界
        max_tokens = max(1024, min(4096, len(candidates) * 220 + 512))

        for attempt in range(2):
            resp = self._client.complete_json(
                scenario=self._scenario_id,
                messages=messages,
                max_tokens=max_tokens,
                reasoning_effort=self._config.model.reasoning_effort,
                schema=SeedBatchOutput,
                scenario_deadline=scenario_deadline,
                scenario_cost_cap=scenario_cost_cap,
            )
            summary.model_calls += int(resp.usage.api_calls)
            if resp.usage.prompt_tokens is not None:
                summary.prompt_tokens += resp.usage.prompt_tokens
            if resp.usage.completion_tokens is not None:
                summary.completion_tokens += resp.usage.completion_tokens
            if resp.usage.reasoning_tokens is not None:
                summary.reasoning_tokens += resp.usage.reasoning_tokens
            summary.cost_cny = round(summary.cost_cny + resp.usage.cost_cny, 6)
            if not resp.usage.usage_complete:
                summary.usage_complete = False

            if not resp.ok or resp.parsed is None:
                err_msg = resp.error or "模型调用失败"
                if (
                    "预算" in err_msg
                    or "时间不足" in err_msg
                    or "不可用" in err_msg
                    or "Timeout" in err_msg
                    or "timed out" in err_msg
                ):
                    return {}, False, err_msg
                if attempt == 0:
                    messages.append({"role": "assistant", "content": resp.content or ""})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"上一次输出未通过 JSON/Schema 校验（错误：{err_msg}）。"
                                "请仅输出一个合法 JSON 对象，包含 decisions 数组，覆盖本批次全部 edge_id，"
                                "且不得引用任何未提供的 ID。"
                            ),
                        }
                    )
                    continue
                return {}, False, err_msg

            parsed_batch = SeedBatchOutput.model_validate(resp.parsed)
            valid_map, val_errors = _validate_batch_decisions(
                parsed_batch,
                expected_edge_ids=expected_ids,
                allowed_support_ids=allowed_support_ids,
            )
            if not val_errors:
                return valid_map, True, None

            if attempt == 0:
                messages.append({"role": "assistant", "content": resp.content})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "你的输出存在以下校验错误，请修正并重新输出完整合法 JSON：\n- "
                            + "\n- ".join(val_errors)
                        ),
                    }
                )
            else:
                # 保留已合法的决策，其余由调用方降级为 UNCERTAIN
                summary.warnings.append(f"批次校验修复后仍存在问题: {'; '.join(val_errors)}")
                return valid_map, True, "; ".join(val_errors)

        return {}, False, "未知错误"

    def evaluate_batch(
        self,
        candidates: list[SeedCandidate],
        *,
        batch_index: int,
        summary: SeedRunSummary,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
    ) -> tuple[list[SeedDecisionItem], str | None]:
        """研判单个候选批次，支持最多 max_context_rounds 轮受限上下文补查。"""
        if not candidates:
            return [], None

        cand_by_id = {c.edge_id: c for c in candidates}
        allowed_support_ids: set[int] = set(cand_by_id.keys())
        for c in candidates:
            for member in c.cluster_members:
                mid = member.get("edge_id")
                if isinstance(mid, int):
                    allowed_support_ids.add(mid)
        final_decisions: dict[int, SeedDecisionItem] = {}
        pending: list[SeedCandidate] = list(candidates)
        context_bundle: list[dict[str, Any]] = []
        stop_err: str | None = None

        max_rounds = self._config.seed.max_context_rounds
        for r_idx in range(max_rounds + 1):
            if not pending:
                break
            dec_map, ok, err = self._call_model_with_repair(
                candidates=pending,
                context_bundle=context_bundle,
                allowed_support_ids=allowed_support_ids,
                round_idx=r_idx,
                summary=summary,
                scenario_deadline=scenario_deadline,
                scenario_cost_cap=scenario_cost_cap,
            )
            if not ok:
                stop_err = err
                # 预算耗尽或模型失败时，不将未研判候选默认为正常
                for c in pending:
                    if c.edge_id not in final_decisions:
                        final_decisions[c.edge_id] = SeedDecisionItem(
                            edge_id=c.edge_id,
                            verdict="UNCERTAIN",
                            confidence="LOW",
                            reason=f"模型研判未完成（{err}），保留低优先级待核查",
                            support_edge_ids=[],
                            hypothesis="工具高风险候选，待后续预算或审计复核",
                            questions=["该候选行为的上下文与原始证据是什么？"],
                        )
                break

            next_pending: list[SeedCandidate] = []
            next_context_bundle: list[dict[str, Any]] = []
            tools_used_this_round = 0

            for c in pending:
                dec = dec_map.get(c.edge_id)
                if dec is None:
                    final_decisions[c.edge_id] = SeedDecisionItem(
                        edge_id=c.edge_id,
                        verdict="UNCERTAIN",
                        confidence="LOW",
                        reason="模型输出遗漏或校验未通过，不默认正常，保留低优先级待查",
                        support_edge_ids=[],
                        hypothesis=None,
                        questions=["该行为是否与攻击链相关？"],
                    )
                    continue

                if dec.verdict == "NEED_CONTEXT" and r_idx < max_rounds and dec.context_queries:
                    next_pending.append(c)
                    for cq in dec.context_queries[:2]:
                        if tools_used_this_round >= 6:
                            break
                        res, new_eids = self._tools.execute(
                            cq.tool,
                            cq.params,
                            allowed_tools=ALLOWED_SEED_TOOLS,
                        )
                        tools_used_this_round += 1
                        summary.context_tool_calls += 1
                        allowed_support_ids.update(new_eids)
                        next_context_bundle.append(
                            {
                                "for_edge_id": c.edge_id,
                                "tool": cq.tool,
                                "params": cq.params,
                                "result": res,
                            }
                        )
                elif dec.verdict == "NEED_CONTEXT":
                    # 已达最大补查轮次或未提出有效查询，转为低优先级 UNCERTAIN
                    final_decisions[c.edge_id] = SeedDecisionItem(
                        edge_id=c.edge_id,
                        verdict="UNCERTAIN",
                        confidence="LOW",
                        reason=f"{dec.reason}（已达上下文补查上限，保留低优先级）",
                        support_edge_ids=dec.support_edge_ids,
                        hypothesis=dec.hypothesis or "上下文仍不足，需进一步溯源确认",
                        questions=dec.questions or ["补充该行为前后关联进程/文件/网络上下文"],
                    )
                else:
                    final_decisions[c.edge_id] = dec

            pending = next_pending
            context_bundle = next_context_bundle

        ordered_decisions = [final_decisions[c.edge_id] for c in candidates if c.edge_id in final_decisions]

        # 写入 decisions 审计日志与 seeds / trace_tasks 表
        op_key = f"seed:batch:{batch_index}:{','.join(str(c.edge_id) for c in candidates)}"
        decision_id = self._run_store.record_decision(
            run_id=self._run_id,
            stage="seed",
            model=FIXED_MODEL_NAME,
            prompt_version=self._prompt_version,
            input_refs={"edge_ids": [c.edge_id for c in candidates]},
            output={"decisions": [d.model_dump(mode="json") for d in ordered_decisions]},
            operation_key=op_key,
        )

        max_active_graphs = self._config.seed.max_active_graphs
        soft_uncertain_threshold = max(1, max_active_graphs // 2)
        active_graph_count = len(
            self._run_store.list_graphs(self._run_id, statuses=["ACTIVE"])
        )

        # 优先提交 SUSPICIOUS 再提交 UNCERTAIN，确保活跃图配额先服务高可信种子而非被低置信度不确定种子抢占
        commit_order = sorted(
            ordered_decisions,
            key=lambda d: (
                0 if d.verdict == "SUSPICIOUS" else (1 if d.verdict == "UNCERTAIN" else 2),
                0 if d.confidence == "HIGH" else (1 if d.confidence == "MEDIUM" else 2),
                -cand_by_id[d.edge_id].rank_score,
                d.edge_id,
            ),
        )

        for dec in commit_order:
            cand = cand_by_id[dec.edge_id]
            summary.verdict_counts[dec.verdict] = summary.verdict_counts.get(dec.verdict, 0) + 1

            # 活跃子图膨胀控制：
            # - HIGH/MEDIUM 的 SUSPICIOUS 始终允许建图追踪，防止真攻击被早先噪声挤出；
            # - LOW 的 SUSPICIOUS 在达到 max_active_graphs 后仅高风险边建图；
            # - UNCERTAIN 在活跃图数 >= max_active_graphs 时不再新建追踪图（仍持久化种子决策，供 Audit RESEED 复核）；
            #   在活跃图数达到一半阈值后，要求非 LOW 置信度或较强确定性信号（rank/cluster >= 45）才建图。
            has_investigative_value = bool(dec.hypothesis or dec.questions)
            if dec.verdict == "SUSPICIOUS":
                should_trace = (
                    dec.confidence in ("HIGH", "MEDIUM")
                    or active_graph_count < max_active_graphs
                    or cand.rank_score >= 60.0
                    or cand.cluster_score >= 60.0
                )
            elif dec.verdict == "UNCERTAIN" and has_investigative_value:
                if active_graph_count >= max_active_graphs:
                    should_trace = False
                elif active_graph_count >= soft_uncertain_threshold:
                    should_trace = (
                        dec.confidence != "LOW"
                        or cand.rank_score >= 45.0
                        or cand.cluster_score >= 45.0
                    )
                else:
                    should_trace = True
            else:
                should_trace = False

            if dec.verdict == "SUSPICIOUS":
                priority = round(min(100.0, max(cand.rank_score, cand.cluster_score) + 20.0), 2)
            elif dec.verdict == "UNCERTAIN":
                priority = round(max(10.0, max(cand.rank_score, cand.cluster_score) * 0.6), 2)
            else:
                priority = 0.0

            gid, task_ids = self._run_store.commit_seed_decision(
                run_id=self._run_id,
                edge_id=dec.edge_id,
                verdict=dec.verdict,
                confidence=dec.confidence,
                priority=priority,
                hypothesis=dec.hypothesis,
                support_edge_ids=dec.support_edge_ids,
                questions=dec.questions,
                reason=dec.reason,
                detection_basis={
                    "pools": cand.pools,
                    "rule_ids": cand.rule_ids,
                    "rank_score": cand.rank_score,
                    "rule_score": cand.rule_score,
                    "rarity_score": cand.rarity_score,
                    "context_score": cand.context_score,
                    "cluster_score": cand.cluster_score,
                    "cluster_key": cand.cluster_key,
                    "signature": cand.signature,
                },
                model=FIXED_MODEL_NAME,
                prompt_version=self._prompt_version,
                create_trace_tasks=should_trace,
                decision_id=decision_id,
            )
            if gid is not None:
                summary.created_graphs += 1
                active_graph_count += 1
            summary.created_trace_tasks += len(task_ids)

        summary.total_candidates_evaluated += len(ordered_decisions)
        summary.batches_processed += 1
        return ordered_decisions, stop_err


def run_seed_stage(
    db_path: Path,
    run_db_path: Path,
    *,
    model_client: ModelClient,
    config: AppConfig | None = None,
    run_id: str | None = None,
    feature_version: str = "v1",
    max_candidates: int = 48,
    filters: dict[str, Any] | None = None,
    scenario_deadline: float | None = None,
    scenario_cost_cap: float | None = None,
    output_summary_path: Path | None = None,
) -> SeedRunSummary:
    """端到端运行阶段 2.4：加载多池候选 -> 分批 Seed Agent 研判 -> 写入 run.sqlite。"""
    t0 = time.monotonic()
    cfg = config or load_config()

    merged_candidates, _, rank_report = rank_seed_candidates(
        db_path,
        feature_version=feature_version,
        detection_config=cfg.detection,
        filters=filters,
    )
    selected = merged_candidates[: max(0, int(max_candidates))]
    eff_run_id = run_id or f"run_{rank_report.scenario_id}_{int(time.time())}"

    _, prompt_ver = load_seed_prompt()
    summary = SeedRunSummary(
        scenario_id=rank_report.scenario_id,
        run_id=eff_run_id,
        build_id=rank_report.build_id,
        model=FIXED_MODEL_NAME,
        prompt_version=prompt_ver,
    )

    with ProvenanceRepository(db_path, busy_timeout_ms=cfg.storage.busy_timeout_ms) as repo:
        with RunStore(run_db_path, busy_timeout_ms=cfg.storage.busy_timeout_ms) as run_store:
            run_store.init_run(
                run_id=eff_run_id,
                scenario_id=rank_report.scenario_id,
                build_id=rank_report.build_id,
                feature_version=feature_version,
                config_hash=cfg.config_hash(),
            )

            if not selected:
                summary.stop_reason = "NO_CANDIDATES"
                summary.elapsed_seconds = round(time.monotonic() - t0, 3)
                run_store.update_run_status(eff_run_id, status="SEED_DONE", stop_reason="NO_CANDIDATES")
            else:
                agent = SeedAgent(
                    model_client=model_client,
                    repo=repo,
                    run_store=run_store,
                    config=cfg,
                    run_id=eff_run_id,
                    scenario_id=rank_report.scenario_id,
                )
                batch_size = cfg.seed.batch_size
                for b_idx in range(0, len(selected), batch_size):
                    batch = selected[b_idx : b_idx + batch_size]
                    _, stop_err = agent.evaluate_batch(
                        batch,
                        batch_index=b_idx // batch_size,
                        summary=summary,
                        scenario_deadline=scenario_deadline,
                        scenario_cost_cap=scenario_cost_cap,
                    )
                    if stop_err is not None:
                        if "预算" in stop_err or "时间不足" in stop_err:
                            summary.stop_reason = "BUDGET_EXHAUSTED"
                        elif "不可用" in stop_err:
                            summary.stop_reason = "MODEL_UNAVAILABLE"
                        else:
                            summary.stop_reason = "MODEL_ERROR"
                        summary.warnings.append(stop_err)
                        break

                summary.elapsed_seconds = round(time.monotonic() - t0, 3)
                run_store.update_run_status(
                    eff_run_id,
                    status="SEED_DONE" if summary.stop_reason == "COMPLETE" else "PARTIAL",
                    stop_reason=summary.stop_reason,
                )

    if output_summary_path is not None:
        summary.write_json(output_summary_path)

    return summary
