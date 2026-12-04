"""阶段 2.4：Seed Agent（结构化候选研判、受限上下文补查与 run.sqlite 种子任务写入）。"""

from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from submission_agent.provenance.agents.model_client import ModelClient, is_fatal_stop_error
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
        "fleet_prevalence": {
            "host_spread": c.sig_host_spread,
            "global_count": c.global_sig_count,
        },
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


@dataclass
class SeedBatchEvalResult:
    """单个候选批次的纯只读研判结果（在工作线程安全产出，交由主线程按序提交 RunStore）。"""

    batch_index: int
    candidates: list[SeedCandidate]
    decisions: list[SeedDecisionItem] = field(default_factory=list)
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    model_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0
    cost_cny: float = 0.0
    usage_complete: bool = True
    context_tool_calls: int = 0
    warnings: list[str] = field(default_factory=list)
    stop_err: str | None = None
    is_fatal_stop: bool = False
    idempotent_replay: bool = False


def make_seed_batch_op_key(batch_index: int, edge_ids: list[int]) -> str:
    return f"seed:batch:{batch_index}:{','.join(str(int(eid)) for eid in edge_ids)}"


class SeedAgent:
    """攻击种子研判 Agent：支持多批次受控并发研判、受限上下文补查与主线程按序写入 run.sqlite。"""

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
        batch_result: SeedBatchEvalResult,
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

        for attempt in range(2):
            resp = self._client.complete_json(
                scenario=self._scenario_id,
                messages=messages,
                max_tokens=None,
                reasoning_effort=None,
                schema=SeedBatchOutput,
                scenario_deadline=scenario_deadline,
                scenario_cost_cap=scenario_cost_cap,
                stage="seed",
            )
            batch_result.model_calls += int(resp.usage.api_calls)
            if resp.usage.prompt_tokens is not None:
                batch_result.prompt_tokens += resp.usage.prompt_tokens
            if resp.usage.completion_tokens is not None:
                batch_result.completion_tokens += resp.usage.completion_tokens
            if resp.usage.reasoning_tokens is not None:
                batch_result.reasoning_tokens += resp.usage.reasoning_tokens
            batch_result.cost_cny = round(batch_result.cost_cny + resp.usage.cost_cny, 6)
            if not resp.usage.usage_complete:
                batch_result.usage_complete = False

            if not resp.ok or resp.parsed is None:
                err_msg = resp.error or "模型调用失败"
                if (
                    is_fatal_stop_error(err_msg)
                    or "Timeout" in err_msg
                    or "timed out" in err_msg
                    or "429" in err_msg
                    or "RateLimit" in err_msg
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
                batch_result.warnings.append(f"批次校验修复后仍存在问题: {'; '.join(val_errors)}")
                return valid_map, True, "; ".join(val_errors)

        return {}, False, "未知错误"

    def evaluate_batch_readonly(
        self,
        candidates: list[SeedCandidate],
        *,
        batch_index: int,
        db_path: Path | None = None,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
    ) -> SeedBatchEvalResult:
        """纯只读 + 线程安全的单批候选研判（工作线程绝不写入 RunStore）。"""
        result = SeedBatchEvalResult(batch_index=batch_index, candidates=list(candidates))
        if not candidates:
            return result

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

        worker_repo: ProvenanceRepository | None = None
        worker_tools: ReadOnlyToolExecutor | None = None

        def _get_tools() -> ReadOnlyToolExecutor:
            nonlocal worker_repo, worker_tools
            if worker_tools is None:
                if db_path is not None:
                    worker_repo = ProvenanceRepository(
                        db_path,
                        busy_timeout_ms=self._config.storage.busy_timeout_ms,
                    )
                    target_repo = worker_repo
                else:
                    target_repo = self._repo
                worker_tools = ReadOnlyToolExecutor(
                    target_repo,
                    run_store=None,
                    run_id=self._run_id,
                    stage="seed",
                    tool_call_sink=result.tool_calls,
                    seq_prefix=f"b{batch_index}",
                )
            return worker_tools

        try:
            for r_idx in range(max_rounds + 1):
                if not pending:
                    break
                dec_map, ok, err = self._call_model_with_repair(
                    candidates=pending,
                    context_bundle=context_bundle,
                    allowed_support_ids=allowed_support_ids,
                    round_idx=r_idx,
                    batch_result=result,
                    scenario_deadline=scenario_deadline,
                    scenario_cost_cap=scenario_cost_cap,
                )
                if not ok:
                    stop_err = err
                    # 预算耗尽或单批 429/超时失败时，不将未研判候选默认为正常（单批降级为 UNCERTAIN）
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
                        tools_exec = _get_tools()
                        for cq in dec.context_queries[:2]:
                            if tools_used_this_round >= 6:
                                break
                            res, new_eids = tools_exec.execute(
                                cq.tool,
                                cq.params,
                                allowed_tools=ALLOWED_SEED_TOOLS,
                            )
                            tools_used_this_round += 1
                            result.context_tool_calls += 1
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
        finally:
            if worker_repo is not None:
                worker_repo.close()

        result.decisions = [final_decisions[c.edge_id] for c in candidates if c.edge_id in final_decisions]
        result.stop_err = stop_err
        result.is_fatal_stop = is_fatal_stop_error(stop_err)
        return result

    def commit_batch_result(
        self,
        result: SeedBatchEvalResult,
        summary: SeedRunSummary,
        *,
        trace_allow_eids: set[int] | None = None,
    ) -> tuple[list[SeedDecisionItem], str | None]:
        """主线程单写入者：按批次原顺序提交 tool_calls、decisions、seeds 与初始 trace_tasks。"""
        if not result.candidates:
            return [], result.stop_err

        for tc in result.tool_calls:
            self._run_store.record_tool_call(**tc)

        summary.model_calls += result.model_calls
        summary.prompt_tokens += result.prompt_tokens
        summary.completion_tokens += result.completion_tokens
        summary.reasoning_tokens += result.reasoning_tokens
        summary.cost_cny = round(summary.cost_cny + result.cost_cny, 6)
        if not result.usage_complete:
            summary.usage_complete = False
        summary.context_tool_calls += result.context_tool_calls
        if result.warnings:
            summary.warnings.extend(result.warnings)

        if result.idempotent_replay:
            return [], None

        cand_by_id = {c.edge_id: c for c in result.candidates}
        ordered_decisions = list(result.decisions)

        op_key = make_seed_batch_op_key(result.batch_index, [c.edge_id for c in result.candidates])
        if self._run_store.has_decision_operation(self._run_id, op_key) is not None:
            return ordered_decisions, result.stop_err

        decision_id = self._run_store.record_decision(
            run_id=self._run_id,
            stage="seed",
            model=FIXED_MODEL_NAME,
            prompt_version=self._prompt_version,
            input_refs={"edge_ids": [c.edge_id for c in result.candidates]},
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
                0 if cand_by_id[d.edge_id].sig_host_spread <= 1 else (1 if cand_by_id[d.edge_id].sig_host_spread == 2 else 2),
                0 if d.confidence == "HIGH" else (1 if d.confidence == "MEDIUM" else 2),
                -max(cand_by_id[d.edge_id].rank_score, cand_by_id[d.edge_id].cluster_score),
                d.edge_id,
            ),
        )

        for dec in commit_order:
            cand = cand_by_id[dec.edge_id]
            summary.verdict_counts[dec.verdict] = summary.verdict_counts.get(dec.verdict, 0) + 1

            has_investigative_value = bool(dec.hypothesis or dec.questions)
            hard_graph_cap = max_active_graphs + 1
            if trace_allow_eids is not None:
                should_trace = dec.edge_id in trace_allow_eids
            elif dec.verdict == "SUSPICIOUS":
                # 严格遵守 max_active_graphs 上限，防止噪音种子导致子图爆炸与 Trace/Audit 耗时雪崩；
                # 仅对超高置信+单主机高分关键锚点保留最多 +1 弹性名额。
                if active_graph_count < max_active_graphs:
                    should_trace = True
                elif active_graph_count < hard_graph_cap:
                    should_trace = (
                        dec.confidence == "HIGH"
                        and cand.sig_host_spread <= 1
                        and (cand.rank_score >= 82.0 or cand.cluster_score >= 70.0)
                    )
                else:
                    should_trace = False
            elif dec.verdict == "UNCERTAIN" and has_investigative_value:
                if active_graph_count >= max_active_graphs:
                    should_trace = False
                elif active_graph_count >= soft_uncertain_threshold:
                    should_trace = (
                        dec.confidence != "LOW"
                        and (cand.rank_score >= 55.0 or cand.cluster_score >= 55.0)
                    )
                else:
                    should_trace = True
            else:
                should_trace = False

            if dec.verdict == "SUSPICIOUS":
                base_score = max(cand.rank_score, cand.cluster_score)
                is_active_chain_rel = cand.relation in (
                    "SPAWN",
                    "EXEC_COMMAND_OBSERVED",
                    "LOAD_MODULE",
                    "TLS_HANDSHAKE",
                    "NETWORK_CONNECT",
                    "CONNECT_ATTEMPT",
                    "REMOTE_THREAD_CREATE",
                    "OPEN_PROCESS",
                    "ALERT_EVENT",
                    "CREATE_SERVICE",
                    "SCHEDULED_TASK",
                    "WMI_EVENT",
                    "LOG_CLEARED",
                    "DEFENSE_IMPAIRMENT",
                    "PIPE_EVENT",
                    "SHARE_ACCESS",
                    "ACCOUNT_CHANGE",
                    "SERVICE_TICKET",
                    "HTTP_REQUEST_OBSERVED",
                    "TRANSFER_FILE",
                )
                is_sys_dir_plant = "file_dll_or_exec_in_system_dir_by_shell" in cand.rule_ids
                is_zero_rule_gem = (
                    cand.rule_score == 0.0
                    and cand.rarity_score >= 90.0
                    and cand.cluster_score >= 60.0
                    and cand.sig_host_spread <= 1
                )
                if is_zero_rule_gem:
                    priority = 99.5
                elif is_active_chain_rel or is_sys_dir_plant:
                    fleet_adj = 20.0 if cand.sig_host_spread <= 1 else (14.0 if cand.sig_host_spread == 2 else 8.0)
                    priority = round(min(100.0, base_score + fleet_adj), 2)
                else:
                    # 未执行的文件创建/写入优先度略低于活跃执行、侧载与异常 C2 流，防止 Downloads 写入抢占首波 Trace
                    priority = round(min(92.0, base_score * 0.92 + 6.0), 2)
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
        return ordered_decisions, result.stop_err

    def evaluate_batch(
        self,
        candidates: list[SeedCandidate],
        *,
        batch_index: int,
        summary: SeedRunSummary,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
    ) -> tuple[list[SeedDecisionItem], str | None]:
        """研判单个候选批次并写入 run.sqlite（保持向后兼容的单批入口）。"""
        res = self.evaluate_batch_readonly(
            candidates,
            batch_index=batch_index,
            db_path=None,
            scenario_deadline=scenario_deadline,
            scenario_cost_cap=scenario_cost_cap,
        )
        return self.commit_batch_result(res, summary)

    def evaluate_batches_concurrent(
        self,
        batches: list[tuple[int, list[SeedCandidate]]],
        *,
        summary: SeedRunSummary,
        db_path: Path | None = None,
        max_workers: int | None = None,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
    ) -> list[tuple[SeedBatchEvalResult, list[SeedDecisionItem]]]:
        """多批次并发研判 + 主线程按原批次顺序串行提交 RunStore。"""
        if not batches:
            return []

        workers = max(1, int(max_workers if max_workers is not None else self._config.seed.max_concurrency))
        results_by_pos: dict[int, SeedBatchEvalResult] = {}
        to_run: list[tuple[int, int, list[SeedCandidate]]] = []

        # 主线程预检幂等键，已提交批次不重复消耗模型调用
        for pos, (b_idx, cands) in enumerate(batches):
            if not cands:
                results_by_pos[pos] = SeedBatchEvalResult(batch_index=b_idx, candidates=[])
                continue
            op_key = make_seed_batch_op_key(b_idx, [c.edge_id for c in cands])
            if self._run_store.has_decision_operation(self._run_id, op_key) is not None:
                results_by_pos[pos] = SeedBatchEvalResult(
                    batch_index=b_idx,
                    candidates=list(cands),
                    idempotent_replay=True,
                )
            else:
                to_run.append((pos, b_idx, list(cands)))

        if len(to_run) == 1 or workers <= 1:
            for pos, b_idx, cands in to_run:
                results_by_pos[pos] = self.evaluate_batch_readonly(
                    cands,
                    batch_index=b_idx,
                    db_path=None,
                    scenario_deadline=scenario_deadline,
                    scenario_cost_cap=scenario_cost_cap,
                )
        elif to_run:
            eff_db_path = db_path if db_path is not None else self._repo.db_path
            with ThreadPoolExecutor(
                max_workers=min(workers, len(to_run)),
                thread_name_prefix="seed-worker",
            ) as executor:
                fut_map = {
                    executor.submit(
                        self.evaluate_batch_readonly,
                        cands,
                        batch_index=b_idx,
                        db_path=eff_db_path,
                        scenario_deadline=scenario_deadline,
                        scenario_cost_cap=scenario_cost_cap,
                    ): pos
                    for pos, b_idx, cands in to_run
                }
                for fut, pos in fut_map.items():
                    results_by_pos[pos] = fut.result()

        # 波次全局配额统筹：多批次并发完成后，跨全波次按定向低蔓延+零规则高聚集+主机多样性优先分配活跃图名额，
        # 避免靠前批次中的高频背景规则耗尽 max_active_graphs 而饿死靠后批次的隐蔽零规则入侵锚点。
        wave_allow_eids: set[int] | None = None
        if len(batches) > 1:
            max_active_graphs = self._config.seed.max_active_graphs
            existing_active = len(self._run_store.list_graphs(self._run_id, statuses=["ACTIVE"]))
            rem_slots = max(0, max_active_graphs - existing_active)
            hard_slots = max(0, (max_active_graphs + 1) - existing_active)

            susp_items: list[tuple[SeedDecisionItem, SeedCandidate]] = []
            unc_items: list[tuple[SeedDecisionItem, SeedCandidate]] = []
            for pos in range(len(batches)):
                res = results_by_pos[pos]
                if res.idempotent_replay or not res.candidates:
                    continue
                cmap = {c.edge_id: c for c in res.candidates}
                for dec in res.decisions:
                    cand = cmap.get(dec.edge_id)
                    if cand is None:
                        continue
                    if dec.verdict == "SUSPICIOUS":
                        susp_items.append((dec, cand))
                    elif dec.verdict == "UNCERTAIN" and bool(dec.hypothesis or dec.questions):
                        unc_items.append((dec, cand))

            def _wave_key(pair: tuple[SeedDecisionItem, SeedCandidate]) -> tuple[Any, ...]:
                dec, cand = pair
                fleet_pen = 0 if cand.sig_host_spread <= 1 else (1 if cand.sig_host_spread == 2 else 2)
                conf_r = 0 if dec.confidence == "HIGH" else (1 if dec.confidence == "MEDIUM" else 2)
                return (fleet_pen, conf_r, -max(cand.rank_score, cand.cluster_score), cand.edge_id)

            susp_items.sort(key=_wave_key)
            has_high_susp = any(dec.confidence == "HIGH" for dec, _cand in susp_items)
            if has_high_susp:
                # 已有 HIGH 置信可疑锚点时，仅滤除零规则 + 低聚集 + 低排序的非高置信常规 Kerberos 服务票据（如正常 AES 0x11/0x12 TGS）；
                # 绝不过滤 LOGIN / EXPLICIT_CREDENTIAL_USE / NETWORK_CONNECT，保障跨主机 SSH/RDP/WinRM 横向移动召回。
                filtered_susp: list[tuple[SeedDecisionItem, SeedCandidate]] = []
                for dec, cand in susp_items:
                    if (
                        dec.confidence != "HIGH"
                        and cand.rule_score == 0.0
                        and cand.cluster_score < 30.0
                        and cand.rank_score < 45.0
                        and cand.relation == "SERVICE_TICKET"
                    ):
                        continue
                    filtered_susp.append((dec, cand))
                susp_items = filtered_susp
            chosen_eids: set[int] = set()
            chosen_hosts: set[int | None] = set()

            base_slots = min(rem_slots, max(0, min(max_active_graphs, 6) - existing_active))

            # 1) 优先为全波次中的“高置信零规则 + 极高稀有度 + 高聚集”隐蔽入侵锚点预留最多 2 槽
            zero_rule_gems = [
                pair
                for pair in susp_items
                if pair[0].confidence == "HIGH"
                and pair[1].rule_score == 0.0
                and pair[1].rarity_score >= 90.0
                and pair[1].cluster_score >= 45.0
                and pair[1].sig_host_spread <= 2
            ]
            for dec, cand in zero_rule_gems[: min(2, base_slots)]:
                chosen_eids.add(dec.edge_id)
                chosen_hosts.add(cand.host_id)

            # 2) 按主机多样性优先轮询补足常规名额（每台主机先拿 1 条最强定向可疑锚点）
            for dec, cand in susp_items:
                if len(chosen_eids) >= base_slots:
                    break
                if dec.edge_id in chosen_eids:
                    continue
                if cand.host_id not in chosen_hosts:
                    chosen_eids.add(dec.edge_id)
                    chosen_hosts.add(cand.host_id)

            # 3) 若仍有剩余常规名额，按全局优先级顺序补齐至 base_slots
            for dec, _cand in susp_items:
                if len(chosen_eids) >= base_slots:
                    break
                if dec.edge_id not in chosen_eids:
                    chosen_eids.add(dec.edge_id)

            # 3b) 扩展名额（第 9..max_active_graphs 槽）开放给高置信+低蔓延（HIGH & host_spread<=2），
            # 以及单主机唯一（host_spread<=1）的高规则或关键横向/持久化事件（LOGIN/ACCOUNT_CHANGE/CREATE_SERVICE/SCHEDULED_TASK/WMI_EVENT/LOG_CLEARED/DEFENSE_IMPAIRMENT），
            # 既防止嘈杂场景普通 MEDIUM 干扰挤爆耗时，又保障多主机/多日志源杀伤链的跨主机横向与持久化步召回。
            _bonus_high_signal_rels = frozenset(
                {
                    "LOGIN",
                    "ACCOUNT_CHANGE",
                    "CREATE_SERVICE",
                    "SCHEDULED_TASK",
                    "WMI_EVENT",
                    "LOG_CLEARED",
                    "DEFENSE_IMPAIRMENT",
                }
            )
            for dec, cand in susp_items:
                if len(chosen_eids) >= rem_slots:
                    break
                if dec.edge_id in chosen_eids:
                    continue
                is_high_low_spread = dec.confidence == "HIGH" and cand.sig_host_spread <= 2
                is_single_host_key_signal = (
                    dec.confidence == "MEDIUM"
                    and cand.sig_host_spread <= 1
                    and (cand.rule_score >= 70.0 or cand.relation in _bonus_high_signal_rels)
                )
                if is_high_low_spread or is_single_host_key_signal:
                    chosen_eids.add(dec.edge_id)

            # 4) 仅对超高置信+单主机高分关键锚点保留最多 +1 弹性名额
            if len(chosen_eids) < hard_slots:
                for dec, cand in susp_items:
                    if len(chosen_eids) >= hard_slots:
                        break
                    if (
                        dec.edge_id not in chosen_eids
                        and dec.confidence == "HIGH"
                        and cand.sig_host_spread <= 1
                        and (cand.rank_score >= 82.0 or cand.cluster_score >= 70.0)
                    ):
                        chosen_eids.add(dec.edge_id)

            # 5) UNCERTAIN 仅在活跃图极少 (<2) 时少量补位
            unc_cap = max(0, min(2, max_active_graphs) - existing_active - len(chosen_eids))
            if unc_cap > 0 and unc_items:
                unc_items.sort(key=_wave_key)
                for dec, cand in unc_items:
                    if unc_cap <= 0:
                        break
                    if existing_active + len(chosen_eids) >= 1 and (
                        dec.confidence == "LOW" or (cand.rank_score < 55.0 and cand.cluster_score < 55.0)
                    ):
                        continue
                    chosen_eids.add(dec.edge_id)
                    unc_cap -= 1

            wave_allow_eids = chosen_eids

        # 严格按原批次顺序在主线程串行提交 RunStore（单写入者，确保活跃图配额与 graph_id 确定性）
        committed: list[tuple[SeedBatchEvalResult, list[SeedDecisionItem]]] = []
        for pos in range(len(batches)):
            res = results_by_pos[pos]
            decs, _ = self.commit_batch_result(res, summary, trace_allow_eids=wave_allow_eids)
            committed.append((res, decs))
        return committed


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
    """端到端运行阶段 2.4：加载多池候选 -> 并发分批 Seed Agent 研判 -> 主线程按序写入 run.sqlite。"""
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
                all_batches: list[tuple[int, list[SeedCandidate]]] = [
                    (b_idx // batch_size, selected[b_idx : b_idx + batch_size])
                    for b_idx in range(0, len(selected), batch_size)
                ]
                wave_size = max(1, int(cfg.seed.max_concurrency))
                batches_ok = 0
                nonfatal_errors = 0
                for w_start in range(0, len(all_batches), wave_size):
                    if scenario_deadline is not None and time.monotonic() >= scenario_deadline:
                        summary.stop_reason = "BUDGET_EXHAUSTED"
                        summary.warnings.append("Seed 阶段达到时间截止线")
                        break
                    wave = all_batches[w_start : w_start + wave_size]
                    committed = agent.evaluate_batches_concurrent(
                        wave,
                        summary=summary,
                        db_path=db_path,
                        max_workers=wave_size,
                        scenario_deadline=scenario_deadline,
                        scenario_cost_cap=scenario_cost_cap,
                    )
                    fatal_err: str | None = None
                    for res, _ in committed:
                        if res.stop_err is not None:
                            summary.warnings.append(f"batch {res.batch_index}: {res.stop_err}")
                            if res.is_fatal_stop and fatal_err is None:
                                fatal_err = res.stop_err
                            elif not res.is_fatal_stop:
                                nonfatal_errors += 1
                        else:
                            batches_ok += 1
                    if fatal_err is not None:
                        if "预算" in fatal_err or "时间不足" in fatal_err or "配额" in fatal_err or "上限" in fatal_err:
                            summary.stop_reason = "BUDGET_EXHAUSTED"
                        elif "不可用" in fatal_err:
                            summary.stop_reason = "MODEL_UNAVAILABLE"
                        else:
                            summary.stop_reason = "MODEL_ERROR"
                        break
                if summary.stop_reason == "COMPLETE" and nonfatal_errors > 0 and batches_ok == 0:
                    summary.stop_reason = "MODEL_ERROR"

                summary.elapsed_seconds = round(time.monotonic() - t0, 3)
                run_store.update_run_status(
                    eff_run_id,
                    status="SEED_DONE" if summary.stop_reason == "COMPLETE" else "PARTIAL",
                    stop_reason=summary.stop_reason,
                )

    if output_summary_path is not None:
        summary.write_json(output_summary_path)

    return summary
