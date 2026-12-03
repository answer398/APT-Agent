"""多场景双阶段公平调度与单场景执行契约（阶段 0 基线）。"""

from __future__ import annotations

import json
import sys
import time
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Any

from submission_agent.provenance.budget import BudgetAllocation, BudgetManager
from submission_agent.provenance.config import FIXED_MODEL_NAME
from submission_agent.provenance.metrics import emit_metrics, redact_secrets
from submission_agent.provenance.models import (
    Prediction,
    ScenarioContext,
    ScenarioResult,
    empty_prediction,
)

ScenarioAnalyzer = Callable[[ScenarioContext, BudgetAllocation, int], ScenarioResult]


def load_valid_physical_ids(index_path: Path) -> set[str]:
    """仅读取 Label_Index.json 的键集合，严禁触碰任何 Label.json。"""
    raw = json.loads(index_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{index_path} 不是以 physical_id 为键的 JSON 对象")
    return {k for k in raw if isinstance(k, str) and k.strip()}


def write_prediction_atomic(path: Path, prediction: Prediction) -> None:
    rendered = json.dumps(prediction.to_output_dict(), ensure_ascii=False, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(rendered, encoding="utf-8")
    temporary.replace(path)


def validate_prediction_strict(
    prediction: Prediction | dict[str, Any],
    valid_ids: set[str] | None = None,
) -> Prediction:
    model = prediction if isinstance(prediction, Prediction) else Prediction.model_validate(prediction)
    if valid_ids is not None:
        model.validate_membership(valid_ids)
    return model


def default_analyze_scenario(
    ctx: ScenarioContext,
    allocation: BudgetAllocation,
    pass_index: int = 1,
) -> ScenarioResult:
    """阶段 0 基线分析器：校验索引并初始化工作目录，不调用业务 Agent。

    阶段 1—4 实现完成后，此处替换为完整的 ingest → seed → trace → audit 流水线。
    """
    t0 = time.monotonic()
    ctx.work_dir.mkdir(parents=True, exist_ok=True)
    _ = load_valid_physical_ids(ctx.index_path)
    ingest_sec = time.monotonic() - t0
    ledger = ctx.budget.get_scenario_ledger(ctx.name)
    return ScenarioResult(
        scenario=ctx.name,
        prediction=empty_prediction(),
        model=FIXED_MODEL_NAME,
        status="COMPLETE",
        stop_reason="STAGE0_BASELINE",
        elapsed_seconds=ingest_sec,
        stage_seconds={"ingest": ingest_sec, "seed": 0.0, "trace": 0.0, "audit": 0.0},
        model_calls=ledger.model_calls,
        input_tokens=ledger.input_tokens if ledger.usage_complete else None,
        output_tokens=ledger.output_tokens if ledger.usage_complete else None,
        reasoning_tokens=ledger.reasoning_tokens if ledger.usage_complete else None,
        usage_complete=ledger.usage_complete,
        estimated_cost_cny=ledger.estimated_cost_cny if not ledger.usage_complete else None,
    )


def _snapshot_from_ledger(
    *,
    scenario: str,
    budget: BudgetManager,
    status: str,
    stop_reason: str,
    elapsed_seconds: float,
    prediction: Prediction,
    stage_seconds: dict[str, float] | None = None,
) -> ScenarioResult:
    ledger = budget.get_scenario_ledger(scenario)
    return ScenarioResult(
        scenario=scenario,
        prediction=prediction,
        model=FIXED_MODEL_NAME,
        status=status,
        stop_reason=stop_reason,
        elapsed_seconds=elapsed_seconds,
        stage_seconds=stage_seconds or {"ingest": 0.0, "seed": 0.0, "trace": 0.0, "audit": 0.0},
        model_calls=ledger.model_calls,
        input_tokens=ledger.input_tokens if ledger.usage_complete else (ledger.input_tokens or None),
        output_tokens=ledger.output_tokens if ledger.usage_complete else (ledger.output_tokens or None),
        reasoning_tokens=ledger.reasoning_tokens if ledger.usage_complete else (ledger.reasoning_tokens or None),
        usage_complete=ledger.usage_complete,
        estimated_cost_cny=ledger.estimated_cost_cny if not ledger.usage_complete else None,
    )


def run_scenarios(
    contexts: list[ScenarioContext],
    *,
    analyzer: ScenarioAnalyzer = default_analyze_scenario,
    enable_second_pass: bool = True,
    metrics_stream: Any = None,
) -> tuple[int, dict[str, ScenarioResult]]:
    """双阶段公平调度：

    1. 预先为所有场景初始化合法空预测快照；
    2. 第一轮遍历全部场景，按剩余软预算动态切分，确保每个场景至少获得一份校验通过的快照；
    3. 若剩余软预算充足且存在 PARTIAL 场景，执行第二轮定向补查（只升级有效快照，不因异常覆盖已有结果）。
    """
    valid_snapshots: dict[str, Prediction] = {}
    valid_id_cache: dict[str, set[str]] = {}
    results: dict[str, ScenarioResult] = {}
    cumulative_elapsed: dict[str, float] = {ctx.name: 0.0 for ctx in contexts}
    failures = 0

    # 1. 预写所有场景合法空快照
    for ctx in contexts:
        empty = empty_prediction()
        write_prediction_atomic(ctx.answer_path, empty)
        valid_snapshots[ctx.name] = empty

    def _run_pass(pass_contexts: list[ScenarioContext], pass_index: int) -> list[ScenarioContext]:
        nonlocal failures
        need_second_pass: list[ScenarioContext] = []
        total = len(pass_contexts)

        for idx, ctx in enumerate(pass_contexts):
            remaining = total - idx
            allocation = ctx.budget.allocate_scenario(
                scenario=ctx.name,
                remaining_scenarios=remaining,
                pass_index=pass_index,
            )
            t_start = time.monotonic()

            if ctx.budget.remaining_soft_wall_seconds() <= 0.0:
                res = _snapshot_from_ledger(
                    scenario=ctx.name,
                    budget=ctx.budget,
                    status="PARTIAL",
                    stop_reason="GLOBAL_DEADLINE_REACHED",
                    elapsed_seconds=cumulative_elapsed[ctx.name],
                    prediction=valid_snapshots[ctx.name],
                )
                results[ctx.name] = res
                emit_metrics(res, stream=metrics_stream)
                continue

            try:
                if ctx.name not in valid_id_cache:
                    valid_id_cache[ctx.name] = load_valid_physical_ids(ctx.index_path)

                res = analyzer(ctx, allocation, pass_index)
                checked = validate_prediction_strict(res.prediction, valid_id_cache[ctx.name])
                elapsed = time.monotonic() - t_start
                cumulative_elapsed[ctx.name] += elapsed

                # 二轮仅在校验通过时原子更新快照；首轮直接更新。
                write_prediction_atomic(ctx.answer_path, checked)
                valid_snapshots[ctx.name] = checked

                ledger = ctx.budget.get_scenario_ledger(ctx.name)
                final_res = ScenarioResult(
                    scenario=ctx.name,
                    prediction=checked,
                    model=FIXED_MODEL_NAME,
                    status=res.status,
                    stop_reason=res.stop_reason,
                    elapsed_seconds=cumulative_elapsed[ctx.name],
                    stage_seconds=res.stage_seconds,
                    model_calls=ledger.model_calls,
                    input_tokens=(
                        ledger.input_tokens if ledger.usage_complete else (ledger.input_tokens or None)
                    ),
                    output_tokens=(
                        ledger.output_tokens if ledger.usage_complete else (ledger.output_tokens or None)
                    ),
                    reasoning_tokens=(
                        ledger.reasoning_tokens if ledger.usage_complete else (ledger.reasoning_tokens or None)
                    ),
                    usage_complete=ledger.usage_complete,
                    estimated_cost_cny=ledger.estimated_cost_cny if not ledger.usage_complete else None,
                )
                results[ctx.name] = final_res
                emit_metrics(final_res, stream=metrics_stream)

                if pass_index == 1 and final_res.status == "PARTIAL":
                    need_second_pass.append(ctx)

            except Exception as exc:
                failures += 1
                elapsed = time.monotonic() - t_start
                cumulative_elapsed[ctx.name] += elapsed
                tb = redact_secrets(traceback.format_exc())
                print(f"[runner] 场景 {ctx.name} (pass={pass_index}) 异常:\n{tb}", file=sys.stderr)
                # 严禁用异常后的空结果覆盖已存在的有效快照。
                fallback_res = _snapshot_from_ledger(
                    scenario=ctx.name,
                    budget=ctx.budget,
                    status="FAILED" if pass_index == 1 else "PARTIAL",
                    stop_reason=f"ERROR:{type(exc).__name__}",
                    elapsed_seconds=cumulative_elapsed[ctx.name],
                    prediction=valid_snapshots[ctx.name],
                )
                results[ctx.name] = fallback_res
                emit_metrics(fallback_res, stream=metrics_stream)

        return need_second_pass

    # 2. 第一轮：覆盖全部场景
    second_pass_candidates = _run_pass(contexts, pass_index=1)

    # 3. 第二轮：仅在还有剩余软预算与候选场景时执行
    if (
        enable_second_pass
        and second_pass_candidates
        and contexts
        and contexts[0].budget.remaining_soft_wall_seconds() > 1.0
        and contexts[0].budget.remaining_soft_cost_cny() > 0.0
    ):
        _run_pass(second_pass_candidates, pass_index=2)

    return (1 if failures else 0), results
