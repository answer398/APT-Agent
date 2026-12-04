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


def _should_upgrade_snapshot(
    prev: Prediction,
    new: Prediction,
    *,
    new_stop_reason: str = "",
) -> bool:
    """二轮只增强已有快照，严禁用无 TA 或审计降级/超时的结果覆盖首轮更可信快照。"""
    prev_has_ta = bool(prev.ta_physical_ids)
    prev_has_ids = bool(prev.physical_id_set)
    new_has_ta = bool(new.ta_physical_ids)
    new_has_ids = bool(new.physical_id_set)

    if not prev_has_ta and not prev_has_ids:
        return new_has_ta or new_has_ids
    if not new_has_ta and not new_has_ids:
        return False
    upper_reason = str(new_stop_reason or "").upper()
    if any(tok in upper_reason for tok in ("AUDIT_MODEL_ERROR", "DEADLINE_REACHED", "MODEL_UNAVAILABLE")):
        return False
    if prev_has_ta and not new_has_ta:
        return False
    if new_has_ta and not prev_has_ta:
        return True
    return (
        len(new.ta_physical_ids) >= len(prev.ta_physical_ids)
        and len(new.physical_id_set) >= len(prev.physical_id_set)
    )


def _pass1_has_completed_audit(wf_dir: Path) -> tuple[bool, str]:
    """检查首轮工作目录是否已完成独立 Audit Agent 核验，并返回 (audited_ok, prev_stop_reason)。"""
    audit_path = wf_dir / "audit.json"
    if not audit_path.is_file():
        return False, ""
    try:
        doc = json.loads(audit_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, ""
    if not isinstance(doc, dict):
        return False, ""
    skipped = bool(doc.get("skipped_model", True))
    calls = int(doc.get("model_calls", 0) or 0)
    stop = str(doc.get("stop_reason") or "")
    audited_ok = (not skipped) and calls >= 1 and (not stop.startswith("AUDIT_MODEL_ERROR"))
    return audited_ok, stop


def default_analyze_scenario(
    ctx: ScenarioContext,
    allocation: BudgetAllocation,
    pass_index: int = 1,
) -> ScenarioResult:
    """完整端到端单场景流水线：阶段 1 建库 → 阶段 2 规则/特征 → 阶段 2—4 LangGraph 工作流与严格导出。"""
    from submission_agent.provenance.detection.engine import run_rule_detection
    from submission_agent.provenance.detection.features import compute_edge_features
    from submission_agent.provenance.storage.builder import build_scenario_db
    from submission_agent.provenance.workflow.graph import run_scenario_workflow

    t_total = time.monotonic()
    ctx.work_dir.mkdir(parents=True, exist_ok=True)
    valid_ids = load_valid_physical_ids(ctx.index_path)

    build_dir = ctx.work_dir / "build"
    db_path = build_dir / "provenance.sqlite"
    wf_dir = ctx.work_dir / "workflow"
    wf_dir.mkdir(parents=True, exist_ok=True)
    run_db_path = wf_dir / "run.sqlite"
    ckpt_path = wf_dir / "checkpoints.sqlite"
    work_pred_path = wf_dir / "predict.json"

    stage_seconds = {"ingest": 0.0, "seed": 0.0, "trace": 0.0, "audit": 0.0}

    # 二轮防护：若首轮已完成独立 Audit，且首轮已跑满 MAX_TRACE_STEPS_REACHED 或二轮剩余时间不足以安全重跑完整 Seed+Trace+Audit（<90s），
    # 直接保留首轮已审计有效快照，把二轮预算集中留给首轮真正因时间护栏截断或未完成审计的场景。
    if pass_index >= 2 and work_pred_path.is_file():
        pass1_audited, pass1_stop = _pass1_has_completed_audit(wf_dir)
        if pass1_audited and (allocation.wall_limit_seconds < 90.0 or pass1_stop == "MAX_TRACE_STEPS_REACHED"):
            prev_pred_doc = json.loads(work_pred_path.read_text(encoding="utf-8"))
            prev_prediction = validate_prediction_strict(prev_pred_doc, valid_ids)
            ledger = ctx.budget.get_scenario_ledger(ctx.name)
            return ScenarioResult(
                scenario=ctx.name,
                prediction=prev_prediction,
                model=FIXED_MODEL_NAME,
                status="PARTIAL",
                stop_reason="PASS1_AUDITED_PRESERVED",
                elapsed_seconds=round(time.monotonic() - t_total, 3),
                stage_seconds=stage_seconds,
                model_calls=ledger.model_calls,
                input_tokens=ledger.input_tokens if ledger.usage_complete else (ledger.input_tokens or None),
                output_tokens=ledger.output_tokens if ledger.usage_complete else (ledger.output_tokens or None),
                reasoning_tokens=ledger.reasoning_tokens if ledger.usage_complete else (ledger.reasoning_tokens or None),
                usage_complete=ledger.usage_complete,
                estimated_cost_cny=ledger.estimated_cost_cny if not ledger.usage_complete else None,
            )

    # 阶段 1 + 阶段 2 确定性规则/特征（首轮建库，二轮直接复用已有事实库）
    if pass_index == 1 or not db_path.is_file():
        t_ingest = time.monotonic()
        build_report = build_scenario_db(
            ctx.index_path.parent,
            build_dir,
            config=ctx.config,
            enable_fts5=True,
            run_benchmark=False,
        )
        if build_report.status != "PUBLISHED":
            raise RuntimeError(f"阶段 1 建库未通过校验: {build_report.integrity_errors}")
        run_rule_detection(
            db_path,
            feature_version=ctx.config.detection.feature_version,
            enable_external_kb=ctx.config.detection.enable_external_kb,
            persist=True,
        )
        compute_edge_features(
            db_path,
            feature_version=ctx.config.detection.feature_version,
            weights=ctx.config.detection.weights,
            rule_frequency_pivot=ctx.config.detection.rule_frequency_pivot,
            persist=True,
            top_k_per_relation=0,
        )
        stage_seconds["ingest"] = round(time.monotonic() - t_ingest, 3)

    # 阶段 2—4 LangGraph 工作流（内部产出 audit.json、attack_graph.json 与工作目录 predict.json）
    t_wf = time.monotonic()
    scenario_run_id = f"{ctx.run_id}_{ctx.name}_p{pass_index}"
    final_state = run_scenario_workflow(
        db_path,
        run_db_path,
        ckpt_path,
        model_client=ctx.model_client,
        run_id=scenario_run_id,
        config=ctx.config,
        feature_version=ctx.config.detection.feature_version,
        remaining_calls=allocation.max_model_calls if allocation.max_model_calls > 0 else None,
        scenario_deadline=allocation.deadline_monotonic,
        scenario_cost_cap=allocation.cost_limit_cny,
        prediction_output_path=work_pred_path,
        valid_physical_ids=valid_ids,
        resume=False,
    )
    wf_elapsed = round(time.monotonic() - t_wf, 3)
    wf_stage_secs = (final_state.get("stats") or {}).get("stage_seconds") or {}
    if isinstance(wf_stage_secs, dict) and any(
        float(wf_stage_secs.get(k, 0.0) or 0.0) > 0.0 for k in ("seed", "trace", "audit")
    ):
        stage_seconds["seed"] = round(float(wf_stage_secs.get("seed", 0.0) or 0.0), 3)
        stage_seconds["trace"] = round(float(wf_stage_secs.get("trace", 0.0) or 0.0), 3)
        stage_seconds["audit"] = round(float(wf_stage_secs.get("audit", 0.0) or 0.0), 3)
    else:
        stage_seconds["audit"] = wf_elapsed

    if work_pred_path.is_file():
        pred_doc = json.loads(work_pred_path.read_text(encoding="utf-8"))
        prediction = validate_prediction_strict(pred_doc, valid_ids)
    else:
        prediction = empty_prediction()

    stop_reason = str(final_state.get("stop_reason") or "COMPLETE")
    status = "COMPLETE" if stop_reason == "COMPLETE" else "PARTIAL"
    ledger = ctx.budget.get_scenario_ledger(ctx.name)
    return ScenarioResult(
        scenario=ctx.name,
        prediction=prediction,
        model=FIXED_MODEL_NAME,
        status=status,
        stop_reason=stop_reason,
        elapsed_seconds=round(time.monotonic() - t_total, 3),
        stage_seconds=stage_seconds,
        model_calls=ledger.model_calls,
        input_tokens=ledger.input_tokens if ledger.usage_complete else (ledger.input_tokens or None),
        output_tokens=ledger.output_tokens if ledger.usage_complete else (ledger.output_tokens or None),
        reasoning_tokens=ledger.reasoning_tokens if ledger.usage_complete else (ledger.reasoning_tokens or None),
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
    cumulative_stages: dict[str, dict[str, float]] = {
        ctx.name: {"ingest": 0.0, "seed": 0.0, "trace": 0.0, "audit": 0.0} for ctx in contexts
    }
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
                for st_key in ("ingest", "seed", "trace", "audit"):
                    cumulative_stages[ctx.name][st_key] = round(
                        cumulative_stages[ctx.name][st_key] + float(res.stage_seconds.get(st_key, 0.0) or 0.0),
                        4,
                    )

                # 二轮只增强已有快照：严禁用空预测、无 TA 或审计降级结果覆盖首轮更可信快照。
                prev_snap = valid_snapshots[ctx.name]
                if pass_index == 1 or _should_upgrade_snapshot(
                    prev_snap,
                    checked,
                    new_stop_reason=res.stop_reason,
                ):
                    write_prediction_atomic(ctx.answer_path, checked)
                    valid_snapshots[ctx.name] = checked
                else:
                    checked = prev_snap

                ledger = ctx.budget.get_scenario_ledger(ctx.name)
                final_res = ScenarioResult(
                    scenario=ctx.name,
                    prediction=checked,
                    model=FIXED_MODEL_NAME,
                    status=res.status,
                    stop_reason=res.stop_reason,
                    elapsed_seconds=cumulative_elapsed[ctx.name],
                    stage_seconds=dict(cumulative_stages[ctx.name]),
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
                    stage_seconds=dict(cumulative_stages[ctx.name]),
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
