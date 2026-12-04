"""V6 混合主动调查主流程编排器：Panorama (2A) -> AutonomousInvestigator (2B) -> VerifyingAuditor (3) -> Stage 4 硬校验导出。"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from submission_agent.provenance.agents.model_client import ModelClient
from submission_agent.provenance.agents.ta_tagger import TaTaggerAgent
from submission_agent.provenance.audit.deterministic import (
    DeterministicAuditor,
    write_audit_report_atomic,
)
from submission_agent.provenance.audit.exporter import (
    StorylineExporter,
    write_json_atomic,
    write_prediction_snapshot_safe,
)
from submission_agent.provenance.config import FIXED_MODEL_NAME, AppConfig
from submission_agent.provenance.investigation.auditor import VerifyingAuditor
from submission_agent.provenance.investigation.investigator import AutonomousInvestigator
from submission_agent.provenance.investigation.panorama import build_scenario_panorama
from submission_agent.provenance.investigation.toolbox import InvestigationToolbox
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore


def run_investigative_workflow(
    db_path: Path,
    run_db_path: Path,
    *,
    model_client: ModelClient,
    run_id: str,
    config: AppConfig,
    feature_version: str | None = None,
    scenario_deadline: float | None = None,
    scenario_cost_cap: float | None = None,
    prediction_output_path: Path | None = None,
    valid_physical_ids: set[str] | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """执行单场景 V6 混合主动调查工作流，返回与 legacy 工作流兼容的状态字典。"""
    fv = feature_version or config.detection.feature_version
    wf_dir = run_db_path.parent
    wf_dir.mkdir(parents=True, exist_ok=True)
    stage_seconds = {"seed": 0.0, "trace": 0.0, "audit": 0.0}

    repo = ProvenanceRepository(db_path, busy_timeout_ms=config.storage.busy_timeout_ms)
    run_store = RunStore(run_db_path, busy_timeout_ms=config.storage.busy_timeout_ms)
    try:
        scenario_id = repo.meta.get("scenario_id") or db_path.parent.name
        build_id = repo.meta.get("build_id") or "unknown"
        run_store.init_run(
            run_id=run_id,
            scenario_id=scenario_id,
            build_id=build_id,
            feature_version=fv,
            config_hash=config.config_hash(),
        )

        # Stage 2A: 全场景确定性全景简报（纯 SQL，<0.5s）
        t_pan = clock()
        panorama = build_scenario_panorama(
            db_path,
            feature_version=fv,
            busy_timeout_ms=config.storage.busy_timeout_ms,
            max_chars=config.workflow.panorama_max_chars,
        )
        stage_seconds["seed"] = round(clock() - t_pan, 4)
        (wf_dir / "panorama.txt").write_text(panorama.text + "\n", encoding="utf-8")

        # Stage 2B: 自主调查官（多轮批量只读 Tool-Use）
        t_inv = clock()
        toolbox = InvestigationToolbox(repo, feature_version=fv, trace_config=config.trace)
        total_avail = (
            max(0.0, scenario_deadline - t_inv) if scenario_deadline is not None else 600.0
        )
        audit_reserve = min(
            max(config.budget.min_audit_reserve_seconds, total_avail * 0.30),
            total_avail * 0.45,
        )
        investigator = AutonomousInvestigator(
            model_client=model_client,
            toolbox=toolbox,
            config=config,
        )
        dossier = investigator.run(
            panorama,
            scenario_deadline=scenario_deadline,
            scenario_cost_cap=scenario_cost_cap,
            max_turns=config.workflow.investigator_max_turns,
            max_tools_per_turn=config.workflow.investigator_max_tools_per_turn,
            audit_reserve_seconds=audit_reserve,
            clock=clock,
        )
        stage_seconds["trace"] = round(clock() - t_inv, 4)
        write_json_atomic(wf_dir / "dossier.json", dossier.to_dict())

        # Stage 3: 可查证独立审计官 + MITRE 战术定标（旗舰 glm-5.3）
        t_aud = clock()
        audit_toolbox = InvestigationToolbox(repo, feature_version=fv, trace_config=config.trace)
        audit_toolbox.seen_edge_ids.update(toolbox.seen_edge_ids)
        auditor = VerifyingAuditor(
            repo=repo,
            model_client=model_client,
            toolbox=audit_toolbox,
            config=config,
        )
        audit_res = auditor.run(
            panorama,
            dossier,
            scenario_deadline=scenario_deadline,
            scenario_cost_cap=scenario_cost_cap,
            max_verify_rounds=config.workflow.auditor_max_verify_rounds,
            clock=clock,
        )
        write_json_atomic(wf_dir / "audit.json", audit_res.to_dict())

        # 将审计确认边写入 run_store（stage="audit_agent"），无缝衔接 Stage 4 确定性审计与导出器
        audit_dec_id = run_store.record_decision(
            run_id=run_id,
            stage="audit_agent",
            model=FIXED_MODEL_NAME,
            prompt_version="verifying-audit-v1",
            input_refs={"scenario_id": scenario_id, "proposed_edges": len(dossier.proposed_edge_ids)},
            output={
                "verdict": audit_res.verdict,
                "confirmed_count": len(audit_res.confirmed_attack_edge_ids),
                "steps_count": len(audit_res.attack_steps),
            },
            operation_key=f"v6_audit:{run_id}",
        )
        if audit_res.confirmed_attack_edge_ids:
            run_store.create_verified_attack_graph(
                run_id=run_id,
                edge_ids=audit_res.confirmed_attack_edge_ids,
                decision_id=audit_dec_id,
                confidence="HIGH",
                reason=audit_res.summary[:120] or "verified_by_v6_auditor",
            )

        # Stage 4.1: 确定性硬校验（Label_Index + 原文 + 边映射 100% 校验）
        stop_reason = "COMPLETE"
        if audit_res.skipped_model:
            stop_reason = audit_res.stop_reason or "AUDIT_DEGRADED"
        elif dossier.stop_reason not in ("COMPLETE", "MAX_TURNS_OR_TIME_FINALIZED") and not audit_res.confirmed_attack_edge_ids:
            stop_reason = dossier.stop_reason

        det_auditor = DeterministicAuditor(
            repo,
            run_store,
            run_id=run_id,
            config=config.audit,
            feature_version=fv,
            valid_physical_ids=valid_physical_ids,
        )
        det_report = det_auditor.audit(audit_round=1, stop_reason=stop_reason, persist=True)
        write_audit_report_atomic(wf_dir / "audit_tools.json", det_report)

        # 若审计模型降级导致战术缺失且存在确认边，可选触发专职 TA Tagger 兜底定战术
        effective_steps = list(audit_res.attack_steps)
        ta_calls = 0
        ta_in = ta_out = ta_reas = 0
        ta_cost = 0.0
        ta_usage_ok = True
        has_valid_tactic = any(
            str(st.get("tactic") or "").upper() not in ("", "UNKNOWN")
            for st in effective_steps
        )
        if (
            audit_res.confirmed_attack_edge_ids
            and not has_valid_tactic
            and config.export.enable_llm_ta_tagger
            and model_client.is_available
        ):
            tagger = TaTaggerAgent(
                repo=repo,
                run_store=run_store,
                model_client=model_client,
                config=config,
                run_id=run_id,
                valid_physical_ids=valid_physical_ids,
            )
            ta_rec, tagged_steps = tagger.run(
                det_report=det_report,
                audit_attack_steps=effective_steps,
                remaining_calls=2,
                scenario_deadline=scenario_deadline,
                scenario_cost_cap=scenario_cost_cap,
                output_path=wf_dir / "ta_tagger.json",
            )
            ta_calls = int(ta_rec.model_calls)
            ta_in = int(ta_rec.prompt_tokens)
            ta_out = int(ta_rec.completion_tokens)
            ta_reas = int(ta_rec.reasoning_tokens)
            ta_cost = float(ta_rec.cost_cny)
            ta_usage_ok = bool(ta_rec.usage_complete)
            if tagged_steps:
                effective_steps = tagged_steps

        # Stage 4.3: 严格两字段导出（支持 0 攻击场景合法空预测 + 每 TA Top-3 亲和度精选）
        exporter = StorylineExporter(
            repo,
            run_store,
            run_id=run_id,
            config=config.export,
            valid_physical_ids=valid_physical_ids,
        )
        bundle = exporter.build_export_bundle(
            det_report=det_report,
            audit_attack_steps=effective_steps,
            audit_status=audit_res.verdict,
            stop_reason=stop_reason,
            persist_selected=True,
            allow_degraded_seed_fallback=False,
        )
        attack_graph_path = wf_dir / "attack_graph.json"
        write_json_atomic(attack_graph_path, bundle.attack_graph.model_dump(mode="json"))

        exported_path: str | None = None
        if prediction_output_path is not None:
            write_prediction_snapshot_safe(
                prediction_output_path,
                bundle.prediction,
                valid_physical_ids=valid_physical_ids,
                ta_evidence_limit=config.export.ta_evidence_limit,
            )
            exported_path = str(prediction_output_path)

        stage_seconds["audit"] = round(clock() - t_aud, 4)

        stats = {
            "workflow_mode": "investigative",
            "panorama_hosts": panorama.host_count,
            "panorama_high_rule_edges": panorama.high_rule_edges,
            "is_complex_scenario": panorama.is_complex_scenario,
            "investigator_turns": dossier.turns_used,
            "investigator_tool_calls": dossier.tool_calls_executed,
            "auditor_turns": audit_res.turns_used,
            "auditor_tool_calls": audit_res.tool_calls_executed,
            "total_model_calls": dossier.model_calls + audit_res.model_calls + ta_calls,
            "prompt_tokens": dossier.prompt_tokens + audit_res.prompt_tokens + ta_in,
            "completion_tokens": dossier.completion_tokens + audit_res.completion_tokens + ta_out,
            "reasoning_tokens": dossier.reasoning_tokens + audit_res.reasoning_tokens + ta_reas,
            "cost_cny": round(dossier.cost_cny + audit_res.cost_cny + ta_cost, 6),
            "usage_complete": dossier.usage_complete and audit_res.usage_complete and ta_usage_ok,
            "verdict": audit_res.verdict,
            "attack_edges": len(audit_res.confirmed_attack_edge_ids),
            "predicted_physical_ids": len(bundle.prediction.physical_id_set),
            "predicted_ta_count": len(bundle.prediction.ta_physical_ids),
            "predicted_ta_evidence": sum(len(v) for v in bundle.prediction.ta_physical_ids.values()),
            "stage_seconds": stage_seconds,
        }
        run_status = "COMPLETE" if stop_reason == "COMPLETE" else "PARTIAL"
        run_store.update_run_status(
            run_id,
            status=run_status,
            stop_reason=stop_reason,
            budget_info=stats,
        )
        # 记录工具调用日志摘要便于离线排查
        write_json_atomic(
            wf_dir / "tool_trace.json",
            {
                "investigator_calls": toolbox.call_history,
                "auditor_calls": audit_toolbox.call_history,
            },
        )
        return {
            "phase": "export_prediction",
            "stop_reason": stop_reason,
            "exported_prediction_path": exported_path,
            "attack_graph_path": str(attack_graph_path),
            "stats": stats,
        }
    finally:
        run_store.close()
        repo.close()
