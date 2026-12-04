"""阶段 3.4：LangGraph StateGraph 编排与 SqliteSaver 断点恢复入口。"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph

from submission_agent.provenance.agents.model_client import ModelClient
from submission_agent.provenance.config import AppConfig, load_config
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.workflow import routing
from submission_agent.provenance.workflow.nodes import WorkflowRuntime, make_nodes
from submission_agent.provenance.workflow.state import RunState

WORKFLOW_NODES: tuple[str, ...] = (
    "init_run",
    "rank_and_fetch_seeds",
    "seed_agent",
    "commit_seeds",
    "pop_trace_task",
    "retrieve_context",
    "trace_agent",
    "commit_trace",
    "audit_tools",
    "audit_agent",
    "commit_audit",
    "export_prediction",
)


def build_workflow(
    runtime: WorkflowRuntime,
    checkpointer: Any | None = None,
    *,
    interrupt_before: list[str] | None = None,
) -> Any:
    """按开发文档 3.4 节骨架构建并编译 LangGraph StateGraph。"""
    nodes = make_nodes(runtime)
    g = StateGraph(RunState)
    for name in WORKFLOW_NODES:
        g.add_node(name, nodes[name])

    g.add_edge(START, "init_run")
    g.add_edge("init_run", "rank_and_fetch_seeds")
    g.add_conditional_edges(
        "rank_and_fetch_seeds",
        routing.after_fetch,
        {
            "seed": "seed_agent",
            "trace": "pop_trace_task",
            "audit": "audit_tools",
        },
    )
    g.add_edge("seed_agent", "commit_seeds")
    g.add_conditional_edges(
        "commit_seeds",
        routing.after_seeds,
        {
            "seed": "rank_and_fetch_seeds",
            "trace": "pop_trace_task",
            "audit": "audit_tools",
        },
    )
    g.add_conditional_edges(
        "pop_trace_task",
        routing.after_pop,
        {
            "retrieve": "retrieve_context",
            "audit": "audit_tools",
        },
    )
    g.add_edge("retrieve_context", "trace_agent")
    g.add_edge("trace_agent", "commit_trace")
    g.add_edge("commit_trace", "pop_trace_task")
    g.add_edge("audit_tools", "audit_agent")
    g.add_edge("audit_agent", "commit_audit")
    g.add_conditional_edges(
        "commit_audit",
        routing.after_audit,
        {
            "seed": "rank_and_fetch_seeds",
            "trace": "pop_trace_task",
            "export": "export_prediction",
        },
    )
    g.add_edge("export_prediction", END)
    return g.compile(checkpointer=checkpointer, interrupt_before=interrupt_before)


def run_scenario_workflow(
    db_path: Path,
    run_db_path: Path,
    checkpoint_path: Path,
    *,
    model_client: ModelClient,
    run_id: str,
    config: AppConfig | None = None,
    feature_version: str | None = None,
    max_seed_candidates: int = 32,
    max_trace_steps: int = 24,
    remaining_calls: int | None = None,
    scenario_deadline: float | None = None,
    scenario_cost_cap: float | None = None,
    prediction_output_path: Path | None = None,
    valid_physical_ids: set[str] | None = None,
    resume: bool = False,
    interrupt_before: list[str] | None = None,
    clock: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """执行或恢复单场景 LangGraph 阶段 2—4 工作流（含 C2 受控并发与 25/50/25 时间护栏）。"""
    cfg = config or load_config()
    eff_feature_ver = feature_version or cfg.detection.feature_version
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)

    with ProvenanceRepository(db_path, busy_timeout_ms=cfg.storage.busy_timeout_ms) as repo:
        with RunStore(run_db_path, busy_timeout_ms=cfg.storage.busy_timeout_ms) as run_store:
            meta = repo.meta
            rt_kwargs: dict[str, Any] = {}
            if clock is not None:
                rt_kwargs["clock"] = clock
            runtime = WorkflowRuntime(
                db_path=db_path,
                repo=repo,
                run_store=run_store,
                model_client=model_client,
                config=cfg,
                run_id=run_id,
                feature_version=eff_feature_ver,
                max_seed_candidates=max_seed_candidates,
                max_trace_steps=max_trace_steps,
                scenario_deadline=scenario_deadline,
                scenario_cost_cap=scenario_cost_cap,
                prediction_output_path=prediction_output_path,
                valid_physical_ids=valid_physical_ids,
                **rt_kwargs,
            )

            with SqliteSaver.from_conn_string(str(checkpoint_path)) as saver:
                saver.setup()
                app = build_workflow(runtime, saver, interrupt_before=interrupt_before)
                lg_config: dict[str, Any] = {
                    "configurable": {"thread_id": run_id},
                    "recursion_limit": cfg.budget.graph_recursion_limit,
                }

                if resume:
                    # 恢复时先清理未提交的 RUNNING 任务，并传 None 继续上次中断节点，避免覆盖已保存状态
                    runtime.get_state_manager().recover()
                    existing = app.get_state(lg_config)
                    if existing and existing.next:
                        result = app.invoke(None, lg_config)
                    elif existing and existing.values:
                        result = dict(existing.values)
                    else:
                        resume = False

                if not resume:
                    eff_calls = (
                        int(remaining_calls)
                        if remaining_calls is not None
                        else cfg.budget.max_model_calls_per_scenario
                    )
                    init_state: RunState = {
                        "run_id": run_id,
                        "scenario_id": meta.get("scenario_id", "unknown"),
                        "build_id": meta.get("build_id", "unknown"),
                        "feature_version": eff_feature_ver,
                        "phase": "start",
                        "seed_cursor": {"offset": 0, "batch_index": 0},
                        "current_seed_batches": [],
                        "current_task_ids": [],
                        "audit_round": 0,
                        "audit_requery_keys": [],
                        "audit_reseed_keys": [],
                        "pending_reseed_requests": [],
                        "audit_history": [],
                        "audit_attack_steps": [],
                        "initial_remaining_calls": eff_calls,
                        "remaining_calls": eff_calls,
                        "budget_run_id": run_id,
                        "trace_steps_done": 0,
                        "max_trace_steps": max_trace_steps,
                        "stop_reason": None,
                        "warnings": [],
                        "stats": {},
                    }
                    result = app.invoke(init_state, lg_config)

    return dict(result)
