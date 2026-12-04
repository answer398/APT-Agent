"""阶段 3.4：LangGraph 工作流状态定义（仅保留轻量游标、ID 与预算计数，不存放整库或长消息历史）。"""

from __future__ import annotations

from typing import Any, Literal, TypedDict

RouteAfterFetch = Literal["seed", "trace", "audit"]
RouteAfterSeeds = Literal["seed", "trace", "audit"]
RouteAfterPop = Literal["retrieve", "audit"]
RouteAfterAudit = Literal["seed", "trace", "export"]


class RunState(TypedDict, total=False):
    run_id: str
    scenario_id: str
    build_id: str
    feature_version: str
    phase: str

    # 阶段 2 种子分页游标与当前批次（支持多批次受控并发波次）轻量状态
    seed_cursor: dict[str, Any]
    current_seed_batch_ids: list[int]
    current_seed_batches: list[dict[str, Any]]
    seed_batch_output: dict[str, Any] | None

    # 阶段 3 溯源当前任务（支持跨子图多任务并发波次）与单步轻量状态
    current_task_id: int | None
    current_graph_id: int | None
    current_task_ids: list[int]
    current_candidate_ids: list[int]
    current_query_id: str | None
    trace_step_output: dict[str, Any] | None
    trace_batch_outputs: list[dict[str, Any]] | None
    trace_steps_done: int
    max_trace_steps: int

    # 阶段 4 审计轮次、反馈去重与独立审计结果
    audit_round: int
    audit_status: str
    audit_summary: dict[str, Any]
    audit_agent_output: dict[str, Any] | None
    audit_requery_keys: list[str]
    audit_reseed_keys: list[str]
    pending_reseed_requests: list[dict[str, Any]]
    audit_history: list[dict[str, Any]]
    audit_attack_steps: list[dict[str, Any]]
    audit_report_path: str | None

    # 预算保护与路由
    initial_remaining_calls: int
    remaining_calls: int
    budget_run_id: str
    stop_reason: str | None
    next_route: str

    # 汇总与导出路径
    exported_prediction_path: str | None
    attack_graph_path: str | None
    stats: dict[str, Any]
    warnings: list[str]
