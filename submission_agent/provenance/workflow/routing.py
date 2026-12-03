"""阶段 3.4：LangGraph 确定性条件路由（严禁使用 LLM 自由字符串作为节点名称）。"""

from __future__ import annotations

from submission_agent.provenance.workflow.state import (
    RouteAfterAudit,
    RouteAfterFetch,
    RouteAfterPop,
    RouteAfterSeeds,
    RunState,
)


def after_fetch(state: RunState) -> RouteAfterFetch:
    route = state.get("next_route")
    if route in ("seed", "trace", "audit"):
        return route  # type: ignore[return-value]
    if state.get("current_seed_batch_ids"):
        return "seed"
    return "audit"


def after_seeds(state: RunState) -> RouteAfterSeeds:
    route = state.get("next_route")
    if route in ("seed", "trace", "audit"):
        return route  # type: ignore[return-value]
    return "trace"


def after_pop(state: RunState) -> RouteAfterPop:
    route = state.get("next_route")
    if route in ("retrieve", "audit"):
        return route  # type: ignore[return-value]
    if state.get("current_task_id") is not None:
        return "retrieve"
    return "audit"


def after_audit(state: RunState) -> RouteAfterAudit:
    route = state.get("next_route")
    if route in ("seed", "trace", "export"):
        return route  # type: ignore[return-value]
    return "export"
