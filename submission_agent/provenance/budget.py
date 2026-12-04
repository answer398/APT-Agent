"""容器级全局时间与费用预算管理（所有场景与 Agent 共享同一账本）。"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from submission_agent.provenance.config import BudgetConfig, ModelConfig


@dataclass(frozen=True)
class BudgetAllocation:
    scenario: str
    pass_index: int
    cost_limit_cny: float
    wall_limit_seconds: float
    deadline_monotonic: float
    max_model_calls: int


@dataclass(frozen=True)
class Reservation:
    reservation_id: str
    scenario: str
    estimated_cost_cny: float
    created_at: float


@dataclass
class ScenarioLedger:
    model_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    reasoning_tokens: int = 0
    known_cost_cny: float = 0.0
    estimated_cost_cny: float = 0.0
    usage_complete: bool = True
    has_missing_usage: bool = False


class BudgetExhaustedError(RuntimeError):
    """全局或单场景预算耗尽时抛出。"""


class BudgetManager:
    """线程安全的全局时间与费用账本，支持注入 mock clock 以便单元测试。"""

    def __init__(
        self,
        budget_config: BudgetConfig,
        model_config: ModelConfig,
        clock: Callable[[], float] | None = None,
        run_id: str | None = None,
    ) -> None:
        self._budget = budget_config
        self._model = model_config
        self._clock = clock or time.monotonic
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self._start_time = self._clock()
        self._lock = threading.Lock()

        self._known_cost_cny = 0.0
        self._unsettled_estimated_cost_cny = 0.0
        self._active_reservations: dict[str, Reservation] = {}
        self._scenarios: dict[str, ScenarioLedger] = {}
        self._scenario_call_caps: dict[str, int] = {}

    @property
    def clock(self) -> Callable[[], float]:
        return self._clock

    @property
    def elapsed_wall_seconds(self) -> float:
        return max(0.0, self._clock() - self._start_time)

    @property
    def soft_deadline_monotonic(self) -> float:
        return self._start_time + self._budget.global_soft_wall_seconds

    @property
    def hard_deadline_monotonic(self) -> float:
        return self._start_time + self._budget.global_hard_wall_seconds

    def remaining_soft_wall_seconds(self) -> float:
        return max(0.0, self.soft_deadline_monotonic - self._clock())

    def remaining_hard_wall_seconds(self) -> float:
        return max(0.0, self.hard_deadline_monotonic - self._clock())

    def committed_cost_cny(self) -> float:
        with self._lock:
            reserved_active = sum(r.estimated_cost_cny for r in self._active_reservations.values())
            return self._known_cost_cny + self._unsettled_estimated_cost_cny + reserved_active

    def remaining_soft_cost_cny(self) -> float:
        return max(0.0, self._budget.global_soft_cost_cny - self.committed_cost_cny())

    def remaining_hard_cost_cny(self) -> float:
        return max(0.0, self._budget.global_hard_cost_cny - self.committed_cost_cny())

    def estimate_call_cost_cny(self, estimated_prompt_tokens: int, max_output_tokens: int) -> float:
        prompt_cost = (max(0, estimated_prompt_tokens) * self._model.input_cny_per_million) / 1_000_000.0
        output_cost = (max(0, max_output_tokens) * self._model.output_cny_per_million) / 1_000_000.0
        return prompt_cost + output_cost

    def compute_actual_cost_cny(self, prompt_tokens: int, completion_tokens: int) -> float:
        # completion_tokens 已包含网关报告的输出总量，不再额外叠加 reasoning_tokens。
        return (
            max(0, prompt_tokens) * self._model.input_cny_per_million
            + max(0, completion_tokens) * self._model.output_cny_per_million
        ) / 1_000_000.0

    def allocate_scenario(
        self,
        scenario: str,
        remaining_scenarios: int,
        pass_index: int = 1,
    ) -> BudgetAllocation:
        """按全局剩余软预算和剩余场景数动态分配单场景额度。"""
        count = max(1, remaining_scenarios)
        now = self._clock()
        rem_cost = self.remaining_soft_cost_cny()
        rem_wall = self.remaining_soft_wall_seconds()

        if pass_index == 1:
            reserve_cost = self._budget.global_soft_cost_cny * self._budget.second_pass_fraction
            reserve_wall = self._budget.global_soft_wall_seconds * self._budget.second_pass_fraction
            usable_cost = max(0.0, rem_cost - reserve_cost)
            usable_wall = max(0.0, rem_wall - reserve_wall)
            # 当剩余软预算低于二轮保留线时，仍把剩余预算按场景平分，避免首轮饿死。
            if usable_cost == 0.0 and rem_cost > 0.0:
                usable_cost = rem_cost
            if usable_wall == 0.0 and rem_wall > 0.0:
                usable_wall = rem_wall
        else:
            usable_cost = rem_cost
            usable_wall = rem_wall

        per_cost = usable_cost / count
        per_wall = usable_wall / count
        with self._lock:
            ledger = self._scenarios.setdefault(scenario, ScenarioLedger())
            base_calls = self._budget.max_model_calls_per_scenario
            if pass_index == 1 or base_calls == 0:
                effective_call_cap = base_calls
                pass_call_budget = base_calls
            else:
                extra_calls = max(8, base_calls // 2)
                effective_call_cap = ledger.model_calls + extra_calls
                pass_call_budget = extra_calls
            self._scenario_call_caps[scenario] = effective_call_cap
            already_spent = ledger.known_cost_cny + ledger.estimated_cost_cny
        # 二轮配额是在一轮已消耗基础上追加的新增预算上限，避免 reserve 按累计费用误判超限。
        effective_cost_cap = per_cost if pass_index == 1 else (already_spent + per_cost)
        return BudgetAllocation(
            scenario=scenario,
            pass_index=pass_index,
            cost_limit_cny=effective_cost_cap,
            wall_limit_seconds=per_wall,
            deadline_monotonic=now + per_wall,
            max_model_calls=pass_call_budget,
        )

    def effective_timeout(
        self,
        requested_timeout: float,
        scenario_deadline: float | None = None,
    ) -> float:
        """计算不越过场景局部截止时间和全局软截止时间的单次超时。"""
        now = self._clock()
        remaining = self.soft_deadline_monotonic - now
        if scenario_deadline is not None:
            remaining = min(remaining, scenario_deadline - now)
        if remaining <= 0.0:
            return 0.0
        return min(requested_timeout, remaining)

    def reserve(
        self,
        scenario: str,
        estimated_cost_cny: float,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
    ) -> Reservation:
        """在发起模型调用前原子预留额度；超限时抛出 BudgetExhaustedError。"""
        now = self._clock()
        if now >= self.soft_deadline_monotonic:
            raise BudgetExhaustedError("全局软时间预算已耗尽")
        if scenario_deadline is not None and now >= scenario_deadline:
            raise BudgetExhaustedError(f"场景 {scenario} 时间预算已耗尽")

        est = max(0.0, float(estimated_cost_cny))
        with self._lock:
            ledger = self._scenarios.setdefault(scenario, ScenarioLedger())
            call_cap = self._scenario_call_caps.get(
                scenario, self._budget.max_model_calls_per_scenario
            )
            if call_cap > 0 and ledger.model_calls >= call_cap:
                raise BudgetExhaustedError(f"场景 {scenario} 达到单场景调用上限 {call_cap}")

            reserved_active = sum(r.estimated_cost_cny for r in self._active_reservations.values())
            projected_global = self._known_cost_cny + self._unsettled_estimated_cost_cny + reserved_active + est
            if projected_global > self._budget.global_soft_cost_cny + 1e-12:
                raise BudgetExhaustedError("全局软费用预算不足")

            if scenario_cost_cap is not None:
                scenario_active = sum(
                    r.estimated_cost_cny
                    for r in self._active_reservations.values()
                    if r.scenario == scenario
                )
                scenario_spent = ledger.known_cost_cny + ledger.estimated_cost_cny + scenario_active
                if scenario_spent + est > scenario_cost_cap + 1e-12:
                    raise BudgetExhaustedError(f"场景 {scenario} 费用配额不足")

            ledger.model_calls += 1
            res = Reservation(
                reservation_id=uuid.uuid4().hex[:12],
                scenario=scenario,
                estimated_cost_cny=est,
                created_at=now,
            )
            self._active_reservations[res.reservation_id] = res
            return res

    def settle(
        self,
        reservation: Reservation,
        prompt_tokens: int | None,
        completion_tokens: int | None,
        reasoning_tokens: int | None = None,
        usage_complete: bool = True,
    ) -> float:
        """按真实 usage 结算预留；若无 usage 则保守保留预估额度并标记不完整。"""
        with self._lock:
            self._active_reservations.pop(reservation.reservation_id, None)
            ledger = self._scenarios.setdefault(reservation.scenario, ScenarioLedger())

            if (
                usage_complete
                and prompt_tokens is not None
                and completion_tokens is not None
                and prompt_tokens >= 0
                and completion_tokens >= 0
            ):
                actual_cost = self.compute_actual_cost_cny(prompt_tokens, completion_tokens)
                self._known_cost_cny += actual_cost
                ledger.input_tokens += prompt_tokens
                ledger.output_tokens += completion_tokens
                if reasoning_tokens is not None and reasoning_tokens >= 0:
                    ledger.reasoning_tokens += reasoning_tokens
                ledger.known_cost_cny += actual_cost
                return actual_cost

            # 失败、超时或网关未返回 usage：保守保留预估额度，标记 usage_complete=False
            self._unsettled_estimated_cost_cny += reservation.estimated_cost_cny
            ledger.estimated_cost_cny += reservation.estimated_cost_cny
            ledger.usage_complete = False
            ledger.has_missing_usage = True
            return reservation.estimated_cost_cny

    def get_scenario_ledger(self, scenario: str) -> ScenarioLedger:
        with self._lock:
            ledger = self._scenarios.get(scenario)
            if ledger is None:
                return ScenarioLedger()
            return ScenarioLedger(
                model_calls=ledger.model_calls,
                input_tokens=ledger.input_tokens,
                output_tokens=ledger.output_tokens,
                reasoning_tokens=ledger.reasoning_tokens,
                known_cost_cny=ledger.known_cost_cny,
                estimated_cost_cny=ledger.estimated_cost_cny,
                usage_complete=ledger.usage_complete,
                has_missing_usage=ledger.has_missing_usage,
            )

    def snapshot(self) -> dict[str, float | int]:
        with self._lock:
            reserved_active = sum(r.estimated_cost_cny for r in self._active_reservations.values())
            return {
                "elapsed_wall_seconds": round(self.elapsed_wall_seconds, 4),
                "remaining_soft_wall_seconds": round(self.remaining_soft_wall_seconds(), 4),
                "known_cost_cny": round(self._known_cost_cny, 6),
                "unsettled_estimated_cost_cny": round(self._unsettled_estimated_cost_cny, 6),
                "active_reserved_cost_cny": round(reserved_active, 6),
                "remaining_soft_cost_cny": round(
                    max(
                        0.0,
                        self._budget.global_soft_cost_cny
                        - (self._known_cost_cny + self._unsettled_estimated_cost_cny + reserved_active),
                    ),
                    6,
                ),
                "total_model_calls": sum(s.model_calls for s in self._scenarios.values()),
            }
