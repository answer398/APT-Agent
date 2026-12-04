"""Stage 2B：假设驱动的自主 DFIR 调查官 Agent（批量 JSON 工具调度 + 紧凑上下文管理）。"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from submission_agent.provenance.agents.model_client import ModelClient, is_fatal_stop_error
from submission_agent.provenance.config import AppConfig
from submission_agent.provenance.investigation.panorama import PanoramaBriefing
from submission_agent.provenance.investigation.toolbox import InvestigationToolbox

_PROMPT_PATH = Path(__file__).resolve().parent / "prompts" / "investigator.md"
_VALID_TACTICS = frozenset(
    {f"TA00{i:02d}" for i in range(1, 12)} | {"TA0040", "TA0112", "UNKNOWN"}
)


class ToolCallItem(BaseModel):
    model_config = ConfigDict(extra="ignore")
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)


class ProposedAttackStep(BaseModel):
    model_config = ConfigDict(extra="ignore")
    step_id: str = "S1"
    host: str = ""
    tactic: str = "UNKNOWN"
    edge_ids: list[int] = Field(default_factory=list)
    confidence: Literal["LOW", "MEDIUM", "HIGH"] = "HIGH"
    description: str = ""

    @field_validator("tactic", mode="before")
    @classmethod
    def _norm_tactic(cls, v: Any) -> str:
        s = str(v or "UNKNOWN").strip().upper()
        return s if s in _VALID_TACTICS else "UNKNOWN"

    @field_validator("confidence", mode="before")
    @classmethod
    def _norm_conf(cls, v: Any) -> str:
        s = str(v or "HIGH").strip().upper()
        return s if s in ("LOW", "MEDIUM", "HIGH") else "MEDIUM"

    @field_validator("edge_ids", mode="before")
    @classmethod
    def _norm_eids(cls, v: Any) -> list[int]:
        if not isinstance(v, list):
            return []
        out: list[int] = []
        seen: set[int] = set()
        for x in v:
            if isinstance(x, bool):
                continue
            val: int | None = None
            if isinstance(x, int):
                val = x
            elif isinstance(x, str):
                s = x.strip().lstrip("Ee#")
                if s.isdigit():
                    val = int(s)
            if val is not None and val > 0 and val not in seen:
                seen.add(val)
                out.append(val)
        return out


class InvestigatorTurnOutput(BaseModel):
    model_config = ConfigDict(extra="ignore")
    thought: str = ""
    done: bool = False
    tool_calls: list[ToolCallItem] = Field(default_factory=list)
    working_hypotheses: list[str] = Field(default_factory=list)
    verdict: Literal["ATTACK_FOUND", "BENIGN_NO_ATTACK"] = "ATTACK_FOUND"
    summary: str = ""
    attack_steps: list[ProposedAttackStep] = Field(default_factory=list)
    refuted_leads: list[str] = Field(default_factory=list)

    @field_validator("verdict", mode="before")
    @classmethod
    def _norm_verdict(cls, v: Any) -> str:
        s = str(v or "").strip().upper()
        if s in ("BENIGN", "BENIGN_NO_ATTACK", "NO_ATTACK", "CLEAN", "NONE"):
            return "BENIGN_NO_ATTACK"
        return "ATTACK_FOUND"


@dataclass
class InvestigationDossier:
    scenario_id: str
    verdict: str = "ATTACK_FOUND"
    summary: str = ""
    attack_steps: list[ProposedAttackStep] = field(default_factory=list)
    refuted_leads: list[str] = field(default_factory=list)
    turns_used: int = 0
    tool_calls_executed: int = 0
    model_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0
    cost_cny: float = 0.0
    usage_complete: bool = True
    stop_reason: str = "COMPLETE"
    elapsed_seconds: float = 0.0
    warnings: list[str] = field(default_factory=list)

    @property
    def proposed_edge_ids(self) -> list[int]:
        out: list[int] = []
        seen: set[int] = set()
        for st in self.attack_steps:
            for eid in st.edge_ids:
                if eid not in seen:
                    seen.add(eid)
                    out.append(eid)
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "verdict": self.verdict,
            "summary": self.summary,
            "attack_steps": [st.model_dump(mode="json") for st in self.attack_steps],
            "refuted_leads": self.refuted_leads,
            "turns_used": self.turns_used,
            "tool_calls_executed": self.tool_calls_executed,
            "model_calls": self.model_calls,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "reasoning_tokens": self.reasoning_tokens,
            "cost_cny": round(self.cost_cny, 6),
            "usage_complete": self.usage_complete,
            "stop_reason": self.stop_reason,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "warnings": self.warnings,
        }


class AutonomousInvestigator:
    """基于全景简报与 8-Tool DFIR 工具箱的多轮自主调查官。"""

    def __init__(
        self,
        *,
        model_client: ModelClient,
        toolbox: InvestigationToolbox,
        config: AppConfig,
    ) -> None:
        self._client = model_client
        self._toolbox = toolbox
        self._config = config
        self._system_prompt = _PROMPT_PATH.read_text(encoding="utf-8")

    def run(
        self,
        panorama: PanoramaBriefing,
        *,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
        max_turns: int = 8,
        max_tools_per_turn: int = 6,
        audit_reserve_seconds: float = 90.0,
        clock: Any = time.monotonic,
    ) -> InvestigationDossier:
        t0 = clock()
        dossier = InvestigationDossier(scenario_id=panorama.scenario_id)
        self._toolbox.seen_edge_ids.update(panorama.referenced_edge_ids)

        if not self._client.is_available:
            dossier.stop_reason = "MODEL_UNAVAILABLE"
            dossier.warnings.append(self._client.unavailable_reason or "model unavailable")
            dossier.elapsed_seconds = clock() - t0
            return dossier

        # 若为高复杂度多主机场景，允许更深 2 轮调查；默认始终使用 deepseek-v4.1-flash (low) 以护航 21 场景总成本，
        # 仅在 >=6 台主机均出现定向高危规则的超大跨主机攻防时才动用旗舰模型
        eff_max_turns = max(2, min(max_turns + (2 if panorama.is_complex_scenario else 0), 12))
        stage_name = (
            "investigate_complex"
            if (panorama.targeted_high_rule_hosts >= 6 and panorama.has_cross_host_signals)
            else "investigate"
        )

        messages: list[dict[str, str]] = [
            {"role": "system", "content": self._system_prompt},
            {
                "role": "user",
                "content": (
                    f"{panorama.text}\n\n"
                    f"请先分析上述全景简报：列出关键嫌疑线索并立即调用工具深入追查前因后果与跨主机关联"
                    f"（最多 {eff_max_turns} 轮，每轮最多 {max_tools_per_turn} 个并行工具调用）。"
                    "若全场景明显无异常线索，也请至少做 1 轮关键核查确认后再下 BENIGN_NO_ATTACK 结论。"
                ),
            },
        ]

        inv_deadline = (
            (scenario_deadline - audit_reserve_seconds)
            if scenario_deadline is not None
            else None
        )
        seen_tool_sigs: set[str] = set()
        consecutive_errors = 0

        for turn in range(1, eff_max_turns + 1):
            now = clock()
            force_finalize = False
            if inv_deadline is not None and now >= inv_deadline - 18.0:
                force_finalize = True
            if turn == eff_max_turns:
                force_finalize = True

            if force_finalize and turn > 1:
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "【收束指令】已达本阶段轮次或时间上限，请停止调用工具，立即输出最终 JSON"
                            "（done=true），完整汇总全部已证实攻击步骤的 edge_ids（或 BENIGN_NO_ATTACK）。"
                        ),
                    }
                )

            # 滑动压缩早期超长历史，保持上下文紧凑（<= ~65K 字符）
            self._compact_messages_if_needed(messages, max_total_chars=65000)

            call_deadline = scenario_deadline
            if inv_deadline is not None and not force_finalize:
                # 留出至少 22s 给本轮完成，绝不侵占核心 Audit 预留窗口
                call_deadline = min(scenario_deadline, max(inv_deadline, now + 22.0)) if scenario_deadline else inv_deadline

            resp = self._client.complete_json(
                scenario=panorama.scenario_id,
                messages=messages,
                max_tokens=None,
                reasoning_effort=None,
                schema=InvestigatorTurnOutput,
                scenario_deadline=call_deadline,
                scenario_cost_cap=scenario_cost_cap,
                stage=stage_name,  # type: ignore[arg-type]
            )
            dossier.model_calls += int(resp.usage.api_calls)
            if resp.usage.prompt_tokens is not None:
                dossier.prompt_tokens += int(resp.usage.prompt_tokens)
            if resp.usage.completion_tokens is not None:
                dossier.completion_tokens += int(resp.usage.completion_tokens)
            if resp.usage.reasoning_tokens is not None:
                dossier.reasoning_tokens += int(resp.usage.reasoning_tokens)
            dossier.cost_cny += float(resp.usage.cost_cny or 0.0)
            dossier.usage_complete = dossier.usage_complete and resp.usage.usage_complete

            if not resp.ok or resp.parsed is None:
                err_msg = resp.error or "investigator parse failed"
                dossier.warnings.append(f"turn {turn}: {err_msg}")
                if is_fatal_stop_error(err_msg):
                    dossier.stop_reason = "INVESTIGATOR_BUDGET_OR_DEADLINE"
                    break
                consecutive_errors += 1
                if consecutive_errors >= 2:
                    dossier.stop_reason = "INVESTIGATOR_ERROR"
                    break
                continue

            consecutive_errors = 0
            dossier.turns_used += 1
            parsed = (
                resp.parsed
                if isinstance(resp.parsed, InvestigatorTurnOutput)
                else InvestigatorTurnOutput.model_validate(resp.parsed)
            )

            # 追加精简助手回复（仅保留结构化摘要，避免上下文膨胀）
            assistant_compact = {
                "thought": parsed.thought[:160],
                "done": parsed.done,
                "tool_calls": [{"tool": tc.tool, "args": tc.args} for tc in parsed.tool_calls[:max_tools_per_turn]],
            }
            if parsed.done:
                assistant_compact["verdict"] = parsed.verdict
                assistant_compact["steps"] = len(parsed.attack_steps)
            messages.append(
                {"role": "assistant", "content": json.dumps(assistant_compact, ensure_ascii=False, separators=(",", ":"))}
            )

            # 若模型决定交卷，或者已被要求收束，或者没有给出任何工具调用
            if parsed.done or force_finalize or not parsed.tool_calls:
                dossier.verdict = parsed.verdict
                dossier.summary = parsed.summary or parsed.thought
                dossier.attack_steps = self._sanitize_steps(parsed.attack_steps)
                dossier.refuted_leads = parsed.refuted_leads[:12]
                if not dossier.attack_steps and dossier.verdict == "ATTACK_FOUND":
                    dossier.verdict = "BENIGN_NO_ATTACK"
                dossier.stop_reason = "COMPLETE" if parsed.done else "MAX_TURNS_OR_TIME_FINALIZED"
                break

            # 执行本轮批量工具调用（去重重复查询）
            tool_outputs: list[str] = []
            executed_this_turn = 0
            for tc in parsed.tool_calls[:max_tools_per_turn]:
                sig = f"{tc.tool}:{json.dumps(tc.args, sort_keys=True, ensure_ascii=False)}"
                if sig in seen_tool_sigs:
                    tool_outputs.append(f"[TOOL {tc.tool} SKIPPED: 相同参数查询已执行过，请换参数或直接收束结论]")
                    continue
                seen_tool_sigs.add(sig)
                res = self._toolbox.execute(tc.tool, tc.args)
                dossier.tool_calls_executed += 1
                executed_this_turn += 1
                tool_outputs.append(res.render_for_prompt(max_lines=25))

            if executed_this_turn == 0:
                messages.append(
                    {
                        "role": "user",
                        "content": "本轮工具调用均与先前重复。请基于已有证据直接收束并输出最终 JSON（done=true），或发起全新的未查线索查询。",
                    }
                )
            else:
                remaining_turns = eff_max_turns - turn
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"=== 第 {turn} 轮工具查证结果（剩余最多 {remaining_turns} 轮）===\n"
                            + "\n\n".join(tool_outputs)
                            + "\n\n请基于以上新证据更新假设：若仍有断链/未查主机/未核实可疑点则继续批量调工具，若已完整闭环或确认无攻击则输出 done=true 交卷。"
                        ),
                    }
                )

        dossier.elapsed_seconds = round(clock() - t0, 3)
        return dossier

    def _sanitize_steps(self, steps: list[ProposedAttackStep]) -> list[ProposedAttackStep]:
        """过滤幻觉 edge_id，仅保留确实在全景简报或工具结果中见过的合法整数边。"""
        seen_valid = self._toolbox.seen_edge_ids
        cleaned: list[ProposedAttackStep] = []
        for idx, st in enumerate(steps, start=1):
            valid_eids = [eid for eid in st.edge_ids if eid in seen_valid]
            if not valid_eids:
                continue
            cleaned.append(
                ProposedAttackStep(
                    step_id=st.step_id or f"S{idx}",
                    host=st.host,
                    tactic=st.tactic,
                    edge_ids=valid_eids,
                    confidence=st.confidence,
                    description=st.description,
                )
            )
        return cleaned

    @staticmethod
    def _compact_messages_if_needed(messages: list[dict[str, str]], *, max_total_chars: int) -> None:
        """保留 system + 首轮全景 + 最近 4 条完整交互，对较早的工具输出做轻量截断防上下文膨胀。"""
        total = sum(len(m.get("content", "")) for m in messages)
        if total <= max_total_chars or len(messages) <= 6:
            return
        # 仅压缩索引 [2 .. len-4) 的早期工具结果消息
        for i in range(2, max(2, len(messages) - 4)):
            if messages[i].get("role") == "user":
                content = messages[i]["content"]
                if len(content) > 2200:
                    messages[i]["content"] = content[:2000] + "\n... [earlier tool output compacted]"
                    total = sum(len(m.get("content", "")) for m in messages)
                    if total <= max_total_chars:
                        break
