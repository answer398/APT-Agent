"""Stage 3：可自主调工具查证的独立审计官与 MITRE ATT&CK 战术定标器（旗舰模型 glm-5.3）。"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from submission_agent.provenance.agents.model_client import ModelClient, is_fatal_stop_error
from submission_agent.provenance.config import AppConfig
from submission_agent.provenance.investigation.investigator import (
    InvestigationDossier,
    ToolCallItem,
)
from submission_agent.provenance.investigation.panorama import PanoramaBriefing
from submission_agent.provenance.investigation.toolbox import InvestigationToolbox
from submission_agent.provenance.storage.repository import ProvenanceRepository

_PROMPT_PATH = Path(__file__).resolve().parent / "prompts" / "verifying_audit.md"
_VALID_TACTICS = frozenset(
    {f"TA00{i:02d}" for i in range(1, 12)} | {"TA0040", "TA0112", "UNKNOWN"}
)
_SHARED_OS_HUB_BASENAMES = frozenset(
    {
        "svchost.exe",
        "services.exe",
        "explorer.exe",
        "winlogon.exe",
        "lsass.exe",
        "csrss.exe",
        "smss.exe",
        "wininit.exe",
        "systemd",
        "init",
        "dbus-daemon",
        "sshd",
    }
)


class AuditedAttackStep(BaseModel):
    model_config = ConfigDict(extra="ignore")
    step_id: str = "S1"
    tactic: str = "UNKNOWN"
    edge_ids: list[int] = Field(default_factory=list)
    key_evidence_ids: list[str] = Field(default_factory=list)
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

    @field_validator("key_evidence_ids", mode="before")
    @classmethod
    def _norm_pids(cls, v: Any) -> list[str]:
        if not isinstance(v, list):
            return []
        out: list[str] = []
        seen: set[str] = set()
        for x in v:
            s = str(x or "").strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
        return out[:3]


class VerifyingAuditTurnOutput(BaseModel):
    model_config = ConfigDict(extra="ignore")
    thought: str = ""
    done: bool = False
    tool_calls: list[ToolCallItem] = Field(default_factory=list)
    verdict: Literal["ATTACK_FOUND", "BENIGN_NO_ATTACK"] = "ATTACK_FOUND"
    summary: str = ""
    confirmed_attack_edge_ids: list[int] = Field(default_factory=list)
    attack_steps: list[AuditedAttackStep] = Field(default_factory=list)
    removed_reasons: list[str] = Field(default_factory=list)

    @field_validator("verdict", mode="before")
    @classmethod
    def _norm_verdict(cls, v: Any) -> str:
        s = str(v or "").strip().upper()
        if s in ("BENIGN", "BENIGN_NO_ATTACK", "NO_ATTACK", "CLEAN", "NONE"):
            return "BENIGN_NO_ATTACK"
        return "ATTACK_FOUND"

    @field_validator("confirmed_attack_edge_ids", mode="before")
    @classmethod
    def _norm_confirmed(cls, v: Any) -> list[int]:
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


@dataclass
class VerifiedAuditResult:
    scenario_id: str
    verdict: str = "ATTACK_FOUND"
    summary: str = ""
    confirmed_attack_edge_ids: list[int] = field(default_factory=list)
    attack_steps: list[dict[str, Any]] = field(default_factory=list)
    removed_reasons: list[str] = field(default_factory=list)
    turns_used: int = 0
    tool_calls_executed: int = 0
    model_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0
    cost_cny: float = 0.0
    usage_complete: bool = True
    skipped_model: bool = False
    stop_reason: str = "COMPLETE"
    elapsed_seconds: float = 0.0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "verdict": self.verdict,
            "summary": self.summary,
            "confirmed_attack_edge_ids": self.confirmed_attack_edge_ids,
            "attack_steps": self.attack_steps,
            "removed_reasons": self.removed_reasons,
            "turns_used": self.turns_used,
            "tool_calls_executed": self.tool_calls_executed,
            "model_calls": self.model_calls,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "reasoning_tokens": self.reasoning_tokens,
            "cost_cny": round(self.cost_cny, 6),
            "usage_complete": self.usage_complete,
            "skipped_model": self.skipped_model,
            "stop_reason": self.stop_reason,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "warnings": self.warnings,
        }


class VerifyingAuditor:
    """独立上下文 + 工具核查权 + 精准 TA Top-3 定标审计官（主力 glm-5.3）。"""

    def __init__(
        self,
        *,
        repo: ProvenanceRepository,
        model_client: ModelClient,
        toolbox: InvestigationToolbox,
        config: AppConfig,
    ) -> None:
        self._repo = repo
        self._client = model_client
        self._toolbox = toolbox
        self._config = config
        self._system_prompt = _PROMPT_PATH.read_text(encoding="utf-8")

    def _build_dossier_brief(self, dossier: InvestigationDossier) -> tuple[str, set[int]]:
        """将调查官案卷物化为带物理证据 ID 与原文预览的独立审计包（绝不传入调查官自由思考过程）。"""
        proposed_ids = dossier.proposed_edge_ids
        if not proposed_ids:
            text = (
                f"=== INVESTIGATOR DOSSIER ===\n"
                f"Verdict: {dossier.verdict} | Summary: {dossier.summary}\n"
                f"Proposed attack edges: 0\n"
                f"Refuted leads: {json.dumps(dossier.refuted_leads, ensure_ascii=False)}"
            )
            return text, set()

        lines_all, valid_eids, _ = self._toolbox._format_edges_batch(proposed_ids)
        line_by_eid: dict[int, str] = {}
        for ln in lines_all:
            head = ln.split(" | ", 1)[0].strip()
            if head.startswith("E") and head[1:].isdigit():
                line_by_eid[int(head[1:])] = ln

        edges_map = self._repo.get_edges_batch(sorted(valid_eids), include_evidence=True, evidence_per_edge=4)
        out: list[str] = [
            "=== INVESTIGATOR DOSSIER (Independent Review Required) ===",
            f"Investigator Verdict: {dossier.verdict} | Summary: {dossier.summary} | ProposedEdges={len(valid_eids)}",
        ]
        if dossier.refuted_leads:
            out.append("Refuted leads: " + "; ".join(dossier.refuted_leads[:8]))

        out.append("")
        out.append("## Proposed Attack Steps & Evidence IDs:")
        preview_pids: list[tuple[int, str]] = []
        for st in dossier.attack_steps:
            st_eids = [e for e in st.edge_ids if e in valid_eids]
            if not st_eids:
                continue
            out.append(f"### {st.step_id} [{st.tactic}] ({st.confidence}) host={st.host or '-'}: {st.description}")
            for eid in st_eids:
                ln = line_by_eid.get(eid, f"E{eid}")
                evs = edges_map.get(eid, {}).get("evidence") or []
                direct_pids = [ev["physical_id"] for ev in evs if str(ev.get("role")) == "DIRECT"][:2]
                if not direct_pids:
                    direct_pids = [ev["physical_id"] for ev in evs[:2]]
                pid_tag = f" [DIRECT_PIDS: {', '.join(direct_pids)}]" if direct_pids else ""
                out.append(f"  {ln}{pid_tag}")
                if direct_pids and len(preview_pids) < 10:
                    preview_pids.append((eid, direct_pids[0]))

        # 附少量高代表性原文预览（最多 8 条 × 260 字节），辅助审计官直接核验
        if preview_pids:
            out.append("")
            out.append("## Sample Raw Evidence Previews:")
            for eid, pid in preview_pids[:8]:
                rec = self._repo.get_raw_record(pid, max_bytes=260)
                if rec:
                    raw_s = str(rec.get("raw_text") or "").replace("\r", " ").replace("\n", " ").strip()[:240]
                    out.append(f"  E{eid} ({pid}, {rec['filepath']}:{rec['record_index']}): {raw_s}")

        return "\n".join(out), valid_eids

    def run(
        self,
        panorama: PanoramaBriefing,
        dossier: InvestigationDossier,
        *,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
        max_verify_rounds: int = 2,
        clock: Any = time.monotonic,
    ) -> VerifiedAuditResult:
        t0 = clock()
        res = VerifiedAuditResult(scenario_id=panorama.scenario_id)

        if not self._client.is_available:
            res.skipped_model = True
            res.stop_reason = "AUDIT_MODEL_UNAVAILABLE"
            res.warnings.append(self._client.unavailable_reason or "model unavailable")
            # 降级：原样保留调查官案卷
            self._fallback_from_dossier(res, dossier)
            res.elapsed_seconds = round(clock() - t0, 3)
            return res

        dossier_text, dossier_eids = self._build_dossier_brief(dossier)
        allowed_eids: set[int] = set(panorama.referenced_edge_ids) | set(self._toolbox.seen_edge_ids) | dossier_eids

        messages: list[dict[str, str]] = [
            {"role": "system", "content": self._system_prompt},
            {
                "role": "user",
                "content": (
                    f"{panorama.text}\n\n"
                    f"{dossier_text}\n\n"
                    "请独立审计以上案卷：对照全景简报核查是否存在误报、漏报主机/阶段、断链或纯良性场景。"
                    f"如有任何疑点可发起最多 {max_verify_rounds} 轮只读工具核查（每轮最多 5 个工具）；"
                    "若证据已经充分则直接输出最终裁决 JSON（done=true），精准给出 confirmed_attack_edge_ids 与按战术拆解的 attack_steps（含 key_evidence_ids Top-3）。"
                ),
            },
        ]

        total_turns = max(1, max_verify_rounds + 1)
        seen_sigs: set[str] = set()
        finalized = False

        for turn in range(1, total_turns + 1):
            now = clock()
            force_done = (turn == total_turns) or (
                scenario_deadline is not None and (scenario_deadline - now) < 35.0
            )
            if force_done and turn > 1:
                messages.append(
                    {
                        "role": "user",
                        "content": "请立即停止工具查询并输出最终审计裁决 JSON（done=true）。",
                    }
                )

            resp = self._client.complete_json(
                scenario=panorama.scenario_id,
                messages=messages,
                max_tokens=None,
                reasoning_effort=None,
                schema=VerifyingAuditTurnOutput,
                scenario_deadline=scenario_deadline,
                scenario_cost_cap=scenario_cost_cap,
                stage="audit",
            )
            res.model_calls += int(resp.usage.api_calls)
            if resp.usage.prompt_tokens is not None:
                res.prompt_tokens += int(resp.usage.prompt_tokens)
            if resp.usage.completion_tokens is not None:
                res.completion_tokens += int(resp.usage.completion_tokens)
            if resp.usage.reasoning_tokens is not None:
                res.reasoning_tokens += int(resp.usage.reasoning_tokens)
            res.cost_cny += float(resp.usage.cost_cny or 0.0)
            res.usage_complete = res.usage_complete and resp.usage.usage_complete

            if not resp.ok or resp.parsed is None:
                err_msg = resp.error or "audit parse failed"
                res.warnings.append(f"audit turn {turn}: {err_msg}")
                res.stop_reason = f"AUDIT_MODEL_ERROR: {err_msg[:80]}"
                if is_fatal_stop_error(err_msg) or turn == total_turns:
                    break
                continue

            res.turns_used += 1
            parsed = (
                resp.parsed
                if isinstance(resp.parsed, VerifyingAuditTurnOutput)
                else VerifyingAuditTurnOutput.model_validate(resp.parsed)
            )

            if parsed.done or force_done or not parsed.tool_calls:
                self._apply_final_audit(res, parsed, allowed_eids)
                finalized = True
                res.stop_reason = "COMPLETE"
                break

            # 执行审计官的补充查证工具调用
            assistant_compact = {
                "thought": parsed.thought[:160],
                "done": False,
                "tool_calls": [{"tool": tc.tool, "args": tc.args} for tc in parsed.tool_calls[:5]],
            }
            messages.append(
                {"role": "assistant", "content": json.dumps(assistant_compact, ensure_ascii=False, separators=(",", ":"))}
            )
            tool_outputs: list[str] = []
            for tc in parsed.tool_calls[:5]:
                sig = f"{tc.tool}:{json.dumps(tc.args, sort_keys=True, ensure_ascii=False)}"
                if sig in seen_sigs:
                    tool_outputs.append(f"[TOOL {tc.tool} SKIPPED: 已查过]")
                    continue
                seen_sigs.add(sig)
                tres = self._toolbox.execute(tc.tool, tc.args)
                res.tool_calls_executed += 1
                allowed_eids.update(tres.edge_ids)
                tool_outputs.append(tres.render_for_prompt(max_lines=22))

            messages.append(
                {
                    "role": "user",
                    "content": (
                        f"=== 审计核查第 {turn} 轮工具结果 ===\n"
                        + "\n\n".join(tool_outputs)
                        + "\n\n请基于最新事实给出最终审计裁决 JSON（done=true），若仍有关键缺口可再做最后 1 轮核查。"
                    ),
                }
            )

        if not finalized:
            res.skipped_model = res.turns_used == 0
            self._fallback_from_dossier(res, dossier)

        res.elapsed_seconds = round(clock() - t0, 3)
        return res

    def _apply_final_audit(
        self,
        res: VerifiedAuditResult,
        parsed: VerifyingAuditTurnOutput,
        allowed_eids: set[int],
    ) -> None:
        """确定性校验审计官输出的全部 edge_id 与 physical_id（零幻觉过滤）。"""
        # 收集所有候选确认边，并按数据库真实存在性做双重核验
        cand_eids: list[int] = []
        seen: set[int] = set()
        for eid in parsed.confirmed_attack_edge_ids:
            if eid not in seen:
                seen.add(eid)
                cand_eids.append(eid)
        for st in parsed.attack_steps:
            for eid in st.edge_ids:
                if eid not in seen:
                    seen.add(eid)
                    cand_eids.append(eid)

        if parsed.verdict == "BENIGN_NO_ATTACK" and not cand_eids:
            res.verdict = "BENIGN_NO_ATTACK"
            res.summary = parsed.summary or parsed.thought or "经核查未发现真实攻击"
            res.confirmed_attack_edge_ids = []
            res.attack_steps = []
            res.removed_reasons = parsed.removed_reasons[:12]
            return

        # 仅保留真实存在于当前事实库且属于本轮可见集合的边
        existing_map = self._repo.get_edges_batch(
            [e for e in cand_eids if e in allowed_eids],
            include_evidence=True,
            evidence_per_edge=8,
        )
        valid_confirmed = [e for e in cand_eids if e in existing_map]
        # 通用确定性生命周期补全：为每个已确认攻击 SPAWN 派生出的非共享系统宿主子进程，自动附带其精确同实例 TERMINATE 边
        # （仅补入 confirmed_attack_edge_ids，不污染 TA Top-3 evidence_ids）。
        valid_confirmed = self._attach_confirmed_process_terminates(valid_confirmed, existing_map)
        valid_set = set(valid_confirmed)

        # 为每条已确认边构建合法 physical_id 集合，过滤掉越界/幻觉 key_evidence_ids
        pids_by_edge: dict[int, set[str]] = {
            eid: {str(ev["physical_id"]) for ev in (ed.get("evidence") or [])}
            for eid, ed in existing_map.items()
        }

        # 按战术去重合并（每个战术至多一个条目），并确保 TERMINATE 边不挤占 TA Top-3 evidence_ids
        merged_by_tactic: dict[str, dict[str, Any]] = {}
        tactic_order: list[str] = []
        for idx, st in enumerate(parsed.attack_steps, start=1):
            st_eids = [e for e in st.edge_ids if e in valid_set]
            if not st_eids:
                continue
            # 将非 TERMINATE 核心边排在前面，防止 TERMINATE 挤占 TA Top-3
            non_term_eids = [
                e for e in st_eids if str((existing_map.get(e) or {}).get("relation") or "") != "TERMINATE"
            ]
            term_eids = [
                e for e in st_eids if str((existing_map.get(e) or {}).get("relation") or "") == "TERMINATE"
            ]
            ordered_st_eids = non_term_eids + term_eids
            ta_source_eids = non_term_eids if non_term_eids else ordered_st_eids

            step_allowed_pids: set[str] = set()
            for e in ta_source_eids:
                step_allowed_pids.update(pids_by_edge.get(e, set()))
            valid_key_pids = [p for p in st.key_evidence_ids if p in step_allowed_pids]
            if not valid_key_pids:
                for e in ta_source_eids:
                    evs = existing_map.get(e, {}).get("evidence") or []
                    d_pids = [str(ev["physical_id"]) for ev in evs if str(ev.get("role")) == "DIRECT"]
                    pick = d_pids[0] if d_pids else (str(evs[0]["physical_id"]) if evs else None)
                    if pick and pick not in valid_key_pids:
                        valid_key_pids.append(pick)
                        if len(valid_key_pids) >= 3:
                            break

            tactic_key = st.tactic
            if tactic_key == "UNKNOWN" and not non_term_eids:
                continue
            if tactic_key not in merged_by_tactic:
                tactic_order.append(tactic_key)
                merged_by_tactic[tactic_key] = {
                    "step_id": st.step_id or f"S{idx}",
                    "tactic": tactic_key,
                    "edge_ids": list(ordered_st_eids),
                    "evidence_ids": list(valid_key_pids[:3]),
                    "confidence": st.confidence,
                    "description": st.description,
                }
            else:
                cur = merged_by_tactic[tactic_key]
                cur_set = set(cur["edge_ids"])
                for e in ordered_st_eids:
                    if e not in cur_set:
                        cur["edge_ids"].append(e)
                        cur_set.add(e)
                for p in valid_key_pids:
                    if p not in cur["evidence_ids"] and len(cur["evidence_ids"]) < 3:
                        cur["evidence_ids"].append(p)
                if st.confidence == "HIGH":
                    cur["confidence"] = "HIGH"

        cleaned_steps = [
            {**merged_by_tactic[tk], "step_id": f"S{i}"}
            for i, tk in enumerate(tactic_order, start=1)
        ]

        res.verdict = "ATTACK_FOUND" if valid_confirmed else "BENIGN_NO_ATTACK"
        res.summary = parsed.summary or parsed.thought
        res.confirmed_attack_edge_ids = valid_confirmed
        res.attack_steps = cleaned_steps
        res.removed_reasons = parsed.removed_reasons[:12]

    def _attach_confirmed_process_terminates(
        self,
        confirmed_eids: list[int],
        existing_map: dict[int, dict[str, Any]],
    ) -> list[int]:
        """为已确认攻击 SPAWN 派生出的具体进程实例确定性补全其精确同实体 TERMINATE 边。"""
        if not confirmed_eids:
            return confirmed_eids
        out = list(confirmed_eids)
        out_set = set(out)
        child_proc_ids: list[int] = []
        for eid in confirmed_eids:
            ed = existing_map.get(eid)
            if ed and str(ed.get("relation") or "") == "SPAWN":
                child_proc_ids.append(int(ed["object_id"]))
        if not child_proc_ids:
            return out

        ent_map = self._repo.get_entities_batch(sorted(set(child_proc_ids)))
        for pid_ent in child_proc_ids:
            ent = ent_map.get(pid_ent)
            if not ent or ent.get("type") != "PROCESS":
                continue
            base = str(ent.get("display_name") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
            if base in _SHARED_OS_HUB_BASENAMES:
                continue
            rows = self._repo._conn.execute(
                "SELECT edge_id FROM edges WHERE relation = 'TERMINATE' AND subject_id = ? LIMIT 2;",
                (pid_ent,),
            ).fetchall()
            for r in rows:
                teid = int(r["edge_id"])
                if teid not in out_set:
                    out_set.add(teid)
                    out.append(teid)
        return out

    def _fallback_from_dossier(
        self,
        res: VerifiedAuditResult,
        dossier: InvestigationDossier,
    ) -> None:
        """当审计模型不可用/超时时，安全降级采用调查官已核验边（绝不编造）。"""
        cand = dossier.proposed_edge_ids
        if not cand:
            res.verdict = "BENIGN_NO_ATTACK"
            res.summary = dossier.summary or "无确认攻击边"
            return
        existing_map = self._repo.get_edges_batch(cand, include_evidence=True, evidence_per_edge=6)
        valid_eids = [e for e in cand if e in existing_map]
        valid_eids = self._attach_confirmed_process_terminates(valid_eids, existing_map)
        res.verdict = "ATTACK_FOUND" if valid_eids else "BENIGN_NO_ATTACK"
        res.summary = f"[audit fallback] {dossier.summary}"
        res.confirmed_attack_edge_ids = valid_eids
        steps_out: list[dict[str, Any]] = []
        for idx, st in enumerate(dossier.attack_steps, start=1):
            st_eids = [e for e in st.edge_ids if e in existing_map]
            if not st_eids:
                continue
            pids: list[str] = []
            for e in st_eids:
                evs = existing_map[e].get("evidence") or []
                if evs:
                    p = str(evs[0]["physical_id"])
                    if p not in pids:
                        pids.append(p)
                if len(pids) >= 3:
                    break
            steps_out.append(
                {
                    "step_id": st.step_id or f"S{idx}",
                    "tactic": st.tactic,
                    "edge_ids": st_eids,
                    "evidence_ids": pids[:3],
                    "confidence": st.confidence,
                    "description": st.description,
                }
            )
        res.attack_steps = steps_out
