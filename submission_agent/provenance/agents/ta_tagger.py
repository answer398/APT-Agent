"""阶段 4.2b：专职后置 LLM TA 战术标注与代表证据精选模块（TaTaggerAgent）。

设计原则：
1. 在独立 Audit Agent 完成全局去误报并锁定最终确认的 ATTACK 边之后运行；
2. 仅接收已确认、通过确定性硬校验且非阻断的 ATTACK 边时间线（上下文体积仅 ~3–6K 字符，单次调用约 5–8s），
   将 LLM 全部注意力聚焦于 MITRE ATT&CK 战术精准拆解与每 TA Top-3 核心物理证据挑选；
3. 所有返回的 edge_id 与 physical_id 均做严格确定性集合校验，越界项自动剥离；
4. 若预算不足、模型不可用或调用失败，优雅回退至 Audit Agent 产出的原始 attack_steps，不影响导出链路。
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from submission_agent.provenance.agents.model_client import ModelClient
from submission_agent.provenance.audit.models import AuditReport
from submission_agent.provenance.config import FIXED_MODEL_NAME, AppConfig
from submission_agent.provenance.normalization.fields import enrich_compact_command_attrs
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore

PROMPT_PATH = Path(__file__).resolve().parent / "prompts" / "ta_tagger.md"
_PROMPT_VERSION_RE = re.compile(r"prompt_version:\s*([A-Za-z0-9_.-]+)")
_TACTIC_RE = re.compile(r"^TA\d{4}$")

ConfidenceType = Literal["HIGH", "MEDIUM", "LOW"]


class TaAssignment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tactic: str = Field(min_length=4)
    edge_ids: list[int] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    confidence: ConfidenceType = "HIGH"
    description: str = Field(min_length=1)

    @field_validator("tactic", mode="before")
    @classmethod
    def _norm_tactic(cls, v: Any) -> str:
        s = str(v or "").strip().upper()
        if _TACTIC_RE.fullmatch(s) and int(s[2:]) < 200:
            return s
        return "UNKNOWN"

    @field_validator("confidence", mode="before")
    @classmethod
    def _norm_conf(cls, v: Any) -> Any:
        if not isinstance(v, str):
            return v
        u = v.strip().upper()
        if u in ("CRITICAL", "VERY_HIGH", "HIGH"):
            return "HIGH"
        if u in ("MED", "MODERATE", "MEDIUM"):
            return "MEDIUM"
        if u in ("VERY_LOW", "LOW"):
            return "LOW"
        return u

    @field_validator("edge_ids", mode="before")
    @classmethod
    def _norm_edges(cls, v: Any) -> list[int]:
        if v is None:
            return []
        return sorted({int(x) for x in v})

    @field_validator("evidence_ids", mode="before")
    @classmethod
    def _norm_ev(cls, v: Any) -> list[str]:
        if v is None:
            return []
        out: list[str] = []
        seen: set[str] = set()
        for item in v:
            s = str(item).strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
        return out


class TaTaggerOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1)
    tactic_assignments: list[TaAssignment] = Field(default_factory=list)


@dataclass
class TaTaggerRunRecord:
    scenario_id: str
    run_id: str
    model: str
    prompt_version: str
    ok: bool = False
    skipped: bool = False
    skip_reason: str | None = None
    model_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0
    cost_cny: float = 0.0
    usage_complete: bool = True
    summary: str = ""
    tactic_assignments: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0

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


def load_ta_tagger_prompt() -> tuple[str, str]:
    text = PROMPT_PATH.read_text(encoding="utf-8").strip()
    m = _PROMPT_VERSION_RE.search(text)
    version = m.group(1) if m else "ta-tagger-v1"
    return text, version


_TA_ATTR_ALLOWLIST = frozenset(
    {
        "command_line",
        "parent_command_line",
        "file_path",
        "image",
        "prior_file_write",
        "sni",
        "subject",
        "issuer",
        "san",
        "dst_ip",
        "dst_port",
        "src_ip",
        "proto",
        "user",
        "session_type",
        "logon_type",
        "decoded_command",
        "uri",
        "http_method",
    }
)


def _compact_attrs(attrs: dict[str, Any] | None) -> dict[str, Any]:
    if not attrs:
        return {}
    out: dict[str, Any] = {}
    for k, v in attrs.items():
        if v is None or v == "" or k not in _TA_ATTR_ALLOWLIST:
            continue
        if isinstance(v, str) and len(v) > 180:
            out[k] = v[:180] + "...[truncated]"
        else:
            out[k] = v
    enrich_compact_command_attrs(attrs, out, max_len=200)
    return out


class TaTaggerAgent:
    """专职后置 LLM TA 战术标注与代表证据精选器。"""

    def __init__(
        self,
        *,
        repo: ProvenanceRepository,
        run_store: RunStore,
        model_client: ModelClient,
        config: AppConfig,
        run_id: str,
        valid_physical_ids: set[str] | None = None,
    ) -> None:
        self._repo = repo
        self._store = run_store
        self._client = model_client
        self._config = config
        self._run_id = run_id
        self._valid_pids = valid_physical_ids
        self._system_prompt, self._prompt_version = load_ta_tagger_prompt()

    @property
    def prompt_version(self) -> str:
        return self._prompt_version

    def _collect_confirmed_attack_context(
        self,
        *,
        det_report: AuditReport,
        audit_attack_steps: list[dict[str, Any]] | None = None,
    ) -> tuple[dict[str, Any], set[int], dict[int, set[str]]]:
        """收集审计后最终确认的 ATTACK 边时间线与每边经过硬校验的可导出物理证据。"""
        graphs_raw = [g for g in self._store.list_graphs(self._run_id) if g["status"] != "MERGED"]
        decision_stages = self._store.list_decision_stages(self._run_id)
        audit_verified_eids: set[int] = set()
        for iss in self._store.list_audit_issues(self._run_id):
            if str(iss.get("action") or "").upper() in ("PROMOTE_TO_ATTACK", "ACCEPT") and str(
                iss.get("status") or ""
            ).upper() in ("APPLIED", "ACCEPTED"):
                for eid in iss.get("edge_ids") or []:
                    audit_verified_eids.add(int(eid))

        seed_eids: set[int] = {int(g["seed_edge_id"]) for g in graphs_raw}
        attack_eids: set[int] = set()
        edge_reasons: dict[int, str] = {}
        causal_eids: set[int] = set()
        verified_non_seed: set[int] = set()
        compact_links: list[dict[str, Any]] = []

        for g in graphs_raw:
            gid = int(g["graph_id"])
            for m in self._store.list_graph_members(gid):
                if str(m["role"]) != "ATTACK":
                    continue
                eid = int(m["edge_id"])
                attack_eids.add(eid)
                if eid not in edge_reasons and m.get("reason"):
                    edge_reasons[eid] = str(m["reason"])[:160]
                dec_id = m.get("decision_id")
                dec_stage = decision_stages.get(int(dec_id), "") if dec_id is not None else ""
                if dec_stage in ("trace", "audit_agent"):
                    verified_non_seed.add(eid)
            for lk in self._store.list_causal_links(gid):
                fe = int(lk["from_edge_id"])
                te = int(lk["to_edge_id"])
                causal_eids.add(fe)
                causal_eids.add(te)
                compact_links.append(
                    {
                        "from_edge_id": fe,
                        "to_edge_id": te,
                        "type": str(lk["link_type"]),
                        "strength": str(lk["strength"]),
                    }
                )

        unverified_isolated_seeds = {
            eid
            for eid in attack_eids
            if eid in seed_eids
            and eid not in causal_eids
            and eid not in verified_non_seed
            and eid not in audit_verified_eids
        }
        blocked_eids = {int(e) for e in det_report.blocked_edge_ids}
        confirmed_eids = (attack_eids - unverified_isolated_seeds) - blocked_eids

        exportable_by_edge: dict[int, list[dict[str, Any]]] = {}
        exportable_pids_by_edge: dict[int, set[str]] = {}
        for dec in det_report.evidence_decisions:
            if not dec.exportable or dec.edge_id not in confirmed_eids:
                continue
            pid = str(dec.physical_id or "").strip()
            if not pid:
                continue
            if self._valid_pids is not None and pid not in self._valid_pids:
                continue
            exportable_pids_by_edge.setdefault(dec.edge_id, set()).add(pid)
            exportable_by_edge.setdefault(dec.edge_id, []).append(
                {
                    "physical_id": pid,
                    "role": str(dec.role or ""),
                    "source": str(dec.source or ""),
                }
            )

        edges_map = self._repo.get_edges_batch(sorted(confirmed_eids), include_evidence=False)
        ent_ids: set[int] = set()
        for ed in edges_map.values():
            ent_ids.add(int(ed["subject_id"]))
            ent_ids.add(int(ed["object_id"]))
            if ed.get("host_id") is not None:
                ent_ids.add(int(ed["host_id"]))
        entities_map = self._repo.get_entities_batch(sorted(ent_ids))

        def _ent_label(eid: int | None) -> str | None:
            if eid is None:
                return None
            ent = entities_map.get(int(eid))
            if ent is None:
                return None
            return str(ent.get("display_name") or ent.get("canonical_key") or eid)

        ordered_eids = sorted(
            confirmed_eids,
            key=lambda e: (
                edges_map.get(e, {}).get("start_us") is None,
                int(edges_map.get(e, {}).get("start_us") or 0),
                e,
            ),
        )
        timeline: list[dict[str, Any]] = []
        for eid in ordered_eids:
            ed = edges_map.get(eid)
            if ed is None:
                continue
            evs = exportable_by_edge.get(eid, [])
            # 优先展示 DIRECT，每边最多 3 条保持轻量（~5–8s 极速完成）
            evs.sort(key=lambda x: (0 if x["role"].upper() == "DIRECT" else 1, x["physical_id"]))
            timeline.append(
                {
                    "edge_id": eid,
                    "relation": str(ed["relation"]),
                    "host": _ent_label(ed.get("host_id")),
                    "subject": _ent_label(ed.get("subject_id")),
                    "object": _ent_label(ed.get("object_id")),
                    "start_us": ed.get("start_us"),
                    "attrs": _compact_attrs(ed.get("attrs")),
                    "exportable_evidence": evs[:3],
                }
            )

        filtered_links = [
            lk
            for lk in compact_links
            if lk["from_edge_id"] in confirmed_eids and lk["to_edge_id"] in confirmed_eids
        ][:40]
        ref_steps = [
            {
                "tactic": str(s.get("tactic") or "UNKNOWN"),
                "edge_ids": [int(e) for e in (s.get("edge_ids") or []) if int(e) in confirmed_eids],
                "description": str(s.get("description") or "")[:160],
            }
            for s in (audit_attack_steps or [])
            if any(int(e) in confirmed_eids for e in (s.get("edge_ids") or []))
        ]

        payload: dict[str, Any] = {
            "scenario_id": det_report.scenario_id,
            "confirmed_attack_edge_count": len(timeline),
            "confirmed_attack_timeline": timeline,
            "causal_links": filtered_links,
            "audit_initial_steps_reference": ref_steps,
        }
        return payload, confirmed_eids, exportable_pids_by_edge

    def run(
        self,
        *,
        det_report: AuditReport,
        audit_attack_steps: list[dict[str, Any]] | None = None,
        remaining_calls: int = 1,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
        output_path: Path | None = None,
    ) -> tuple[TaTaggerRunRecord, list[dict[str, Any]] | None]:
        """执行专职 TA 战术标注；成功时返回规范化 attack_steps 列表，跳过或失败返回 None 以回退。"""
        t0 = time.monotonic()
        record = TaTaggerRunRecord(
            scenario_id=det_report.scenario_id,
            run_id=self._run_id,
            model=FIXED_MODEL_NAME,
            prompt_version=self._prompt_version,
        )

        if remaining_calls <= 0 or not self._client.is_available:
            record.skipped = True
            record.skip_reason = "NO_CALLS_OR_CLIENT"
            record.elapsed_seconds = round(time.monotonic() - t0, 3)
            return record, None

        if scenario_deadline is not None and (scenario_deadline - time.monotonic()) < 8.0:
            record.skipped = True
            record.skip_reason = "INSUFFICIENT_DEADLINE_HEADROOM"
            record.elapsed_seconds = round(time.monotonic() - t0, 3)
            return record, None

        payload, confirmed_eids, exportable_pids_by_edge = self._collect_confirmed_attack_context(
            det_report=det_report,
            audit_attack_steps=audit_attack_steps,
        )
        if not confirmed_eids:
            record.skipped = True
            record.skip_reason = "NO_CONFIRMED_ATTACK_EDGES"
            record.elapsed_seconds = round(time.monotonic() - t0, 3)
            return record, None

        messages = [
            {"role": "system", "content": self._system_prompt},
            {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
        ]
        resp = self._client.complete_json(
            scenario=det_report.scenario_id,
            messages=messages,
            schema=TaTaggerOutput,
            max_tokens=None,
            reasoning_effort=None,
            scenario_deadline=scenario_deadline,
            scenario_cost_cap=scenario_cost_cap,
            stage="ta_tagger",
        )
        record.model_calls = int(resp.usage.api_calls)
        record.prompt_tokens = int(resp.usage.prompt_tokens or 0)
        record.completion_tokens = int(resp.usage.completion_tokens or 0)
        record.reasoning_tokens = int(resp.usage.reasoning_tokens or 0)
        record.cost_cny = round(float(resp.usage.cost_cny or 0.0), 6)
        record.usage_complete = bool(resp.usage.usage_complete)

        if not resp.ok or resp.parsed is None:
            record.warnings.append(f"ta_tagger_failed: {resp.error or 'unknown'}")
            record.elapsed_seconds = round(time.monotonic() - t0, 3)
            if output_path is not None:
                record.write_json(output_path)
            return record, None

        parsed = TaTaggerOutput.model_validate(resp.parsed)
        record.summary = parsed.summary

        steps_out: list[dict[str, Any]] = []
        all_valid_pids = {pid for pids in exportable_pids_by_edge.values() for pid in pids}
        for idx, item in enumerate(parsed.tactic_assignments, start=1):
            if item.tactic == "UNKNOWN":
                continue
            valid_eids = [eid for eid in item.edge_ids if eid in confirmed_eids]
            if not valid_eids:
                continue
            step_valid_pids = {
                pid for eid in valid_eids for pid in exportable_pids_by_edge.get(eid, set())
            }
            clean_pids = [pid for pid in item.evidence_ids if pid in step_valid_pids]
            if not clean_pids:
                clean_pids = [pid for pid in item.evidence_ids if pid in all_valid_pids]
            steps_out.append(
                {
                    "step_id": f"TA_S{idx}",
                    "tactic": item.tactic,
                    "edge_ids": valid_eids,
                    "evidence_ids": clean_pids[:3],
                    "confidence": item.confidence,
                    "description": item.description,
                }
            )

        record.tactic_assignments = steps_out
        record.ok = bool(steps_out)
        if not steps_out:
            record.warnings.append("ta_tagger_empty_valid_steps_fallback_to_audit")
        record.elapsed_seconds = round(time.monotonic() - t0, 3)
        if output_path is not None:
            record.write_json(output_path)
        return record, (steps_out if steps_out else None)
