"""阶段 4.2：独立 Audit Agent、结构化行动校验、受控图更新与反馈闭环控制。

Audit Agent 拥有独立 Prompt 与上下文，不继承 Trace Agent 的自由文本推理，
仅读取事实边、因果连接、确定性审计发现、原文预览与覆盖摘要；所有写操作
必须经 Python 校验后通过 RunStore 执行，且模型不可宣布 PASS 覆盖工具硬错误。
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from submission_agent.provenance.agents.model_client import ModelClient
from submission_agent.provenance.audit.deterministic import DeterministicAuditor
from submission_agent.provenance.audit.evidence import RawEvidenceVerifier
from submission_agent.provenance.audit.models import (
    AuditAction,
    AuditReport,
    AuditSeverity,
    AuditStatus,
)
from submission_agent.provenance.config import FIXED_MODEL_NAME, AppConfig, load_config
from submission_agent.provenance.detection.ranking import POOL_ORDER
from submission_agent.provenance.normalization.fields import enrich_compact_command_attrs
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore, make_task_dedup_key
from submission_agent.provenance.tracing.state_manager import TraceStateManager
from submission_agent.provenance.tracing.templates import ALL_TEMPLATES

PROMPT_PATH = Path(__file__).resolve().parent / "prompts" / "audit.md"
_PROMPT_VERSION_RE = re.compile(r"prompt_version:\s*([A-Za-z0-9_.-]+)")
_TACTIC_RE = re.compile(r"^TA\d{4}$")

ConfidenceType = Literal["HIGH", "MEDIUM", "LOW"]


class AuditAgentIssue(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = Field(min_length=1)
    severity: AuditSeverity = "MEDIUM"
    graph_id: int | None = None
    edge_ids: list[int] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    reason: str = Field(min_length=1)
    action: AuditAction
    query: dict[str, Any] = Field(default_factory=dict)

    @field_validator("severity", mode="before")
    @classmethod
    def _norm_severity(cls, v: Any) -> Any:
        if not isinstance(v, str):
            return v
        u = v.strip().upper()
        if u in ("CRITICAL", "CRIT", "SEVERE", "HIGH"):
            return "HIGH"
        if u in ("WARN", "WARNING", "MED", "MODERATE", "MEDIUM"):
            return "MEDIUM"
        if u in ("INFO", "MINOR", "LOW"):
            return "LOW"
        return u

    @field_validator("type", "reason")
    @classmethod
    def _strip_required(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("字段不能为空")
        return cleaned

    @field_validator("edge_ids", mode="before")
    @classmethod
    def _norm_edges(cls, v: Any) -> list[int]:
        if v is None:
            return []
        if not isinstance(v, list):
            raise ValueError("edge_ids 必须为列表")
        return sorted({int(x) for x in v})

    @field_validator("evidence_ids", mode="before")
    @classmethod
    def _norm_ev(cls, v: Any) -> list[str]:
        if v is None:
            return []
        if not isinstance(v, list):
            raise ValueError("evidence_ids 必须为列表")
        out: list[str] = []
        seen: set[str] = set()
        for item in v:
            s = str(item).strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
        return out


class AuditAttackStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step_id: str = Field(min_length=1)
    tactic: str = "UNKNOWN"
    edge_ids: list[int] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    confidence: ConfidenceType = "MEDIUM"
    description: str = Field(min_length=1)

    @field_validator("confidence", mode="before")
    @classmethod
    def _norm_confidence(cls, v: Any) -> Any:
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

    @field_validator("tactic")
    @classmethod
    def _norm_tactic(cls, v: str) -> str:
        cleaned = v.strip().upper()
        if cleaned == "UNKNOWN" or _TACTIC_RE.fullmatch(cleaned):
            return cleaned
        return "UNKNOWN"

    @field_validator("edge_ids", mode="before")
    @classmethod
    def _norm_step_edges(cls, v: Any) -> list[int]:
        if v is None:
            return []
        return sorted({int(x) for x in v})

    @field_validator("evidence_ids", mode="before")
    @classmethod
    def _norm_step_ev(cls, v: Any) -> list[str]:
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


class AuditAgentOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: AuditStatus = "PARTIAL"
    summary: str = Field(min_length=1)
    issues: list[AuditAgentIssue] = Field(default_factory=list)
    attack_steps: list[AuditAttackStep] = Field(default_factory=list)
    unresolved_questions: list[str] = Field(default_factory=list)

    @field_validator("verdict", mode="before")
    @classmethod
    def _norm_verdict(cls, v: Any) -> Any:
        if not isinstance(v, str):
            return v
        u = v.strip().upper()
        if u in ("PASS", "PASSED", "OK", "CLEAN", "APPROVED", "SUCCESS"):
            return "PASS"
        if u in ("FAILED", "FAIL", "FAILURE", "ERROR", "REJECT", "REJECTED", "INVALID"):
            return "FAILED"
        if u in (
            "PARTIAL",
            "NEEDS_MORE_EVIDENCE",
            "NEED_MORE_EVIDENCE",
            "INCOMPLETE",
            "WARN",
            "WARNING",
            "PENDING",
            "UNCERTAIN",
            "DEFER",
            "NEEDS_REVIEW",
        ):
            return "PARTIAL"
        return u


@dataclass
class AuditApplyResult:
    """单轮受控图更新与反馈计划结果。"""

    audit_round: int
    status: AuditStatus
    verdict_from_model: AuditStatus | None
    hard_error_override_blocked: bool = False
    removed_from_attack: int = 0
    kept_as_context: int = 0
    promoted_to_attack: int = 0
    marked_unresolved: int = 0
    accepted_issues: int = 0
    requery_enqueued: int = 0
    requery_keys_added: list[str] = field(default_factory=list)
    reseed_requests: list[dict[str, Any]] = field(default_factory=list)
    reseed_keys_added: list[str] = field(default_factory=list)
    rejected_actions: list[dict[str, Any]] = field(default_factory=list)
    attack_steps: list[dict[str, Any]] = field(default_factory=list)
    unresolved_questions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditRunRecord:
    """写入工作目录 audit.json 的完整独立审计记录。"""

    scenario_id: str
    run_id: str
    build_id: str
    audit_round: int
    model: str
    prompt_version: str
    status: AuditStatus
    stop_reason: str
    skipped_model: bool = False
    model_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0
    cost_cny: float = 0.0
    usage_complete: bool = True
    summary: str = ""
    deterministic_summary: dict[str, Any] = field(default_factory=dict)
    applied: dict[str, Any] = field(default_factory=dict)
    attack_steps: list[dict[str, Any]] = field(default_factory=list)
    unresolved_questions: list[str] = field(default_factory=list)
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


def load_audit_prompt() -> tuple[str, str]:
    text = PROMPT_PATH.read_text(encoding="utf-8").strip()
    m = _PROMPT_VERSION_RE.search(text)
    version = m.group(1) if m else "audit-v1"
    return text, version


def make_reseed_dedup_key(query: dict[str, Any]) -> str:
    """为定向补种子条件生成稳定去重键，防止重复请求相同范围。"""
    norm: dict[str, Any] = {
        "pool": str(query.get("pool") or "ALL").upper(),
        "host_id": int(query["host_id"]) if query.get("host_id") is not None else None,
        "host": str(query["host"]).strip().lower() if query.get("host") else None,
        "entity_id": int(query["entity_id"]) if query.get("entity_id") is not None else None,
        "relations": sorted({str(r).strip().upper() for r in (query.get("relations") or []) if str(r).strip()}),
        "time_start_us": int(query["time_start_us"]) if query.get("time_start_us") is not None else None,
        "time_end_us": int(query["time_end_us"]) if query.get("time_end_us") is not None else None,
    }
    raw = json.dumps(norm, sort_keys=True, separators=(",", ":"))
    return "reseed:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _compact_attrs(attrs: dict[str, Any] | None) -> dict[str, Any]:
    if not attrs:
        return {}
    out: dict[str, Any] = {}
    for k, v in attrs.items():
        if v is None or v == "":
            continue
        if isinstance(v, str) and len(v) > 200:
            out[k] = v[:200] + "...[truncated]"
        else:
            out[k] = v
    enrich_compact_command_attrs(attrs, out, max_len=240)
    return out


@dataclass
class _AuditBatchCallResult:
    """单批独立审计模型调用的线程本地结果与用量统计（不共享可变 AuditRunRecord）。"""

    parsed: AuditAgentOutput | None = None
    ok: bool = False
    error: str | None = None
    model_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0
    cost_cny: float = 0.0
    usage_complete: bool = True


class AuditAgent:
    """阶段 4.2 独立审计 Agent：独立核验、受控应用与反馈去重。"""

    def __init__(
        self,
        *,
        repo: ProvenanceRepository,
        run_store: RunStore,
        model_client: ModelClient,
        config: AppConfig,
        run_id: str,
        feature_version: str = "v1",
        valid_physical_ids: set[str] | None = None,
        max_raw_previews: int = 4,
        raw_preview_bytes: int = 220,
    ) -> None:
        self._repo = repo
        self._store = run_store
        self._client = model_client
        self._config = config
        self._run_id = run_id
        self._feature_version = feature_version
        self._valid_physical_ids = valid_physical_ids
        self._max_raw_previews = max(1, int(max_raw_previews))
        self._raw_preview_bytes = max(128, int(raw_preview_bytes))
        self._system_prompt, self._prompt_version = load_audit_prompt()
        self._state_manager = TraceStateManager(
            repo,
            run_store,
            run_id=run_id,
            config=config.trace,
        )
        self._evidence_verifier = RawEvidenceVerifier(
            repo,
            valid_physical_ids=valid_physical_ids,
            raw_max_bytes=config.audit.raw_max_bytes,
        )

    @property
    def prompt_version(self) -> str:
        return self._prompt_version

    def _prioritize_graphs_for_audit(
        self,
        det_report: AuditReport,
    ) -> tuple[
        list[dict[str, Any]],
        dict[int, list[dict[str, Any]]],
        dict[int, list[dict[str, Any]]],
        dict[int, dict[str, Any]],
        set[int],
    ]:
        """按 ATTACK 边数、硬错误、因果边数、高置信成员数与种子优先级降序排布待审子图，移除 graphs[:12] 硬截断。"""
        all_graphs = [g for g in self._store.list_graphs(self._run_id) if g["status"] != "MERGED"]
        seeds_by_edge = {int(s["edge_id"]): s for s in self._store.list_seeds(self._run_id)}
        hard_errors_by_graph: dict[int, int] = {}
        for f in det_report.findings:
            if f.hard_error and f.graph_id is not None:
                hard_errors_by_graph[int(f.graph_id)] = hard_errors_by_graph.get(int(f.graph_id), 0) + 1

        members_by_graph: dict[int, list[dict[str, Any]]] = {}
        links_by_graph: dict[int, list[dict[str, Any]]] = {}
        meta_by_graph: dict[int, dict[str, Any]] = {}
        scored_graphs: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        skipped_all_rejected: list[dict[str, Any]] = []
        must_audit_gids: set[int] = set()

        for g in all_graphs:
            gid = int(g["graph_id"])
            members = self._store.list_graph_members(gid)
            links = self._store.list_causal_links(gid)
            members_by_graph[gid] = members
            links_by_graph[gid] = links

            attack_cnt = sum(1 for m in members if str(m["role"]) == "ATTACK")
            defer_cnt = sum(1 for m in members if str(m["role"]) == "DEFER")
            context_cnt = sum(1 for m in members if str(m["role"]) == "CONTEXT")
            high_conf_cnt = sum(
                1
                for m in members
                if str(m["role"]) != "REJECT" and str(m.get("confidence") or "").upper() == "HIGH"
            )
            link_cnt = len(links)
            hard_err_cnt = hard_errors_by_graph.get(gid, 0)
            seed_info = seeds_by_edge.get(int(g["seed_edge_id"]))
            seed_verdict = str(
                g.get("seed_verdict") or (seed_info["verdict"] if seed_info else "")
            ).upper()
            seed_priority = float(
                g.get("seed_priority") or (seed_info["priority"] if seed_info else 0.0)
            )
            meta_by_graph[gid] = {
                "attack_cnt": attack_cnt,
                "defer_cnt": defer_cnt,
                "context_cnt": context_cnt,
                "high_conf_cnt": high_conf_cnt,
                "link_cnt": link_cnt,
                "hard_err_cnt": hard_err_cnt,
                "seed_verdict": seed_verdict,
                "seed_priority": seed_priority,
            }
            if attack_cnt > 0 or hard_err_cnt > 0:
                must_audit_gids.add(gid)

            if str(g.get("status") or "") == "AUDIT_REJECTED" and hard_err_cnt == 0 and attack_cnt == 0:
                skipped_all_rejected.append(g)
                continue

            if (
                attack_cnt == 0
                and defer_cnt == 0
                and context_cnt == 0
                and link_cnt == 0
                and hard_err_cnt == 0
            ):
                skipped_all_rejected.append(g)
                continue

            sort_key = (
                1 if (attack_cnt > 0 or hard_err_cnt > 0) else 0,
                attack_cnt,
                hard_err_cnt,
                link_cnt,
                high_conf_cnt,
                1 if (defer_cnt > 0 and seed_verdict == "SUSPICIOUS") else 0,
                seed_priority,
                -gid,
            )
            scored_graphs.append((sort_key, g))

        scored_graphs.sort(key=lambda item: item[0], reverse=True)
        # 若已存在含 ATTACK 边或硬错误的子图，过滤掉纯 CONTEXT 或 0-ATTACK 的 UNCERTAIN 背景子图，
        # 防止无关空图膨胀 Audit 上下文并拖慢收敛。
        has_attack_or_err = any(
            meta_by_graph[int(g["graph_id"])]["attack_cnt"] > 0
            or meta_by_graph[int(g["graph_id"])]["hard_err_cnt"] > 0
            for _, g in scored_graphs
        )
        if has_attack_or_err:
            filtered_scored = [
                (sk, g)
                for sk, g in scored_graphs
                if meta_by_graph[int(g["graph_id"])]["attack_cnt"] > 0
                or meta_by_graph[int(g["graph_id"])]["hard_err_cnt"] > 0
                or (
                    meta_by_graph[int(g["graph_id"])]["defer_cnt"] > 0
                    and meta_by_graph[int(g["graph_id"])]["seed_verdict"] == "SUSPICIOUS"
                )
            ]
            ordered = [g for _, g in filtered_scored] if filtered_scored else [g for _, g in scored_graphs]
        else:
            ordered = [g for _, g in scored_graphs]
        if not ordered and skipped_all_rejected:
            ordered = skipped_all_rejected
        return ordered, members_by_graph, links_by_graph, meta_by_graph, must_audit_gids

    def build_independent_payload(
        self,
        det_report: AuditReport,
        *,
        graphs_subset: list[dict[str, Any]] | None = None,
        members_by_graph_in: dict[int, list[dict[str, Any]]] | None = None,
        links_by_graph_in: dict[int, list[dict[str, Any]]] | None = None,
        meta_by_graph_in: dict[int, dict[str, Any]] | None = None,
        all_ordered_graphs: list[dict[str, Any]] | None = None,
        batch_index: int = 0,
        total_batches: int = 1,
    ) -> tuple[dict[str, Any], set[int], set[int], set[str]]:
        """组装独立审计上下文（不传递 Trace Agent 的自由文本推理历史）。

        - 按风险/攻击边/因果链优先排序，不再硬截断 graphs[:12]；
        - 默认过滤已 REJECT 的噪声边（仅在硬错误或因果端点引用时保留），避免 [NOOP] 浪费配额。

        返回: (payload, allowed_graph_ids, allowed_edge_ids, allowed_physical_ids)
        """
        if (
            graphs_subset is None
            or members_by_graph_in is None
            or links_by_graph_in is None
            or meta_by_graph_in is None
        ):
            ordered_graphs, members_by_graph, links_by_graph, meta_by_graph, _ = (
                self._prioritize_graphs_for_audit(det_report)
            )
            graphs = ordered_graphs if graphs_subset is None else graphs_subset
            overview_graphs = all_ordered_graphs if all_ordered_graphs is not None else ordered_graphs
        else:
            graphs = graphs_subset
            members_by_graph = members_by_graph_in
            links_by_graph = links_by_graph_in
            meta_by_graph = meta_by_graph_in
            overview_graphs = all_ordered_graphs if all_ordered_graphs is not None else graphs

        allowed_graph_ids: set[int] = set()
        allowed_edge_ids: set[int] = set()
        allowed_physical_ids: set[str] = set()
        batch_edge_ids: list[int] = []
        batch_edge_seen: set[int] = set()

        def _register_batch_edge(eid: int) -> None:
            ie = int(eid)
            allowed_edge_ids.add(ie)
            if ie not in batch_edge_seen:
                batch_edge_seen.add(ie)
                batch_edge_ids.append(ie)

        # 收集每个子图中被硬错误或因果边引用的 edge_id（用于决定是否保留 REJECT 成员）
        referenced_eids_by_graph: dict[int, set[int]] = {}
        global_hard_eids: set[int] = set()
        for f in det_report.findings:
            if f.hard_error:
                if f.graph_id is None:
                    global_hard_eids.update(int(e) for e in f.edge_ids)
                else:
                    referenced_eids_by_graph.setdefault(int(f.graph_id), set()).update(
                        int(e) for e in f.edge_ids
                    )

        for g in graphs:
            gid = int(g["graph_id"])
            allowed_graph_ids.add(gid)
            members = members_by_graph.get(gid) or self._store.list_graph_members(gid)
            links = links_by_graph.get(gid) or self._store.list_causal_links(gid)
            members_by_graph[gid] = members
            links_by_graph[gid] = links
            ref_set = referenced_eids_by_graph.setdefault(gid, set())
            ref_set.update(global_hard_eids)
            for lk in links:
                ref_set.add(int(lk["from_edge_id"]))
                ref_set.add(int(lk["to_edge_id"]))
                _register_batch_edge(int(lk["from_edge_id"]))
                _register_batch_edge(int(lk["to_edge_id"]))
                for pid in lk.get("evidence_ids") or []:
                    allowed_physical_ids.add(str(pid))
            _register_batch_edge(int(g["seed_edge_id"]))
            for m in members:
                eid = int(m["edge_id"])
                if str(m["role"]) != "REJECT" or eid in ref_set:
                    _register_batch_edge(eid)

        relevant_findings = [
            f
            for f in det_report.findings
            if f.graph_id is None or int(f.graph_id) in allowed_graph_ids
        ]
        for f in relevant_findings:
            for eid in f.edge_ids[:20]:
                allowed_edge_ids.add(int(eid))
            for pid in f.evidence_ids[:20]:
                allowed_physical_ids.add(str(pid))

        edges_map = self._repo.get_edges_batch(sorted(allowed_edge_ids), include_evidence=True, evidence_per_edge=6)
        ent_ids: set[int] = set()
        for ed in edges_map.values():
            ent_ids.add(int(ed["subject_id"]))
            ent_ids.add(int(ed["object_id"]))
            if ed.get("host_id") is not None:
                ent_ids.add(int(ed["host_id"]))
            for ev in ed.get("evidence") or []:
                allowed_physical_ids.add(str(ev["physical_id"]))
        entities_map = self._repo.get_entities_batch(sorted(ent_ids))

        exportable_by_edge: dict[int, list[str]] = {}
        for dec in det_report.evidence_decisions:
            if dec.exportable:
                exportable_by_edge.setdefault(int(dec.edge_id), []).append(dec.physical_id)
                allowed_physical_ids.add(dec.physical_id)

        def _ent_label(eid: int | None) -> str | None:
            if eid is None:
                return None
            ent = entities_map.get(int(eid))
            if ent is None:
                return None
            return str(ent.get("display_name") or ent.get("canonical_key") or eid)

        role_display_order = {"ATTACK": 0, "DEFER": 1, "CONTEXT": 2, "REJECT": 3}
        seed_eids_batch = [int(g["seed_edge_id"]) for g in graphs]
        seed_prevalence = self._repo.get_edge_prevalence_batch(
            seed_eids_batch, feature_version=self._feature_version
        )
        session_shell_bases = frozenset(
            {"login", "sshd", "sshd-session", "su", "sudo", "systemd", "bash", "sh", "dash", "zsh", "explorer.exe"}
        )
        os_maint_file_markers = (
            "\\windows\\softwaredistribution\\download\\",
            "\\windows\\wer\\reportqueue\\",
            "\\windows\\wer\\reportarchive\\",
            "\\programdata\\microsoft\\windows defender\\scans\\history\\",
        )

        def _classify_chain_profile(att_edges: list[dict[str, Any]]) -> str:
            if not att_edges:
                return "NO_ATTACK_EDGES"
            rels = [str(ed["relation"]) for ed in att_edges]
            spawn_edges = [ed for ed in att_edges if str(ed["relation"]) in ("SPAWN", "EXEC_COMMAND_OBSERVED")]
            leaf_exec_cnt = 0
            for ed in spawn_edges:
                lbl = (_ent_label(ed.get("object_id")) or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
                if lbl and lbl not in session_shell_bases:
                    leaf_exec_cnt += 1
            non_maint_file_writes = [
                ed
                for ed in att_edges
                if str(ed["relation"]) in ("CREATE_FILE", "WRITE_FILE", "DELETE_FILE", "MODIFY_REGISTRY")
                and not any(
                    m in (_ent_label(ed.get("object_id")) or "").lower() for m in os_maint_file_markers
                )
            ]
            has_any_file_write = any(
                r in ("CREATE_FILE", "WRITE_FILE", "DELETE_FILE", "MODIFY_REGISTRY") for r in rels
            )
            has_file_write = bool(non_maint_file_writes)
            has_load_or_read = any(r in ("LOAD_MODULE", "READ_FILE") for r in rels)
            has_net = any(
                r
                in (
                    "CONNECT",
                    "CONNECT_ATTEMPT",
                    "NETWORK_CONNECT",
                    "TLS_HANDSHAKE",
                    "CERT_OBSERVED",
                    "TRANSFER_FILE",
                    "HTTP_REQUEST",
                    "HTTP_REQUEST_OBSERVED",
                    "DNS_QUERY",
                )
                for r in rels
            )
            has_anomalous_tls = any(r in ("TLS_HANDSHAKE", "CERT_OBSERVED") for r in rels)
            has_inj = any(r in ("OPEN_PROCESS", "REMOTE_THREAD_CREATE") for r in rels)
            has_high_signal_rel = any(
                r
                in (
                    "CREATE_SERVICE",
                    "SCHEDULED_TASK",
                    "WMI_EVENT",
                    "LOG_CLEARED",
                    "DEFENSE_IMPAIRMENT",
                    "PIPE_EVENT",
                    "SHARE_ACCESS",
                    "ACCOUNT_CHANGE",
                    "ALERT_EVENT",
                )
                for r in rels
            )
            has_ids_or_exploit_sig = any(
                bool((ed.get("attrs") or {}).get("signature"))
                or bool((ed.get("attrs") or {}).get("rule_level"))
                or bool((ed.get("attrs") or {}).get("note"))
                for ed in att_edges
            )
            has_exec_or_load = bool(spawn_edges) or has_load_or_read or has_inj
            if has_high_signal_rel or has_ids_or_exploit_sig:
                return "HIGH_SIGNAL_EVENT" if len(att_edges) <= 2 else "MULTI_STAGE_CHAIN"
            if has_any_file_write and not has_exec_or_load and not has_net:
                return "UNEXECUTED_FILE_WRITE"
            if has_net and not has_exec_or_load and not has_file_write and not has_anomalous_tls:
                return "NETWORK_ONLY_NO_EXEC"
            if not has_file_write and not has_load_or_read and not has_net and not has_inj and leaf_exec_cnt <= 1:
                return "DEAD_END_SINGLE_PROC"
            if (
                (has_file_write and has_exec_or_load)
                or (spawn_edges and has_load_or_read)
                or (has_net and (bool(spawn_edges) or has_file_write or has_load_or_read or has_anomalous_tls))
                or leaf_exec_cnt >= 2
                or has_inj
            ):
                return "MULTI_STAGE_CHAIN"
            return "OTHER"

        graph_payloads: list[dict[str, Any]] = []
        attack_preview_candidates: list[str] = []
        defer_preview_candidates: list[str] = []

        for g in graphs:
            gid = int(g["graph_id"])
            seed_eid = int(g["seed_edge_id"])
            g_meta = meta_by_graph.get(gid, {})
            ref_set = referenced_eids_by_graph.get(gid, set())

            # 过滤非引用的 REJECT 成员，并优先保留全部 ATTACK -> DEFER -> CONTEXT
            filtered_members = [
                m
                for m in members_by_graph[gid]
                if str(m["role"]) != "REJECT" or int(m["edge_id"]) in ref_set
            ]
            filtered_members.sort(
                key=lambda m: (
                    role_display_order.get(str(m["role"]), 9),
                    0 if int(m["edge_id"]) == seed_eid else 1,
                    int(m["edge_id"]),
                )
            )
            # 确保全部 ATTACK 成员都进入审计视野，收紧非 ATTACK 成员上限控制 Audit 上下文体积
            attack_only = [m for m in filtered_members if str(m["role"]) == "ATTACK"]
            non_attack = [m for m in filtered_members if str(m["role"]) != "ATTACK"]
            max_non_attack = max(6, 14 - len(attack_only))
            selected_members = [*attack_only, *non_attack[:max_non_attack]]

            attack_edge_dicts = [
                edges_map[int(m["edge_id"])]
                for m in attack_only
                if int(m["edge_id"]) in edges_map
            ]
            chain_profile = _classify_chain_profile(attack_edge_dicts)
            seed_prev = seed_prevalence.get(seed_eid, {"host_spread": 1, "global_count": 1})

            # 同步富化 READ_FILE 成员的 prior_file_write 来源（与检索工具保持一致），
            # 避免审计将“被劫持进程读取近期由 Shell/非常规进程写入的载荷文件”误判为常规系统资源读取。
            read_member_eids = [
                int(m["edge_id"])
                for m in selected_members
                if edges_map.get(int(m["edge_id"]), {}).get("relation") == "READ_FILE"
            ]
            audit_prior_writes: dict[int, dict[str, Any]] = {}
            if read_member_eids:
                for reid in read_member_eids[:16]:
                    red = edges_map[reid]
                    fid = int(red["object_id"])
                    r_ts = red.get("start_us")
                    r_subj = int(red["subject_id"])
                    writes = self._repo.find_by_object(
                        fid, relations=["CREATE_FILE", "WRITE_FILE"], limit=6
                    )["items"]
                    best_w: dict[str, Any] | None = None
                    for wed in writes:
                        if int(wed["subject_id"]) == r_subj:
                            continue
                        w_ts = wed.get("start_us")
                        if r_ts is not None and w_ts is not None and int(w_ts) > int(r_ts) + 2_000_000:
                            continue
                        if best_w is None or (w_ts or 0) > (best_w.get("start_us") or 0):
                            best_w = wed
                    if best_w is not None:
                        went = self._repo.get_entity(int(best_w["subject_id"]))
                        wname = str(
                            (went.get("display_name") or went.get("canonical_key")) if went else best_w["subject_id"]
                        )
                        delta_s = (
                            round((int(r_ts) - int(best_w["start_us"])) / 1_000_000.0, 1)
                            if (r_ts is not None and best_w.get("start_us") is not None)
                            else None
                        )
                        audit_prior_writes[reid] = {
                            "write_edge_id": int(best_w["edge_id"]),
                            "relation": str(best_w["relation"]),
                            "writer": wname,
                            "delta_sec": delta_s,
                        }

            member_items: list[dict[str, Any]] = []
            for m in selected_members:
                eid = int(m["edge_id"])
                ed = edges_map.get(eid)
                ev_cap = 4 if str(m["role"]) == "ATTACK" else 2
                ev_pids = [ev["physical_id"] for ev in (ed.get("evidence") or [])[:ev_cap]] if ed else []
                if str(m["role"]) == "ATTACK":
                    attack_preview_candidates.extend(exportable_by_edge.get(eid, ev_pids[:2])[:2])
                elif str(m["role"]) == "DEFER" and eid == seed_eid:
                    defer_preview_candidates.extend(ev_pids[:1])
                m_attrs = _compact_attrs(ed.get("attrs")) if ed else {}
                if eid in audit_prior_writes:
                    m_attrs["prior_file_write"] = audit_prior_writes[eid]
                member_items.append(
                    {
                        "edge_id": eid,
                        "role": m["role"],
                        "is_seed": eid == seed_eid,
                        "confidence": m["confidence"],
                        "relation": ed["relation"] if ed else "MISSING_IN_FACT_DB",
                        "subject": _ent_label(ed["subject_id"]) if ed else None,
                        "object": _ent_label(ed["object_id"]) if ed else None,
                        "host_id": ed.get("host_id") if ed else None,
                        "host": _ent_label(ed.get("host_id")) if ed else None,
                        "start_us": ed.get("start_us") if ed else None,
                        "outcome": ed.get("outcome") if ed else None,
                        "attrs": m_attrs,
                        "evidence_physical_ids": ev_pids,
                    }
                )
            link_items = [
                {
                    "link_id": int(lk["link_id"]),
                    "from_edge_id": int(lk["from_edge_id"]),
                    "to_edge_id": int(lk["to_edge_id"]),
                    "type": lk["link_type"],
                    "strength": lk["strength"],
                    "evidence_ids": (lk.get("evidence_ids") or [])[:4],
                }
                for lk in links_by_graph[gid][:25]
            ]
            graph_payloads.append(
                {
                    "graph_id": gid,
                    "seed_edge_id": seed_eid,
                    "seed_verdict": g_meta.get("seed_verdict") or str(g.get("seed_verdict") or ""),
                    "seed_priority": round(float(g_meta.get("seed_priority") or g.get("seed_priority") or 0.0), 2),
                    "chain_profile": chain_profile,
                    "seed_fleet_prevalence": seed_prev,
                    "attack_count": len(attack_only),
                    "causal_link_count": len(links_by_graph[gid]),
                    "status": g["status"],
                    "stop_reason": g["stop_reason"],
                    "open_questions": (g.get("open_questions") or [])[:6],
                    "members": member_items,
                    "causal_links": link_items,
                }
            )

        # 附带攻击边与高优待核验种子边的原文预览（截断、只读，供独立核验原文是否支持攻击语义）
        preview_candidates = [*attack_preview_candidates, *defer_preview_candidates]
        raw_previews: list[dict[str, Any]] = []
        seen_prev: set[str] = set()
        for pid in preview_candidates:
            if pid in seen_prev:
                continue
            seen_prev.add(pid)
            rec = self._repo.get_raw_record(pid, max_bytes=self._raw_preview_bytes)
            if rec is not None:
                raw_previews.append(
                    {
                        "physical_id": pid,
                        "source": rec["source"],
                        "filepath": rec["filepath"],
                        "record_index": rec["record_index"],
                        "raw_text_preview": rec["raw_text"],
                        "truncated": rec["truncated"],
                    }
                )
            if len(raw_previews) >= self._max_raw_previews:
                break

        det_findings_compact = []
        for f in relevant_findings[:25]:
            compact_query = {
                k: (v[:10] if isinstance(v, list) else v)
                for k, v in (f.query or {}).items()
                if k != "exclude_edge_ids"
            }
            det_findings_compact.append(
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "action": f.action,
                    "graph_id": f.graph_id,
                    "edge_ids": f.edge_ids[:8],
                    "evidence_ids": f.evidence_ids[:6],
                    "hard_error": f.hard_error,
                    "reason": f.reason,
                    "query": compact_query,
                }
            )

        # 构建全场景跨批次子图总览（即使在多批次拆分审计下，每个批次仍能看到全局是否存在确凿 MULTI_STAGE_CHAIN，
        # 避免次级批次因视野盲区而错误保留孤立下载/死胡同噪声子图）。
        scenario_overview: list[dict[str, Any]] = []
        overview_seed_eids: set[int] = set()
        overview_att_eids_by_g: dict[int, list[int]] = {}
        for og in overview_graphs[:20]:
            ogid = int(og["graph_id"])
            os_eid = int(og["seed_edge_id"])
            overview_seed_eids.add(os_eid)
            omembers = members_by_graph.get(ogid) or self._store.list_graph_members(ogid)
            att_ids = [int(m["edge_id"]) for m in omembers if str(m["role"]) == "ATTACK"]
            overview_att_eids_by_g[ogid] = att_ids
            overview_seed_eids.update(att_ids)
        missing_ov_eids = sorted(overview_seed_eids - set(edges_map.keys()))
        if missing_ov_eids:
            ov_edges = self._repo.get_edges_batch(missing_ov_eids, include_evidence=False)
            ov_ent_ids: set[int] = set()
            for ed in ov_edges.values():
                ov_ent_ids.add(int(ed["subject_id"]))
                ov_ent_ids.add(int(ed["object_id"]))
                if ed.get("host_id") is not None:
                    ov_ent_ids.add(int(ed["host_id"]))
            missing_ov_ents = sorted(ov_ent_ids - set(entities_map.keys()))
            if missing_ov_ents:
                entities_map.update(self._repo.get_entities_batch(missing_ov_ents))
            ov_edges_lookup = {**edges_map, **ov_edges}
        else:
            ov_edges_lookup = edges_map

        for og in overview_graphs[:20]:
            ogid = int(og["graph_id"])
            os_eid = int(og["seed_edge_id"])
            sed = ov_edges_lookup.get(os_eid)
            att_eds = [ov_edges_lookup[e] for e in overview_att_eids_by_g.get(ogid, []) if e in ov_edges_lookup]
            ov_profile = _classify_chain_profile(att_eds)
            scenario_overview.append(
                {
                    "graph_id": ogid,
                    "in_current_batch": ogid in allowed_graph_ids,
                    "chain_profile": ov_profile,
                    "attack_count": len(att_eds),
                    "causal_link_count": len(links_by_graph.get(ogid) or []),
                    "host": _ent_label(sed.get("host_id")) if sed else None,
                    "seed_relation": str(sed["relation"]) if sed else None,
                    "seed_object": (_ent_label(sed.get("object_id")) or "")[:80] if sed else None,
                }
            )

        seeds = self._store.list_seeds(self._run_id)
        # 优先列出本批子图成员与因果边的 edge_id，避免按升序截断丢失高号边
        extra_allowed = sorted(allowed_edge_ids - batch_edge_seen)
        ordered_allowed_edges = [*batch_edge_ids, *extra_allowed][:400]
        payload: dict[str, Any] = {
            "scenario_id": det_report.scenario_id,
            "audit_round": det_report.audit_round,
            "deterministic_summary": det_report.to_summary(max_ids=15),
            "deterministic_findings": det_findings_compact,
            "coverage": {
                "evaluated_seeds": len(seeds),
                "graphs_total": det_report.graphs_total,
                "graphs_in_batch": len(graph_payloads),
                "batch_index": batch_index,
                "total_batches": total_batches,
                "pending_trace_tasks": len(self._store.list_trace_tasks(self._run_id, status="PENDING")),
                "allowed_reseed_pools": list(POOL_ORDER),
                "allowed_templates": sorted(ALL_TEMPLATES),
            },
            "scenario_graph_overview": scenario_overview,
            "graphs": graph_payloads,
            "raw_evidence_previews": raw_previews,
            "allowed_graph_ids": sorted(allowed_graph_ids),
            "allowed_edge_ids": ordered_allowed_edges,
        }
        return payload, allowed_graph_ids, allowed_edge_ids, allowed_physical_ids

    def _call_model_with_repair_standalone(
        self,
        *,
        scenario_id: str,
        payload: dict[str, Any],
        allowed_graph_ids: set[int],
        allowed_edge_ids: set[int],
        allowed_physical_ids: set[str],
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
    ) -> _AuditBatchCallResult:
        """线程安全的单批审计模型调用与非法 ID 修复，返回独立用量对象。"""
        call_res = _AuditBatchCallResult()
        messages: list[dict[str, str]] = [
            {"role": "system", "content": self._system_prompt},
            {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
        ]

        for attempt in range(2):
            resp = self._client.complete_json(
                scenario=scenario_id,
                messages=messages,
                schema=AuditAgentOutput,
                max_tokens=None,
                reasoning_effort=None,
                scenario_deadline=scenario_deadline,
                scenario_cost_cap=scenario_cost_cap,
                stage="audit",
            )
            call_res.model_calls += int(resp.usage.api_calls)
            if resp.usage.prompt_tokens is not None:
                call_res.prompt_tokens += resp.usage.prompt_tokens
            if resp.usage.completion_tokens is not None:
                call_res.completion_tokens += resp.usage.completion_tokens
            if resp.usage.reasoning_tokens is not None:
                call_res.reasoning_tokens += resp.usage.reasoning_tokens
            call_res.cost_cny = round(call_res.cost_cny + resp.usage.cost_cny, 6)
            if not resp.usage.usage_complete:
                call_res.usage_complete = False

            if not resp.ok or resp.parsed is None:
                err = resp.error or "audit_model_failed"
                if attempt == 0 and ("Schema" in err or "JSON" in err or "解析失败" in err):
                    messages.append({"role": "assistant", "content": resp.content or "{}"})
                    messages.append(
                        {
                            "role": "user",
                            "content": f"上一次输出格式校验失败：{err}。请仅输出严格符合要求的单个合法 JSON 对象。",
                        }
                    )
                    continue
                call_res.error = err
                return call_res

            parsed = AuditAgentOutput.model_validate(resp.parsed)

            # 检查是否引用了未出现过的非法 ID：
            # 仅当出现非法 graph_id、或某条 issue 全部 edge_ids 非法（无任何有效目标）且剩余时间充足时才触发重调修复；
            # 若仅为个别越批附带 ID，直接确定性剥离非法项（避免为 1 个冗余 ID 消耗 30s 整批重调甚至超时）。
            invalid_gids: list[int] = []
            invalid_eids: list[int] = []
            invalid_pids: list[str] = []
            has_empty_after_strip = False
            for iss in parsed.issues:
                if iss.graph_id is not None and iss.graph_id not in allowed_graph_ids:
                    invalid_gids.append(iss.graph_id)
                bad_e = [eid for eid in iss.edge_ids if eid not in allowed_edge_ids]
                if bad_e:
                    invalid_eids.extend(bad_e)
                    if len(bad_e) == len(iss.edge_ids):
                        has_empty_after_strip = True
                for pid in iss.evidence_ids:
                    if pid not in allowed_physical_ids:
                        invalid_pids.append(pid)
                if iss.action == "REQUERY":
                    q_aid = iss.query.get("anchor_edge_id")
                    if q_aid is not None:
                        try:
                            if int(q_aid) not in allowed_edge_ids:
                                invalid_eids.append(int(q_aid))
                                has_empty_after_strip = True
                        except (TypeError, ValueError):
                            invalid_eids.append(-1)
                            has_empty_after_strip = True

            has_severe_invalid = bool(invalid_gids) or has_empty_after_strip
            has_repair_time = scenario_deadline is None or (scenario_deadline - time.monotonic()) >= 25.0
            if has_severe_invalid and attempt == 0 and has_repair_time:
                prev_json = json.dumps(parsed.model_dump(mode="json"), ensure_ascii=False)
                messages.append({"role": "assistant", "content": prev_json})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "你的输出引用了未在输入中出现的非法 ID："
                            f"invalid_graph_ids={sorted(set(invalid_gids))}, "
                            f"invalid_edge_ids={sorted(set(invalid_eids))}, "
                            f"invalid_evidence_ids={sorted(set(invalid_pids))}。"
                            "请仅使用输入中提供的合法 ID 重新输出完整 JSON。"
                        ),
                    }
                )
                continue

            if invalid_eids or invalid_pids:
                cleaned_issues: list[AuditAgentIssue] = []
                for iss in parsed.issues:
                    cleaned_issues.append(
                        iss.model_copy(
                            update={
                                "edge_ids": [e for e in iss.edge_ids if e in allowed_edge_ids],
                                "evidence_ids": [p for p in iss.evidence_ids if p in allowed_physical_ids],
                            }
                        )
                    )
                parsed = parsed.model_copy(update={"issues": cleaned_issues})

            call_res.parsed = parsed
            call_res.ok = True
            return call_res

        call_res.error = "audit_repair_exhausted"
        return call_res

    def _call_model_with_repair(
        self,
        *,
        payload: dict[str, Any],
        allowed_graph_ids: set[int],
        allowed_edge_ids: set[int],
        allowed_physical_ids: set[str],
        record: AuditRunRecord,
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
    ) -> tuple[AuditAgentOutput | None, bool, str | None]:
        call_res = self._call_model_with_repair_standalone(
            scenario_id=record.scenario_id,
            payload=payload,
            allowed_graph_ids=allowed_graph_ids,
            allowed_edge_ids=allowed_edge_ids,
            allowed_physical_ids=allowed_physical_ids,
            scenario_deadline=scenario_deadline,
            scenario_cost_cap=scenario_cost_cap,
        )
        record.model_calls += call_res.model_calls
        record.prompt_tokens += call_res.prompt_tokens
        record.completion_tokens += call_res.completion_tokens
        record.reasoning_tokens += call_res.reasoning_tokens
        record.cost_cny = round(record.cost_cny + call_res.cost_cny, 6)
        if not call_res.usage_complete:
            record.usage_complete = False
        return call_res.parsed, call_res.ok, call_res.error

    def apply_agent_output(
        self,
        *,
        det_report: AuditReport,
        agent_output: AuditAgentOutput,
        allowed_graph_ids: set[int],
        allowed_edge_ids: set[int],
        allowed_physical_ids: set[str],
        decision_id: int | None,
        seen_requery_keys: set[str],
        seen_reseed_keys: set[str],
    ) -> AuditApplyResult:
        """严格校验并受控应用 Audit Agent 的每一项行动，执行去重与硬错误保护。"""
        has_hard_errors = any(f.hard_error for f in det_report.findings)
        hard_override_blocked = False
        effective_status: AuditStatus = agent_output.verdict
        warnings: list[str] = []

        if has_hard_errors and effective_status == "PASS":
            hard_override_blocked = True
            effective_status = "FAILED"
            warnings.append("检测到确定性审计硬错误，禁止 Audit Agent 直接宣布 PASS")

        apply_res = AuditApplyResult(
            audit_round=det_report.audit_round,
            status=effective_status,
            verdict_from_model=agent_output.verdict,
            hard_error_override_blocked=hard_override_blocked,
            unresolved_questions=[q.strip() for q in agent_output.unresolved_questions if q and q.strip()],
            warnings=warnings,
        )

        # 建立 edge_id -> graph_ids 索引，便于当 graph_id 省略时精确定位
        edge_to_graphs: dict[int, list[int]] = {}
        for gid in sorted(allowed_graph_ids):
            for m in self._store.list_graph_members(gid):
                edge_to_graphs.setdefault(int(m["edge_id"]), []).append(gid)

        persisted_issues: list[dict[str, Any]] = []
        valid_exportable_pids = {dec.physical_id for dec in det_report.evidence_decisions if dec.exportable}
        hard_error_eids: set[int] = set(det_report.blocked_edge_ids)
        for f in det_report.findings:
            if f.hard_error and (
                f.blocks_export
                or (f.rule_id in ("INVALID_EVIDENCE", "INVALID_ENTITY") and not f.link_ids)
            ):
                hard_error_eids.update(int(e) for e in f.edge_ids)

        # 两阶段顺序应用：先执行角色修正（REMOVE/KEEP_CONTEXT/PROMOTE/ACCEPT/MARK_UNRESOLVED），
        # 并关闭已被清空全部攻击/待审边的良性子图，再按严重度优先受控执行 REQUERY / RESEED，
        # 避免对刚剔除的良性子图发出无效 REQUERY 或引发反馈雪崩。
        sev_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        primary_issues = [
            iss for iss in agent_output.issues if iss.action not in ("REQUERY", "RESEED")
        ]
        feedback_issues = sorted(
            [iss for iss in agent_output.issues if iss.action in ("REQUERY", "RESEED")],
            key=lambda iss: (0 if iss.action == "RESEED" else 1, sev_rank.get(iss.severity, 9)),
        )
        hard_error_gids: set[int] = {
            int(f.graph_id) for f in det_report.findings if f.hard_error and f.graph_id is not None
        }
        touched_demote_gids: set[int] = set()
        closed_gids: set[int] = set()
        max_requeries_per_round = 4
        max_reseeds_per_round = 2

        for phase_idx, issue_batch in enumerate((primary_issues, feedback_issues)):
            if phase_idx == 1 and touched_demote_gids:
                for gid in sorted(touched_demote_gids):
                    if gid in hard_error_gids:
                        continue
                    cur_members = self._store.list_graph_members(gid)
                    if not any(str(m["role"]) in ("ATTACK", "DEFER") for m in cur_members):
                        self._store.close_graph_as_rejected(
                            run_id=self._run_id,
                            graph_id=gid,
                        )
                        closed_gids.add(gid)

            for iss in issue_batch:
                action = iss.action
                valid_eids = [eid for eid in iss.edge_ids if eid in allowed_edge_ids]
                valid_pids = [pid for pid in iss.evidence_ids if pid in allowed_physical_ids]
                target_gids: list[int] = []
                if iss.graph_id is not None:
                    if iss.graph_id in allowed_graph_ids:
                        target_gids = [iss.graph_id]
                    else:
                        apply_res.rejected_actions.append(
                            {"action": action, "reason": f"非法 graph_id={iss.graph_id}"}
                        )
                        continue
                elif valid_eids:
                    gset: set[int] = set()
                    for eid in valid_eids:
                        gset.update(edge_to_graphs.get(eid, []))
                    target_gids = sorted(gset)

                if action in ("REMOVE_FROM_ATTACK", "KEEP_CONTEXT"):
                    if not valid_eids or not target_gids:
                        apply_res.rejected_actions.append(
                            {"action": action, "reason": "缺少合法的 graph_id 或 edge_id"}
                        )
                        continue
                    new_role = "REJECT" if action == "REMOVE_FROM_ATTACK" else "CONTEXT"
                    changed_any = False
                    for gid in target_gids:
                        for eid in valid_eids:
                            res = self._store.apply_audit_member_role(
                                run_id=self._run_id,
                                graph_id=gid,
                                edge_id=eid,
                                new_role=new_role,
                                reason=f"[audit-r{det_report.audit_round}] {iss.reason}",
                                decision_id=decision_id,
                            )
                            if res["changed"]:
                                changed_any = True
                                touched_demote_gids.add(gid)
                                if action == "REMOVE_FROM_ATTACK":
                                    apply_res.removed_from_attack += 1
                                else:
                                    apply_res.kept_as_context += 1
                    persisted_issues.append(
                        {
                            "graph_id": target_gids[0] if len(target_gids) == 1 else None,
                            "rule_id": f"AGENT_{iss.type}",
                            "severity": iss.severity,
                            "action": action,
                            "status": "APPLIED" if changed_any else "NOOP",
                            "reason": iss.reason,
                            "edge_ids": valid_eids,
                            "evidence_ids": valid_pids,
                            "facts": {"target_graph_ids": target_gids, "new_role": new_role},
                        }
                    )

                elif action == "PROMOTE_TO_ATTACK":
                    if not valid_eids or not target_gids:
                        apply_res.rejected_actions.append(
                            {"action": "PROMOTE_TO_ATTACK", "reason": "缺少合法的 graph_id 或 edge_id"}
                        )
                        continue
                    promoted_eids: list[int] = []
                    changed_any = False
                    for eid in valid_eids:
                        if eid in hard_error_eids:
                            apply_res.rejected_actions.append(
                                {
                                    "action": "PROMOTE_TO_ATTACK",
                                    "edge_id": eid,
                                    "reason": f"禁止晋升被 4.1 确定性硬错误阻断的边 (edge_id={eid})",
                                }
                            )
                            continue
                        # 对待晋升边同步执行 4.1 证据硬校验，防止损坏/越界记录绕过校验
                        ev_items = self._repo.get_evidence(eid, limit=50)["items"]
                        verified_pids = [
                            str(ev["physical_id"])
                            for ev in ev_items
                            if self._evidence_verifier.verify_edge_reference(eid, str(ev["physical_id"])).valid
                        ]
                        if not verified_pids:
                            apply_res.rejected_actions.append(
                                {
                                    "action": "PROMOTE_TO_ATTACK",
                                    "edge_id": eid,
                                    "reason": f"禁止晋升无合法可核验原始证据的边 (edge_id={eid})",
                                }
                            )
                            continue
                        promoted_eids.append(eid)
                        valid_exportable_pids.update(verified_pids)
                        for gid in target_gids:
                            res = self._store.apply_audit_member_role(
                                run_id=self._run_id,
                                graph_id=gid,
                                edge_id=eid,
                                new_role="ATTACK",
                                reason=f"[audit-r{det_report.audit_round}:promote] {iss.reason}",
                                decision_id=decision_id,
                            )
                            if res["changed"]:
                                changed_any = True
                                apply_res.promoted_to_attack += 1
                    if promoted_eids:
                        persisted_issues.append(
                            {
                                "graph_id": target_gids[0] if len(target_gids) == 1 else None,
                                "rule_id": f"AGENT_{iss.type}",
                                "severity": iss.severity,
                                "action": "PROMOTE_TO_ATTACK",
                                "status": "APPLIED" if changed_any else "NOOP",
                                "reason": iss.reason,
                                "edge_ids": promoted_eids,
                                "evidence_ids": valid_pids,
                                "facts": {"target_graph_ids": target_gids, "new_role": "ATTACK"},
                            }
                        )

                elif action == "REQUERY":
                    if apply_res.requery_enqueued >= max_requeries_per_round:
                        apply_res.rejected_actions.append(
                            {"action": "REQUERY", "reason": f"已达单轮 REQUERY 上限 ({max_requeries_per_round})"}
                        )
                        continue
                    q = dict(iss.query or {})
                    q_gid_raw = q.get("graph_id", iss.graph_id)
                    q_aid_raw = q.get("anchor_edge_id", valid_eids[0] if valid_eids else None)
                    direction = str(q.get("direction", "backward")).strip().lower()
                    template = str(q.get("template", "AUTO")).strip().upper()
                    try:
                        q_aid = int(q_aid_raw) if q_aid_raw is not None else None
                    except (TypeError, ValueError):
                        q_aid = None
                    if q_gid_raw is None and q_aid is not None and q_aid in edge_to_graphs:
                        q_gid_raw = edge_to_graphs[q_aid][0]
                    try:
                        q_gid = int(q_gid_raw) if q_gid_raw is not None else None
                    except (TypeError, ValueError):
                        q_gid = None

                    if q_gid is None or q_gid not in allowed_graph_ids or q_aid is None or q_aid not in allowed_edge_ids:
                        apply_res.rejected_actions.append(
                            {"action": "REQUERY", "reason": f"缺少合法 graph_id/anchor_edge_id: {q}"}
                        )
                        continue
                    if q_gid in closed_gids:
                        apply_res.rejected_actions.append(
                            {"action": "REQUERY", "reason": f"子图 {q_gid} 已被本轮审计清空并关闭，跳过 REQUERY"}
                        )
                        continue
                    if direction not in ("backward", "forward", "both"):
                        direction = "backward"
                    if template != "AUTO" and template not in ALL_TEMPLATES:
                        template = "AUTO"

                    ent_id = int(q["entity_id"]) if q.get("entity_id") is not None else None
                    ts_us = int(q["time_start_us"]) if q.get("time_start_us") is not None else None
                    te_us = int(q["time_end_us"]) if q.get("time_end_us") is not None else None
                    cursor = str(q["cursor"]) if q.get("cursor") else None

                    dkey = make_task_dedup_key(
                        graph_id=self._store.resolve_canonical_graph_id(q_gid),
                        anchor_edge_id=q_aid,
                        direction=direction,
                        template=template,
                        entity_id=ent_id,
                        time_start_us=ts_us,
                        time_end_us=te_us,
                        cursor=cursor,
                    )
                    if dkey in seen_requery_keys:
                        apply_res.rejected_actions.append(
                            {"action": "REQUERY", "reason": f"重复 REQUERY 已去重跳过 ({dkey})"}
                        )
                        continue

                    tid, err = self._state_manager.enqueue_task(
                        graph_id=q_gid,
                        anchor_edge_id=q_aid,
                        direction=direction,
                        template=template,
                        depth=1,
                        priority=95.0,
                        entity_id=ent_id,
                        time_start_us=ts_us,
                        time_end_us=te_us,
                        cursor=cursor,
                        task_source="audit_requery",
                    )
                    if tid is None:
                        apply_res.rejected_actions.append(
                            {"action": "REQUERY", "reason": err or "任务已存在或校验未通过"}
                        )
                        continue

                    seen_requery_keys.add(dkey)
                    self._store.reactivate_graph_for_requery(run_id=self._run_id, graph_id=q_gid)
                    apply_res.requery_enqueued += 1
                    apply_res.requery_keys_added.append(dkey)
                    persisted_issues.append(
                        {
                            "graph_id": q_gid,
                            "rule_id": f"AGENT_{iss.type}",
                            "severity": iss.severity,
                            "action": "REQUERY",
                            "status": "ENQUEUED",
                            "reason": iss.reason,
                            "edge_ids": [q_aid],
                            "evidence_ids": valid_pids,
                            "query": {
                                "task_id": tid,
                                "graph_id": q_gid,
                                "anchor_edge_id": q_aid,
                                "direction": direction,
                                "template": template,
                            },
                        }
                    )

                elif action == "RESEED":
                    if len(apply_res.reseed_requests) >= max_reseeds_per_round:
                        apply_res.rejected_actions.append(
                            {"action": "RESEED", "reason": f"已达单轮 RESEED 上限 ({max_reseeds_per_round})"}
                        )
                        continue
                    q = dict(iss.query or {})
                    pool = str(q.get("pool") or "ALL").strip().upper()
                    if pool != "ALL" and pool not in POOL_ORDER:
                        pool = "ALL"
                    filters: dict[str, Any] = {}
                    if q.get("host_id") is not None:
                        try:
                            filters["host_id"] = int(q["host_id"])
                        except (TypeError, ValueError):
                            pass
                    if q.get("host"):
                        filters["host"] = str(q["host"]).strip()
                    if q.get("entity_id") is not None:
                        try:
                            filters["entity_id"] = int(q["entity_id"])
                        except (TypeError, ValueError):
                            pass
                    if isinstance(q.get("relations"), list):
                        rels = [str(r).strip().upper() for r in q["relations"] if str(r).strip()]
                        if rels:
                            filters["relations"] = rels
                    ts_us = q.get("time_start_us")
                    te_us = q.get("time_end_us")
                    if ts_us is not None or te_us is not None:
                        try:
                            filters["time_range"] = (
                                int(ts_us) if ts_us is not None else None,
                                int(te_us) if te_us is not None else None,
                            )
                        except (TypeError, ValueError):
                            pass

                    rkey = make_reseed_dedup_key({"pool": pool, **q})
                    if rkey in seen_reseed_keys:
                        apply_res.rejected_actions.append(
                            {"action": "RESEED", "reason": f"重复 RESEED 条件已去重跳过 ({rkey})"}
                        )
                        continue
                    seen_reseed_keys.add(rkey)
                    req = {"pool": pool, "filters": filters, "dedup_key": rkey, "reason": iss.reason}
                    apply_res.reseed_requests.append(req)
                    apply_res.reseed_keys_added.append(rkey)
                    persisted_issues.append(
                        {
                            "graph_id": target_gids[0] if len(target_gids) == 1 else None,
                            "rule_id": f"AGENT_{iss.type}",
                            "severity": iss.severity,
                            "action": "RESEED",
                            "status": "QUEUED",
                            "reason": iss.reason,
                            "edge_ids": valid_eids,
                            "evidence_ids": valid_pids,
                            "query": req,
                        }
                    )

                elif action == "ACCEPT":
                    blocked_accept = (
                        (has_hard_errors and (
                            set(valid_eids) & set(det_report.blocked_edge_ids)
                            or set(valid_eids) & hard_error_eids
                            or set(valid_pids) & set(det_report.blocked_physical_ids)
                        ))
                        or any(
                            not any(
                                self._evidence_verifier.verify_edge_reference(eid, str(ev["physical_id"])).valid
                                for ev in self._repo.get_evidence(eid, limit=50)["items"]
                            )
                            for eid in valid_eids
                        )
                    )
                    if blocked_accept:
                        apply_res.rejected_actions.append(
                            {"action": "ACCEPT", "reason": "禁止 ACCEPT 覆盖工具硬错误阻断对象或无效证据边"}
                        )
                        continue
                    apply_res.accepted_issues += 1
                    persisted_issues.append(
                        {
                            "graph_id": target_gids[0] if len(target_gids) == 1 else None,
                            "rule_id": f"AGENT_{iss.type}",
                            "severity": iss.severity,
                            "action": "ACCEPT",
                            "status": "ACCEPTED",
                            "reason": iss.reason,
                            "edge_ids": valid_eids,
                            "evidence_ids": valid_pids,
                        }
                    )

                elif action == "MARK_UNRESOLVED":
                    apply_res.marked_unresolved += 1
                    if iss.reason not in apply_res.unresolved_questions:
                        apply_res.unresolved_questions.append(iss.reason)
                    persisted_issues.append(
                        {
                            "graph_id": target_gids[0] if len(target_gids) == 1 else None,
                            "rule_id": f"AGENT_{iss.type}",
                            "severity": iss.severity,
                            "action": "MARK_UNRESOLVED",
                            "status": "UNRESOLVED",
                            "reason": iss.reason,
                            "edge_ids": valid_eids,
                            "evidence_ids": valid_pids,
                        }
                    )

        if persisted_issues:
            self._store.append_audit_issues(
                run_id=self._run_id,
                audit_round=det_report.audit_round,
                issues=persisted_issues,
            )

        # 过滤内部攻击步骤：仅保留合法 edge_id 与通过确定性校验的 evidence_id
        for step in agent_output.attack_steps:
            clean_eids = [eid for eid in step.edge_ids if eid in allowed_edge_ids]
            clean_pids = [pid for pid in step.evidence_ids if pid in valid_exportable_pids]
            if not clean_eids and not clean_pids:
                continue
            apply_res.attack_steps.append(
                {
                    "step_id": step.step_id,
                    "tactic": step.tactic,
                    "edge_ids": clean_eids,
                    "evidence_ids": clean_pids,
                    "confidence": step.confidence,
                    "description": step.description,
                }
            )

        return apply_res

    def run_audit_round(
        self,
        *,
        det_report: AuditReport,
        remaining_calls: int,
        seen_requery_keys: set[str],
        seen_reseed_keys: set[str],
        scenario_deadline: float | None = None,
        scenario_cost_cap: float | None = None,
        output_path: Path | None = None,
        clock: Callable[[], float] | None = None,
    ) -> tuple[AuditRunRecord, AuditApplyResult]:
        """执行一轮独立 Audit Agent 核验与受控应用；多批次支持受控并发，预算不足时降级为确定性结果。"""
        now_fn = clock or time.monotonic
        t0 = time.monotonic()
        record = AuditRunRecord(
            scenario_id=det_report.scenario_id,
            run_id=self._run_id,
            build_id=det_report.build_id,
            audit_round=det_report.audit_round,
            model=FIXED_MODEL_NAME,
            prompt_version=self._prompt_version,
            status=det_report.status,
            stop_reason=det_report.stop_reason or "COMPLETE",
            deterministic_summary=det_report.to_summary(max_ids=20),
        )

        # 预算/时间耗尽或模型不可用：跳过模型调用，直接保留确定性审计结果并标记 PARTIAL
        deadline_hit = scenario_deadline is not None and now_fn() >= scenario_deadline
        if remaining_calls <= 0 or deadline_hit or not self._client.is_available:
            reason = (
                "DEADLINE_REACHED"
                if deadline_hit
                else ("MODEL_UNAVAILABLE" if not self._client.is_available else "BUDGET_EXHAUSTED")
            )
            record.skipped_model = True
            record.status = "FAILED" if det_report.status == "FAILED" else "PARTIAL"
            record.stop_reason = reason
            record.summary = f"预算或模型不可用（{reason}），跳过独立语义审计，保留确定性硬校验结果"
            record.unresolved_questions = [
                f.reason for f in det_report.findings if f.rule_id in ("OPEN_QUESTION", "BUDGET_EXHAUSTED")
            ][:10]
            apply_res = AuditApplyResult(
                audit_round=det_report.audit_round,
                status=record.status,
                verdict_from_model=None,
                unresolved_questions=list(record.unresolved_questions),
                warnings=[record.summary],
            )
            record.applied = apply_res.to_dict()
            record.warnings.append(record.summary)
            record.elapsed_seconds = round(time.monotonic() - t0, 3)
            if output_path is not None:
                record.write_json(output_path)
            return record, apply_res

        # 空图（无任何活跃子图且无确定性阻断）：无需消耗模型，直接导出空预测
        if det_report.graphs_total == 0 and not det_report.findings:
            record.skipped_model = True
            record.status = "PASS"
            record.stop_reason = "NO_ATTACK_GRAPHS"
            record.summary = "当前场景无待审计攻击子图与异常发现，输出空集合"
            apply_res = AuditApplyResult(
                audit_round=det_report.audit_round,
                status="PASS",
                verdict_from_model=None,
            )
            record.applied = apply_res.to_dict()
            record.elapsed_seconds = round(time.monotonic() - t0, 3)
            if output_path is not None:
                record.write_json(output_path)
            return record, apply_res

        op_key = f"audit:agent:r{det_report.audit_round}"
        existing_dec = self._store.has_decision_operation(self._run_id, op_key)
        if existing_dec is not None:
            record.skipped_model = True
            record.summary = "检测到相同审计轮次已提交决策，跳过重复模型调用（幂等保护）"
            apply_res = AuditApplyResult(
                audit_round=det_report.audit_round,
                status=det_report.status,
                verdict_from_model=None,
                warnings=[record.summary],
            )
            record.applied = apply_res.to_dict()
            record.elapsed_seconds = round(time.monotonic() - t0, 3)
            if output_path is not None:
                record.write_json(output_path)
            return record, apply_res

        # 按优先级排序后按 graphs_per_batch 自动分批审计，确保全部含 ATTACK 边或硬错误的子图均被审完
        ordered_graphs, members_by_graph, links_by_graph, meta_by_graph, must_audit_gids = (
            self._prioritize_graphs_for_audit(det_report)
        )
        batch_size = max(1, int(self._config.audit.graphs_per_batch))
        max_batches = max(1, int(self._config.audit.max_batches_per_round))
        if ordered_graphs:
            # 按优先级顺序做均衡分块（例如 13 图按上限 8 拆为 [7, 6] 而非 [8, 5]/[12, 1]），
            # 消除并发审计时的单批长尾延迟与超时风险。
            num_chunks = (len(ordered_graphs) + batch_size - 1) // batch_size
            base_sz, rem = divmod(len(ordered_graphs), num_chunks)
            all_chunks: list[list[dict[str, Any]]] = []
            cursor = 0
            for i in range(num_chunks):
                sz = base_sz + (1 if i < rem else 0)
                all_chunks.append(ordered_graphs[cursor : cursor + sz])
                cursor += sz
        else:
            all_chunks = [[]]
        # 保障包含 ATTACK 边或硬错误的批次绝不被 max_batches 截断
        last_mandatory_idx = -1
        for idx, ch in enumerate(all_chunks):
            if any(int(g["graph_id"]) in must_audit_gids for g in ch):
                last_mandatory_idx = idx
        effective_batch_count = max(min(len(all_chunks), max_batches), last_mandatory_idx + 1)
        raw_batches = all_chunks[:effective_batch_count]

        # 字符预算自适应拆分：单批若包含 >=2 个子图且序列化超过 44,000 字符，自动对半拆分并行执行，
        # 优先在 1 批内保持全局跨图对比视野，同时杜绝超大 Prompt 触发 API 超时导致 Audit 失败（TA=0）。
        max_batch_chars = 44_000
        batches: list[list[dict[str, Any]]] = []
        pending_split = list(raw_batches)
        while pending_split:
            ch = pending_split.pop(0)
            if len(ch) >= 2:
                est_payload, _, _, _ = self.build_independent_payload(
                    det_report,
                    graphs_subset=ch,
                    members_by_graph_in=members_by_graph,
                    links_by_graph_in=links_by_graph,
                    meta_by_graph_in=meta_by_graph,
                    all_ordered_graphs=ordered_graphs,
                    batch_index=0,
                    total_batches=1,
                )
                if len(json.dumps(est_payload, ensure_ascii=False)) > max_batch_chars:
                    mid = len(ch) // 2
                    pending_split.insert(0, ch[mid:])
                    pending_split.insert(0, ch[:mid])
                    continue
            batches.append(ch)

        merged_issues: list[AuditAgentIssue] = []
        merged_steps: list[AuditAttackStep] = []
        merged_questions: list[str] = []
        merged_summaries: list[str] = []
        seen_step_ids: set[str] = set()
        verdict_severity = {"PASS": 0, "PARTIAL": 1, "FAILED": 2}
        worst_verdict: AuditStatus = "PASS"

        all_allowed_gids: set[int] = set()
        all_allowed_eids: set[int] = set()
        all_allowed_pids: set[str] = set()
        audited_gids: set[int] = set()
        batches_succeeded = 0
        last_err: str | None = None
        calls_left = int(remaining_calls)
        max_workers = max(1, int(self._config.audit.max_concurrency))

        b_idx = 0
        while b_idx < len(batches):
            if b_idx > 0:
                if calls_left <= 0:
                    record.warnings.append(
                        f"审计分批 {b_idx + 1}/{len(batches)} 因剩余调用配额不足跳过"
                    )
                    worst_verdict = "FAILED" if worst_verdict == "FAILED" else "PARTIAL"
                    break
                if scenario_deadline is not None and now_fn() >= scenario_deadline:
                    record.warnings.append(
                        f"审计分批 {b_idx + 1}/{len(batches)} 因时间预算耗尽跳过"
                    )
                    worst_verdict = "FAILED" if worst_verdict == "FAILED" else "PARTIAL"
                    break

            wave_k = min(max_workers, len(batches) - b_idx, max(1, calls_left))
            wave_specs: list[tuple[int, dict[str, Any], set[int], set[int], set[str]]] = []
            for offset in range(wave_k):
                idx = b_idx + offset
                payload, allowed_gids, allowed_eids, allowed_pids = self.build_independent_payload(
                    det_report,
                    graphs_subset=batches[idx],
                    members_by_graph_in=members_by_graph,
                    links_by_graph_in=links_by_graph,
                    meta_by_graph_in=meta_by_graph,
                    all_ordered_graphs=ordered_graphs,
                    batch_index=idx,
                    total_batches=len(batches),
                )
                all_allowed_gids.update(allowed_gids)
                all_allowed_eids.update(allowed_eids)
                all_allowed_pids.update(allowed_pids)
                wave_specs.append((idx, payload, allowed_gids, allowed_eids, allowed_pids))

            wave_results: dict[int, _AuditBatchCallResult] = {}
            if len(wave_specs) == 1:
                idx, payload, allowed_gids, allowed_eids, allowed_pids = wave_specs[0]
                wave_results[idx] = self._call_model_with_repair_standalone(
                    scenario_id=record.scenario_id,
                    payload=payload,
                    allowed_graph_ids=allowed_gids,
                    allowed_edge_ids=allowed_eids,
                    allowed_physical_ids=allowed_pids,
                    scenario_deadline=scenario_deadline,
                    scenario_cost_cap=scenario_cost_cap,
                )
            else:
                with ThreadPoolExecutor(
                    max_workers=len(wave_specs),
                    thread_name_prefix="audit-worker",
                ) as executor:
                    fut_map = {
                        executor.submit(
                            self._call_model_with_repair_standalone,
                            scenario_id=record.scenario_id,
                            payload=payload,
                            allowed_graph_ids=allowed_gids,
                            allowed_edge_ids=allowed_eids,
                            allowed_physical_ids=allowed_pids,
                            scenario_deadline=scenario_deadline,
                            scenario_cost_cap=scenario_cost_cap,
                        ): idx
                        for idx, payload, allowed_gids, allowed_eids, allowed_pids in wave_specs
                    }
                    for fut, idx in fut_map.items():
                        wave_results[idx] = fut.result()

            for idx, _, allowed_gids, _, _ in wave_specs:
                call_res = wave_results[idx]
                record.model_calls += call_res.model_calls
                record.prompt_tokens += call_res.prompt_tokens
                record.completion_tokens += call_res.completion_tokens
                record.reasoning_tokens += call_res.reasoning_tokens
                record.cost_cny = round(record.cost_cny + call_res.cost_cny, 6)
                if not call_res.usage_complete:
                    record.usage_complete = False
                calls_left = max(0, calls_left - call_res.model_calls)

                if not call_res.ok or call_res.parsed is None:
                    last_err = call_res.error
                    record.warnings.append(f"审计分批 {idx + 1}/{len(batches)} 调用失败: {call_res.error}")
                    worst_verdict = "FAILED" if det_report.status == "FAILED" else "PARTIAL"
                    continue

                parsed_batch = call_res.parsed
                batches_succeeded += 1
                audited_gids.update(allowed_gids)
                if verdict_severity[parsed_batch.verdict] > verdict_severity[worst_verdict]:
                    worst_verdict = parsed_batch.verdict
                if parsed_batch.summary:
                    merged_summaries.append(parsed_batch.summary)
                merged_issues.extend(parsed_batch.issues)
                for st in parsed_batch.attack_steps:
                    sid = st.step_id
                    if sid in seen_step_ids:
                        sid = f"B{idx + 1}_{sid}"
                        st = st.model_copy(update={"step_id": sid})
                    seen_step_ids.add(sid)
                    merged_steps.append(st)
                for q in parsed_batch.unresolved_questions:
                    if q and q.strip() and q.strip() not in merged_questions:
                        merged_questions.append(q.strip())

            b_idx += wave_k

        if batches_succeeded == 0:
            record.status = "FAILED" if det_report.status == "FAILED" else "PARTIAL"
            record.stop_reason = f"AUDIT_MODEL_ERROR:{last_err or 'unknown'}"
            record.summary = f"独立审计模型调用失败（{last_err}），回退为确定性硬校验结果"
            record.warnings.append(record.summary)
            apply_res = AuditApplyResult(
                audit_round=det_report.audit_round,
                status=record.status,
                verdict_from_model=None,
                warnings=[record.summary],
            )
            record.applied = apply_res.to_dict()
            record.elapsed_seconds = round(time.monotonic() - t0, 3)
            if output_path is not None:
                record.write_json(output_path)
            return record, apply_res

        missed_mandatory = sorted(must_audit_gids - audited_gids)
        if missed_mandatory:
            record.warnings.append(f"仍有含 ATTACK/硬错误的子图未完成独立审计: {missed_mandatory}")
            if worst_verdict == "PASS":
                worst_verdict = "PARTIAL"

        parsed = AuditAgentOutput(
            verdict=worst_verdict,
            summary="; ".join(merged_summaries) if merged_summaries else "独立分批审计完成",
            issues=merged_issues,
            attack_steps=merged_steps,
            unresolved_questions=merged_questions,
        )

        decision_id = self._store.record_decision(
            run_id=self._run_id,
            stage="audit_agent",
            model=FIXED_MODEL_NAME,
            prompt_version=self._prompt_version,
            operation_key=op_key,
            input_refs={
                "audit_round": det_report.audit_round,
                "graphs_total": det_report.graphs_total,
                "graphs_audited": len(audited_gids),
                "batches_total": len(batches),
                "batches_succeeded": batches_succeeded,
                "attack_edges_total": det_report.attack_edges_total,
                "deterministic_status": det_report.status,
            },
            output=parsed.model_dump(mode="json"),
        )

        apply_res = self.apply_agent_output(
            det_report=det_report,
            agent_output=parsed,
            allowed_graph_ids=all_allowed_gids,
            allowed_edge_ids=all_allowed_eids,
            allowed_physical_ids=all_allowed_pids,
            decision_id=decision_id,
            seen_requery_keys=seen_requery_keys,
            seen_reseed_keys=seen_reseed_keys,
        )

        record.status = apply_res.status
        record.summary = parsed.summary
        record.applied = apply_res.to_dict()
        record.attack_steps = apply_res.attack_steps
        record.unresolved_questions = apply_res.unresolved_questions
        record.warnings.extend(apply_res.warnings)
        record.elapsed_seconds = round(time.monotonic() - t0, 3)

        if output_path is not None:
            record.write_json(output_path)
        return record, apply_res


def run_audit_stage(
    db_path: Path,
    run_db_path: Path,
    *,
    model_client: ModelClient,
    run_id: str,
    config: AppConfig | None = None,
    feature_version: str | None = None,
    audit_round: int = 1,
    remaining_calls: int = 4,
    valid_physical_ids: set[str] | None = None,
    output_path: Path | None = None,
) -> tuple[AuditReport, AuditRunRecord, AuditApplyResult]:
    """独立运行一次阶段 4.1 确定性审计 + 阶段 4.2 独立 Audit Agent 核验。"""
    cfg = config or load_config()
    eff_fv = feature_version or cfg.detection.feature_version
    with ProvenanceRepository(db_path, busy_timeout_ms=cfg.storage.busy_timeout_ms) as repo:
        with RunStore(run_db_path, busy_timeout_ms=cfg.storage.busy_timeout_ms) as store:
            auditor = DeterministicAuditor(
                repo,
                store,
                run_id=run_id,
                config=cfg.audit,
                feature_version=eff_fv,
                valid_physical_ids=valid_physical_ids,
            )
            det_report = auditor.audit(audit_round=audit_round, persist=True)
            agent = AuditAgent(
                repo=repo,
                run_store=store,
                model_client=model_client,
                config=cfg,
                run_id=run_id,
                feature_version=eff_fv,
                valid_physical_ids=valid_physical_ids,
            )
            record, apply_res = agent.run_audit_round(
                det_report=det_report,
                remaining_calls=remaining_calls,
                seen_requery_keys=set(),
                seen_reseed_keys=set(),
                output_path=output_path,
            )
            return det_report, record, apply_res
