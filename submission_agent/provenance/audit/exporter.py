"""阶段 4.3：内部攻击故事线整理、TA Top-3 排序、独立物理 ID 选择与严格两字段 predict.json 导出。

设计原则：
1. 正式 ``predict.json`` 严格只包含 ``ta_physical_ids`` 与 ``physical_id_set`` 两个顶层字段，
   严禁输出 ``storyline_attack_steps``、审计状态或任何额外字段；
2. ``ta_physical_ids`` 与 ``physical_id_set`` 独立选择、独立校验，不强制子集关系，也不自动互相并入；
3. 所有导出 ID 必须通过阶段 4.1 确定性硬校验（存在、属于当前 Label_Index、路径安全、原文完整、
   非 ERROR、且确实映射到已确认的 ATTACK 边）；CONTEXT / DEFER / REJECT 边默认不进入预测；
4. 内部攻击步骤、候选证据打分与取舍理由保存在工作目录 ``attack_graph.json`` 与运行库
   ``selected_evidence`` 表，用于诊断与复盘，绝不写入正式答案目录；
5. 全程通用化，不依赖任何特定场景名称、IOC 或标签分布。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from submission_agent.provenance.audit.deterministic import DeterministicAuditor
from submission_agent.provenance.audit.evidence import RawEvidenceVerifier
from submission_agent.provenance.audit.models import AuditReport, EvidenceDecision
from submission_agent.provenance.config import ExportConfig
from submission_agent.provenance.models import (
    TA_EVIDENCE_LIMIT,
    Prediction,
    empty_prediction,
)
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore

EXPORT_VERSION = "exporter-v1"
_TACTIC_RE = re.compile(r"^TA\d{4}$")
_CONFIDENCE_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}

# 通用 MITRE ATT&CK 战术与行为边关系的语义亲和度：
# 在每 TA Top-3 证据挑选时，若某关键边跨步骤复用（例如 LOAD_MODULE 同时涉及执行与侧载防御规避），
# 优先保留与该战术定义最直接匹配的行为边，避免非主行为边挤占 Top-3 配额。
_TACTIC_RELATION_AFFINITY: dict[str, dict[str, float]] = {
    "TA0001": {
        "ALERT_EVENT": 0.30,
        "HTTP_REQUEST_OBSERVED": 0.28,
        "HTTP_REQUEST": 0.25,
        "SMTP_MESSAGE": 0.25,
    },
    "TA0002": {
        "SPAWN": 0.25,
        "EXEC_COMMAND_OBSERVED": 0.28,
    },
    "TA0003": {
        "CREATE_SERVICE": 0.30,
        "SCHEDULED_TASK": 0.30,
        "WMI_EVENT": 0.30,
        "ACCOUNT_CHANGE": 0.28,
        "MODIFY_REGISTRY": 0.25,
        "CREATE_FILE": 0.20,
        "MODIFY_FILE": 0.20,
        "SPAWN": 0.18,
    },
    "TA0005": {
        "LOG_CLEARED": 0.34,
        "DEFENSE_IMPAIRMENT": 0.32,
        "LOAD_MODULE": 0.32,
        "DELETE_FILE": 0.30,
        "RENAME_FILE": 0.25,
        "MODIFY_FILE": 0.24,
        "MODIFY_REGISTRY": 0.22,
        "CREATE_FILE": 0.18,
    },
    "TA0006": {
        "SERVICE_TICKET": 0.30,
        "KERBEROS_TGT": 0.26,
        "READ_FILE": 0.25,
        "OPEN_PROCESS": 0.25,
        "NETWORK_CONNECT": 0.20,
        "SPAWN": 0.20,
    },
    "TA0007": {
        "ACCOUNT_ENUM": 0.28,
        "SPAWN": 0.22,
        "READ_FILE": 0.20,
        "EXEC_COMMAND_OBSERVED": 0.22,
    },
    "TA0008": {
        "SHARE_ACCESS": 0.30,
        "PIPE_EVENT": 0.28,
        "LOGIN": 0.26,
        "EXPLICIT_CREDENTIAL_USE": 0.26,
        "TRANSFER_FILE": 0.24,
        "CONNECT": 0.20,
        "CONNECT_ATTEMPT": 0.20,
        "SPAWN": 0.18,
    },
    "TA0010": {
        "TRANSFER_FILE": 0.28,
        "HTTP_REQUEST": 0.26,
        "HTTP_REQUEST_OBSERVED": 0.26,
        "NETWORK_CONNECT": 0.24,
    },
    "TA0011": {
        "ALERT_EVENT": 0.28,
        "PIPE_EVENT": 0.26,
        "TLS_HANDSHAKE": 0.28,
        "CERT_OBSERVED": 0.25,
        "NETWORK_CONNECT": 0.25,
        "CONNECT_ATTEMPT": 0.25,
        "HTTP_REQUEST": 0.25,
        "HTTP_REQUEST_OBSERVED": 0.25,
        "DNS_QUERY": 0.25,
        "TRANSFER_FILE": 0.22,
    },
    "TA0112": {
        "DEFENSE_IMPAIRMENT": 0.32,
        "LOG_CLEARED": 0.30,
        "SPAWN": 0.22,
        "MODIFY_FILE": 0.25,
        "MODIFY_REGISTRY": 0.25,
        "DELETE_FILE": 0.25,
        "READ_FILE": 0.18,
    },
}


class InternalAttackStep(BaseModel):
    """内部攻击故事线步骤（仅保存在工作目录 attack_graph.json，绝不写入正式 predict.json）。"""

    model_config = ConfigDict(extra="forbid")

    step_id: str
    tactic: str = "UNKNOWN"
    graph_ids: list[int] = Field(default_factory=list)
    edge_ids: list[int] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    confidence: str = "MEDIUM"
    description: str = ""
    start_us: int | None = None
    source: str = "audit_agent"  # audit_agent | deterministic_fallback


class EvidenceSelectionRecord(BaseModel):
    """单条候选证据在导出阶段的内部选择/拒绝记录，便于可解释诊断。"""

    model_config = ConfigDict(extra="forbid")

    physical_id: str
    edge_ids: list[int] = Field(default_factory=list)
    role: str = ""
    source: str | None = None
    parse_status: str | None = None
    selected_for_physical_id_set: bool = False
    selected_for_tactics: list[str] = Field(default_factory=list)
    quality_score: float = 0.0
    reasons: list[str] = Field(default_factory=list)


class AttackGraphArtifact(BaseModel):
    """工作目录内部保存的攻击图与故事线快照（attack_graph.json）。"""

    model_config = ConfigDict(extra="forbid")

    export_version: str = EXPORT_VERSION
    scenario_id: str
    run_id: str
    build_id: str
    audit_round: int = 1
    audit_status: str = "PARTIAL"
    stop_reason: str = "COMPLETE"
    graphs: list[dict[str, Any]] = Field(default_factory=list)
    storyline_attack_steps: list[InternalAttackStep] = Field(default_factory=list)
    evidence_selection: list[EvidenceSelectionRecord] = Field(default_factory=list)
    prediction_summary: dict[str, Any] = Field(default_factory=dict)


@dataclass
class ExportBundle:
    """一次导出产出的完整结果：严格两字段预测 + 内部攻击图 + 持久化条目。"""

    prediction: Prediction
    attack_graph: AttackGraphArtifact
    selected_evidence_rows: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _confidence_score(conf: str | None) -> int:
    return _CONFIDENCE_RANK.get(str(conf or "").upper(), 2)


def _evidence_role_weight(role: str | None) -> float:
    upper = str(role or "").upper()
    if upper == "DIRECT":
        return 1.0
    if upper == "CORROBORATING":
        return 0.65
    return 0.4


def _parse_status_weight(parse_status: str | None) -> float:
    upper = str(parse_status or "").upper()
    if upper == "OK":
        return 1.0
    if upper == "PARTIAL":
        return 0.8
    return 0.0


def _is_valid_tactic(tactic: str | None) -> bool:
    if not isinstance(tactic, str):
        return False
    norm = tactic.strip().upper()
    if not _TACTIC_RE.fullmatch(norm):
        return False
    # 拒绝把 ATT&CK 技术编号误写为 TA1574 等非战术编码（合法 Enterprise/ICS 战术码位于 TA0001..TA0199）
    return int(norm[2:]) < 200


def write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    """UTF-8 原子写出 JSON 文件，避免中途崩溃留下半截文件。"""
    rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(rendered, encoding="utf-8")
    tmp.replace(path)


def validate_prediction_for_export(
    prediction: Prediction | dict[str, Any],
    *,
    valid_physical_ids: set[str] | None = None,
    ta_evidence_limit: int = TA_EVIDENCE_LIMIT,
) -> Prediction:
    """以官方评分器与本地契约双重标准严格校验预测对象。"""
    if isinstance(prediction, dict):
        if set(prediction.keys()) != {"ta_physical_ids", "physical_id_set"}:
            raise ValueError("predict.json 顶层必须且只能包含 ta_physical_ids 与 physical_id_set")
        model = Prediction.model_validate(prediction)
    else:
        model = Prediction.model_validate(prediction.to_output_dict())

    eff_limit = max(1, min(TA_EVIDENCE_LIMIT, int(ta_evidence_limit)))
    for tactic, ids in model.ta_physical_ids.items():
        if not _TACTIC_RE.fullmatch(tactic):
            raise ValueError(f"非法 ATT&CK tactic ID: {tactic!r}")
        if not ids:
            raise ValueError(f"{tactic} 证据列表不能为空")
        if len(ids) > eff_limit:
            raise ValueError(f"{tactic} 证据数量超过上限 {eff_limit}: {len(ids)}")
        if len(set(ids)) != len(ids):
            raise ValueError(f"{tactic} 包含重复 physical_id")
        for pid in ids:
            if not pid or pid != pid.strip():
                raise ValueError(f"{tactic} 包含非法空白 physical_id: {pid!r}")

    if len(set(model.physical_id_set)) != len(model.physical_id_set):
        raise ValueError("physical_id_set 包含重复 physical_id")
    for pid in model.physical_id_set:
        if not pid or pid != pid.strip():
            raise ValueError(f"physical_id_set 包含非法空白 physical_id: {pid!r}")

    if valid_physical_ids is not None:
        model.validate_membership(valid_physical_ids)

    return model


def write_prediction_snapshot_safe(
    path: Path,
    prediction: Prediction | dict[str, Any],
    *,
    valid_physical_ids: set[str] | None = None,
    ta_evidence_limit: int = TA_EVIDENCE_LIMIT,
) -> Prediction:
    """严格校验后再原子写入 predict.json；任何校验失败都不会覆盖已有有效快照。"""
    validated = validate_prediction_for_export(
        prediction,
        valid_physical_ids=valid_physical_ids,
        ta_evidence_limit=ta_evidence_limit,
    )
    write_json_atomic(path, validated.to_output_dict())
    return validated


class StorylineExporter:
    """阶段 4.3 导出器：整理内部攻击故事线，分别选择 TA Top-3 与物理 ID 集合并严格校验。"""

    def __init__(
        self,
        repo: ProvenanceRepository,
        run_store: RunStore,
        *,
        run_id: str,
        config: ExportConfig | None = None,
        valid_physical_ids: set[str] | None = None,
    ) -> None:
        self._repo = repo
        self._store = run_store
        self._run_id = run_id
        self._cfg = config or ExportConfig()
        self._valid_pids = valid_physical_ids

    def build_export_bundle(
        self,
        *,
        det_report: AuditReport,
        audit_attack_steps: list[dict[str, Any]] | None = None,
        audit_status: str | None = None,
        stop_reason: str = "COMPLETE",
        persist_selected: bool = True,
        allow_degraded_seed_fallback: bool = False,
    ) -> ExportBundle:
        """从审计后的攻击图与硬校验报告构建最终预测与内部攻击图。"""
        warnings: list[str] = []
        eff_ta_limit = max(1, min(TA_EVIDENCE_LIMIT, int(self._cfg.ta_evidence_limit)))
        min_ta_conf = _confidence_score(self._cfg.min_ta_step_confidence)

        graphs_raw = [g for g in self._store.list_graphs(self._run_id) if g["status"] != "MERGED"]
        decision_stages = self._store.list_decision_stages(self._run_id)
        audit_verified_eids: set[int] = set()
        for iss in self._store.list_audit_issues(self._run_id):
            if str(iss.get("action") or "").upper() in ("PROMOTE_TO_ATTACK", "ACCEPT") and str(
                iss.get("status") or ""
            ).upper() in ("APPLIED", "ACCEPTED"):
                for eid in iss.get("edge_ids") or []:
                    audit_verified_eids.add(int(eid))
        # 独立 Audit Agent 在 attack_steps 中显式采纳并归入战术的攻击边，同样视作经审计核验（防止 B 榜单日志源/单跳真实攻击被误当孤立未证实种子静默丢弃）
        for raw_step in audit_attack_steps or []:
            if isinstance(raw_step, dict):
                for eid in raw_step.get("edge_ids") or []:
                    try:
                        audit_verified_eids.add(int(eid))
                    except (TypeError, ValueError):
                        continue

        seed_edge_ids: set[int] = {int(g["seed_edge_id"]) for g in graphs_raw}
        attack_member_meta: dict[int, dict[str, Any]] = {}
        edge_to_graphs: dict[int, list[int]] = {}
        context_edge_ids: set[int] = set()
        graph_summaries: list[dict[str, Any]] = []
        causal_edge_ids: set[int] = set()
        verified_non_seed_decision_eids: set[int] = set()

        for g in graphs_raw:
            gid = int(g["graph_id"])
            members = self._store.list_graph_members(gid)
            links = self._store.list_causal_links(gid)
            g_attack: list[int] = []
            g_context: list[int] = []
            g_other: dict[str, int] = {}

            for m in members:
                eid = int(m["edge_id"])
                role = str(m["role"])
                if role == "ATTACK" or (role == "DEFER" and eid in audit_verified_eids):
                    g_attack.append(eid)
                    edge_to_graphs.setdefault(eid, []).append(gid)
                    dec_id = m.get("decision_id")
                    dec_stage = decision_stages.get(int(dec_id), "") if dec_id is not None else ""
                    if dec_stage in ("trace", "audit_agent"):
                        verified_non_seed_decision_eids.add(eid)
                    prev = attack_member_meta.get(eid)
                    conf = str(m.get("confidence") or "MEDIUM").upper()
                    if prev is None or _confidence_score(conf) > _confidence_score(prev["confidence"]):
                        attack_member_meta[eid] = {
                            "edge_id": eid,
                            "confidence": conf,
                            "reason": str(m.get("reason") or ""),
                            "graph_ids": sorted(set(edge_to_graphs[eid])),
                        }
                    else:
                        prev["graph_ids"] = sorted(set(edge_to_graphs[eid]))
                elif role == "CONTEXT":
                    g_context.append(eid)
                    context_edge_ids.add(eid)
                else:
                    g_other[role] = g_other.get(role, 0) + 1

            for lk in links:
                causal_edge_ids.add(int(lk["from_edge_id"]))
                causal_edge_ids.add(int(lk["to_edge_id"]))

            graph_summaries.append(
                {
                    "graph_id": gid,
                    "seed_edge_id": int(g["seed_edge_id"]),
                    "status": str(g["status"]),
                    "stop_reason": g.get("stop_reason"),
                    "attack_edge_ids": sorted(set(g_attack)),
                    "context_edge_ids": sorted(set(g_context)),
                    "other_member_counts": g_other,
                    "causal_links": [
                        {
                            "link_id": int(lk["link_id"]),
                            "from_edge_id": int(lk["from_edge_id"]),
                            "to_edge_id": int(lk["to_edge_id"]),
                            "link_type": str(lk["link_type"]),
                            "strength": str(lk["strength"]),
                            "evidence_ids": list(lk.get("evidence_ids") or []),
                            "reason": str(lk.get("reason") or ""),
                        }
                        for lk in links
                    ],
                    "open_questions": list(g.get("open_questions") or []),
                }
            )

        # C3-0 兜底防线：孤立零因果且未经 Trace 证实或独立 Audit 显式核验（PROMOTE_TO_ATTACK / ACCEPT）的 Seed 默认不进入导出集合
        unverified_isolated_seed_eids: set[int] = {
            eid
            for eid in attack_member_meta
            if eid in seed_edge_ids
            and eid not in causal_edge_ids
            and eid not in verified_non_seed_decision_eids
            and eid not in audit_verified_eids
        }
        confirmed_attack_eids = set(attack_member_meta.keys()) - unverified_isolated_seed_eids
        blocked_eids = {int(e) for e in det_report.blocked_edge_ids}

        # 安全降级兜底：仅当独立 Audit 异常超时/跳过（allow_degraded_seed_fallback=True）且确认攻击边为空时，
        # 精选少量高置信、低蔓延度（host_spread <= 2）且未被 REJECT 的 SUSPICIOUS 种子边作为非零兜底导出；
        # 当独立 Audit 正常运行并主动剔除误报时，严禁触发本兜底。
        fallback_extra_decisions: list[EvidenceDecision] = []
        if allow_degraded_seed_fallback and not confirmed_attack_eids:
            defer_seed_to_graphs: dict[int, list[int]] = {}
            rejected_eids: set[int] = set()
            for g in graphs_raw:
                gid = int(g["graph_id"])
                for m in self._store.list_graph_members(gid):
                    meid = int(m["edge_id"])
                    mrole = str(m["role"])
                    if mrole == "REJECT":
                        rejected_eids.add(meid)
                    elif mrole in ("DEFER", "ATTACK"):
                        defer_seed_to_graphs.setdefault(meid, []).append(gid)

            candidate_seeds: list[tuple[float, int, str]] = []
            for s in self._store.list_seeds(self._run_id):
                seid = int(s["edge_id"])
                if seid in blocked_eids or seid in rejected_eids:
                    continue
                if seid not in defer_seed_to_graphs and seid not in unverified_isolated_seed_eids:
                    continue
                if (
                    str(s.get("verdict") or "").upper() == "SUSPICIOUS"
                    and str(s.get("confidence") or "").upper() == "HIGH"
                ):
                    candidate_seeds.append(
                        (
                            float(s.get("priority") or 0.0),
                            seid,
                            str(s.get("reason") or "高置信 SUSPICIOUS 种子降级兜底"),
                        )
                    )
            if candidate_seeds:
                cand_eids = [seid for _, seid, _ in candidate_seeds]
                prev_map = self._repo.get_edge_prevalence_batch(cand_eids)
                candidate_seeds.sort(key=lambda item: (-item[0], item[1]))
                picked_fallback: list[tuple[int, str]] = []
                for _prio, seid, reason in candidate_seeds:
                    spread = int(prev_map.get(seid, {}).get("host_spread", 1))
                    if spread > 2:
                        continue
                    picked_fallback.append((seid, reason))
                    if len(picked_fallback) >= 6:
                        break
                if picked_fallback:
                    verifier = RawEvidenceVerifier(
                        self._repo,
                        valid_physical_ids=self._valid_pids,
                    )
                    for seid, reason in picked_fallback:
                        ev_resp = self._repo.get_evidence(seid, limit=6)
                        verified_any = False
                        for ev in ev_resp["items"]:
                            pid = str(ev["physical_id"])
                            ver = verifier.verify(pid)
                            if not ver.valid:
                                continue
                            fallback_extra_decisions.append(
                                EvidenceDecision(
                                    edge_id=seid,
                                    physical_id=pid,
                                    role=str(ev.get("role") or "DIRECT"),
                                    exportable=True,
                                    reasons=[],
                                    filepath=ver.filepath,
                                    record_index=ver.record_index,
                                    source=ver.source,
                                    parse_status=ver.parse_status,
                                )
                            )
                            verified_any = True
                        if verified_any:
                            confirmed_attack_eids.add(seid)
                            gids = sorted(set(defer_seed_to_graphs.get(seid, [])))
                            edge_to_graphs.setdefault(seid, gids)
                            attack_member_meta[seid] = {
                                "edge_id": seid,
                                "confidence": "MEDIUM",
                                "reason": reason,
                                "graph_ids": gids,
                            }
                    if confirmed_attack_eids:
                        warnings.append(
                            f"Audit 异常降级：启用 {len(confirmed_attack_eids)} 条高置信单主机 SUSPICIOUS 种子安全兜底导出"
                        )

        # 若有经独立 Audit 显式采纳的 DEFER 攻击边尚未进入 det_report.evidence_decisions，按同等 RawEvidenceVerifier 硬校验补全
        covered_det_eids = {d.edge_id for d in (*det_report.evidence_decisions, *fallback_extra_decisions)}
        missing_verified_eids = sorted((confirmed_attack_eids - blocked_eids) - covered_det_eids)
        if missing_verified_eids:
            verifier = RawEvidenceVerifier(
                self._repo,
                valid_physical_ids=self._valid_pids,
            )
            for meid in missing_verified_eids:
                ev_resp = self._repo.get_evidence(meid, limit=6)
                for ev in ev_resp["items"]:
                    pid = str(ev["physical_id"])
                    ver = verifier.verify(pid)
                    if not ver.valid:
                        continue
                    fallback_extra_decisions.append(
                        EvidenceDecision(
                            edge_id=meid,
                            physical_id=pid,
                            role=str(ev.get("role") or "DIRECT"),
                            exportable=True,
                            reasons=[],
                            filepath=ver.filepath,
                            record_index=ver.record_index,
                            source=ver.source,
                            parse_status=ver.parse_status,
                        )
                    )

        # 建立 edge_id -> 可导出 EvidenceDecision 列表（全部经过 4.1 原文/索引/边映射硬校验）
        exportable_by_edge: dict[int, list[EvidenceDecision]] = {}
        all_decisions_by_pid: dict[str, list[EvidenceDecision]] = {}
        for dec in (*det_report.evidence_decisions, *fallback_extra_decisions):
            all_decisions_by_pid.setdefault(dec.physical_id, []).append(dec)
            if not dec.exportable:
                continue
            if dec.edge_id not in confirmed_attack_eids or dec.edge_id in blocked_eids:
                continue
            pid = dec.physical_id
            if not pid or pid != pid.strip():
                continue
            if self._valid_pids is not None and pid not in self._valid_pids:
                continue
            exportable_by_edge.setdefault(dec.edge_id, []).append(dec)

        # 读取攻击边基础事实（时间、关系等），仅用于排序与内部故事线组织
        edge_facts: dict[int, dict[str, Any]] = {}
        for eid in sorted(confirmed_attack_eids):
            fact = self._repo.get_edge(eid)
            if fact is not None:
                edge_facts[eid] = fact

        # 1) 组织内部攻击故事线步骤（优先采纳独立 Audit Agent 步骤，未覆盖的 ATTACK 边做确定性保底分组）
        internal_steps = self._organize_storyline_steps(
            raw_steps=audit_attack_steps or [],
            confirmed_attack_eids=confirmed_attack_eids,
            exportable_by_edge=exportable_by_edge,
            edge_to_graphs=edge_to_graphs,
            edge_facts=edge_facts,
            attack_member_meta=attack_member_meta,
        )

        # 建立步骤引用索引（区分 Audit Agent 显式认可与保底步骤）
        endorsed_pids_by_edge: dict[int, set[str]] = {}
        step_ids_by_edge: dict[int, list[str]] = {}
        for step in internal_steps:
            for eid in step.edge_ids:
                step_ids_by_edge.setdefault(eid, []).append(step.step_id)
                if step.source == "audit_agent":
                    exp_pids = {d.physical_id for d in exportable_by_edge.get(eid, [])}
                    endorsed = [p for p in step.evidence_ids if p in exp_pids]
                    if endorsed:
                        endorsed_pids_by_edge.setdefault(eid, set()).update(endorsed)

        # 2) 独立选择 physical_id_set（精确率优先 + 步骤覆盖平衡，禁止无条件全量并集或混入 CONTEXT）
        selected_pid_set, pid_set_reasons, pid_quality_scores = self._select_physical_id_set(
            confirmed_attack_eids=confirmed_attack_eids,
            exportable_by_edge=exportable_by_edge,
            attack_member_meta=attack_member_meta,
            endorsed_pids_by_edge=endorsed_pids_by_edge,
            causal_edge_ids=causal_edge_ids,
            edge_facts=edge_facts,
        )

        # 3) 独立选择 ta_physical_ids（按 TA 专属性、战术-关系亲和度、步骤置信度与步骤/边/来源多样性排序，每 TA 至多 3 条）
        selected_ta_map, ta_reasons = self._select_ta_physical_ids(
            internal_steps=internal_steps,
            exportable_by_edge=exportable_by_edge,
            attack_member_meta=attack_member_meta,
            edge_facts=edge_facts,
            min_ta_conf=min_ta_conf,
            ta_limit=eff_ta_limit,
        )

        # 4) 构建严格两字段 Prediction 并执行双重校验
        if not selected_pid_set and not selected_ta_map:
            prediction = empty_prediction()
        else:
            prediction = validate_prediction_for_export(
                Prediction(
                    ta_physical_ids=selected_ta_map,
                    physical_id_set=selected_pid_set,
                ),
                valid_physical_ids=self._valid_pids,
                ta_evidence_limit=eff_ta_limit,
            )

        # 5) 整理内部证据选择/拒绝明细与运行库 selected_evidence 持久化条目
        selected_pid_lookup = set(prediction.physical_id_set)
        pid_to_tactics: dict[str, list[str]] = {}
        for tactic, pids in prediction.ta_physical_ids.items():
            for pid in pids:
                pid_to_tactics.setdefault(pid, []).append(tactic)

        evidence_records: list[EvidenceSelectionRecord] = []
        selected_rows: list[dict[str, Any]] = []

        for pid in sorted(all_decisions_by_pid):
            decs = all_decisions_by_pid[pid]
            eids = sorted({d.edge_id for d in decs})
            primary_dec = max(
                decs,
                key=lambda d: (
                    1 if d.exportable else 0,
                    _evidence_role_weight(d.role),
                    _parse_status_weight(d.parse_status),
                ),
            )
            reasons: list[str] = []
            if pid in pid_set_reasons:
                reasons.extend(pid_set_reasons[pid])
            if pid in ta_reasons:
                reasons.extend(ta_reasons[pid])
            if not any(d.exportable for d in decs):
                reasons.append("未通过确定性硬校验，禁止导出")
            elif eids and all(e in unverified_isolated_seed_eids for e in eids):
                reasons.append("孤立零因果且未通过 Trace 证实或独立 Audit 复核的初始 Seed，默认不导出")
            elif not reasons:
                reasons.append("未满足本轮独立选择条件（避免冗余或低置信度证据拉低精确率）")

            in_set = pid in selected_pid_lookup
            tactics = sorted(pid_to_tactics.get(pid, []))
            evidence_records.append(
                EvidenceSelectionRecord(
                    physical_id=pid,
                    edge_ids=eids,
                    role=primary_dec.role,
                    source=primary_dec.source,
                    parse_status=primary_dec.parse_status,
                    selected_for_physical_id_set=in_set,
                    selected_for_tactics=tactics,
                    quality_score=round(pid_quality_scores.get(pid, 0.0), 4),
                    reasons=reasons,
                )
            )

            support_eid = next((e for e in eids if e in confirmed_attack_eids), eids[0] if eids else None)
            step_id = (
                step_ids_by_edge.get(support_eid, [""])[0]
                if support_eid is not None
                else ""
            )
            if in_set:
                selected_rows.append(
                    {
                        "physical_id": pid,
                        "step_id": step_id,
                        "tactic": "",
                        "support_edge_id": support_eid,
                        "reason": "; ".join(pid_set_reasons.get(pid, ["selected_for_physical_id_set"])),
                    }
                )
            for tactic in tactics:
                selected_rows.append(
                    {
                        "physical_id": pid,
                        "step_id": step_id,
                        "tactic": tactic,
                        "support_edge_id": support_eid,
                        "reason": "; ".join(ta_reasons.get(pid, [f"selected_for_{tactic}"])),
                    }
                )

        if persist_selected:
            self._store.replace_selected_evidence(run_id=self._run_id, entries=selected_rows)

        artifact = AttackGraphArtifact(
            scenario_id=det_report.scenario_id,
            run_id=det_report.run_id,
            build_id=det_report.build_id,
            audit_round=det_report.audit_round,
            audit_status=str(audit_status or det_report.status),
            stop_reason=stop_reason,
            graphs=graph_summaries,
            storyline_attack_steps=internal_steps,
            evidence_selection=evidence_records,
            prediction_summary={
                "ta_count": len(prediction.ta_physical_ids),
                "ta_evidence_total": sum(len(v) for v in prediction.ta_physical_ids.values()),
                "physical_id_count": len(prediction.physical_id_set),
                "confirmed_attack_edges": len(confirmed_attack_eids),
                "unverified_isolated_seeds_excluded": len(unverified_isolated_seed_eids),
                "context_edges_excluded": len(context_edge_ids),
                "blocked_physical_ids": len(det_report.blocked_physical_ids),
                "ta_physical_ids": prediction.ta_physical_ids,
                "physical_id_set": prediction.physical_id_set,
            },
        )

        return ExportBundle(
            prediction=prediction,
            attack_graph=artifact,
            selected_evidence_rows=selected_rows,
            warnings=warnings,
        )

    def _organize_storyline_steps(
        self,
        *,
        raw_steps: list[dict[str, Any]],
        confirmed_attack_eids: set[int],
        exportable_by_edge: dict[int, list[EvidenceDecision]],
        edge_to_graphs: dict[int, list[int]],
        edge_facts: dict[int, dict[str, Any]],
        attack_member_meta: dict[int, dict[str, Any]],
    ) -> list[InternalAttackStep]:
        steps: list[InternalAttackStep] = []
        covered_eids: set[int] = set()

        for idx, raw in enumerate(raw_steps, start=1):
            if not isinstance(raw, dict):
                continue
            raw_eids = [int(e) for e in (raw.get("edge_ids") or []) if int(e) in confirmed_attack_eids]
            raw_eids = sorted(set(raw_eids))
            if not raw_eids:
                continue

            step_exportable: set[str] = set()
            for eid in raw_eids:
                for dec in exportable_by_edge.get(eid, []):
                    step_exportable.add(dec.physical_id)

            raw_pids = [
                str(p).strip()
                for p in (raw.get("evidence_ids") or [])
                if str(p).strip() in step_exportable
            ]
            dedup_pids = list(dict.fromkeys(raw_pids))

            tactic_raw = str(raw.get("tactic") or "UNKNOWN").strip().upper()
            tactic = tactic_raw if _is_valid_tactic(tactic_raw) else "UNKNOWN"
            conf = str(raw.get("confidence") or "MEDIUM").strip().upper()
            if conf not in _CONFIDENCE_RANK:
                conf = "MEDIUM"

            gids = sorted({gid for eid in raw_eids for gid in edge_to_graphs.get(eid, [])})
            times = [
                int(edge_facts[eid]["start_us"])
                for eid in raw_eids
                if eid in edge_facts and edge_facts[eid].get("start_us") is not None
            ]
            start_us = min(times) if times else None

            steps.append(
                InternalAttackStep(
                    step_id=str(raw.get("step_id") or f"S{idx}"),
                    tactic=tactic,
                    graph_ids=gids,
                    edge_ids=raw_eids,
                    evidence_ids=dedup_pids,
                    confidence=conf,
                    description=str(raw.get("description") or "").strip(),
                    start_us=start_us,
                    source="audit_agent",
                )
            )
            covered_eids.update(raw_eids)

        # 未被 Audit Agent 步骤覆盖的已确认 ATTACK 边：按图与时间顺序保底整理为内部步骤（tactic=UNKNOWN，不编造战术）
        uncovered = sorted(confirmed_attack_eids - covered_eids)
        if uncovered:
            by_graph: dict[int, list[int]] = {}
            for eid in uncovered:
                gid = edge_to_graphs.get(eid, [0])[0]
                by_graph.setdefault(gid, []).append(eid)

            auto_idx = 1
            for gid in sorted(by_graph):
                eids = sorted(
                    by_graph[gid],
                    key=lambda e: (
                        edge_facts.get(e, {}).get("start_us") is None,
                        int(edge_facts.get(e, {}).get("start_us") or 0),
                        e,
                    ),
                )
                pids: list[str] = []
                for eid in eids:
                    for dec in exportable_by_edge.get(eid, []):
                        if dec.physical_id not in pids:
                            pids.append(dec.physical_id)
                times = [
                    int(edge_facts[e]["start_us"])
                    for e in eids
                    if e in edge_facts and edge_facts[e].get("start_us") is not None
                ]
                best_conf = max(
                    (attack_member_meta[e]["confidence"] for e in eids),
                    key=_confidence_score,
                    default="MEDIUM",
                )
                relations = sorted({str(edge_facts[e].get("relation") or "") for e in eids if e in edge_facts})
                steps.append(
                    InternalAttackStep(
                        step_id=f"S_AUTO_{auto_idx}",
                        tactic="UNKNOWN",
                        graph_ids=[gid] if gid > 0 else [],
                        edge_ids=eids,
                        evidence_ids=pids[: self._cfg.max_physical_ids_per_edge],
                        confidence=best_conf,
                        description=(
                            f"图 {gid} 未分配战术的已确认攻击行为"
                            f"（关系: {', '.join(r for r in relations if r) or 'UNKNOWN'}）"
                        ),
                        start_us=min(times) if times else None,
                        source="deterministic_fallback",
                    )
                )
                auto_idx += 1

        steps.sort(key=lambda s: (s.start_us is None, s.start_us or 0, s.step_id))
        return steps

    def _select_physical_id_set(
        self,
        *,
        confirmed_attack_eids: set[int],
        exportable_by_edge: dict[int, list[EvidenceDecision]],
        attack_member_meta: dict[int, dict[str, Any]],
        endorsed_pids_by_edge: dict[int, set[str]],
        causal_edge_ids: set[int],
        edge_facts: dict[int, dict[str, Any]],
    ) -> tuple[list[str], dict[str, list[str]], dict[str, float]]:
        """独立选择 physical_id_set：按边质量排序并去重，优先 DIRECT 与审计显式认可证据，避免盲目并集。"""
        selected_ordered: list[tuple[float, int, str]] = []
        selected_seen: set[str] = set()
        reasons_map: dict[str, list[str]] = {}
        scores_map: dict[str, float] = {}

        ordered_eids = sorted(
            confirmed_attack_eids,
            key=lambda e: (
                edge_facts.get(e, {}).get("start_us") is None,
                int(edge_facts.get(e, {}).get("start_us") or 0),
                e,
            ),
        )

        for eid in ordered_eids:
            decs = exportable_by_edge.get(eid, [])
            if not decs:
                continue
            member_conf = _confidence_score(attack_member_meta[eid]["confidence"])
            endorsed = endorsed_pids_by_edge.get(eid, set())
            in_causal = eid in causal_edge_ids

            scored: list[tuple[float, EvidenceDecision]] = []
            for dec in decs:
                role_w = _evidence_role_weight(dec.role)
                parse_w = _parse_status_weight(dec.parse_status)
                endorsed_bonus = 0.25 if dec.physical_id in endorsed else 0.0
                conf_bonus = 0.1 * member_conf
                causal_bonus = 0.05 if in_causal else 0.0
                score = role_w + 0.2 * parse_w + endorsed_bonus + conf_bonus + causal_bonus
                scored.append((score, dec))
                if score > scores_map.get(dec.physical_id, -1.0):
                    scores_map[dec.physical_id] = score

            scored.sort(key=lambda item: (-item[0], item[1].physical_id))

            edge_chosen = 0
            corrob_chosen = 0
            chosen_sources: set[str] = set()

            for score, dec in scored:
                pid = dec.physical_id
                role_upper = str(dec.role or "").upper()
                is_endorsed = pid in endorsed
                src = str(dec.source or "")

                if edge_chosen >= self._cfg.max_physical_ids_per_edge:
                    if pid not in selected_seen:
                        reasons_map.setdefault(pid, []).append(
                            f"edge={eid} 已达到单边证据上限({self._cfg.max_physical_ids_per_edge})"
                        )
                    continue

                accept = False
                reason = ""
                if role_upper == "DIRECT":
                    accept = True
                    reason = f"edge={eid} DIRECT 攻击证据通过硬校验"
                elif is_endorsed:
                    accept = True
                    reason = f"edge={eid} 被独立审计步骤显式引用且通过硬校验"
                elif (
                    role_upper == "CORROBORATING"
                    and self._cfg.include_corroborating_evidence
                    and corrob_chosen < self._cfg.corroborating_max_per_edge
                    and (not src or src not in chosen_sources)
                ):
                    accept = True
                    corrob_chosen += 1
                    reason = f"edge={eid} 跨源佐证(source={src or 'unknown'})补充独立视角"
                else:
                    if pid not in selected_seen:
                        reasons_map.setdefault(pid, []).append(
                            f"edge={eid} 冗余或同源非主证据(role={role_upper or 'UNKNOWN'})未默认并入"
                        )

                if accept:
                    edge_chosen += 1
                    if src:
                        chosen_sources.add(src)
                    reasons_map.setdefault(pid, []).append(reason)
                    if pid not in selected_seen:
                        selected_seen.add(pid)
                        selected_ordered.append((score, eid, pid))

        # 保持按时间/边顺稳定输出，避免无序波动
        return [pid for _, _, pid in selected_ordered], reasons_map, scores_map

    def _select_ta_physical_ids(
        self,
        *,
        internal_steps: list[InternalAttackStep],
        exportable_by_edge: dict[int, list[EvidenceDecision]],
        attack_member_meta: dict[int, dict[str, Any]],
        edge_facts: dict[int, dict[str, Any]] | None = None,
        min_ta_conf: int,
        ta_limit: int,
    ) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
        """独立选择 ta_physical_ids：按 TA 专属性、战术-关系亲和度、步骤置信度与步骤/边/来源多样性选 Top-3。"""
        # 收集每个 TA 的候选证据条目
        # key: tactic -> pid -> candidate metadata
        ta_candidates: dict[str, dict[str, dict[str, Any]]] = {}
        pid_tactics_seen: dict[str, set[str]] = {}
        edge_tactics_seen: dict[int, set[str]] = {}
        facts_map = edge_facts or {}

        for step in internal_steps:
            if not _is_valid_tactic(step.tactic):
                continue
            step_conf = _confidence_score(step.confidence)
            if step_conf < min_ta_conf:
                continue

            tactic = step.tactic.upper()
            affinity_map = _TACTIC_RELATION_AFFINITY.get(tactic, {})
            endorsed_set = set(step.evidence_ids)
            for eid in step.edge_ids:
                edge_tactics_seen.setdefault(eid, set()).add(tactic)
                member_conf = _confidence_score(attack_member_meta.get(eid, {}).get("confidence"))
                edge_rel = str((facts_map.get(eid) or {}).get("relation") or "").upper()
                rel_affinity = float(affinity_map.get(edge_rel, 0.0))
                for dec in exportable_by_edge.get(eid, []):
                    pid = dec.physical_id
                    pid_tactics_seen.setdefault(pid, set()).add(tactic)
                    is_endorsed = pid in endorsed_set
                    role_w = _evidence_role_weight(dec.role)
                    parse_w = _parse_status_weight(dec.parse_status)
                    base_score = (
                        (0.45 if is_endorsed else 0.0)
                        + 0.30 * role_w
                        + 0.15 * parse_w
                        + 0.10 * (step_conf / 3.0)
                        + 0.05 * (member_conf / 3.0)
                        + rel_affinity
                    )
                    bucket = ta_candidates.setdefault(tactic, {})
                    prev = bucket.get(pid)
                    if prev is None or base_score > prev["base_score"]:
                        bucket[pid] = {
                            "physical_id": pid,
                            "edge_id": eid,
                            "source": str(dec.source or ""),
                            "role": str(dec.role or ""),
                            "is_endorsed": is_endorsed,
                            "step_id": step.step_id,
                            "step_conf": step_conf,
                            "base_score": base_score,
                        }

        ta_output: dict[str, list[str]] = {}
        ta_reasons: dict[str, list[str]] = {}

        for tactic in sorted(ta_candidates):
            items = list(ta_candidates[tactic].values())
            for item in items:
                pid_ta_cnt = max(1, len(pid_tactics_seen.get(item["physical_id"], {tactic})))
                edge_ta_cnt = max(1, len(edge_tactics_seen.get(item["edge_id"], {tactic})))
                # TA 专属性加权：只支持单一 TA 的证据显著优于同时挂多个 TA 的泛化证据
                specificity = 0.35 * (1.0 / pid_ta_cnt) + 0.15 * (1.0 / edge_ta_cnt)
                item["total_score"] = item["base_score"] + specificity
                item["specificity"] = specificity

            chosen: list[dict[str, Any]] = []
            chosen_edges: set[int] = set()
            chosen_steps: set[str] = set()
            chosen_sources: set[str] = set()
            remaining = list(items)

            while remaining and len(chosen) < ta_limit:
                has_chosen = bool(chosen)
                # 贪心多样性重排：第 2、3 条优先覆盖同战术下的不同攻击步骤、不同攻击边与不同日志源
                remaining.sort(
                    key=lambda cand, _has=has_chosen, _edges=chosen_edges, _steps=chosen_steps, _srcs=chosen_sources: (
                        -(
                            cand["total_score"]
                            + (0.20 if _has and cand["step_id"] not in _steps else 0.0)
                            + (0.12 if _has and cand["edge_id"] not in _edges else 0.0)
                            + (0.06 if _has and cand["source"] and cand["source"] not in _srcs else 0.0)
                        ),
                        cand["physical_id"],
                    )
                )
                best = remaining.pop(0)
                chosen.append(best)
                chosen_edges.add(best["edge_id"])
                chosen_steps.add(best["step_id"])
                if best["source"]:
                    chosen_sources.add(best["source"])

            if chosen:
                ta_output[tactic] = [c["physical_id"] for c in chosen]
                for rank_idx, c in enumerate(chosen, start=1):
                    ta_reasons.setdefault(c["physical_id"], []).append(
                        f"{tactic} Top-{rank_idx} (step={c['step_id']}, edge={c['edge_id']}, "
                        f"endorsed={c['is_endorsed']}, score={c['total_score']:.3f})"
                    )

        return ta_output, ta_reasons


def run_export_stage(
    db_path: Path,
    run_db_path: Path,
    *,
    run_id: str,
    feature_version: str = "v1",
    export_config: ExportConfig | None = None,
    valid_physical_ids: set[str] | None = None,
    index_locations: dict[str, tuple[str, int]] | None = None,
    audit_attack_steps: list[dict[str, Any]] | None = None,
    audit_round: int = 1,
    audit_status: str | None = None,
    stop_reason: str = "COMPLETE",
    prediction_output_path: Path | None = None,
    attack_graph_output_path: Path | None = None,
    busy_timeout_ms: int = 5000,
) -> ExportBundle:
    """独立运行阶段 4.3 导出：重跑确定性硬校验 → 组织故事线 → 双重校验并原子写出。"""
    with ProvenanceRepository(db_path, busy_timeout_ms=busy_timeout_ms) as repo:
        with RunStore(run_db_path, busy_timeout_ms=busy_timeout_ms) as store:
            auditor = DeterministicAuditor(
                repo,
                store,
                run_id=run_id,
                feature_version=feature_version,
                valid_physical_ids=valid_physical_ids,
                index_locations=index_locations,
            )
            det_report = auditor.audit(
                audit_round=audit_round,
                stop_reason=stop_reason,
                persist=False,
            )
            exporter = StorylineExporter(
                repo,
                store,
                run_id=run_id,
                config=export_config,
                valid_physical_ids=valid_physical_ids,
            )
            bundle = exporter.build_export_bundle(
                det_report=det_report,
                audit_attack_steps=audit_attack_steps,
                audit_status=audit_status,
                stop_reason=stop_reason,
                persist_selected=True,
            )

    if attack_graph_output_path is not None:
        write_json_atomic(attack_graph_output_path, bundle.attack_graph.model_dump(mode="json"))

    if prediction_output_path is not None:
        write_prediction_snapshot_safe(
            prediction_output_path,
            bundle.prediction,
            valid_physical_ids=valid_physical_ids,
            ta_evidence_limit=(export_config or ExportConfig()).ta_evidence_limit,
        )

    return bundle
