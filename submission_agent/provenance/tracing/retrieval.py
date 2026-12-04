"""阶段 3.1：关系约束前因后果检索工具（进程树、文件版本历史、网络流上下文、会话活动等）。

严格遵守设计文档第 6.1—6.2 节约束：
- 强身份（进程实例、文件版本、会话实例、Flow UID/FUID）沿完整生命周期检索，不被弱窗口截断；
- 弱关联（共享公共节点、时间邻近、未知时间）使用受限时间窗并施加 hub_penalty，禁止无约束全图 BFS；
- 区分行为方向与信息流方向（READ_FILE / LOAD_MODULE 的信息流为文件 -> 进程）；
- 显式区分 OBSERVED_FACT 与 INFERRED_LINK，每条候选附带可解释依据与证据引用。
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any

from submission_agent.provenance.config import TraceConfig
from submission_agent.provenance.normalization.fields import enrich_compact_command_attrs
from submission_agent.provenance.storage.repository import MAX_LIMIT, ProvenanceRepository
from submission_agent.provenance.tracing.models import (
    CausalCandidate,
    EvidenceStrength,
    IdentityStrength,
    RetrievalResponse,
    TimeRelation,
    TraceDirection,
)
from submission_agent.provenance.tracing.templates import (
    AUTH_RELATIONS,
    FILE_ALL_RELATIONS,
    FILE_DELETE_RELATIONS,
    FILE_READ_RELATIONS,
    FILE_WRITE_RELATIONS,
    PROCESS_ACCESS_RELATIONS,
    TEMPLATE_CROSS_HOST_AUTH,
    TEMPLATE_FILE_HISTORY,
    TEMPLATE_FLOW_CONTEXT,
    TEMPLATE_NEIGHBORS_FALLBACK,
    TEMPLATE_PROCESS_ACCESS,
    TEMPLATE_PROCESS_HISTORY,
    TEMPLATE_REGISTRY_HISTORY,
    TEMPLATE_SESSION_ACTIVITY,
    get_default_templates,
    is_valid_template,
)

# 跨源时钟差与精度默认容差（微秒）：2 秒
DEFAULT_ORDER_TOLERANCE_US = 2_000_000
# 同时间判定阈值（微秒）：0.5 秒
SIMULTANEOUS_THRESHOLD_US = 500_000
# 公共高连接度节点惩罚门槛
HUB_DEGREE_THRESHOLD = 40

_COMMON_SYSTEM_USERS = frozenset(
    {
        "system",
        "nt authority\\system",
        "local service",
        "nt authority\\local service",
        "network service",
        "nt authority\\network service",
        "root",
        "anonymous logon",
    }
)

_COMMON_SYSTEM_DLL_PREFIXES = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\winsxs\\",
    "/lib/",
    "/usr/lib/",
    "/lib64/",
    "/usr/lib64/",
)
_SESSION_BOUNDARY_PROCS = frozenset(
    {
        "login",
        "sshd",
        "sshd-session",
        "su",
        "sudo",
        "systemd",
    }
)
# 共享操作系统服务宿主进程（多服务/任务计划/WinRM/BITS 共用 PID，严禁从单条网络/放行边无边界横向展开无关子进程或无关流）
_SHARED_OS_SERVICE_HUBS = frozenset(
    {
        "svchost.exe",
        "services.exe",
        "lsass.exe",
        "csrss.exe",
        "smss.exe",
        "wininit.exe",
        "system",
        "systemd",
        "init",
    }
)
_NETWORK_ONLY_ANCHOR_RELATIONS = frozenset(
    {
        "CONNECT_ATTEMPT",
        "NETWORK_CONNECT",
        "FIREWALL_ALLOW",
        "HTTP_REQUEST_OBSERVED",
        "TRANSFER_FILE",
        "DNS_QUERY",
        "TLS_HANDSHAKE",
    }
)
_SHELL_OR_SCRIPT_WRITERS = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "bash",
        "sh",
        "dash",
        "zsh",
        "python",
        "python3",
        "python.exe",
        "curl",
        "curl.exe",
        "wget",
        "certutil.exe",
        "bitsadmin.exe",
    }
)
_NONSTANDARD_WRITER_MARKERS = (
    "\\downloads\\",
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\programdata\\",
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
    "/usr/local/bin/",
)

_EVIDENCE_ROLE_RANK = {
    "DIRECT": 4,
    "CORROBORATING": 3,
    "ENRICHMENT": 2,
    "DERIVED": 1,
}

_IDENTITY_SCORE_MAP: dict[IdentityStrength, float] = {
    "STRONG": 1.0,
    "MEDIUM": 0.65,
    "WEAK": 0.30,
}

_TIME_SCORE_MAP: dict[TimeRelation, float] = {
    "BEFORE": 1.0,
    "AFTER": 1.0,
    "OVERLAP": 0.90,
    "SIMULTANEOUS": 0.95,
    "UNKNOWN_TIME": 0.35,
    "OUT_OF_ORDER": 0.0,
}


def _make_query_id(template: str, params: dict[str, Any]) -> str:
    raw = json.dumps({"template": template, "params": params}, sort_keys=True, default=str)
    return "trq_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:14]


def _compact_attrs(attrs: dict[str, Any] | None) -> dict[str, Any]:
    if not attrs:
        return {}
    out: dict[str, Any] = {}
    for k, v in attrs.items():
        if v is None or v == "":
            continue
        if isinstance(v, str) and len(v) > 240:
            out[k] = v[:240] + "...[truncated]"
        else:
            out[k] = v
    enrich_compact_command_attrs(attrs, out, max_len=240)
    return out


def _best_evidence_strength(evidence: list[dict[str, Any]]) -> EvidenceStrength:
    if not evidence:
        return "NONE"
    best = max(evidence, key=lambda ev: _EVIDENCE_ROLE_RANK.get(str(ev.get("role", "")), 0))
    role = str(best.get("role", ""))
    if role in ("DIRECT", "CORROBORATING", "ENRICHMENT", "DERIVED"):
        return role  # type: ignore[return-value]
    return "NONE"


def _evaluate_time_relation(
    anchor_start: int | None,
    anchor_end: int | None,
    anchor_precision: int | None,
    cand_start: int | None,
    cand_end: int | None,
    cand_precision: int | None,
    direction: TraceDirection,
) -> tuple[TimeRelation, float | None]:
    """考虑时间区间重叠与精度容差，判断候选边相对于锚点边的时间先后关系。"""
    if anchor_start is None or cand_start is None:
        return "UNKNOWN_TIME", None

    a_start = anchor_start
    a_end = anchor_end if (anchor_end is not None and anchor_end >= a_start) else a_start
    c_start = cand_start
    c_end = cand_end if (cand_end is not None and cand_end >= c_start) else c_start

    tol = max(
        DEFAULT_ORDER_TOLERANCE_US,
        int(anchor_precision or 0),
        int(cand_precision or 0),
    )

    delta_sec = round((c_start - a_start) / 1_000_000.0, 3)

    # 区间重叠判断（适用于长连接、持续会话等）
    if (a_end > a_start or c_end > c_start) and (c_start <= a_end + tol and c_end >= a_start - tol):
        return "OVERLAP", delta_sec

    if abs(c_start - a_start) <= max(SIMULTANEOUS_THRESHOLD_US, int(anchor_precision or 0), int(cand_precision or 0)):
        return "SIMULTANEOUS", delta_sec

    if c_start < a_start:
        if direction == "forward" and c_end < a_start - tol:
            return "OUT_OF_ORDER", delta_sec
        return "BEFORE", delta_sec

    # c_start > a_start
    if direction == "backward" and c_start > a_end + tol:
        return "OUT_OF_ORDER", delta_sec
    return "AFTER", delta_sec


def _is_common_shared_entity(entity: dict[str, Any] | None) -> tuple[bool, str | None]:
    """识别系统账户、公共系统 DLL 等高噪声共享节点。"""
    if not entity:
        return False, None
    etype = entity.get("type")
    name = (entity.get("display_name") or entity.get("canonical_key") or "").strip().lower()
    attrs = entity.get("attrs") or {}
    if etype == "USER":
        if attrs.get("is_system_account") or name in _COMMON_SYSTEM_USERS:
            return True, f"高频系统账户 ({name})"
    elif etype == "FILE":
        norm = name.replace("/", "\\")
        if any(norm.startswith(p) or name.startswith(p) for p in _COMMON_SYSTEM_DLL_PREFIXES) and norm.endswith(".dll"):
            return True, f"公共系统库 ({name})"
    return False, None


def _compute_question_relevance(
    edge: dict[str, Any],
    question_relations: set[str] | None,
    question_keywords: list[str] | None,
) -> float:
    """确定性计算候选边与当前待验证问题的相关度 [0, 1]，不调用第二个 LLM。"""
    if not question_relations and not question_keywords:
        return 0.5
    score = 0.0
    if question_relations and edge["relation"] in question_relations:
        score += 0.6
    if question_keywords:
        haystack = json.dumps(edge.get("attrs") or {}, ensure_ascii=False).lower()
        hits = sum(1 for kw in question_keywords if kw and kw.lower() in haystack)
        if hits > 0:
            score += min(0.4, 0.2 * hits)
    return min(1.0, score) if score > 0 else 0.15


def _paginate_candidates(
    candidates: list[CausalCandidate],
    *,
    cursor: str | None,
    limit: int,
) -> tuple[list[CausalCandidate], str | None, bool]:
    """对确定性排序后的候选列表执行稳定游标分页，并保留强锚点优先配额。"""
    lim = max(1, min(int(limit), MAX_LIMIT))

    # 强锚点优先保留配额（最多占每页 60%），其余按 priority_score 降序 + edge_id 升序
    strong = [c for c in candidates if c.is_strong_anchor]
    others = [c for c in candidates if not c.is_strong_anchor]

    strong.sort(key=lambda c: (-c.priority_score, c.start_us if c.start_us is not None else -1, c.edge_id))
    others.sort(key=lambda c: (-c.priority_score, c.start_us if c.start_us is not None else -1, c.edge_id))

    strong_quota = max(1, int(lim * 0.6))
    ordered = strong[:strong_quota] + others + strong[strong_quota:]

    # 去重保持首次出现顺序
    deduped: list[CausalCandidate] = []
    seen: set[int] = set()
    for c in ordered:
        if c.edge_id not in seen:
            seen.add(c.edge_id)
            deduped.append(c)

    start_idx = 0
    if cursor:
        if not cursor.startswith("off:"):
            raise ValueError(f"非法检索游标: {cursor!r}")
        try:
            start_idx = max(0, int(cursor.split(":", 1)[1]))
        except ValueError as exc:
            raise ValueError(f"非法检索游标偏移: {cursor!r}") from exc

    page = deduped[start_idx : start_idx + lim]
    next_idx = start_idx + len(page)
    truncated = next_idx < len(deduped)
    next_cursor = f"off:{next_idx}" if truncated else None
    return page, next_cursor, truncated


class CausalRetriever:
    """面向阶段 3 的关系约束图检索工具。"""

    def __init__(
        self,
        repo: ProvenanceRepository,
        *,
        config: TraceConfig | None = None,
        feature_version: str = "v1",
    ) -> None:
        self._repo = repo
        self._config = config or TraceConfig()
        self._feature_version = feature_version

    @property
    def weak_window_us(self) -> int:
        return int(self._config.weak_window_seconds) * 1_000_000

    # ------------------------------------------------------------------
    # 公共辅助：批量富化边并打分
    # ------------------------------------------------------------------

    def _materialize_candidates(
        self,
        raw_specs: list[dict[str, Any]],
        *,
        anchor_edge: dict[str, Any] | None,
        direction: TraceDirection,
        template: str,
        allow_out_of_order: bool = False,
        question_relations: set[str] | None = None,
        question_keywords: list[str] | None = None,
    ) -> tuple[list[CausalCandidate], list[str]]:
        """将内部候选规格批量富化为 CausalCandidate，执行时间一致性与 hub_penalty 计算。"""
        warnings: list[str] = []
        if not raw_specs:
            return [], warnings

        anchor_eid = anchor_edge["edge_id"] if anchor_edge is not None else None
        # 按 edge_id 去重，保留最高身份强度规格
        best_by_eid: dict[int, dict[str, Any]] = {}
        for spec in raw_specs:
            eid = int(spec["edge_id"])
            if anchor_eid is not None and eid == anchor_eid:
                continue
            prev = best_by_eid.get(eid)
            if prev is None:
                best_by_eid[eid] = spec
            else:
                if _IDENTITY_SCORE_MAP[spec["identity_strength"]] > _IDENTITY_SCORE_MAP[prev["identity_strength"]]:
                    best_by_eid[eid] = spec
                elif spec.get("is_strong_anchor") and not prev.get("is_strong_anchor"):
                    best_by_eid[eid] = spec

        if not best_by_eid:
            return [], warnings

        edge_ids = list(best_by_eid.keys())
        edges_map = self._repo.get_edges_batch(edge_ids, include_evidence=True, evidence_per_edge=6)
        risk_map = self._repo.get_edge_risk_scores(edge_ids, feature_version=self._feature_version)

        ent_ids: set[int] = set()
        for ed in edges_map.values():
            ent_ids.add(ed["subject_id"])
            ent_ids.add(ed["object_id"])
            if ed.get("user_id") is not None:
                ent_ids.add(ed["user_id"])
        entities_map = self._repo.get_entities_batch(list(ent_ids))

        degree_cache: dict[int, int] = {}

        def _hub_penalty_for(spec: dict[str, Any], ed: dict[str, Any]) -> tuple[float, list[str]]:
            cand_warns: list[str] = []
            if spec.get("is_strong_anchor"):
                return 0.0, cand_warns

            penalty = 0.0
            bridge_ent_id = spec.get("bridge_entity_id")
            check_ids = [bridge_ent_id] if bridge_ent_id is not None else [ed["subject_id"], ed["object_id"]]
            for cid in check_ids:
                if cid is None:
                    continue
                ent = entities_map.get(cid)
                is_common, reason = _is_common_shared_entity(ent)
                if is_common:
                    penalty = max(penalty, 0.25)
                    if reason:
                        cand_warns.append(f"共享公共实体降权: {reason}")
                if cid not in degree_cache:
                    degree_cache[cid] = self._repo.get_entity_degree(cid, cap=400)["total_degree"]
                deg = degree_cache[cid]
                if deg >= HUB_DEGREE_THRESHOLD:
                    deg_pen = min(0.30, 0.10 * math.log10(deg / HUB_DEGREE_THRESHOLD + 1.0) * 2.0)
                    penalty = max(penalty, deg_pen)
            return round(penalty, 4), cand_warns

        a_start = anchor_edge.get("start_us") if anchor_edge else None
        a_end = anchor_edge.get("end_us") if anchor_edge else None
        a_prec = anchor_edge.get("precision_us") if anchor_edge else None

        # 通用文件来源溯源富化：对 READ_FILE 候选批量检查该文件实体是否曾被其他进程创建/写入，
        # 帮助 Trace 识别“受控/被劫持进程读取近期由 Shell 或非常规进程植入的载荷文件”并沿 FILE_HISTORY 回溯。
        prior_write_by_read_eid: dict[int, tuple[dict[str, Any], bool]] = {}
        read_edges = [
            (eid, edges_map[eid])
            for eid in best_by_eid
            if eid in edges_map and edges_map[eid].get("relation") == "READ_FILE"
        ]
        if read_edges:
            file_writes_cache: dict[int, list[dict[str, Any]]] = {}
            writer_ent_ids: set[int] = set()
            for _, red in read_edges[:24]:
                fid = int(red["object_id"])
                if fid not in file_writes_cache:
                    file_writes_cache[fid] = self._repo.find_by_object(
                        fid, relations=list(FILE_WRITE_RELATIONS), limit=6
                    )["items"]
                for wed in file_writes_cache[fid]:
                    writer_ent_ids.add(int(wed["subject_id"]))
            writer_ents = self._repo.get_entities_batch(sorted(writer_ent_ids)) if writer_ent_ids else {}
            for reid, red in read_edges[:24]:
                fid = int(red["object_id"])
                r_ts = red.get("start_us")
                r_subj = int(red["subject_id"])
                best_w: dict[str, Any] | None = None
                for wed in file_writes_cache.get(fid, ()):
                    if int(wed["subject_id"]) == r_subj:
                        continue
                    w_ts = wed.get("start_us")
                    if r_ts is not None and w_ts is not None and int(w_ts) > int(r_ts) + DEFAULT_ORDER_TOLERANCE_US:
                        continue
                    if best_w is None or (w_ts or 0) > (best_w.get("start_us") or 0):
                        best_w = wed
                if best_w is not None:
                    went = writer_ents.get(int(best_w["subject_id"]))
                    wname = str((went.get("display_name") or went.get("canonical_key")) if went else best_w["subject_id"])
                    wlow = wname.lower()
                    wbase = wlow.replace("\\", "/").rsplit("/", 1)[-1]
                    is_susp_writer = wbase in _SHELL_OR_SCRIPT_WRITERS or any(
                        m in wlow for m in _NONSTANDARD_WRITER_MARKERS
                    )
                    delta_s = (
                        round((int(r_ts) - int(best_w["start_us"])) / 1_000_000.0, 1)
                        if (r_ts is not None and best_w.get("start_us") is not None)
                        else None
                    )
                    prior_write_by_read_eid[reid] = (
                        {
                            "write_edge_id": int(best_w["edge_id"]),
                            "relation": str(best_w["relation"]),
                            "writer": wname,
                            "delta_sec": delta_s,
                        },
                        is_susp_writer,
                    )

        candidates: list[CausalCandidate] = []
        rejected_ooo = 0

        for eid, spec in best_by_eid.items():
            ed = edges_map.get(eid)
            if ed is None:
                continue

            eff_dir: TraceDirection = spec.get("direction", direction)
            time_rel, delta_sec = _evaluate_time_relation(
                a_start,
                a_end,
                a_prec,
                ed.get("start_us"),
                ed.get("end_us"),
                ed.get("precision_us"),
                eff_dir,
            )

            # 明显时间倒序的因果候选直接拒绝（除非显式允许全生命周期上下文）
            if time_rel == "OUT_OF_ORDER" and not (allow_out_of_order or spec.get("allow_out_of_order")):
                rejected_ooo += 1
                continue

            ev_list = ed.get("evidence") or []
            ev_pids = [e["physical_id"] for e in ev_list]
            ev_strength = _best_evidence_strength(ev_list)

            risk_info = risk_map.get(eid)
            risk_score = float(risk_info["rank_score"]) if risk_info else 0.0
            risk_norm = min(1.0, max(0.0, risk_score / 100.0))

            id_strength: IdentityStrength = spec["identity_strength"]
            id_score = _IDENTITY_SCORE_MAP[id_strength]
            time_score = _TIME_SCORE_MAP[time_rel]
            q_rel = _compute_question_relevance(ed, question_relations, question_keywords)
            hub_pen, cand_warns = _hub_penalty_for(spec, ed)

            if time_rel == "UNKNOWN_TIME":
                cand_warns.append("时间缺失，按弱时间关联保留")

            compact_ed_attrs = _compact_attrs(ed.get("attrs"))
            eff_is_strong = bool(spec.get("is_strong_anchor", False))
            eff_reason = spec["relation_reason"]
            pw_bonus = 0.0
            if eid in prior_write_by_read_eid:
                pw_info, is_susp_writer = prior_write_by_read_eid[eid]
                compact_ed_attrs["prior_file_write"] = pw_info
                if is_susp_writer:
                    pw_bonus = 0.24
                    eff_is_strong = True
                    eff_reason = (
                        f"{eff_reason}；该文件先前由 {pw_info['writer']} "
                        f"{pw_info['relation']} (edge_id={pw_info['write_edge_id']}, "
                        f"delta={pw_info['delta_sec']}s)"
                    )
                else:
                    pw_bonus = 0.06

            raw_priority = (
                0.35 * id_score
                + 0.25 * time_score
                + 0.20 * risk_norm
                + 0.20 * q_rel
                + pw_bonus
                - hub_pen
            )
            priority = round(max(0.0, min(100.0, raw_priority * 100.0)), 2)

            subj = entities_map.get(ed["subject_id"])
            obj = entities_map.get(ed["object_id"])

            candidates.append(
                CausalCandidate(
                    edge_id=eid,
                    relation=ed["relation"],
                    subject_id=ed["subject_id"],
                    subject_name=(subj.get("display_name") or subj.get("canonical_key")) if subj else None,
                    subject_type=subj.get("type") if subj else None,
                    object_id=ed["object_id"],
                    object_name=(obj.get("display_name") or obj.get("canonical_key")) if obj else None,
                    object_type=obj.get("type") if obj else None,
                    start_us=ed.get("start_us"),
                    end_us=ed.get("end_us"),
                    precision_us=ed.get("precision_us"),
                    host_id=ed.get("host_id"),
                    user_id=ed.get("user_id"),
                    session_id=ed.get("session_id"),
                    flow_id=ed.get("flow_id"),
                    outcome=ed.get("outcome", "unknown"),
                    resolution_status=ed.get("resolution_status", "RESOLVED"),
                    attrs=compact_ed_attrs,
                    evidence_physical_ids=ev_pids,
                    evidence_count=len(ev_pids),
                    direction=eff_dir,
                    template=spec.get("template", template),
                    causal_role=spec["causal_role"],
                    fact_or_inferred=spec["fact_or_inferred"],
                    identity_strength=id_strength,
                    time_relation=time_rel,
                    time_delta_seconds=delta_sec,
                    relation_reason=eff_reason,
                    evidence_strength=ev_strength,
                    risk_score=round(risk_score, 2),
                    hub_penalty=round(hub_pen * 100.0, 2),
                    priority_score=priority,
                    is_strong_anchor=eff_is_strong,
                    link_type=spec.get("link_type"),
                    warnings=cand_warns,
                )
            )

        if rejected_ooo > 0:
            warnings.append(f"已拒绝 {rejected_ooo} 条明显时间倒序候选边")
        return candidates, warnings

    # ------------------------------------------------------------------
    # 四大核心查询模板
    # ------------------------------------------------------------------

    def get_process_tree(
        self,
        process_id: int,
        *,
        depth: int = 2,
        anchor_edge: dict[str, Any] | None = None,
        direction: TraceDirection = "both",
        time_range: tuple[int | None, int | None] | None = None,
        cursor: str | None = None,
        limit: int | None = None,
        question_relations: set[str] | None = None,
        question_keywords: list[str] | None = None,
    ) -> RetrievalResponse:
        """按已解析进程实例查询父子进程树、完整生命周期（创建/退出，不限 5 分钟窗口）与关键活动。"""
        lim = limit or self._config.neighbor_limit
        max_depth = max(1, min(int(depth), self._config.max_depth))
        pid_ent = int(process_id)
        qid = _make_query_id(
            TEMPLATE_PROCESS_HISTORY,
            {"process_id": pid_ent, "depth": max_depth, "direction": direction, "time_range": time_range, "cursor": cursor},
        )

        proc_ent = self._repo.get_entity(pid_ent)
        if proc_ent is None or proc_ent.get("type") != "PROCESS":
            return RetrievalResponse(
                query_id=qid,
                template=TEMPLATE_PROCESS_HISTORY,
                direction=direction,
                anchor_edge_id=anchor_edge["edge_id"] if anchor_edge else None,
                entity_id=pid_ent,
                warnings=[f"entity_id={pid_ent} 不是有效 PROCESS 实体"],
            )

        specs: list[dict[str, Any]] = []
        warnings: list[str] = []

        proc_base_name = (
            (proc_ent.get("display_name") or proc_ent.get("canonical_key") or "")
            .replace("\\", "/")
            .rsplit("/", 1)[-1]
            .lower()
        )
        is_shared_service_hub = proc_base_name in _SHARED_OS_SERVICE_HUBS
        anchor_rel = str(anchor_edge.get("relation") or "") if anchor_edge else ""
        is_net_anchor_on_hub = is_shared_service_hub and anchor_rel in _NETWORK_ONLY_ANCHOR_RELATIONS
        if is_net_anchor_on_hub:
            warnings.append(
                f"锚点为共享系统服务宿主进程 ({proc_base_name}) 的网络/放行边({anchor_rel})："
                "已隔离无关子进程树与无关连接流，仅保留同流、进程注入/劫持与紧邻文件落地证据"
            )
        elif is_shared_service_hub:
            warnings.append(
                f"共享系统服务宿主进程 ({proc_base_name}) 展开：已对子进程与活动施加紧邻时间窗与 hub 降权"
            )

        def _append_session_boundary_logins(spawn_ed: dict[str, Any], target_proc_ent: dict[str, Any] | None) -> None:
            """通用 Linux/类 Unix 会话边界桥接：login/sshd/su/systemd --user 创建进程常无 session_id，
            在同主机极窄时间窗 [-30s, +5s] 内回溯紧邻 LOGIN 事件（命令行含用户名时优先精确匹配）。"""
            if (
                target_proc_ent is None
                or spawn_ed.get("session_id") is not None
                or spawn_ed.get("host_id") is None
                or spawn_ed.get("start_us") is None
            ):
                return
            proc_base = (
                (target_proc_ent.get("display_name") or target_proc_ent.get("canonical_key") or "")
                .replace("\\", "/")
                .rsplit("/", 1)[-1]
                .lower()
            )
            if proc_base not in _SESSION_BOUNDARY_PROCS:
                return
            cmd_low = str((spawn_ed.get("attrs") or {}).get("command_line") or "").lower()
            s_ts = int(spawn_ed["start_us"])
            near_logins = self._repo.find_by_host_relation(
                int(spawn_ed["host_id"]),
                ["LOGIN"],
                time_range=(s_ts - 30_000_000, s_ts + 5_000_000),
                limit=8,
            )["items"]
            if not near_logins:
                return
            u_ids = list({int(lg["subject_id"]) for lg in near_logins})
            u_map = self._repo.get_entities_batch(u_ids)
            matched_logins = [
                lg
                for lg in near_logins
                if cmd_low
                and (u_map.get(int(lg["subject_id"]), {}).get("display_name") or "").lower() in cmd_low
            ]
            pick_logins = matched_logins if matched_logins else near_logins[:3]
            for lg in pick_logins[:4]:
                specs.append(
                    {
                        "edge_id": lg["edge_id"],
                        "direction": "backward",
                        "causal_role": "SESSION_AUTH",
                        "fact_or_inferred": "INFERRED_LINK",
                        "identity_strength": "STRONG" if matched_logins else "MEDIUM",
                        "relation_reason": f"同主机紧邻时间窗内会话入口进程 ({proc_base}) 对应的登录事件",
                        "is_strong_anchor": True,
                    }
                )

        # 1) 强锚点：该进程实例自身的创建 (SPAWN 作为 object) 与退出 (TERMINATE 作为 subject)，走完整生命周期不设窄时间窗
        spawn_in = self._repo.find_by_object(pid_ent, relations=["SPAWN"], limit=10)
        for ed in spawn_in["items"]:
            specs.append(
                {
                    "edge_id": ed["edge_id"],
                    "direction": "backward",
                    "causal_role": "PROCESS_CREATE",
                    "fact_or_inferred": "OBSERVED_FACT",
                    "identity_strength": "STRONG",
                    "relation_reason": f"同一已解析进程实例 (entity_id={pid_ent}) 的创建记录 (SPAWN)",
                    "is_strong_anchor": True,
                    "allow_out_of_order": direction == "both",
                }
            )
            # 若存在会话归属，带出对应登录边
            if ed.get("session_id") is not None and direction in ("backward", "both"):
                sess_logins = self._repo.find_by_object(ed["session_id"], relations=["LOGIN"], limit=5)
                for lg in sess_logins["items"]:
                    specs.append(
                        {
                            "edge_id": lg["edge_id"],
                            "direction": "backward",
                            "causal_role": "SESSION_AUTH",
                            "fact_or_inferred": "OBSERVED_FACT",
                            "identity_strength": "STRONG",
                            "relation_reason": f"该进程创建归属会话 (session_id={ed['session_id']}) 的登录事件",
                            "is_strong_anchor": True,
                        }
                    )
            elif direction in ("backward", "both"):
                _append_session_boundary_logins(ed, proc_ent)

        # 完整生命周期退出边（允许跨数小时）
        if direction in ("forward", "both"):
            term_out = self._repo.find_by_subject(pid_ent, relations=["TERMINATE"], limit=5)
            for ed in term_out["items"]:
                specs.append(
                    {
                        "edge_id": ed["edge_id"],
                        "direction": "forward",
                        "causal_role": "PROCESS_TERMINATE",
                        "fact_or_inferred": "OBSERVED_FACT",
                        "identity_strength": "STRONG",
                        "relation_reason": f"同一已解析进程实例 (entity_id={pid_ent}) 的退出记录 (全生命周期)",
                        "is_strong_anchor": True,
                    }
                )

        # 2) 向上追溯父进程链（最多 max_depth 跳）
        if direction in ("backward", "both"):
            cur_proc = self._repo.get_process_instance(pid_ent)
            visited_ancestors: set[int] = {pid_ent}
            hop = 0
            while cur_proc and cur_proc.get("parent_id") is not None and hop < max_depth:
                parent_id = int(cur_proc["parent_id"])
                if parent_id in visited_ancestors:
                    break
                visited_ancestors.add(parent_id)
                hop += 1
                parent_ent = self._repo.get_entity(parent_id) if hop == 1 else None
                parent_spawns = self._repo.find_by_object(parent_id, relations=["SPAWN"], limit=5)
                for ed in parent_spawns["items"]:
                    specs.append(
                        {
                            "edge_id": ed["edge_id"],
                            "direction": "backward",
                            "causal_role": f"ANCESTOR_SPAWN_H{hop}",
                            "fact_or_inferred": "OBSERVED_FACT",
                            "identity_strength": "STRONG" if hop == 1 else "MEDIUM",
                            "relation_reason": f"向上第 {hop} 跳父进程实例 (entity_id={parent_id}) 的创建记录",
                            "is_strong_anchor": hop == 1,
                        }
                    )
                    if hop == 1:
                        _append_session_boundary_logins(ed, parent_ent)
                cur_proc = self._repo.get_process_instance(parent_id)

        # 3) 向下追溯子进程树（BFS，受 max_depth 与每层条数限制）
        #    共享系统服务宿主（svchost/services/systemd 等）若锚点仅是网络/放行边（如 HTTP 下载或 WFP 5156），
        #    禁止横向展开其名下无关子进程树，彻底阻断“普通下载 -> svchost -> 无关运维 cmd/PowerShell”误报雪崩。
        spawn_time_range = time_range
        if (
            is_shared_service_hub
            and spawn_time_range is None
            and anchor_edge is not None
            and anchor_edge.get("start_us") is not None
        ):
            a_ts_s = int(anchor_edge["start_us"])
            spawn_time_range = (a_ts_s - 120_000_000, a_ts_s + 120_000_000)

        if direction in ("forward", "both") and not is_net_anchor_on_hub:
            frontier = [pid_ent]
            visited_desc: set[int] = {pid_ent}
            eff_child_depth = 1 if is_shared_service_hub else max_depth
            for hop in range(1, eff_child_depth + 1):
                next_frontier: list[int] = []
                for parent_eid in frontier:
                    child_spawns = self._repo.find_by_subject(
                        parent_eid,
                        relations=["SPAWN"],
                        time_range=spawn_time_range,
                        limit=12 if is_shared_service_hub else 20,
                    )
                    for ed in child_spawns["items"]:
                        child_eid = ed["object_id"]
                        specs.append(
                            {
                                "edge_id": ed["edge_id"],
                                "direction": "forward",
                                "causal_role": "CHILD_SPAWN" if hop == 1 else f"DESCENDANT_SPAWN_H{hop}",
                                "fact_or_inferred": "OBSERVED_FACT",
                                "identity_strength": "MEDIUM" if is_shared_service_hub else ("STRONG" if hop == 1 else "MEDIUM"),
                                "relation_reason": f"向下第 {hop} 跳子进程派生 (parent={parent_eid} -> child={child_eid})",
                                "is_strong_anchor": (hop == 1 and not is_shared_service_hub),
                                "bridge_entity_id": parent_eid if is_shared_service_hub else None,
                            }
                        )
                        if child_eid not in visited_desc:
                            visited_desc.add(child_eid)
                            next_frontier.append(child_eid)
                frontier = next_frontier[:20]
                if not frontier:
                    break

        # 4) 该进程实例自身的全部关键行为（同实例沿生命周期，受 time_range 可选约束）
        #    注意：仅查 entity_id=pid_ent，天然隔离 PID 复用的其他进程实例；
        #    对共享系统服务宿主施加紧邻时间窗，且在纯网络锚点场景下仅保留同流、文件写入与模块加载，防跨流污染。
        act_range = time_range
        if act_range is None and anchor_edge is not None and anchor_edge.get("start_us") is not None:
            a_ts = int(anchor_edge["start_us"])
            if is_net_anchor_on_hub:
                act_range = (a_ts - 15_000_000, a_ts + 120_000_000)
            elif is_shared_service_hub:
                act_range = (a_ts - 120_000_000, a_ts + 120_000_000)
            elif direction == "backward":
                act_range = (None, a_ts + DEFAULT_ORDER_TOLERANCE_US)
            elif direction == "forward":
                act_range = (a_ts - DEFAULT_ORDER_TOLERANCE_US, None)

        anchor_flow_id = anchor_edge.get("flow_id") if anchor_edge else None
        proc_acts = self._repo.find_by_subject(pid_ent, time_range=act_range, limit=MAX_LIMIT)
        for ed in proc_acts["items"]:
            if ed["relation"] in ("SPAWN", "TERMINATE"):
                continue
            if is_net_anchor_on_hub:
                same_flow = anchor_flow_id is not None and ed.get("flow_id") == anchor_flow_id
                is_payload_drop_or_load = ed["relation"] in (
                    "CREATE_FILE",
                    "WRITE_FILE",
                    "LOAD_MODULE",
                    "REMOTE_THREAD_CREATE",
                )
                if not (same_flow or is_payload_drop_or_load):
                    continue
            specs.append(
                {
                    "edge_id": ed["edge_id"],
                    "direction": direction if direction != "both" else "forward",
                    "causal_role": "PROCESS_ACTIVITY",
                    "fact_or_inferred": "OBSERVED_FACT",
                    "identity_strength": "MEDIUM" if is_shared_service_hub else "STRONG",
                    "relation_reason": f"同一进程实例 (entity_id={pid_ent}) 发起的行为 ({ed['relation']})",
                    "is_strong_anchor": False,
                    "bridge_entity_id": pid_ent if is_shared_service_hub else None,
                }
            )
        # 被其他进程访问（OPEN_PROCESS / REMOTE_THREAD_CREATE 指向本进程）
        # 仅 REMOTE_THREAD_CREATE 作为强锚点，避免 svchost 等公共宿主被数十条常规 OPEN_PROCESS 淹没主链
        proc_in = self._repo.find_by_object(
            pid_ent, relations=list(PROCESS_ACCESS_RELATIONS), time_range=act_range, limit=8
        )
        for ed in proc_in["items"]:
            specs.append(
                {
                    "edge_id": ed["edge_id"],
                    "direction": "backward" if direction == "backward" else "context",
                    "causal_role": "PROCESS_ACCESSED_BY",
                    "fact_or_inferred": "OBSERVED_FACT",
                    "identity_strength": "STRONG" if ed["relation"] == "REMOTE_THREAD_CREATE" else "MEDIUM",
                    "relation_reason": f"其他进程对该进程实例 (entity_id={pid_ent}) 执行 {ed['relation']}",
                    "is_strong_anchor": ed["relation"] == "REMOTE_THREAD_CREATE",
                }
            )

        # 未知时间事件走独立弱连接补充
        unk_acts = self._repo.find_by_subject(pid_ent, unknown_time_only=True, limit=10)
        for ed in unk_acts["items"]:
            specs.append(
                {
                    "edge_id": ed["edge_id"],
                    "direction": direction,
                    "causal_role": "PROCESS_ACTIVITY_UNKNOWN_TIME",
                    "fact_or_inferred": "OBSERVED_FACT",
                    "identity_strength": "MEDIUM",
                    "relation_reason": f"同一进程实例 (entity_id={pid_ent}) 的无时间记录 ({ed['relation']})",
                    "is_strong_anchor": False,
                }
            )

        candidates, mat_warns = self._materialize_candidates(
            specs,
            anchor_edge=anchor_edge,
            direction=direction,
            template=TEMPLATE_PROCESS_HISTORY,
            allow_out_of_order=(direction == "both"),
            question_relations=question_relations,
            question_keywords=question_keywords,
        )
        warnings.extend(mat_warns)
        page, next_cursor, truncated = _paginate_candidates(candidates, cursor=cursor, limit=lim)

        return RetrievalResponse(
            query_id=qid,
            template=TEMPLATE_PROCESS_HISTORY,
            direction=direction,
            anchor_edge_id=anchor_edge["edge_id"] if anchor_edge else None,
            entity_id=pid_ent,
            items=page,
            next_cursor=next_cursor,
            truncated=truncated,
            total_before_limit=len(candidates),
            warnings=warnings,
            metadata={"process": proc_ent.get("process")},
        )

    def get_file_history(
        self,
        file_id: int,
        *,
        anchor_time_us: int | None = None,
        anchor_edge: dict[str, Any] | None = None,
        direction: TraceDirection = "both",
        time_range: tuple[int | None, int | None] | None = None,
        cursor: str | None = None,
        limit: int | None = None,
        question_relations: set[str] | None = None,
        question_keywords: list[str] | None = None,
    ) -> RetrievalResponse:
        """按文件版本边界查询创建/写入/读取/加载/删除历史，严禁跨删除或重写版本无条件连线。"""
        lim = limit or self._config.neighbor_limit
        fid = int(file_id)
        eff_anchor_time = anchor_time_us
        if eff_anchor_time is None and anchor_edge is not None:
            eff_anchor_time = anchor_edge.get("start_us")

        qid = _make_query_id(
            TEMPLATE_FILE_HISTORY,
            {
                "file_id": fid,
                "anchor_time_us": eff_anchor_time,
                "direction": direction,
                "time_range": time_range,
                "cursor": cursor,
            },
        )

        file_ent = self._repo.get_entity(fid)
        if file_ent is None or file_ent.get("type") not in ("FILE", "NETWORK_FILE"):
            return RetrievalResponse(
                query_id=qid,
                template=TEMPLATE_FILE_HISTORY,
                direction=direction,
                anchor_edge_id=anchor_edge["edge_id"] if anchor_edge else None,
                entity_id=fid,
                warnings=[f"entity_id={fid} 不是有效 FILE / NETWORK_FILE 实体"],
            )

        versions = self._repo.get_file_versions(fid)
        active_version, v_start, v_end = self._resolve_file_version_window(versions, eff_anchor_time)

        # 合并版本边界与显式 time_range（取交集）
        eff_start = v_start
        eff_end = v_end
        if time_range is not None:
            if time_range[0] is not None:
                eff_start = max(eff_start, int(time_range[0])) if eff_start is not None else int(time_range[0])
            if time_range[1] is not None:
                eff_end = min(eff_end, int(time_range[1])) if eff_end is not None else int(time_range[1])

        # 拉取该文件在版本边界内的所有相关边
        # 如果没有 file_versions 记录，则从边本身动态识别 DELETE_FILE / CREATE_FILE 版本界限
        raw_edges = self._repo.find_by_object(
            fid,
            relations=list(FILE_ALL_RELATIONS),
            time_range=(eff_start, eff_end) if (eff_start is not None or eff_end is not None) else None,
            limit=MAX_LIMIT,
        )["items"]

        if not versions and eff_anchor_time is not None:
            dyn_start, dyn_end = self._infer_dynamic_file_bounds(raw_edges, eff_anchor_time)
            if dyn_start is not None:
                eff_start = max(eff_start, dyn_start) if eff_start is not None else dyn_start
            if dyn_end is not None:
                eff_end = min(eff_end, dyn_end) if eff_end is not None else dyn_end
            raw_edges = [
                ed
                for ed in raw_edges
                if ed["start_us"] is None
                or (
                    (eff_start is None or ed["start_us"] >= eff_start)
                    and (eff_end is None or ed["start_us"] <= eff_end)
                )
            ]

        specs: list[dict[str, Any]] = []
        warnings: list[str] = []
        ver_label = f"版本 #{active_version['version_index']}" if active_version else "当前版本窗口"

        writer_spawn_seen: set[int] = set()
        for ed in raw_edges:
            rel = ed["relation"]
            if direction == "backward":
                # 反向查文件前因：只看生成/修改该文件版本的行为（信息流：进程 -> 文件 -> 当前消费者）
                if rel in FILE_WRITE_RELATIONS:
                    specs.append(
                        {
                            "edge_id": ed["edge_id"],
                            "direction": "backward",
                            "causal_role": "FILE_PRODUCER",
                            "fact_or_inferred": "OBSERVED_FACT",
                            "identity_strength": "STRONG",
                            "relation_reason": f"同一文件 ({ver_label}) 的创建/写入来源 ({rel}，信息流: 进程 -> 文件)",
                            "is_strong_anchor": True,
                            "bridge_entity_id": fid,
                        }
                    )
                    # 同步带出文件写入进程自身的启动边（SPAWN），一跳直接看清植入命令行与父进程
                    writer_pid = int(ed["subject_id"])
                    if writer_pid not in writer_spawn_seen and len(writer_spawn_seen) < 4:
                        writer_spawn_seen.add(writer_pid)
                        for sp in self._repo.find_by_object(writer_pid, relations=["SPAWN"], limit=2)["items"]:
                            specs.append(
                                {
                                    "edge_id": sp["edge_id"],
                                    "direction": "backward",
                                    "causal_role": "FILE_WRITER_SPAWN",
                                    "fact_or_inferred": "OBSERVED_FACT",
                                    "identity_strength": "STRONG",
                                    "relation_reason": f"创建/写入该文件的进程实例 (entity_id={writer_pid}) 的启动记录 (SPAWN)",
                                    "is_strong_anchor": True,
                                }
                            )
            elif direction == "forward":
                # 正向查文件后果：加载/读取/后续写入/删除（信息流：文件 -> 消费进程）
                if rel in FILE_READ_RELATIONS:
                    specs.append(
                        {
                            "edge_id": ed["edge_id"],
                            "direction": "forward",
                            "causal_role": "FILE_CONSUMER",
                            "fact_or_inferred": "OBSERVED_FACT",
                            "identity_strength": "STRONG",
                            "relation_reason": f"同一文件 ({ver_label}) 被进程消费 ({rel}，信息流: 文件 -> 进程)",
                            "is_strong_anchor": rel == "LOAD_MODULE",
                            "bridge_entity_id": fid,
                        }
                    )
                elif rel in FILE_WRITE_RELATIONS or rel in FILE_DELETE_RELATIONS:
                    specs.append(
                        {
                            "edge_id": ed["edge_id"],
                            "direction": "forward",
                            "causal_role": "FILE_MUTATION" if rel in FILE_WRITE_RELATIONS else "FILE_DELETE",
                            "fact_or_inferred": "OBSERVED_FACT",
                            "identity_strength": "STRONG",
                            "relation_reason": f"同一文件 ({ver_label}) 的后续变更 ({rel})",
                            "is_strong_anchor": False,
                            "bridge_entity_id": fid,
                        }
                    )
            else:
                # direction == "both"
                if rel in FILE_WRITE_RELATIONS:
                    role = "FILE_PRODUCER"
                    reason = f"同一文件 ({ver_label}) 的创建/写入 ({rel}，信息流: 进程 -> 文件)"
                elif rel in FILE_READ_RELATIONS:
                    role = "FILE_CONSUMER"
                    reason = f"同一文件 ({ver_label}) 的读取/加载 ({rel}，信息流: 文件 -> 进程)"
                else:
                    role = "FILE_DELETE"
                    reason = f"同一文件 ({ver_label}) 的删除边界 ({rel})"
                specs.append(
                    {
                        "edge_id": ed["edge_id"],
                        "direction": "backward" if rel in FILE_WRITE_RELATIONS else "forward",
                        "causal_role": role,
                        "fact_or_inferred": "OBSERVED_FACT",
                        "identity_strength": "STRONG",
                        "relation_reason": reason,
                        "is_strong_anchor": rel in FILE_WRITE_RELATIONS or rel == "LOAD_MODULE",
                        "bridge_entity_id": fid,
                    }
                )

        # 若存在跨源 FILE_VERSION_CANDIDATE 关联边也纳入（反向查询时同步带出写入进程的 SPAWN）
        if anchor_edge is not None:
            links = self._repo.find_links(
                anchor_edge["edge_id"], link_types=["FILE_VERSION_CANDIDATE"], limit=20
            )["items"]
            cand_other_ids = [
                lk["to_edge_id"] if lk["from_edge_id"] == anchor_edge["edge_id"] else lk["from_edge_id"]
                for lk in links
            ]
            other_edges_map = (
                self._repo.get_edges_batch(cand_other_ids, include_evidence=False)
                if (direction in ("backward", "both") and cand_other_ids)
                else {}
            )
            for lk in links:
                other_eid = (
                    lk["to_edge_id"]
                    if lk["from_edge_id"] == anchor_edge["edge_id"]
                    else lk["from_edge_id"]
                )
                specs.append(
                    {
                        "edge_id": other_eid,
                        "direction": direction,
                        "causal_role": "FILE_VERSION_LINK",
                        "fact_or_inferred": "INFERRED_LINK",
                        "identity_strength": "STRONG" if lk["strength"] == "STRONG" else "MEDIUM",
                        "relation_reason": f"跨源版本候选关联 ({lk['link_type']})",
                        "is_strong_anchor": lk["strength"] == "STRONG",
                        "link_type": lk["link_type"],
                        "bridge_entity_id": fid,
                    }
                )
                other_ed = other_edges_map.get(other_eid)
                if other_ed is not None and other_ed.get("relation") in FILE_WRITE_RELATIONS:
                    writer_pid = int(other_ed["subject_id"])
                    if writer_pid not in writer_spawn_seen and len(writer_spawn_seen) < 4:
                        writer_spawn_seen.add(writer_pid)
                        for sp in self._repo.find_by_object(writer_pid, relations=["SPAWN"], limit=2)["items"]:
                            specs.append(
                                {
                                    "edge_id": sp["edge_id"],
                                    "direction": "backward",
                                    "causal_role": "FILE_WRITER_SPAWN",
                                    "fact_or_inferred": "OBSERVED_FACT",
                                    "identity_strength": "STRONG",
                                    "relation_reason": f"跨源版本关联写入进程 (entity_id={writer_pid}) 的启动记录 (SPAWN)",
                                    "is_strong_anchor": True,
                                }
                            )

        candidates, mat_warns = self._materialize_candidates(
            specs,
            anchor_edge=anchor_edge,
            direction=direction,
            template=TEMPLATE_FILE_HISTORY,
            allow_out_of_order=(direction == "both"),
            question_relations=question_relations,
            question_keywords=question_keywords,
        )
        warnings.extend(mat_warns)
        page, next_cursor, truncated = _paginate_candidates(candidates, cursor=cursor, limit=lim)

        return RetrievalResponse(
            query_id=qid,
            template=TEMPLATE_FILE_HISTORY,
            direction=direction,
            anchor_edge_id=anchor_edge["edge_id"] if anchor_edge else None,
            entity_id=fid,
            items=page,
            next_cursor=next_cursor,
            truncated=truncated,
            total_before_limit=len(candidates),
            warnings=warnings,
            metadata={
                "version_count": len(versions),
                "active_version": active_version,
                "version_window_us": [eff_start, eff_end],
            },
        )

    @staticmethod
    def _resolve_file_version_window(
        versions: list[dict[str, Any]],
        anchor_time_us: int | None,
    ) -> tuple[dict[str, Any] | None, int | None, int | None]:
        """根据 file_versions 确定锚点所属版本的时间窗口 [v_start, v_end]。"""
        if not versions or anchor_time_us is None:
            return None, None, None

        for idx, ver in enumerate(versions):
            v_start = ver.get("start_us")
            v_del = ver.get("deleted_us")
            next_start = versions[idx + 1].get("start_us") if idx + 1 < len(versions) else None
            # 当前版本的上界是 deleted_us 或下一版本的 start_us - 1
            upper: int | None = v_del
            if next_start is not None:
                cand_upper = next_start - 1
                upper = min(upper, cand_upper) if upper is not None else cand_upper

            lower_ok = v_start is None or anchor_time_us >= v_start - DEFAULT_ORDER_TOLERANCE_US
            upper_ok = upper is None or anchor_time_us <= upper + DEFAULT_ORDER_TOLERANCE_US
            if lower_ok and upper_ok:
                return ver, v_start, upper

        # 若未精确落入任何已记录区间，按时间找最近且不跨删除边界的版本
        best: dict[str, Any] | None = None
        for ver in versions:
            v_start = ver.get("start_us")
            if v_start is not None and v_start <= anchor_time_us:
                best = ver
        if best is not None:
            idx = versions.index(best)
            upper = best.get("deleted_us")
            if idx + 1 < len(versions) and versions[idx + 1].get("start_us") is not None:
                nxt = int(versions[idx + 1]["start_us"]) - 1
                upper = min(upper, nxt) if upper is not None else nxt
            return best, best.get("start_us"), upper
        return None, None, None

    @staticmethod
    def _infer_dynamic_file_bounds(
        edges: list[dict[str, Any]],
        anchor_time_us: int,
    ) -> tuple[int | None, int | None]:
        """当 file_versions 表无记录时，从 DELETE_FILE 与 CREATE_FILE 动态推断版本边界。"""
        lower: int | None = None
        upper: int | None = None
        for ed in edges:
            ts = ed.get("start_us")
            if ts is None:
                continue
            if ed["relation"] == "DELETE_FILE":
                if ts < anchor_time_us:
                    lower = max(lower, ts + 1) if lower is not None else ts + 1
                elif ts > anchor_time_us:
                    upper = min(upper, ts) if upper is not None else ts
            elif ed["relation"] == "CREATE_FILE" and ts > anchor_time_us + DEFAULT_ORDER_TOLERANCE_US:
                upper = min(upper, ts - 1) if upper is not None else ts - 1
        return lower, upper

    def get_flow_context(
        self,
        flow_id: int,
        *,
        anchor_edge: dict[str, Any] | None = None,
        direction: TraceDirection = "both",
        time_range: tuple[int | None, int | None] | None = None,
        cursor: str | None = None,
        limit: int | None = None,
        question_relations: set[str] | None = None,
        question_keywords: list[str] | None = None,
    ) -> RetrievalResponse:
        """按 Flow 实体、Zeek UID/FUID 与已建 edge_links 检索网络上下文，禁止按公网 IP 盲目扩散。"""
        lim = limit or self._config.neighbor_limit
        fid = int(flow_id)
        qid = _make_query_id(
            TEMPLATE_FLOW_CONTEXT,
            {"flow_id": fid, "direction": direction, "time_range": time_range, "cursor": cursor},
        )

        flow_row = self._repo.get_flow(fid)
        flow_ent = self._repo.get_entity(fid)
        if flow_row is None and flow_ent is None:
            return RetrievalResponse(
                query_id=qid,
                template=TEMPLATE_FLOW_CONTEXT,
                direction=direction,
                anchor_edge_id=anchor_edge["edge_id"] if anchor_edge else None,
                entity_id=fid,
                warnings=[f"flow_id={fid} 不存在"],
            )

        specs: list[dict[str, Any]] = []
        warnings: list[str] = []

        # 1) 同 flow_id 下的全部附属观测（Conn / TLS / HTTP / Files / SMTP 等）
        flow_edges = self._repo.find_by_flow(fid, time_range=time_range, limit=MAX_LIMIT)["items"]
        anchor_like_ids: set[int] = set()
        for ed in flow_edges:
            anchor_like_ids.add(ed["edge_id"])
            specs.append(
                {
                    "edge_id": ed["edge_id"],
                    "direction": "context",
                    "causal_role": "SAME_FLOW_EVENT",
                    "fact_or_inferred": "OBSERVED_FACT",
                    "identity_strength": "STRONG",
                    "relation_reason": f"同一网络流实例 (flow_id={fid}) 的附属事件 ({ed['relation']})",
                    "is_strong_anchor": True,
                    "allow_out_of_order": True,
                }
            )

        # 也检查以 flow_id 为 subject 或 object 的边（例如 ECAR CONNECT subject=proc, object=flow）
        for ed in self._repo.find_by_object(fid, time_range=time_range, limit=25)["items"]:
            anchor_like_ids.add(ed["edge_id"])
            specs.append(
                {
                    "edge_id": ed["edge_id"],
                    "direction": "backward" if direction == "backward" else "context",
                    "causal_role": "FLOW_INITIATOR",
                    "fact_or_inferred": "OBSERVED_FACT",
                    "identity_strength": "STRONG",
                    "relation_reason": f"指向同一网络流实例 (flow_id={fid}) 的主机侧连接 ({ed['relation']})",
                    "is_strong_anchor": True,
                    "allow_out_of_order": True,
                }
            )
        for ed in self._repo.find_by_subject(fid, time_range=time_range, limit=25)["items"]:
            anchor_like_ids.add(ed["edge_id"])
            specs.append(
                {
                    "edge_id": ed["edge_id"],
                    "direction": "forward" if direction == "forward" else "context",
                    "causal_role": "FLOW_PROTOCOL_EVENT",
                    "fact_or_inferred": "OBSERVED_FACT",
                    "identity_strength": "STRONG",
                    "relation_reason": f"来自同一网络流实例 (flow_id={fid}) 的协议事件 ({ed['relation']})",
                    "is_strong_anchor": True,
                    "allow_out_of_order": True,
                }
            )

        # 2) 沿已建跨源 edge_links（SAME_FLOW / SAME_FILE_TRANSFER / DNS_TO_FLOW / NETWORK_TO_AUTH）扩展
        seed_link_eids = set(anchor_like_ids)
        if anchor_edge is not None:
            seed_link_eids.add(anchor_edge["edge_id"])

        for src_eid in sorted(seed_link_eids)[:15]:
            links = self._repo.find_links(
                src_eid,
                link_types=[
                    "SAME_FLOW",
                    "SAME_FILE_TRANSFER",
                    "DNS_TO_FLOW",
                    "NETWORK_TO_AUTH",
                    "POSSIBLE_SAME_EVENT",
                ],
                limit=20,
            )["items"]
            for lk in links:
                other_eid = lk["to_edge_id"] if lk["from_edge_id"] == src_eid else lk["from_edge_id"]
                is_strong = lk["strength"] == "STRONG" and lk["link_type"] in ("SAME_FLOW", "SAME_FILE_TRANSFER")
                specs.append(
                    {
                        "edge_id": other_eid,
                        "direction": "backward" if lk["link_type"] == "DNS_TO_FLOW" else "context",
                        "causal_role": lk["link_type"],
                        "fact_or_inferred": "INFERRED_LINK",
                        "identity_strength": "STRONG" if is_strong else ("MEDIUM" if lk["strength"] == "STRONG" else "WEAK"),
                        "relation_reason": f"跨源网络关联 ({lk['link_type']}, strength={lk['strength']})",
                        "is_strong_anchor": is_strong,
                        "link_type": lk["link_type"],
                        "allow_out_of_order": lk["link_type"] in ("SAME_FLOW", "SAME_FILE_TRANSFER"),
                    }
                )

        # 3) 若有发起进程，补充进程创建作为强前因（仅在 backward/both 时）
        if direction in ("backward", "both"):
            proc_ids: set[int] = set()
            if anchor_edge is not None:
                subj_ent = self._repo.get_entity(anchor_edge["subject_id"])
                if subj_ent and subj_ent.get("type") == "PROCESS":
                    proc_ids.add(anchor_edge["subject_id"])
            for ed in flow_edges:
                if ed["relation"] in ("CONNECT", "CONNECT_ATTEMPT", "FLOW_ALLOWED"):
                    proc_ids.add(ed["subject_id"])
            for pid_ent in sorted(proc_ids)[:3]:
                for sp in self._repo.find_by_object(pid_ent, relations=["SPAWN"], limit=3)["items"]:
                    specs.append(
                        {
                            "edge_id": sp["edge_id"],
                            "direction": "backward",
                            "causal_role": "FLOW_PROCESS_CREATE",
                            "fact_or_inferred": "OBSERVED_FACT",
                            "identity_strength": "STRONG",
                            "relation_reason": f"发起该网络流的进程实例 (entity_id={pid_ent}) 的创建记录",
                            "is_strong_anchor": True,
                        }
                    )

        candidates, mat_warns = self._materialize_candidates(
            specs,
            anchor_edge=anchor_edge,
            direction=direction,
            template=TEMPLATE_FLOW_CONTEXT,
            allow_out_of_order=(direction == "both"),
            question_relations=question_relations,
            question_keywords=question_keywords,
        )
        warnings.extend(mat_warns)
        page, next_cursor, truncated = _paginate_candidates(candidates, cursor=cursor, limit=lim)

        return RetrievalResponse(
            query_id=qid,
            template=TEMPLATE_FLOW_CONTEXT,
            direction=direction,
            anchor_edge_id=anchor_edge["edge_id"] if anchor_edge else None,
            entity_id=fid,
            items=page,
            next_cursor=next_cursor,
            truncated=truncated,
            total_before_limit=len(candidates),
            warnings=warnings,
            metadata={"flow": flow_row},
        )

    def get_session_activity(
        self,
        session_id: int,
        *,
        anchor_edge: dict[str, Any] | None = None,
        direction: TraceDirection = "both",
        time_range: tuple[int | None, int | None] | None = None,
        cursor: str | None = None,
        limit: int | None = None,
        question_relations: set[str] | None = None,
        question_keywords: list[str] | None = None,
    ) -> RetrievalResponse:
        """按已解析会话实例（LogonID + generation）查询登录、注销、凭据与会话内全部活动。"""
        lim = limit or self._config.neighbor_limit
        sid = int(session_id)
        qid = _make_query_id(
            TEMPLATE_SESSION_ACTIVITY,
            {"session_id": sid, "direction": direction, "time_range": time_range, "cursor": cursor},
        )

        sess_ent = self._repo.get_entity(sid)
        sess_row = self._repo.get_session(sid)
        if sess_ent is None or sess_ent.get("type") != "SESSION":
            return RetrievalResponse(
                query_id=qid,
                template=TEMPLATE_SESSION_ACTIVITY,
                direction=direction,
                anchor_edge_id=anchor_edge["edge_id"] if anchor_edge else None,
                entity_id=sid,
                warnings=[f"entity_id={sid} 不是有效 SESSION 实体（失败登录不构成会话）"],
            )

        specs: list[dict[str, Any]] = []
        warnings: list[str] = []

        # 1) 会话登录与注销强锚点（沿完整会话生命周期）
        for ed in self._repo.find_by_object(sid, relations=["LOGIN"], limit=10)["items"]:
            specs.append(
                {
                    "edge_id": ed["edge_id"],
                    "direction": "backward",
                    "causal_role": "SESSION_LOGIN",
                    "fact_or_inferred": "OBSERVED_FACT",
                    "identity_strength": "STRONG",
                    "relation_reason": f"会话实例 (session_id={sid}) 的登录事件",
                    "is_strong_anchor": True,
                    "allow_out_of_order": direction == "both",
                }
            )
        if direction in ("forward", "both"):
            for ed in self._repo.find_by_subject(sid, relations=["LOGOUT"], limit=5)["items"]:
                specs.append(
                    {
                        "edge_id": ed["edge_id"],
                        "direction": "forward",
                        "causal_role": "SESSION_LOGOUT",
                        "fact_or_inferred": "OBSERVED_FACT",
                        "identity_strength": "STRONG",
                        "relation_reason": f"会话实例 (session_id={sid}) 的注销事件（全生命周期）",
                        "is_strong_anchor": True,
                    }
                )

        # 2) 归属该会话的边缘行为（按 session_id 索引）
        sess_edges = self._repo.find_by_session(sid, time_range=time_range, limit=MAX_LIMIT)["items"]
        has_sess_exec = False
        for ed in sess_edges:
            if ed["relation"] in ("LOGIN", "LOGOUT"):
                continue
            if ed["relation"] in ("SPAWN", "EXEC_COMMAND_OBSERVED"):
                has_sess_exec = True
            is_auth = ed["relation"] in AUTH_RELATIONS
            specs.append(
                {
                    "edge_id": ed["edge_id"],
                    "direction": direction if direction != "both" else "forward",
                    "causal_role": "SESSION_AUTH_EVENT" if is_auth else "SESSION_ACTIVITY",
                    "fact_or_inferred": "OBSERVED_FACT",
                    "identity_strength": "STRONG" if is_auth else "MEDIUM",
                    "relation_reason": f"同一会话实例 (session_id={sid}) 内的行为 ({ed['relation']}；会话内活动不自动等同恶意)",
                    "is_strong_anchor": is_auth,
                }
            )

        # 3) 通用 Linux/无 LogonId 正向会话桥接：当 LOGIN 会话下无显式 session_id 绑定的 SPAWN 时，
        #    在同主机极窄时间窗 [-5s, +30s] 内关联匹配的会话入口进程（login/sshd/su/bash）及其交互壳子进程。
        if direction in ("forward", "both") and not has_sess_exec:
            login_edges = self._repo.find_by_object(sid, relations=["LOGIN"], limit=5)["items"]
            if anchor_edge is not None and anchor_edge.get("relation") == "LOGIN":
                if not any(int(le["edge_id"]) == int(anchor_edge["edge_id"]) for le in login_edges):
                    login_edges = [anchor_edge, *login_edges]
            shell_bases = _SESSION_BOUNDARY_PROCS | {"bash", "sh", "zsh", "dash"}
            shell_pids_to_expand: list[int] = []
            for lg in login_edges[:2]:
                hid = lg.get("host_id")
                l_ts = lg.get("start_us")
                if hid is None or l_ts is None:
                    continue
                user_ent = self._repo.get_entity(int(lg["subject_id"]))
                uname_low = (
                    (user_ent.get("display_name") or user_ent.get("canonical_key") or "").strip().lower()
                    if user_ent
                    else ""
                )
                near_spawns = self._repo.find_by_host_relation(
                    int(hid),
                    ["SPAWN"],
                    time_range=(int(l_ts) - 5_000_000, int(l_ts) + 30_000_000),
                    limit=25,
                )["items"]
                if not near_spawns:
                    continue
                child_ids = list({int(sp["object_id"]) for sp in near_spawns})
                child_map = self._repo.get_entities_batch(child_ids)
                entry_spawns: list[dict[str, Any]] = []
                for sp in near_spawns:
                    cent = child_map.get(int(sp["object_id"]))
                    cbase = (
                        ((cent.get("display_name") or cent.get("canonical_key") or "") if cent else "")
                        .replace("\\", "/")
                        .rsplit("/", 1)[-1]
                        .lower()
                    )
                    if cbase not in shell_bases:
                        continue
                    cmd_low = str((sp.get("attrs") or {}).get("command_line") or "").lower()
                    if uname_low and uname_low in cmd_low:
                        entry_spawns.append(sp)
                for esp in entry_spawns[:2]:
                    specs.append(
                        {
                            "edge_id": esp["edge_id"],
                            "direction": "forward",
                            "causal_role": "SESSION_ENTRY_SPAWN",
                            "fact_or_inferred": "INFERRED_LINK",
                            "identity_strength": "STRONG",
                            "relation_reason": "同主机紧邻时间窗内由该登录会话拉起的会话入口进程",
                            "is_strong_anchor": True,
                        }
                    )
                    entry_pid = int(esp["object_id"])
                    # 若入口为 login/sshd/su，再向下一步定位其交互式 Shell 子进程
                    sub_spawns = self._repo.find_by_subject(entry_pid, relations=["SPAWN"], limit=8)["items"]
                    for ssp in sub_spawns:
                        specs.append(
                            {
                                "edge_id": ssp["edge_id"],
                                "direction": "forward",
                                "causal_role": "SESSION_SHELL_SPAWN",
                                "fact_or_inferred": "OBSERVED_FACT",
                                "identity_strength": "STRONG",
                                "relation_reason": "该登录会话入口进程派生的交互式 Shell 进程",
                                "is_strong_anchor": True,
                            }
                        )
                        shell_pids_to_expand.append(int(ssp["object_id"]))
            for sh_pid in shell_pids_to_expand[:2]:
                for c_ed in self._repo.find_by_subject(sh_pid, relations=["SPAWN"], limit=20)["items"]:
                    specs.append(
                        {
                            "edge_id": c_ed["edge_id"],
                            "direction": "forward",
                            "causal_role": "SESSION_SHELL_CHILD",
                            "fact_or_inferred": "OBSERVED_FACT",
                            "identity_strength": "STRONG",
                            "relation_reason": f"该登录会话交互式 Shell (entity_id={sh_pid}) 派生的子进程",
                            "is_strong_anchor": True,
                        }
                    )

        candidates, mat_warns = self._materialize_candidates(
            specs,
            anchor_edge=anchor_edge,
            direction=direction,
            template=TEMPLATE_SESSION_ACTIVITY,
            allow_out_of_order=(direction == "both"),
            question_relations=question_relations,
            question_keywords=question_keywords,
        )
        warnings.extend(mat_warns)
        page, next_cursor, truncated = _paginate_candidates(candidates, cursor=cursor, limit=lim)

        return RetrievalResponse(
            query_id=qid,
            template=TEMPLATE_SESSION_ACTIVITY,
            direction=direction,
            anchor_edge_id=anchor_edge["edge_id"] if anchor_edge else None,
            entity_id=sid,
            items=page,
            next_cursor=next_cursor,
            truncated=truncated,
            total_before_limit=len(candidates),
            warnings=warnings,
            metadata={"session": sess_row},
        )

    # ------------------------------------------------------------------
    # 扩展模板：进程访问、注册表历史、跨主机认证
    # ------------------------------------------------------------------

    def _retrieve_process_access(
        self,
        anchor_edge: dict[str, Any],
        *,
        direction: TraceDirection,
        time_range: tuple[int | None, int | None] | None,
        cursor: str | None,
        limit: int,
        question_relations: set[str] | None,
        question_keywords: list[str] | None,
    ) -> RetrievalResponse:
        qid = _make_query_id(
            TEMPLATE_PROCESS_ACCESS,
            {"anchor_edge_id": anchor_edge["edge_id"], "direction": direction, "cursor": cursor},
        )
        src_pid = anchor_edge["subject_id"]
        tgt_pid = anchor_edge["object_id"]
        specs: list[dict[str, Any]] = []

        if direction in ("backward", "both"):
            for sp in self._repo.find_by_object(src_pid, relations=["SPAWN"], limit=5)["items"]:
                specs.append(
                    {
                        "edge_id": sp["edge_id"],
                        "direction": "backward",
                        "causal_role": "ACCESS_SOURCE_CREATE",
                        "fact_or_inferred": "OBSERVED_FACT",
                        "identity_strength": "STRONG",
                        "relation_reason": f"发起 {anchor_edge['relation']} 的源进程实例 (entity_id={src_pid}) 创建记录",
                        "is_strong_anchor": True,
                    }
                )
            for sp in self._repo.find_by_object(tgt_pid, relations=["SPAWN"], limit=5)["items"]:
                specs.append(
                    {
                        "edge_id": sp["edge_id"],
                        "direction": "backward",
                        "causal_role": "ACCESS_TARGET_CREATE",
                        "fact_or_inferred": "OBSERVED_FACT",
                        "identity_strength": "STRONG",
                        "relation_reason": f"被访问目标进程实例 (entity_id={tgt_pid}) 的创建记录",
                        "is_strong_anchor": True,
                    }
                )

        if direction in ("forward", "both"):
            # 目标进程在被访问/注入后的后续活动（严格按锚点时间之后过滤）
            a_ts = anchor_edge.get("start_us")
            fwd_range = time_range
            if fwd_range is None and a_ts is not None:
                fwd_range = (int(a_ts) - DEFAULT_ORDER_TOLERANCE_US, int(a_ts) + self.weak_window_us)
            for ed in self._repo.find_by_subject(tgt_pid, time_range=fwd_range, limit=30)["items"]:
                specs.append(
                    {
                        "edge_id": ed["edge_id"],
                        "direction": "forward",
                        "causal_role": "ACCESS_TARGET_SUBSEQUENT",
                        "fact_or_inferred": "INFERRED_LINK",
                        "identity_strength": "STRONG" if anchor_edge["relation"] == "REMOTE_THREAD_CREATE" else "MEDIUM",
                        "relation_reason": f"目标进程 (entity_id={tgt_pid}) 在 {anchor_edge['relation']} 后的活动（OPEN_PROCESS 不自动等同注入）",
                        "is_strong_anchor": anchor_edge["relation"] == "REMOTE_THREAD_CREATE",
                    }
                )

        candidates, warns = self._materialize_candidates(
            specs,
            anchor_edge=anchor_edge,
            direction=direction,
            template=TEMPLATE_PROCESS_ACCESS,
            question_relations=question_relations,
            question_keywords=question_keywords,
        )
        page, next_cursor, truncated = _paginate_candidates(candidates, cursor=cursor, limit=limit)
        return RetrievalResponse(
            query_id=qid,
            template=TEMPLATE_PROCESS_ACCESS,
            direction=direction,
            anchor_edge_id=anchor_edge["edge_id"],
            entity_id=tgt_pid,
            items=page,
            next_cursor=next_cursor,
            truncated=truncated,
            total_before_limit=len(candidates),
            warnings=warns,
        )

    def _retrieve_registry_history(
        self,
        anchor_edge: dict[str, Any],
        *,
        direction: TraceDirection,
        time_range: tuple[int | None, int | None] | None,
        cursor: str | None,
        limit: int,
        question_relations: set[str] | None,
        question_keywords: list[str] | None,
    ) -> RetrievalResponse:
        reg_id = anchor_edge["object_id"]
        proc_id = anchor_edge["subject_id"]
        qid = _make_query_id(
            TEMPLATE_REGISTRY_HISTORY,
            {"anchor_edge_id": anchor_edge["edge_id"], "reg_id": reg_id, "direction": direction, "cursor": cursor},
        )
        specs: list[dict[str, Any]] = []

        if direction in ("backward", "both"):
            for sp in self._repo.find_by_object(proc_id, relations=["SPAWN"], limit=5)["items"]:
                specs.append(
                    {
                        "edge_id": sp["edge_id"],
                        "direction": "backward",
                        "causal_role": "REGISTRY_MODIFIER_CREATE",
                        "fact_or_inferred": "OBSERVED_FACT",
                        "identity_strength": "STRONG",
                        "relation_reason": f"修改注册表的进程实例 (entity_id={proc_id}) 的创建记录",
                        "is_strong_anchor": True,
                    }
                )

        reg_edges = self._repo.find_by_object(reg_id, time_range=time_range, limit=30)["items"]
        for ed in reg_edges:
            specs.append(
                {
                    "edge_id": ed["edge_id"],
                    "direction": direction,
                    "causal_role": "REGISTRY_KEY_HISTORY",
                    "fact_or_inferred": "OBSERVED_FACT",
                    "identity_strength": "STRONG",
                    "relation_reason": f"同一注册表键值实体 (entity_id={reg_id}) 的配置变更记录 ({ed['relation']})",
                    "is_strong_anchor": False,
                    "bridge_entity_id": reg_id,
                }
            )

        candidates, warns = self._materialize_candidates(
            specs,
            anchor_edge=anchor_edge,
            direction=direction,
            template=TEMPLATE_REGISTRY_HISTORY,
            allow_out_of_order=(direction == "both"),
            question_relations=question_relations,
            question_keywords=question_keywords,
        )
        page, next_cursor, truncated = _paginate_candidates(candidates, cursor=cursor, limit=limit)
        return RetrievalResponse(
            query_id=qid,
            template=TEMPLATE_REGISTRY_HISTORY,
            direction=direction,
            anchor_edge_id=anchor_edge["edge_id"],
            entity_id=reg_id,
            items=page,
            next_cursor=next_cursor,
            truncated=truncated,
            total_before_limit=len(candidates),
            warnings=warns,
        )

    def _retrieve_cross_host_auth(
        self,
        anchor_edge: dict[str, Any],
        *,
        direction: TraceDirection,
        time_range: tuple[int | None, int | None] | None,
        cursor: str | None,
        limit: int,
        question_relations: set[str] | None,
        question_keywords: list[str] | None,
    ) -> RetrievalResponse:
        """通过来源/目标 IP（结合 DHCP 租约有效区间）与关联表检索跨主机认证，不因同名用户强行关联。"""
        qid = _make_query_id(
            TEMPLATE_CROSS_HOST_AUTH,
            {"anchor_edge_id": anchor_edge["edge_id"], "direction": direction, "cursor": cursor},
        )
        specs: list[dict[str, Any]] = []
        warnings: list[str] = []
        attrs = anchor_edge.get("attrs") or {}
        a_ts = anchor_edge.get("start_us")

        # 1) 已建跨源关联（NETWORK_TO_AUTH / SAME_FLOW）
        for lk in self._repo.find_links(
            anchor_edge["edge_id"], link_types=["NETWORK_TO_AUTH", "SAME_FLOW"], limit=20
        )["items"]:
            other_eid = lk["to_edge_id"] if lk["from_edge_id"] == anchor_edge["edge_id"] else lk["from_edge_id"]
            specs.append(
                {
                    "edge_id": other_eid,
                    "direction": direction,
                    "causal_role": lk["link_type"],
                    "fact_or_inferred": "INFERRED_LINK",
                    "identity_strength": "STRONG" if lk["strength"] == "STRONG" else "MEDIUM",
                    "relation_reason": f"跨主机认证与网络关联 ({lk['link_type']})",
                    "is_strong_anchor": lk["strength"] == "STRONG",
                    "link_type": lk["link_type"],
                }
            )

        # 2) 通过 src_ip / ip_address 查询有效时间内的 DHCP ip_leases，定位来源主机在该时间窗内的外联或显式凭据使用
        src_ip = attrs.get("src_ip") or attrs.get("ip_address")
        if src_ip and isinstance(src_ip, str) and src_ip not in ("-", "::1", "127.0.0.1"):
            leases = self._repo.get_ip_leases(ip=src_ip, at_us=a_ts, limit=5)
            win = time_range
            if win is None and a_ts is not None:
                win = (int(a_ts) - self.weak_window_us, int(a_ts) + self.weak_window_us)
            for ls in leases:
                peer_host_id = ls.get("host_id")
                if peer_host_id is None or peer_host_id == anchor_edge.get("host_id"):
                    continue
                peer_edges = self._repo.find_by_host_relation(
                    peer_host_id,
                    [
                        "CONNECT",
                        "CONNECT_ATTEMPT",
                        "NETWORK_CONNECT",
                        "EXPLICIT_CREDENTIAL_USE",
                        "KERBEROS_TGT",
                        "SERVICE_TICKET",
                    ],
                    time_range=win,
                    limit=20,
                )["items"]
                for ped in peer_edges:
                    specs.append(
                        {
                            "edge_id": ped["edge_id"],
                            "direction": "backward" if direction == "backward" else "context",
                            "causal_role": "CROSS_HOST_SOURCE_CANDIDATE",
                            "fact_or_inferred": "INFERRED_LINK",
                            "identity_strength": "MEDIUM",
                            "relation_reason": f"通过有效 IP 租约 ({src_ip} -> host_id={peer_host_id}) 定位的远端主机关联活动 ({ped['relation']})",
                            "is_strong_anchor": False,
                        }
                    )

        # 2b) 正向跨主机横向扩展：通过目标 IP (dst_ip / target_server_name) 定位远端目标主机的落点认证/共享/服务/执行
        if direction in ("forward", "both"):
            flow_attr = attrs.get("flow") if isinstance(attrs.get("flow"), dict) else {}
            dst_ip = attrs.get("dst_ip") or flow_attr.get("dst_ip")
            target_host_ids: set[int] = set()
            if dst_ip and isinstance(dst_ip, str) and dst_ip not in ("-", "::1", "127.0.0.1"):
                for ls in self._repo.get_ip_leases(ip=dst_ip, at_us=a_ts, limit=5):
                    ph = ls.get("host_id")
                    if ph is not None and ph != anchor_edge.get("host_id"):
                        target_host_ids.add(int(ph))
            if target_host_ids:
                fwd_win = time_range
                if fwd_win is None and a_ts is not None:
                    fwd_win = (int(a_ts) - 5_000_000, int(a_ts) + 60_000_000)
                for tgt_hid in sorted(target_host_ids)[:3]:
                    tgt_edges = self._repo.find_by_host_relation(
                        tgt_hid,
                        [
                            "LOGIN",
                            "SHARE_ACCESS",
                            "CREATE_SERVICE",
                            "SCHEDULED_TASK",
                            "PIPE_EVENT",
                            "SPAWN",
                            "EXEC_COMMAND_OBSERVED",
                        ],
                        time_range=fwd_win,
                        limit=20,
                    )["items"]
                    for ted in tgt_edges:
                        # 对目标主机 LOGIN/SHARE_ACCESS 优先匹配来源 IP
                        t_attrs = ted.get("attrs") or {}
                        t_src = t_attrs.get("src_ip") or t_attrs.get("ip_address")
                        anchor_src = attrs.get("src_ip") or flow_attr.get("src_ip")
                        ip_exact = bool(anchor_src and t_src and str(anchor_src) == str(t_src))
                        specs.append(
                            {
                                "edge_id": ted["edge_id"],
                                "direction": "forward",
                                "causal_role": "CROSS_HOST_TARGET_LANDING",
                                "fact_or_inferred": "INFERRED_LINK",
                                "identity_strength": "STRONG" if ip_exact else "MEDIUM",
                                "relation_reason": f"跨主机目标端 ({dst_ip} -> host_id={tgt_hid}) 紧邻落点 ({ted['relation']})",
                                "is_strong_anchor": ip_exact,
                            }
                        )

        # 3) 若锚点是 LOGIN_FAILED / AUTH_FAILURE，在同主机窄窗内查后续 LOGIN（爆破后成功）
        if anchor_edge["relation"] in ("LOGIN_FAILED", "AUTH_FAILURE") and anchor_edge.get("host_id") is not None:
            win = time_range
            if win is None and a_ts is not None:
                win = (int(a_ts) - DEFAULT_ORDER_TOLERANCE_US, int(a_ts) + self.weak_window_us)
            succ = self._repo.find_by_host_relation(
                int(anchor_edge["host_id"]),
                ["LOGIN"],
                time_range=win,
                limit=15,
            )["items"]
            for ed in succ:
                if anchor_edge.get("user_id") is not None and ed.get("user_id") != anchor_edge.get("user_id"):
                    continue
                specs.append(
                    {
                        "edge_id": ed["edge_id"],
                        "direction": "forward",
                        "causal_role": "AUTH_FAIL_TO_SUCCESS",
                        "fact_or_inferred": "INFERRED_LINK",
                        "identity_strength": "MEDIUM",
                        "relation_reason": "同主机同账户在认证失败窗口后的成功登录",
                        "is_strong_anchor": False,
                    }
                )

        candidates, mat_warns = self._materialize_candidates(
            specs,
            anchor_edge=anchor_edge,
            direction=direction,
            template=TEMPLATE_CROSS_HOST_AUTH,
            question_relations=question_relations,
            question_keywords=question_keywords,
        )
        warnings.extend(mat_warns)
        page, next_cursor, truncated = _paginate_candidates(candidates, cursor=cursor, limit=limit)
        return RetrievalResponse(
            query_id=qid,
            template=TEMPLATE_CROSS_HOST_AUTH,
            direction=direction,
            anchor_edge_id=anchor_edge["edge_id"],
            entity_id=anchor_edge.get("host_id"),
            items=page,
            next_cursor=next_cursor,
            truncated=truncated,
            total_before_limit=len(candidates),
            warnings=warnings,
        )

    def _retrieve_neighbors_fallback(
        self,
        anchor_edge: dict[str, Any],
        *,
        direction: TraceDirection,
        time_range: tuple[int | None, int | None] | None,
        cursor: str | None,
        limit: int,
        question_relations: set[str] | None,
        question_keywords: list[str] | None,
    ) -> RetrievalResponse:
        """兜底受限邻居检索：强制使用弱窗口并对公共/高连接度节点降权，禁止无约束 BFS。"""
        qid = _make_query_id(
            TEMPLATE_NEIGHBORS_FALLBACK,
            {"anchor_edge_id": anchor_edge["edge_id"], "direction": direction, "cursor": cursor},
        )
        a_ts = anchor_edge.get("start_us")
        win = time_range
        if win is None and a_ts is not None:
            if direction == "backward":
                win = (int(a_ts) - self.weak_window_us, int(a_ts) + DEFAULT_ORDER_TOLERANCE_US)
            elif direction == "forward":
                win = (int(a_ts) - DEFAULT_ORDER_TOLERANCE_US, int(a_ts) + self.weak_window_us)
            else:
                win = (int(a_ts) - self.weak_window_us, int(a_ts) + self.weak_window_us)

        specs: list[dict[str, Any]] = []
        # 仅在非公共实体上做受限一跳邻居检索
        for ent_id in (anchor_edge["subject_id"], anchor_edge["object_id"]):
            ent = self._repo.get_entity(ent_id)
            if ent is None or ent.get("type") in ("HOST", "ENDPOINT"):
                # 不通过整台主机或公网端点做无约束邻居扩散
                continue
            is_common, _ = _is_common_shared_entity(ent)
            if is_common:
                continue
            for ed in self._repo.find_by_subject(ent_id, time_range=win, limit=15)["items"]:
                specs.append(
                    {
                        "edge_id": ed["edge_id"],
                        "direction": direction,
                        "causal_role": "WEAK_NEIGHBOR",
                        "fact_or_inferred": "INFERRED_LINK",
                        "identity_strength": "WEAK",
                        "relation_reason": f"受限时间窗内共享实体 (entity_id={ent_id}, {ent['type']}) 的兜底邻居",
                        "is_strong_anchor": False,
                        "bridge_entity_id": ent_id,
                    }
                )
            for ed in self._repo.find_by_object(ent_id, time_range=win, limit=15)["items"]:
                specs.append(
                    {
                        "edge_id": ed["edge_id"],
                        "direction": direction,
                        "causal_role": "WEAK_NEIGHBOR",
                        "fact_or_inferred": "INFERRED_LINK",
                        "identity_strength": "WEAK",
                        "relation_reason": f"受限时间窗内共享实体 (entity_id={ent_id}, {ent['type']}) 的兜底邻居",
                        "is_strong_anchor": False,
                        "bridge_entity_id": ent_id,
                    }
                )

        candidates, warns = self._materialize_candidates(
            specs,
            anchor_edge=anchor_edge,
            direction=direction,
            template=TEMPLATE_NEIGHBORS_FALLBACK,
            question_relations=question_relations,
            question_keywords=question_keywords,
        )
        page, next_cursor, truncated = _paginate_candidates(candidates, cursor=cursor, limit=limit)
        return RetrievalResponse(
            query_id=qid,
            template=TEMPLATE_NEIGHBORS_FALLBACK,
            direction=direction,
            anchor_edge_id=anchor_edge["edge_id"],
            items=page,
            next_cursor=next_cursor,
            truncated=truncated,
            total_before_limit=len(candidates),
            warnings=warns,
        )

    # ------------------------------------------------------------------
    # 统一前因 / 后果入口（对应设计文档 8.1 节 get_predecessors / get_successors）
    # ------------------------------------------------------------------

    def get_predecessors(
        self,
        anchor_edge_id: int,
        *,
        template: str | None = None,
        time_range: tuple[int | None, int | None] | None = None,
        cursor: str | None = None,
        limit: int | None = None,
        question_relations: set[str] | None = None,
        question_keywords: list[str] | None = None,
    ) -> RetrievalResponse:
        return self._dispatch_from_anchor(
            anchor_edge_id,
            direction="backward",
            template=template,
            time_range=time_range,
            cursor=cursor,
            limit=limit,
            question_relations=question_relations,
            question_keywords=question_keywords,
        )

    def get_successors(
        self,
        anchor_edge_id: int,
        *,
        template: str | None = None,
        time_range: tuple[int | None, int | None] | None = None,
        cursor: str | None = None,
        limit: int | None = None,
        question_relations: set[str] | None = None,
        question_keywords: list[str] | None = None,
    ) -> RetrievalResponse:
        return self._dispatch_from_anchor(
            anchor_edge_id,
            direction="forward",
            template=template,
            time_range=time_range,
            cursor=cursor,
            limit=limit,
            question_relations=question_relations,
            question_keywords=question_keywords,
        )

    def _dispatch_from_anchor(
        self,
        anchor_edge_id: int,
        *,
        direction: TraceDirection,
        template: str | None,
        time_range: tuple[int | None, int | None] | None,
        cursor: str | None,
        limit: int | None,
        question_relations: set[str] | None,
        question_keywords: list[str] | None,
    ) -> RetrievalResponse:
        lim = limit or self._config.neighbor_limit
        eid = int(anchor_edge_id)
        anchor = self._repo.get_edge(eid)
        if anchor is None:
            return RetrievalResponse(
                query_id=_make_query_id(template or "AUTO", {"anchor_edge_id": eid, "direction": direction}),
                template=template or "AUTO",
                direction=direction,
                anchor_edge_id=eid,
                warnings=[f"anchor_edge_id={eid} 不存在"],
            )

        if template is not None:
            if not is_valid_template(template):
                raise ValueError(f"不支持的检索模板: {template!r}")
            templates_to_run = (template,)
        else:
            templates_to_run = get_default_templates(anchor["relation"], direction)

        if not templates_to_run:
            return RetrievalResponse(
                query_id=_make_query_id("TERMINAL", {"anchor_edge_id": eid, "direction": direction}),
                template="TERMINAL",
                direction=direction,
                anchor_edge_id=eid,
                warnings=[f"关系 {anchor['relation']} 在 {direction} 方向默认终止当前生命周期分支"],
            )

        if len(templates_to_run) == 1:
            return self._run_single_template(
                anchor,
                templates_to_run[0],
                direction=direction,
                time_range=time_range,
                cursor=cursor,
                limit=lim,
                question_relations=question_relations,
                question_keywords=question_keywords,
            )

        # 多模板联合执行并合并去重（AUTO 模式）
        all_candidates: list[CausalCandidate] = []
        all_warnings: list[str] = []
        used_templates: list[str] = []
        for tmpl in templates_to_run:
            sub = self._run_single_template(
                anchor,
                tmpl,
                direction=direction,
                time_range=time_range,
                cursor=None,
                limit=MAX_LIMIT,
                question_relations=question_relations,
                question_keywords=question_keywords,
            )
            if sub.items:
                used_templates.append(tmpl)
                all_candidates.extend(sub.items)
            all_warnings.extend(sub.warnings)

        # 去重（保留高优先级）
        best_map: dict[int, CausalCandidate] = {}
        for c in all_candidates:
            prev = best_map.get(c.edge_id)
            if prev is None or c.priority_score > prev.priority_score:
                best_map[c.edge_id] = c

        merged = list(best_map.values())
        page, next_cursor, truncated = _paginate_candidates(merged, cursor=cursor, limit=lim)
        eff_template = used_templates[0] if len(used_templates) == 1 else "AUTO:" + "+".join(templates_to_run)
        return RetrievalResponse(
            query_id=_make_query_id(eff_template, {"anchor_edge_id": eid, "direction": direction, "cursor": cursor}),
            template=eff_template,
            direction=direction,
            anchor_edge_id=eid,
            items=page,
            next_cursor=next_cursor,
            truncated=truncated,
            total_before_limit=len(merged),
            warnings=list(dict.fromkeys(all_warnings)),
            metadata={"templates_tried": list(templates_to_run), "templates_hit": used_templates},
        )

    def _run_single_template(
        self,
        anchor: dict[str, Any],
        template: str,
        *,
        direction: TraceDirection,
        time_range: tuple[int | None, int | None] | None,
        cursor: str | None,
        limit: int,
        question_relations: set[str] | None,
        question_keywords: list[str] | None,
    ) -> RetrievalResponse:
        if template == TEMPLATE_PROCESS_HISTORY:
            proc_id = self._pick_process_entity_id(anchor, direction)
            if proc_id is None:
                return RetrievalResponse(
                    query_id=_make_query_id(template, {"anchor_edge_id": anchor["edge_id"], "direction": direction}),
                    template=template,
                    direction=direction,
                    anchor_edge_id=anchor["edge_id"],
                    warnings=["锚点边未绑定有效 PROCESS 实体，跳过 PROCESS_HISTORY"],
                )
            return self.get_process_tree(
                proc_id,
                depth=2,
                anchor_edge=anchor,
                direction=direction,
                time_range=time_range,
                cursor=cursor,
                limit=limit,
                question_relations=question_relations,
                question_keywords=question_keywords,
            )

        if template == TEMPLATE_FILE_HISTORY:
            file_id = self._pick_file_entity_id(anchor)
            if file_id is None:
                return RetrievalResponse(
                    query_id=_make_query_id(template, {"anchor_edge_id": anchor["edge_id"], "direction": direction}),
                    template=template,
                    direction=direction,
                    anchor_edge_id=anchor["edge_id"],
                    warnings=["锚点边未绑定有效 FILE 实体，跳过 FILE_HISTORY"],
                )
            return self.get_file_history(
                file_id,
                anchor_time_us=anchor.get("start_us"),
                anchor_edge=anchor,
                direction=direction,
                time_range=time_range,
                cursor=cursor,
                limit=limit,
                question_relations=question_relations,
                question_keywords=question_keywords,
            )

        if template == TEMPLATE_FLOW_CONTEXT:
            flow_id = self._pick_flow_entity_id(anchor)
            if flow_id is None:
                return RetrievalResponse(
                    query_id=_make_query_id(template, {"anchor_edge_id": anchor["edge_id"], "direction": direction}),
                    template=template,
                    direction=direction,
                    anchor_edge_id=anchor["edge_id"],
                    warnings=["锚点边未绑定有效 FLOW 实体，跳过 FLOW_CONTEXT"],
                )
            return self.get_flow_context(
                flow_id,
                anchor_edge=anchor,
                direction=direction,
                time_range=time_range,
                cursor=cursor,
                limit=limit,
                question_relations=question_relations,
                question_keywords=question_keywords,
            )

        if template == TEMPLATE_SESSION_ACTIVITY:
            sess_id = self._pick_session_entity_id(anchor)
            if sess_id is None:
                # 通用 Linux/无 LogonId 回退：若锚点绑定有效 PROCESS 实体，透明回退为 PROCESS_HISTORY 查同 Shell/父子进程活动
                fallback_pid = self._pick_process_entity_id(anchor, direction)
                if fallback_pid is not None:
                    resp = self.get_process_tree(
                        fallback_pid,
                        depth=2,
                        anchor_edge=anchor,
                        direction=direction,
                        time_range=time_range,
                        cursor=cursor,
                        limit=limit,
                        question_relations=question_relations,
                        question_keywords=question_keywords,
                    )
                    resp.warnings.append("锚点边未绑定显式 SESSION 实体，已自动回退为同进程树检索 (PROCESS_HISTORY)")
                    return resp
                return RetrievalResponse(
                    query_id=_make_query_id(template, {"anchor_edge_id": anchor["edge_id"], "direction": direction}),
                    template=template,
                    direction=direction,
                    anchor_edge_id=anchor["edge_id"],
                    warnings=["锚点边未绑定有效 SESSION 实体，跳过 SESSION_ACTIVITY"],
                )
            return self.get_session_activity(
                sess_id,
                anchor_edge=anchor,
                direction=direction,
                time_range=time_range,
                cursor=cursor,
                limit=limit,
                question_relations=question_relations,
                question_keywords=question_keywords,
            )

        if template == TEMPLATE_PROCESS_ACCESS:
            return self._retrieve_process_access(
                anchor,
                direction=direction,
                time_range=time_range,
                cursor=cursor,
                limit=limit,
                question_relations=question_relations,
                question_keywords=question_keywords,
            )

        if template == TEMPLATE_REGISTRY_HISTORY:
            return self._retrieve_registry_history(
                anchor,
                direction=direction,
                time_range=time_range,
                cursor=cursor,
                limit=limit,
                question_relations=question_relations,
                question_keywords=question_keywords,
            )

        if template == TEMPLATE_CROSS_HOST_AUTH:
            return self._retrieve_cross_host_auth(
                anchor,
                direction=direction,
                time_range=time_range,
                cursor=cursor,
                limit=limit,
                question_relations=question_relations,
                question_keywords=question_keywords,
            )

        return self._retrieve_neighbors_fallback(
            anchor,
            direction=direction,
            time_range=time_range,
            cursor=cursor,
            limit=limit,
            question_relations=question_relations,
            question_keywords=question_keywords,
        )

    def _pick_process_entity_id(self, anchor: dict[str, Any], direction: TraceDirection) -> int | None:
        rel = anchor["relation"]
        # SPAWN 的 subject 是父进程、object 是子进程：
        # 反向查父进程的前因，正向查子进程的后果
        if rel == "SPAWN":
            target_id = anchor["subject_id"] if direction == "backward" else anchor["object_id"]
            ent = self._repo.get_entity(target_id)
            if ent and ent.get("type") == "PROCESS":
                return target_id
        for cid in (anchor["subject_id"], anchor["object_id"]):
            ent = self._repo.get_entity(cid)
            if ent and ent.get("type") == "PROCESS":
                return cid
        return None

    def _pick_file_entity_id(self, anchor: dict[str, Any]) -> int | None:
        for cid in (anchor["object_id"], anchor["subject_id"]):
            ent = self._repo.get_entity(cid)
            if ent and ent.get("type") in ("FILE", "NETWORK_FILE"):
                return cid
        return None

    def _pick_flow_entity_id(self, anchor: dict[str, Any]) -> int | None:
        if anchor.get("flow_id") is not None:
            return int(anchor["flow_id"])
        for cid in (anchor["object_id"], anchor["subject_id"]):
            ent = self._repo.get_entity(cid)
            if ent and ent.get("type") == "FLOW":
                return cid
        return None

    def _pick_session_entity_id(self, anchor: dict[str, Any]) -> int | None:
        if anchor.get("session_id") is not None:
            return int(anchor["session_id"])
        for cid in (anchor["object_id"], anchor["subject_id"]):
            ent = self._repo.get_entity(cid)
            if ent and ent.get("type") == "SESSION":
                return cid
        return None
