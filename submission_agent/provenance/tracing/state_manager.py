"""阶段 3.2：溯源队列、图状态管理、严格校验、幂等提交与崩溃恢复。

所有写操作必须经本模块校验后通过 RunStore 单事务提交，Agent 无数据库写权限。
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from submission_agent.provenance.config import TraceConfig
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.tracing.retrieval import DEFAULT_ORDER_TOLERANCE_US
from submission_agent.provenance.tracing.templates import ALL_TEMPLATES

VALID_MEMBER_ROLES = frozenset({"ATTACK", "CONTEXT", "DEFER", "REJECT"})
VALID_DIRECTIONS = frozenset({"backward", "forward", "both"})
VALID_CONFIDENCES = frozenset({"HIGH", "MEDIUM", "LOW"})
VALID_STRENGTHS = frozenset({"STRONG", "MEDIUM", "WEAK"})


class MemberDecisionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    edge_id: int
    role: str
    confidence: str = "MEDIUM"
    reason: str = ""


class CausalLinkInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_edge_id: int
    to_edge_id: int
    link_type: str
    strength: str = "MEDIUM"
    evidence_ids: list[str] = Field(default_factory=list)
    reason: str = ""


class NextTaskInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    anchor_edge_id: int
    direction: str
    template: str = "AUTO"
    entity_id: int | None = None
    time_start_us: int | None = None
    time_end_us: int | None = None
    cursor: str | None = None
    priority: float | None = None


class MergeProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_graph_id: int
    target_graph_id: int
    shared_attack_edge_ids: list[int] = Field(default_factory=list)
    reason: str


class CommitStepResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotent_replay: bool = False
    decision_id: int = 0
    graph_id: int
    added_members: int = 0
    added_links: int = 0
    enqueued_tasks: int = 0
    stagnation_rounds: int = 0
    graph_status: str = "ACTIVE"
    stop_reason: str | None = None
    rejected_members: list[dict[str, Any]] = Field(default_factory=list)
    rejected_links: list[dict[str, Any]] = Field(default_factory=list)
    rejected_tasks: list[dict[str, Any]] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class TraceStateManager:
    """阶段 3.2 核心管理器：公平队列、幂等提交、实体/证据/时序硬校验与崩溃恢复。"""

    def __init__(
        self,
        repo: ProvenanceRepository,
        run_store: RunStore,
        *,
        run_id: str,
        config: TraceConfig | None = None,
        max_tasks_per_graph: int | None = None,
    ) -> None:
        self._repo = repo
        self._run_store = run_store
        self._run_id = run_id
        self._config = config or TraceConfig()
        # 默认单图保护上限：避免单个 seed 吞噬全部 max_tasks
        self._max_tasks_per_graph = (
            max_tasks_per_graph
            if max_tasks_per_graph is not None
            else max(10, self._config.max_tasks // 3)
        )

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def config(self) -> TraceConfig:
        return self._config

    def recover(self) -> dict[str, int]:
        """崩溃恢复：将未提交的 RUNNING 任务重置为 PENDING，已提交的标记为 DONE。"""
        return self._run_store.recover_interrupted_tasks(self._run_id)

    def pop_next_task(self) -> dict[str, Any] | None:
        """分层公平调度弹出下一条待执行任务（保障 Audit REQUERY 高优通道与核心链深挖配额）。"""
        return self._run_store.pop_next_trace_task(
            self._run_id,
            max_total_tasks=self._config.max_tasks,
            max_tasks_per_graph=self._max_tasks_per_graph,
            core_graph_depth_quota=self._config.core_graph_depth_quota,
        )

    def fail_task(self, task_id: int, *, reason: str = "") -> None:
        self._run_store.fail_trace_task(task_id, reason=reason)

    def enqueue_task(
        self,
        *,
        graph_id: int,
        anchor_edge_id: int,
        direction: str,
        template: str = "AUTO",
        depth: int = 0,
        priority: float = 50.0,
        entity_id: int | None = None,
        time_start_us: int | None = None,
        time_end_us: int | None = None,
        cursor: str | None = None,
        task_source: str = "trace",
    ) -> tuple[int | None, str | None]:
        """校验后幂等入队任务；返回 (task_id 或 None, 拒绝原因或 None)。"""
        if direction not in VALID_DIRECTIONS:
            return None, f"非法方向: {direction!r}"
        if template != "AUTO" and template not in ALL_TEMPLATES:
            return None, f"不支持的模板: {template!r}"
        if depth > self._config.max_depth:
            return None, f"超过最大深度限制 ({depth} > {self._config.max_depth})"
        if self._repo.get_edge(anchor_edge_id) is None:
            return None, f"anchor_edge_id={anchor_edge_id} 在事实库中不存在"
        if entity_id is not None and self._repo.get_entity(entity_id) is None:
            return None, f"entity_id={entity_id} 在事实库中不存在"
        if time_start_us is not None and time_end_us is not None and time_start_us > time_end_us:
            return None, f"非法时间窗: {time_start_us} > {time_end_us}"

        tid = self._run_store.enqueue_trace_task(
            run_id=self._run_id,
            graph_id=graph_id,
            anchor_edge_id=anchor_edge_id,
            direction=direction,
            template=template,
            depth=depth,
            priority=priority,
            entity_id=entity_id,
            time_start_us=time_start_us,
            time_end_us=time_end_us,
            cursor=cursor,
            task_source=task_source,
        )
        if tid is None:
            return None, "重复任务（dedup_key 已存在）"
        return tid, None

    def commit_step(
        self,
        *,
        task_id: int,
        model: str,
        prompt_version: str,
        input_refs: dict[str, Any],
        output_payload: dict[str, Any],
        member_updates: list[MemberDecisionInput | dict[str, Any]],
        causal_links: list[CausalLinkInput | dict[str, Any]],
        next_tasks: list[NextTaskInput | dict[str, Any]],
        new_questions: list[str] | None = None,
        allowed_edge_ids: set[int] | None = None,
        operation_key: str | None = None,
    ) -> CommitStepResult:
        """校验所有边 ID、物理证据、因果时序与深度约束后，单事务幂等提交。"""
        task = self._run_store.get_trace_task(task_id)
        if task is None:
            raise ValueError(f"trace task_id={task_id} 不存在")
        if task["run_id"] != self._run_id:
            raise ValueError(f"task_id={task_id} 不属于当前 run_id={self._run_id}")

        canon_gid = self._run_store.resolve_canonical_graph_id(int(task["graph_id"]))
        parent_depth = int(task["depth"])
        parent_priority = float(task["priority"])

        # 先检查是否已幂等提交
        op_key = operation_key or f"trace:task:{int(task_id)}"
        existing_dec_id = self._run_store.has_decision_operation(self._run_id, op_key)
        if existing_dec_id is not None:
            res = self._run_store.commit_trace_step(
                run_id=self._run_id,
                task_id=task_id,
                graph_id=canon_gid,
                model=model,
                prompt_version=prompt_version,
                input_refs=input_refs,
                output_payload=output_payload,
                member_updates=[],
                causal_links=[],
                new_tasks=[],
                new_questions=[],
                stagnation_limit=self._config.stagnation_rounds,
                operation_key=op_key,
            )
            return CommitStepResult(
                idempotent_replay=True,
                decision_id=res["decision_id"],
                graph_id=canon_gid,
                warnings=["检测到相同 operation_key，已执行幂等重放"],
            )

        # 收集所有引用的 edge_id 一次性批量查事实库
        norm_members = [
            m if isinstance(m, MemberDecisionInput) else MemberDecisionInput.model_validate(m)
            for m in member_updates
        ]
        norm_links = [
            lk if isinstance(lk, CausalLinkInput) else CausalLinkInput.model_validate(lk)
            for lk in causal_links
        ]
        norm_tasks = [
            nt if isinstance(nt, NextTaskInput) else NextTaskInput.model_validate(nt)
            for nt in next_tasks
        ]

        referenced_eids: set[int] = {int(task["anchor_edge_id"])}
        for m in norm_members:
            referenced_eids.add(m.edge_id)
        for lk in norm_links:
            referenced_eids.add(lk.from_edge_id)
            referenced_eids.add(lk.to_edge_id)
        for nt in norm_tasks:
            referenced_eids.add(nt.anchor_edge_id)

        edges_map = self._repo.get_edges_batch(list(referenced_eids), include_evidence=True, evidence_per_edge=20)

        # 图内已有成员也允许作为因果边端点
        existing_member_eids = {m["edge_id"] for m in self._run_store.list_graph_members(canon_gid)}
        valid_scope_eids: set[int] | None = None
        if allowed_edge_ids is not None:
            valid_scope_eids = set(allowed_edge_ids) | existing_member_eids | {int(task["anchor_edge_id"])}

        warnings: list[str] = []
        valid_members: list[dict[str, Any]] = []
        rejected_members: list[dict[str, Any]] = []

        for m in norm_members:
            if m.role not in VALID_MEMBER_ROLES:
                rejected_members.append({"edge_id": m.edge_id, "reason": f"非法角色: {m.role!r}"})
                continue
            if m.edge_id not in edges_map:
                rejected_members.append({"edge_id": m.edge_id, "reason": "edge_id 在事实库中不存在"})
                continue
            if valid_scope_eids is not None and m.edge_id not in valid_scope_eids:
                rejected_members.append({"edge_id": m.edge_id, "reason": "edge_id 未在本次允许集合或图内出现"})
                continue
            conf = m.confidence if m.confidence in VALID_CONFIDENCES else "MEDIUM"
            valid_members.append(
                {
                    "edge_id": m.edge_id,
                    "role": m.role,
                    "confidence": conf,
                    "reason": m.reason,
                }
            )

        valid_links: list[dict[str, Any]] = []
        rejected_links: list[dict[str, Any]] = []

        for lk in norm_links:
            if lk.from_edge_id == lk.to_edge_id:
                rejected_links.append({"from": lk.from_edge_id, "to": lk.to_edge_id, "reason": "禁止自环因果边"})
                continue
            from_ed = edges_map.get(lk.from_edge_id)
            to_ed = edges_map.get(lk.to_edge_id)
            if from_ed is None or to_ed is None:
                rejected_links.append({"from": lk.from_edge_id, "to": lk.to_edge_id, "reason": "因果端点 edge_id 不存在"})
                continue
            if valid_scope_eids is not None and (
                lk.from_edge_id not in valid_scope_eids or lk.to_edge_id not in valid_scope_eids
            ):
                rejected_links.append({"from": lk.from_edge_id, "to": lk.to_edge_id, "reason": "因果端点不在允许集合中"})
                continue

            # 时序硬检查：原因不得明显晚于后果（允许精度与 2s 跨源时钟容差）
            f_start = from_ed.get("start_us")
            t_start = to_ed.get("start_us")
            t_end = to_ed.get("end_us")
            if f_start is not None and t_start is not None:
                t_upper = t_end if (t_end is not None and t_end >= t_start) else t_start
                tol = max(
                    DEFAULT_ORDER_TOLERANCE_US,
                    int(from_ed.get("precision_us") or 0),
                    int(to_ed.get("precision_us") or 0),
                )
                if f_start > t_upper + tol:
                    rejected_links.append(
                        {
                            "from": lk.from_edge_id,
                            "to": lk.to_edge_id,
                            "reason": f"因果时序倒序 (from_start={f_start} > to_upper={t_upper} + tol={tol})",
                        }
                    )
                    continue

            # 物理证据校验：每个 evidence_id 必须属于 from_edge 或 to_edge 的真实证据
            from_pids = {ev["physical_id"] for ev in from_ed.get("evidence") or []}
            to_pids = {ev["physical_id"] for ev in to_ed.get("evidence") or []}
            endpoint_pids = from_pids | to_pids
            clean_pids: list[str] = []
            invalid_pids: list[str] = []
            for pid in lk.evidence_ids:
                if pid in endpoint_pids:
                    if pid not in clean_pids:
                        clean_pids.append(pid)
                else:
                    invalid_pids.append(pid)
            if invalid_pids:
                warnings.append(
                    f"因果边 {lk.from_edge_id}->{lk.to_edge_id} 剔除不属于端点的证据 ID: {invalid_pids}"
                )
            if not clean_pids and endpoint_pids:
                # 若模型未填或全被剔除，但端点有真实直接证据，则从端点补齐最多 2 条真实引用
                clean_pids = sorted(endpoint_pids)[:2]

            strength = lk.strength if lk.strength in VALID_STRENGTHS else "MEDIUM"
            valid_links.append(
                {
                    "from_edge_id": lk.from_edge_id,
                    "to_edge_id": lk.to_edge_id,
                    "link_type": lk.link_type,
                    "strength": strength,
                    "evidence_ids": clean_pids,
                    "reason": lk.reason,
                }
            )

        # 校验下一步检索任务（防止无限循环、超深度与非法模板）
        valid_tasks: list[dict[str, Any]] = []
        rejected_tasks: list[dict[str, Any]] = []
        next_depth = parent_depth + 1

        for nt in norm_tasks:
            if nt.direction not in VALID_DIRECTIONS:
                rejected_tasks.append({"anchor": nt.anchor_edge_id, "reason": f"非法方向: {nt.direction!r}"})
                continue
            if nt.template != "AUTO" and nt.template not in ALL_TEMPLATES:
                rejected_tasks.append({"anchor": nt.anchor_edge_id, "reason": f"非法模板: {nt.template!r}"})
                continue
            if nt.anchor_edge_id not in edges_map:
                rejected_tasks.append({"anchor": nt.anchor_edge_id, "reason": "anchor_edge_id 不存在"})
                continue
            if nt.time_start_us is not None and nt.time_end_us is not None and nt.time_start_us > nt.time_end_us:
                rejected_tasks.append({"anchor": nt.anchor_edge_id, "reason": "非法时间窗"})
                continue
            # 同一 anchor 翻页（cursor 非空）不增加跳数，扩展新边增加深度
            eff_depth = parent_depth if (nt.cursor and nt.anchor_edge_id == int(task["anchor_edge_id"])) else next_depth
            if eff_depth > self._config.max_depth:
                rejected_tasks.append(
                    {"anchor": nt.anchor_edge_id, "reason": f"超过最大深度 ({eff_depth} > {self._config.max_depth})"}
                )
                continue
            prio = float(nt.priority) if nt.priority is not None else max(10.0, round(parent_priority * 0.92, 2))
            valid_tasks.append(
                {
                    "anchor_edge_id": nt.anchor_edge_id,
                    "direction": nt.direction,
                    "template": nt.template,
                    "entity_id": nt.entity_id,
                    "time_start_us": nt.time_start_us,
                    "time_end_us": nt.time_end_us,
                    "depth": eff_depth,
                    "cursor": nt.cursor,
                    "priority": prio,
                }
            )

        # C3-0: 若子图初始 SUSPICIOUS 种子仍处于待核验 DEFER，且本轮 Trace 未显式降级该边，
        # 当且仅当其通过有效 STRONG/MEDIUM 因果链与至少一条已确认 ATTACK 边相连时，自动晋升为已证实 ATTACK。
        graph_row = self._run_store.get_graph(canon_gid)
        if graph_row is not None:
            seed_eid = int(graph_row["seed_edge_id"])
            seed_verdict = str(graph_row.get("seed_verdict") or "").upper()
            if not seed_verdict:
                seed_match = next(
                    (s for s in self._run_store.list_seeds(self._run_id) if int(s["edge_id"]) == seed_eid),
                    None,
                )
                seed_verdict = str(seed_match["verdict"]).upper() if seed_match else ""
            existing_members_map = {int(m["edge_id"]): m for m in self._run_store.list_graph_members(canon_gid)}
            explicit_member_eids = {int(m["edge_id"]) for m in valid_members}
            seed_member = existing_members_map.get(seed_eid)
            if (
                seed_verdict == "SUSPICIOUS"
                and seed_member is not None
                and str(seed_member["role"]) == "DEFER"
                and seed_eid not in explicit_member_eids
            ):
                attack_eids_after = {
                    eid for eid, m in existing_members_map.items() if str(m["role"]) == "ATTACK"
                } | {int(m["edge_id"]) for m in valid_members if str(m["role"]) == "ATTACK"}
                all_graph_links = [*self._run_store.list_causal_links(canon_gid), *valid_links]
                corroborated = any(
                    str(lk.get("strength", "")).upper() in ("STRONG", "MEDIUM")
                    and (
                        (int(lk["from_edge_id"]) == seed_eid and int(lk["to_edge_id"]) in attack_eids_after)
                        or (int(lk["to_edge_id"]) == seed_eid and int(lk["from_edge_id"]) in attack_eids_after)
                    )
                    for lk in all_graph_links
                )
                if corroborated:
                    valid_members.append(
                        {
                            "edge_id": seed_eid,
                            "role": "ATTACK",
                            "confidence": str(seed_member.get("confidence") or "MEDIUM"),
                            "reason": "[trace-corroborated] SUSPICIOUS 种子经有效因果链与已确认攻击边关联证实",
                        }
                    )

        commit_res = self._run_store.commit_trace_step(
            run_id=self._run_id,
            task_id=task_id,
            graph_id=canon_gid,
            model=model,
            prompt_version=prompt_version,
            input_refs=input_refs,
            output_payload=output_payload,
            member_updates=valid_members,
            causal_links=valid_links,
            new_tasks=valid_tasks,
            new_questions=new_questions or [],
            stagnation_limit=self._config.stagnation_rounds,
            operation_key=op_key,
        )

        return CommitStepResult(
            idempotent_replay=commit_res["idempotent_replay"],
            decision_id=commit_res["decision_id"],
            graph_id=canon_gid,
            added_members=commit_res["added_members"],
            added_links=commit_res["added_links"],
            enqueued_tasks=commit_res["enqueued_tasks"],
            stagnation_rounds=commit_res["stagnation_rounds"],
            graph_status=commit_res["graph_status"],
            stop_reason=commit_res["stop_reason"],
            rejected_members=rejected_members,
            rejected_links=rejected_links,
            rejected_tasks=rejected_tasks,
            warnings=warnings,
        )

    def get_graph_summary(self, graph_id: int) -> dict[str, Any]:
        """返回供 Trace Agent / Audit 读取的紧凑子图摘要。"""
        canon_gid = self._run_store.resolve_canonical_graph_id(graph_id)
        graph = self._run_store.get_graph(canon_gid)
        if graph is None:
            raise ValueError(f"graph_id={graph_id} 不存在")
        members = self._run_store.list_graph_members(canon_gid)
        links = self._run_store.list_causal_links(canon_gid)
        role_counts: dict[str, int] = {}
        attack_eids: list[int] = []
        context_eids: list[int] = []
        defer_eids: list[int] = []
        for m in members:
            r = str(m["role"])
            role_counts[r] = role_counts.get(r, 0) + 1
            if r == "ATTACK":
                attack_eids.append(int(m["edge_id"]))
            elif r == "CONTEXT":
                context_eids.append(int(m["edge_id"]))
            elif r == "DEFER":
                defer_eids.append(int(m["edge_id"]))
        return {
            "graph_id": canon_gid,
            "seed_edge_id": graph["seed_edge_id"],
            "seed_verdict": graph.get("seed_verdict") or "",
            "seed_priority": float(graph.get("seed_priority") or 0.0),
            "status": graph["status"],
            "stop_reason": graph["stop_reason"],
            "tasks_executed": graph["tasks_executed"],
            "stagnation_rounds": graph["stagnation_rounds"],
            "role_counts": role_counts,
            "attack_edge_ids": attack_eids,
            "context_edge_ids": context_eids,
            "defer_edge_ids": defer_eids,
            "causal_link_count": len(links),
            "causal_links": links[:30],
            "open_questions": graph["open_questions"],
        }

    def find_merge_proposals(self) -> list[MergeProposal]:
        """发现共享明确 ATTACK 原子边的子图合并提案（单纯共享主机/用户/公网IP/DLL 不合并）。"""
        graphs = self._run_store.list_graphs(self._run_id, statuses=["ACTIVE", "QUIESCENT", "BUDGET_EXHAUSTED"])
        edge_to_graphs: dict[int, list[int]] = {}
        for g in graphs:
            gid = int(g["graph_id"])
            attack_members = self._run_store.list_graph_members(gid, roles=["ATTACK"])
            for m in attack_members:
                eid = int(m["edge_id"])
                edge_to_graphs.setdefault(eid, []).append(gid)

        pair_shared: dict[tuple[int, int], list[int]] = {}
        for eid, gids in edge_to_graphs.items():
            uniq = sorted(set(gids))
            if len(uniq) < 2:
                continue
            target = uniq[0]
            for src in uniq[1:]:
                pair_shared.setdefault((src, target), []).append(eid)

        proposals: list[MergeProposal] = []
        for (src, dst), shared_eids in sorted(pair_shared.items()):
            proposals.append(
                MergeProposal(
                    source_graph_id=src,
                    target_graph_id=dst,
                    shared_attack_edge_ids=sorted(shared_eids),
                    reason=f"两个子图共享 {len(shared_eids)} 条已确认攻击原子边 ({sorted(shared_eids)[:5]})",
                )
            )
        return proposals

    def merge_graphs(self, source_graph_id: int, target_graph_id: int, *, reason: str = "") -> dict[str, Any]:
        return self._run_store.merge_graphs(
            run_id=self._run_id,
            source_graph_id=source_graph_id,
            target_graph_id=target_graph_id,
            reason=reason,
        )
