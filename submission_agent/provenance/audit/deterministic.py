"""阶段 4.1：确定性攻击图审计、覆盖检查与证据级导出白名单。"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from submission_agent.provenance.audit.evidence import RawEvidenceVerifier
from submission_agent.provenance.audit.models import (
    AUDIT_CHECK_VERSION,
    AuditFinding,
    AuditReport,
    EvidenceDecision,
)
from submission_agent.provenance.config import AuditConfig
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.tracing.retrieval import DEFAULT_ORDER_TOLERANCE_US

_SEVERITY_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
_BUDGET_STOP_MARKERS = (
    "BUDGET",
    "DEADLINE",
    "TIMEOUT",
    "MAX_CALL",
    "MAX_TASK",
    "MAX_TRACE",
    "MAX_STEPS",
    "MODEL_UNAVAILABLE",
    "COST_EXHAUSTED",
)


def _unique(values: list[Any]) -> list[Any]:
    return list(dict.fromkeys(values))


def _time_order_conflict(from_edge: dict[str, Any], to_edge: dict[str, Any]) -> dict[str, int] | None:
    """原因明显晚于后果时返回时间事实；未知时间与区间重叠不强行判倒序。"""
    from_start = from_edge.get("start_us")
    to_start = to_edge.get("start_us")
    if from_start is None or to_start is None:
        return None
    to_end = to_edge.get("end_us")
    to_upper = int(to_end) if to_end is not None and int(to_end) >= int(to_start) else int(to_start)
    tolerance = max(
        DEFAULT_ORDER_TOLERANCE_US,
        int(from_edge.get("precision_us") or 0),
        int(to_edge.get("precision_us") or 0),
    )
    if int(from_start) > to_upper + tolerance:
        return {
            "from_start_us": int(from_start),
            "to_upper_us": to_upper,
            "tolerance_us": tolerance,
        }
    return None


def _find_cycles(links: list[dict[str, Any]], *, max_cycles: int = 5) -> list[list[int]]:
    """迭代 DFS 检测有向因果环，返回每个环的节点 ID，避免递归深度限制。"""
    adjacency: dict[int, list[int]] = {}
    nodes: set[int] = set()
    for link in links:
        source = int(link["from_edge_id"])
        target = int(link["to_edge_id"])
        if source == target:
            return [[source]]
        adjacency.setdefault(source, []).append(target)
        nodes.update((source, target))
    for source in adjacency:
        adjacency[source] = sorted(set(adjacency[source]))

    color: dict[int, int] = {node: 0 for node in nodes}
    cycles: list[list[int]] = []
    seen_cycles: set[tuple[int, ...]] = set()
    for start in sorted(nodes):
        if color[start] != 0:
            continue
        color[start] = 1
        path = [start]
        frames = [(start, iter(adjacency.get(start, [])))]
        while frames:
            node, neighbors = frames[-1]
            try:
                neighbor = next(neighbors)
            except StopIteration:
                color[node] = 2
                frames.pop()
                path.pop()
                continue
            state = color.get(neighbor, 0)
            if state == 0:
                color[neighbor] = 1
                path.append(neighbor)
                frames.append((neighbor, iter(adjacency.get(neighbor, []))))
            elif state == 1:
                cycle = path[path.index(neighbor) :]
                key = tuple(sorted(cycle))
                if key not in seen_cycles:
                    seen_cycles.add(key)
                    cycles.append(cycle)
                    if len(cycles) >= max_cycles:
                        return cycles
    return cycles


def _connected_components(nodes: set[int], links: list[dict[str, Any]]) -> list[set[int]]:
    adjacency: dict[int, set[int]] = {node: set() for node in nodes}
    for link in links:
        source = int(link["from_edge_id"])
        target = int(link["to_edge_id"])
        if source in nodes and target in nodes:
            adjacency[source].add(target)
            adjacency[target].add(source)
    components: list[set[int]] = []
    remaining = set(nodes)
    while remaining:
        start = min(remaining)
        component = {start}
        queue = [start]
        remaining.remove(start)
        while queue:
            node = queue.pop()
            for neighbor in sorted(adjacency.get(node, set())):
                if neighbor in remaining:
                    remaining.remove(neighbor)
                    component.add(neighbor)
                    queue.append(neighbor)
        components.append(component)
    return components


def write_audit_report_atomic(path: Path, report: AuditReport) -> None:
    """将完整内部报告写入工作目录，不进入正式答案目录。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(report.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


class DeterministicAuditor:
    """只验证事实、身份、时序、图结构和覆盖，不代替独立 Agent 判断恶意语义。"""

    def __init__(
        self,
        repo: ProvenanceRepository,
        run_store: RunStore,
        *,
        run_id: str,
        config: AuditConfig | None = None,
        feature_version: str = "v1",
        valid_physical_ids: set[str] | None = None,
        index_locations: dict[str, tuple[str, int]] | None = None,
    ) -> None:
        self._repo = repo
        self._store = run_store
        self._run_id = run_id
        self._config = config or AuditConfig()
        self._feature_version = feature_version
        self._verifier = RawEvidenceVerifier(
            repo,
            valid_physical_ids=valid_physical_ids,
            index_locations=index_locations,
            raw_max_bytes=self._config.raw_max_bytes,
        )

    def _all_edge_evidence(self, edge_id: int) -> tuple[list[dict[str, Any]], bool]:
        items: list[dict[str, Any]] = []
        cursor: str | None = None
        complete = True
        while True:
            response = self._repo.get_evidence(edge_id, cursor=cursor, limit=50)
            items.extend(response["items"])
            if not response["truncated"]:
                break
            if len(items) >= self._config.max_evidence_per_edge:
                complete = False
                items = items[: self._config.max_evidence_per_edge]
                break
            cursor = response["next_cursor"]
            if cursor is None:
                complete = False
                break
        return items, complete

    def audit(
        self,
        *,
        audit_round: int = 1,
        stop_reason: str | None = None,
        persist: bool = True,
    ) -> AuditReport:
        started = time.monotonic()
        run = self._store.get_run(self._run_id)
        if run is None:
            raise ValueError(f"run_id={self._run_id!r} 不存在，请先 init_run")
        meta = self._repo.meta
        if meta.get("scenario_id") and meta["scenario_id"] != str(run["scenario_id"]):
            raise ValueError("run.sqlite 与事实库 scenario_id 不一致，禁止跨场景审计")
        if meta.get("build_id") and meta["build_id"] != str(run["build_id"]):
            raise ValueError("run.sqlite 与事实库 build_id 不一致，禁止混用旧边 ID")
        effective_stop = stop_reason or run.get("stop_reason")

        findings: list[AuditFinding] = []
        finding_keys: set[tuple[Any, ...]] = set()
        evidence_decisions: list[EvidenceDecision] = []
        blocked_edges: set[int] = set()
        blocked_pids: set[str] = set()
        invalid_links: set[int] = set()
        unresolved_links: set[int] = set()

        def add(finding: AuditFinding) -> None:
            finding.edge_ids = sorted(set(int(v) for v in finding.edge_ids))
            finding.evidence_ids = sorted(set(str(v) for v in finding.evidence_ids))
            finding.entity_ids = sorted(set(int(v) for v in finding.entity_ids))
            finding.link_ids = sorted(set(int(v) for v in finding.link_ids))
            key = (
                finding.rule_id,
                finding.graph_id,
                tuple(finding.edge_ids),
                tuple(finding.evidence_ids),
                tuple(finding.link_ids),
                finding.reason,
            )
            if key not in finding_keys:
                finding_keys.add(key)
                findings.append(finding)

        graphs = [g for g in self._store.list_graphs(self._run_id) if g["status"] != "MERGED"]
        members_by_graph: dict[int, list[dict[str, Any]]] = {}
        links_by_graph: dict[int, list[dict[str, Any]]] = {}
        all_edge_ids: set[int] = set()
        attack_graph_by_edge: dict[int, int] = {}
        for graph in graphs:
            graph_id = int(graph["graph_id"])
            raw_members = self._store.list_graph_members(graph_id)
            seen_members: set[int] = set()
            duplicates: list[int] = []
            members: list[dict[str, Any]] = []
            for member in raw_members:
                edge_id = int(member["edge_id"])
                if edge_id in seen_members:
                    duplicates.append(edge_id)
                    continue
                seen_members.add(edge_id)
                members.append(member)
                all_edge_ids.add(edge_id)
                if member["role"] == "ATTACK":
                    attack_graph_by_edge.setdefault(edge_id, graph_id)
            if duplicates:
                add(
                    AuditFinding(
                        rule_id="DUPLICATE_MEMBER",
                        severity="LOW",
                        action="ACCEPT",
                        graph_id=graph_id,
                        edge_ids=duplicates,
                        facts={"deduplicated_count": len(duplicates)},
                        reason="同一子图重复成员已按 edge_id 去重，原始事实不受影响",
                    )
                )
            members_by_graph[graph_id] = members
            links = self._store.list_causal_links(graph_id)
            links_by_graph[graph_id] = links
            all_edge_ids.add(int(graph["seed_edge_id"]))
            for link in links:
                all_edge_ids.add(int(link["from_edge_id"]))
                all_edge_ids.add(int(link["to_edge_id"]))

        edges = self._repo.get_edges_batch(sorted(all_edge_ids), include_evidence=False)
        entity_ids: set[int] = set()
        for edge in edges.values():
            for key in ("subject_id", "object_id", "host_id", "user_id", "session_id", "flow_id"):
                if edge.get(key) is not None:
                    entity_ids.add(int(edge[key]))
        entities = self._repo.get_entities_batch(sorted(entity_ids))
        process_cache: dict[int, dict[str, Any] | None] = {}

        def process(entity_id: int) -> dict[str, Any] | None:
            if entity_id not in process_cache:
                process_cache[entity_id] = self._repo.get_process_instance(entity_id)
            return process_cache[entity_id]

        def edge_process_ids(edge: dict[str, Any]) -> set[int]:
            return {
                int(edge[key])
                for key in ("subject_id", "object_id")
                if entities.get(int(edge[key]), {}).get("type") == "PROCESS"
            }

        # 证据加载覆盖攻击边与所有因果端点；每边有界，截断部分默认不可导出。
        evidence_by_edge: dict[int, list[dict[str, Any]]] = {}
        evidence_complete: dict[int, bool] = {}
        link_endpoint_ids = {
            int(link[key])
            for links in links_by_graph.values()
            for link in links
            for key in ("from_edge_id", "to_edge_id")
        }
        for edge_id in sorted(set(attack_graph_by_edge) | link_endpoint_ids):
            if edge_id in edges:
                evidence_by_edge[edge_id], evidence_complete[edge_id] = self._all_edge_evidence(edge_id)

        # 1) 图成员、证据映射、原文与索引归属硬校验。
        for graph in graphs:
            graph_id = int(graph["graph_id"])
            for member in members_by_graph[graph_id]:
                edge_id = int(member["edge_id"])
                if edge_id not in edges:
                    blocked_edges.add(edge_id)
                    add(
                        AuditFinding(
                            rule_id="INVALID_EVIDENCE",
                            severity="CRITICAL",
                            action="MARK_UNRESOLVED",
                            graph_id=graph_id,
                            edge_ids=[edge_id],
                            reason="图成员引用的 edge_id 在当前场景事实库中不存在",
                            hard_error=True,
                            blocks_export=True,
                        )
                    )
            for edge_id, complete in evidence_complete.items():
                if not complete and attack_graph_by_edge.get(edge_id) == graph_id:
                    add(
                        AuditFinding(
                            rule_id="OPEN_QUESTION",
                            severity="MEDIUM",
                            action="REQUERY",
                            graph_id=graph_id,
                            edge_ids=[edge_id],
                            reason="攻击边证据数量超过本轮审计上限，未审计部分不会自动导出",
                            query={"tool": "get_evidence", "edge_id": edge_id},
                        )
                    )

        for edge_id in sorted(attack_graph_by_edge):
            graph_id = attack_graph_by_edge[edge_id]
            if edge_id not in edges:
                continue
            evidence = evidence_by_edge.get(edge_id, [])
            if not evidence:
                blocked_edges.add(edge_id)
                add(
                    AuditFinding(
                        rule_id="INVALID_EVIDENCE",
                        severity="CRITICAL",
                        action="MARK_UNRESOLVED",
                        graph_id=graph_id,
                        edge_ids=[edge_id],
                        reason="攻击边没有任何可映射的原始证据",
                        hard_error=True,
                        blocks_export=True,
                    )
                )
                continue
            for item in evidence:
                physical_id = str(item["physical_id"])
                verification = self._verifier.verify_edge_reference(edge_id, physical_id)
                evidence_decisions.append(
                    EvidenceDecision(
                        edge_id=edge_id,
                        physical_id=physical_id,
                        role=str(item.get("role") or ""),
                        exportable=verification.valid,
                        reasons=verification.reasons,
                        filepath=verification.filepath,
                        record_index=verification.record_index,
                        source=verification.source,
                        parse_status=verification.parse_status,
                    )
                )
                if not verification.valid:
                    blocked_pids.add(physical_id)
                    add(
                        AuditFinding(
                            rule_id="INVALID_EVIDENCE",
                            severity="CRITICAL",
                            action="MARK_UNRESOLVED",
                            graph_id=graph_id,
                            edge_ids=[edge_id],
                            evidence_ids=[physical_id],
                            facts={"validation_errors": verification.reasons},
                            reason="; ".join(verification.reasons),
                            query={"tool": "get_raw_record", "physical_id": physical_id},
                            hard_error=True,
                            blocks_export=True,
                        )
                    )

        # 2) 进程实例及生命周期：明确冲突才报告，不因同名进程或同名用户推断身份。
        checked_lifecycle_edges: set[int] = set()
        for graph in graphs:
            graph_id = int(graph["graph_id"])
            for member in members_by_graph[graph_id]:
                edge_id = int(member["edge_id"])
                edge = edges.get(edge_id)
                if edge is None or edge_id in checked_lifecycle_edges:
                    continue
                checked_lifecycle_edges.add(edge_id)
                for process_id in sorted(edge_process_ids(edge)):
                    instance = process(process_id)
                    if instance is None or edge.get("start_us") is None:
                        continue
                    event_time = int(edge["start_us"])
                    tolerance = max(DEFAULT_ORDER_TOLERANCE_US, int(edge.get("precision_us") or 0))
                    conflict: str | None = None
                    if instance.get("start_us") is not None and event_time < int(instance["start_us"]) - tolerance:
                        conflict = "行为明显早于所绑定进程实例的创建时间"
                    elif instance.get("end_us") is not None and event_time > int(instance["end_us"]) + tolerance:
                        conflict = "行为明显晚于所绑定进程实例的退出时间"
                    elif (
                        instance.get("upper_bound_us") is not None
                        and event_time > int(instance["upper_bound_us"]) + tolerance
                    ):
                        conflict = "行为越过同 PID 下一实例的生命周期上界"
                    if conflict:
                        add(
                            AuditFinding(
                                rule_id="INVALID_ENTITY",
                                severity="HIGH",
                                action="REQUERY",
                                graph_id=graph_id,
                                edge_ids=[edge_id],
                                entity_ids=[process_id],
                                facts={
                                    "event_time_us": event_time,
                                    "process_instance": instance,
                                    "tolerance_us": tolerance,
                                },
                                reason=conflict,
                                query={"template": "PROCESS_HISTORY", "process_id": process_id},
                                hard_error=True,
                            )
                        )
                if edge["relation"] == "SPAWN":
                    parent_id = int(edge["subject_id"])
                    child_id = int(edge["object_id"])
                    child = process(child_id)
                    if (
                        entities.get(parent_id, {}).get("type") == "PROCESS"
                        and entities.get(child_id, {}).get("type") == "PROCESS"
                        and child is not None
                        and child.get("parent_id") is not None
                        and int(child["parent_id"]) != parent_id
                    ):
                        add(
                            AuditFinding(
                                rule_id="INVALID_ENTITY",
                                severity="HIGH",
                                action="REQUERY",
                                graph_id=graph_id,
                                edge_ids=[edge_id],
                                entity_ids=[parent_id, child_id, int(child["parent_id"])],
                                facts={"declared_parent_id": int(child["parent_id"]), "edge_parent_id": parent_id},
                                reason="SPAWN 边父进程与子进程实例登记的 parent_id 明确冲突",
                                query={"template": "PROCESS_HISTORY", "process_id": child_id},
                                hard_error=True,
                            )
                        )

        # 3) 因果端点证据、时序、强身份、弱共享节点、连通性和环。
        for graph in graphs:
            graph_id = int(graph["graph_id"])
            links = links_by_graph[graph_id]
            for link in links:
                link_id = int(link["link_id"])
                from_id = int(link["from_edge_id"])
                to_id = int(link["to_edge_id"])
                from_edge = edges.get(from_id)
                to_edge = edges.get(to_id)
                if from_edge is None or to_edge is None:
                    invalid_links.add(link_id)
                    add(
                        AuditFinding(
                            rule_id="INVALID_EVIDENCE",
                            severity="CRITICAL",
                            action="REQUERY",
                            graph_id=graph_id,
                            edge_ids=[from_id, to_id],
                            link_ids=[link_id],
                            reason="因果连接端点在当前场景事实库中不存在",
                            hard_error=True,
                            blocks_export=True,
                        )
                    )
                    continue

                endpoint_pids = {
                    str(item["physical_id"])
                    for edge_id in (from_id, to_id)
                    for item in evidence_by_edge.get(edge_id, [])
                }
                claimed_pids = [str(pid) for pid in (link.get("evidence_ids") or [])]
                bad_pids = [pid for pid in claimed_pids if pid not in endpoint_pids]
                if bad_pids:
                    blocked_pids.update(bad_pids)
                    invalid_links.add(link_id)
                    add(
                        AuditFinding(
                            rule_id="INVALID_EVIDENCE",
                            severity="CRITICAL",
                            action="REQUERY",
                            graph_id=graph_id,
                            edge_ids=[from_id, to_id],
                            evidence_ids=bad_pids,
                            link_ids=[link_id],
                            reason="因果连接引用了不属于其端点行为的证据",
                            hard_error=True,
                            blocks_export=True,
                        )
                    )
                for pid in claimed_pids:
                    if pid in bad_pids:
                        continue
                    verification = self._verifier.verify(pid)
                    if not verification.valid:
                        blocked_pids.add(pid)
                        invalid_links.add(link_id)
                        add(
                            AuditFinding(
                                rule_id="INVALID_EVIDENCE",
                                severity="CRITICAL",
                                action="REQUERY",
                                graph_id=graph_id,
                                edge_ids=[from_id, to_id],
                                evidence_ids=[pid],
                                link_ids=[link_id],
                                facts={"validation_errors": verification.reasons},
                                reason="因果连接证据未通过原文完整性验证",
                                hard_error=True,
                                blocks_export=True,
                            )
                        )
                if not claimed_pids and not endpoint_pids:
                    invalid_links.add(link_id)
                    add(
                        AuditFinding(
                            rule_id="INVALID_EVIDENCE",
                            severity="HIGH",
                            action="REQUERY",
                            graph_id=graph_id,
                            edge_ids=[from_id, to_id],
                            link_ids=[link_id],
                            reason="因果连接及其端点均没有可核验的原始证据",
                            hard_error=True,
                        )
                    )

                conflict = _time_order_conflict(from_edge, to_edge)
                if conflict:
                    invalid_links.add(link_id)
                    add(
                        AuditFinding(
                            rule_id="TIME_CONFLICT",
                            severity="HIGH",
                            action="REQUERY",
                            graph_id=graph_id,
                            edge_ids=[from_id, to_id],
                            link_ids=[link_id],
                            facts=conflict,
                            reason="原因行为明显晚于后果行为，已超过精度和跨源容差",
                            hard_error=True,
                        )
                    )

                from_processes = edge_process_ids(from_edge)
                to_processes = edge_process_ids(to_edge)
                shared_processes = from_processes & to_processes
                if "PROCESS" in str(link["link_type"]).upper() and not shared_processes:
                    invalid_links.add(link_id)
                    add(
                        AuditFinding(
                            rule_id="INVALID_ENTITY",
                            severity="HIGH",
                            action="REQUERY",
                            graph_id=graph_id,
                            edge_ids=[from_id, to_id],
                            entity_ids=sorted(from_processes | to_processes),
                            link_ids=[link_id],
                            facts={
                                "from_process_ids": sorted(from_processes),
                                "to_process_ids": sorted(to_processes),
                                "link_type": link["link_type"],
                            },
                            reason="进程身份类因果连接的两个端点不共享任何已解析进程实例",
                            query={"template": "PROCESS_HISTORY"},
                            hard_error=True,
                        )
                    )

                shared_entity_ids = {
                    int(from_edge[key])
                    for key in ("subject_id", "object_id")
                } & {
                    int(to_edge[key])
                    for key in ("subject_id", "object_id")
                }
                shared_types = {str(entities[eid]["type"]) for eid in shared_entity_ids if eid in entities}
                same_session = (
                    from_edge.get("session_id") is not None
                    and from_edge.get("session_id") == to_edge.get("session_id")
                )
                same_flow = (
                    from_edge.get("flow_id") is not None
                    and from_edge.get("flow_id") == to_edge.get("flow_id")
                )
                file_semantics = "FILE" in str(link["link_type"]).upper()
                strong_identity = bool(
                    shared_processes
                    or shared_types & {"SESSION", "FLOW"}
                    or ("FILE" in shared_types and file_semantics)
                    or same_session
                    or same_flow
                )
                weak_entities = {
                    eid
                    for eid in shared_entity_ids
                    if entities.get(eid, {}).get("type") in {"HOST", "USER", "ENDPOINT", "DOMAIN", "FILE"}
                }
                same_user = from_edge.get("user_id") is not None and from_edge.get("user_id") == to_edge.get("user_id")
                if same_user and from_edge.get("user_id") is not None:
                    weak_entities.add(int(from_edge["user_id"]))
                same_host_weak = (
                    str(link.get("strength", "")).upper() == "WEAK"
                    and from_edge.get("host_id") is not None
                    and from_edge.get("host_id") == to_edge.get("host_id")
                )
                if same_host_weak and from_edge.get("host_id") is not None:
                    weak_entities.add(int(from_edge["host_id"]))
                if not strong_identity and weak_entities:
                    unresolved_links.add(link_id)
                    add(
                        AuditFinding(
                            rule_id="WEAK_LINK",
                            severity="MEDIUM",
                            action="MARK_UNRESOLVED",
                            graph_id=graph_id,
                            edge_ids=[from_id, to_id],
                            entity_ids=sorted(weak_entities),
                            link_ids=[link_id],
                            facts={"shared_entity_types": sorted(shared_types), "same_user": same_user},
                            reason="连接仅由共享主机、用户、网络端点或同名文件支撑，需补查而不能自动定罪",
                        )
                    )

            graph_member_ids = {
                int(member["edge_id"])
                for member in members_by_graph[graph_id]
                if member["role"] != "REJECT" and int(member["edge_id"]) in edges
            }
            components = _connected_components(graph_member_ids, links)
            linked_nodes = {
                int(link[key])
                for link in links
                for key in ("from_edge_id", "to_edge_id")
            }
            isolated_attack = sorted(
                int(member["edge_id"])
                for member in members_by_graph[graph_id]
                if member["role"] == "ATTACK"
                and int(member["edge_id"]) in graph_member_ids
                and int(member["edge_id"]) not in linked_nodes
            )
            seed_id = int(graph["seed_edge_id"])
            if len(components) > 1 or isolated_attack or (seed_id in graph_member_ids and seed_id not in linked_nodes):
                add(
                    AuditFinding(
                        rule_id="DISCONNECTED_COMPONENT",
                        severity="LOW",
                        action="MARK_UNRESOLVED",
                        graph_id=graph_id,
                        edge_ids=isolated_attack,
                        facts={
                            "component_count": len(components),
                            "components": [sorted(component) for component in components[:20]],
                            "seed_edge_id": seed_id,
                            "isolated_attack_edge_ids": isolated_attack,
                        },
                        reason="子图存在孤立成员或多个连通分量；允许独立攻击保留，不强行补边",
                    )
                )

            for cycle in _find_cycles(links):
                cycle_set = set(cycle)
                cycle_link_ids = [
                    int(link["link_id"])
                    for link in links
                    if int(link["from_edge_id"]) in cycle_set and int(link["to_edge_id"]) in cycle_set
                ]
                unknown_time = any(edges.get(node, {}).get("start_us") is None for node in cycle)
                unresolved_links.update(cycle_link_ids)
                add(
                    AuditFinding(
                        rule_id="CAUSAL_CYCLE",
                        severity="MEDIUM" if unknown_time else "HIGH",
                        action="REQUERY",
                        graph_id=graph_id,
                        edge_ids=cycle,
                        link_ids=cycle_link_ids,
                        facts={"contains_unknown_time": unknown_time},
                        reason="检测到因果环" + ("（含未知时间，需标记而非强行排序）" if unknown_time else ""),
                    )
                )

            if graph.get("open_questions"):
                add(
                    AuditFinding(
                        rule_id="OPEN_QUESTION",
                        severity="MEDIUM",
                        action="REQUERY",
                        graph_id=graph_id,
                        facts={"questions": graph["open_questions"][:20], "total": len(graph["open_questions"])},
                        reason="子图仍有未验证问题",
                        query={"graph_id": graph_id, "questions": graph["open_questions"][:5]},
                    )
                )

        # 4) 候选覆盖、未完成任务和预算停止原因。
        tasks = self._store.list_trace_tasks(self._run_id)
        unfinished = [task for task in tasks if task["status"] in ("PENDING", "RUNNING")]
        failed = [task for task in tasks if task["status"] == "FAILED"]
        if unfinished or failed:
            add(
                AuditFinding(
                    rule_id="OPEN_QUESTION",
                    severity="MEDIUM",
                    action="REQUERY",
                    facts={
                        "pending": sum(task["status"] == "PENDING" for task in tasks),
                        "running": sum(task["status"] == "RUNNING" for task in tasks),
                        "failed": len(failed),
                        "sample_task_ids": [int(task["task_id"]) for task in (unfinished + failed)[:20]],
                    },
                    reason="仍有未完成或失败的溯源任务，当前图不能视为完整覆盖",
                )
            )
        budget_graphs = [int(g["graph_id"]) for g in graphs if g["status"] == "BUDGET_EXHAUSTED"]
        stop_upper = str(effective_stop or "").upper()
        if budget_graphs or any(marker in stop_upper for marker in _BUDGET_STOP_MARKERS):
            add(
                AuditFinding(
                    rule_id="BUDGET_EXHAUSTED",
                    severity="MEDIUM",
                    action="MARK_UNRESOLVED",
                    facts={
                        "stop_reason": effective_stop,
                        "budget_exhausted_graph_ids": budget_graphs,
                        "unfinished_task_count": len(unfinished),
                    },
                    reason="搜索或模型预算已耗尽，保留当前部分结果及未决问题",
                )
            )

        high_risk_ids, coverage_truncated = self._repo.list_rule_hit_edge_ids(
            feature_version=self._feature_version,
            min_severity=70,
            limit=self._config.max_coverage_candidates,
        )
        examined = {int(seed["edge_id"]) for seed in self._store.list_seeds(self._run_id)}
        examined.update(all_edge_ids)
        uncovered = [edge_id for edge_id in high_risk_ids if edge_id not in examined]
        if uncovered or coverage_truncated:
            add(
                AuditFinding(
                    rule_id="OPEN_QUESTION",
                    severity="MEDIUM",
                    action="RESEED",
                    edge_ids=uncovered[:50],
                    facts={
                        "high_risk_candidates_checked": len(high_risk_ids),
                        "uncovered_count": len(uncovered),
                        "coverage_scan_truncated": coverage_truncated,
                    },
                    reason="仍有未进入种子研判或图检索的高危规则候选，建议定向补种子",
                    query={"pool": "HIGH_RULE", "exclude_edge_ids": sorted(examined)[:500]},
                )
            )

        severity_order = _SEVERITY_ORDER
        findings.sort(
            key=lambda item: (
                -severity_order[item.severity],
                item.graph_id if item.graph_id is not None else -1,
                item.rule_id,
                item.edge_ids,
                item.evidence_ids,
                item.link_ids,
            )
        )
        finding_counts: dict[str, int] = {}
        for finding in findings:
            finding_counts[finding.rule_id] = finding_counts.get(finding.rule_id, 0) + 1
        status = "FAILED" if any(f.hard_error for f in findings) else ("PARTIAL" if findings else "PASS")
        report = AuditReport(
            scenario_id=meta.get("scenario_id", str(run["scenario_id"])),
            run_id=self._run_id,
            build_id=meta.get("build_id", str(run["build_id"])),
            audit_round=int(audit_round),
            status=status,
            stop_reason=effective_stop,
            graphs_total=len(graphs),
            attack_edges_total=len(attack_graph_by_edge),
            causal_links_total=sum(len(links) for links in links_by_graph.values()),
            checked_evidence_total=len(evidence_decisions),
            exportable_evidence_total=sum(item.exportable for item in evidence_decisions),
            finding_counts=finding_counts,
            findings=findings,
            evidence_decisions=evidence_decisions,
            blocked_edge_ids=sorted(blocked_edges),
            blocked_physical_ids=sorted(blocked_pids),
            invalid_link_ids=sorted(invalid_links),
            unresolved_link_ids=sorted(unresolved_links),
            elapsed_seconds=round(time.monotonic() - started, 3),
        )
        if persist:
            self._store.replace_audit_findings(
                run_id=self._run_id,
                audit_round=int(audit_round),
                findings=[finding.model_dump(mode="json") for finding in findings],
            )
            operation_key = f"audit:tools:{int(audit_round)}"
            if self._store.has_decision_operation(self._run_id, operation_key) is None:
                self._store.record_decision(
                    run_id=self._run_id,
                    stage="audit_tools",
                    model="NONE",
                    prompt_version=AUDIT_CHECK_VERSION,
                    operation_key=operation_key,
                    input_refs={"build_id": report.build_id, "feature_version": self._feature_version},
                    output=report.to_summary(),
                )
        return report
