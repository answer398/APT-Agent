"""阶段 1.4：原始重复判定、跨源同次行为保守匹配、跨源缝合与高频可逆聚合。"""

from __future__ import annotations

import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from submission_agent.provenance.ingestion.index import load_scenario_index
from submission_agent.provenance.ingestion.reader import iter_records
from submission_agent.provenance.normalization.dedup_models import (
    AtomicEdge,
    DedupReport,
    DedupResult,
    EdgeEvidence,
    EdgeGroup,
    EdgeLink,
    MatchScore,
    RelationDedupStats,
)
from submission_agent.provenance.normalization.entities import EntityRegistry
from submission_agent.provenance.normalization.entity_models import ResolvedObservation
from submission_agent.provenance.normalization.models import ObservationCandidate
from submission_agent.provenance.normalization.parsers import parse_record

# 各关系默认跨源时间容差（微秒）
DEFAULT_RELATION_TOLERANCES_US: dict[str, int] = {
    "SPAWN": 2_000_000,
    "TERMINATE": 2_000_000,
    "OPEN_PROCESS": 1_000_000,
    "REMOTE_THREAD_CREATE": 2_000_000,
    "LOAD_MODULE": 2_000_000,
    "CREATE_FILE": 2_000_000,
    "MODIFY_REGISTRY": 2_000_000,
    "LOGIN": 3_000_000,
    "LOGOUT": 3_000_000,
    "CONNECT": 3_000_000,
}

# 具备稳定原生事件 ID 的来源（文本日志无稳定原生 ID，不凭内容相同去重）
_STABLE_NATIVE_KEY_SOURCES = frozenset(
    {
        "ECAR",
        "WINDOWS_SYSMON",
        "WINDOWS_SECURITY",
        "ZEEK_CONN",
        "ZEEK_DNS",
        "ZEEK_HTTP",
        "ZEEK_SSL",
        "ZEEK_FILES",
        "ZEEK_X509",
        "ZEEK_OCSP",
        "ZEEK_PE",
        "ZEEK_DHCP",
        "ZEEK_SMTP",
    }
)

# 行为时间可信度优先级（越小越可信）
_SOURCE_TIME_PRIORITY: dict[str, int] = {
    "WINDOWS_SYSMON": 1,
    "ECAR": 2,
    "WINDOWS_SECURITY": 3,
    "ZEEK_CONN": 1,
    "ZEEK_DNS": 1,
    "ZEEK_HTTP": 1,
    "ZEEK_SSL": 1,
    "ZEEK_FILES": 1,
    "SYSLOG": 4,
    "WEB_ACCESS": 4,
    "BASH_HISTORY": 5,
}

_AMBIGUITY_SCORE_MARGIN = 0.05
_MAX_BUCKET_FANOUT = 40


def _obs_ts(obs: ResolvedObservation) -> int | None:
    return obs.start_us if obs.start_us is not None else obs.observed_us


def _attr_compatible(val_a: Any, val_b: Any) -> bool:
    """属性相容性：任意一方缺失视为相容，双方均有值时必须相等（大小写不敏感字符串）。"""
    if val_a is None or val_b is None:
        return True
    if isinstance(val_a, str) and isinstance(val_b, str):
        return val_a.strip().lower() == val_b.strip().lower()
    return val_a == val_b


def _hex_addr_compatible(val_a: Any, val_b: Any) -> bool:
    """十六进制内存地址相容性（兼容 0x7FFA... 与 00007ffa... 前导零差异）。"""
    if val_a is None or val_b is None:
        return True
    try:
        ia = int(str(val_a).strip(), 16)
        ib = int(str(val_b).strip(), 16)
        return ia == ib
    except ValueError:
        return _attr_compatible(val_a, val_b)


def _outcome_compatible(a: str, b: str) -> bool:
    if a == "unknown" or b == "unknown":
        return True
    return a == b


class CrossSourceMatcher:
    """跨源同次行为匹配器基类（按 relation 注册）。"""

    def __init__(self, relation: str, tolerance_us: int) -> None:
        self.relation = relation
        self.tolerance_us = tolerance_us

    def candidate_keys(self, obs: ResolvedObservation) -> list[str]:
        """构造分桶候选键（同 host + 强主体/客体）。"""
        if obs.host_id is None:
            return []
        if self.relation == "SPAWN":
            return [f"{obs.host_id}:child:{obs.object_id}"]
        if self.relation == "TERMINATE":
            return [f"{obs.host_id}:proc:{obs.subject_id}"]
        if self.relation in {"OPEN_PROCESS", "REMOTE_THREAD_CREATE"}:
            return [f"{obs.host_id}:s:{obs.subject_id}:o:{obs.object_id}"]
        if self.relation in {"LOAD_MODULE", "CREATE_FILE", "MODIFY_REGISTRY"}:
            return [f"{obs.host_id}:s:{obs.subject_id}:o:{obs.object_id}"]
        if self.relation == "LOGIN":
            keys = [f"{obs.host_id}:sess:{obs.object_id}"]
            if obs.subject_status == "RESOLVED":
                keys.append(f"{obs.host_id}:login_user:{obs.subject_id}")
            return keys
        if self.relation == "LOGOUT":
            keys = [f"{obs.host_id}:sess:{obs.subject_id}"]
            if obs.user_id is not None:
                keys.append(f"{obs.host_id}:logout_user:{obs.user_id}")
            return keys
        if self.relation == "CONNECT":
            src_ip = obs.attributes.get("src_ip")
            src_p = obs.attributes.get("src_port")
            dst_ip = obs.attributes.get("dst_ip")
            dst_p = obs.attributes.get("dst_port")
            proto = obs.attributes.get("proto")
            if src_ip and dst_ip and dst_p is not None:
                return [f"{obs.host_id}:5t:{src_ip}:{src_p}:{dst_ip}:{dst_p}:{proto}"]
        return []

    def hard_constraints(self, a: ResolvedObservation, b: ResolvedObservation) -> bool:
        """强约束检查：不同来源、同主机、时间在容差内、关键实体与属性不冲突。"""
        if a.source == b.source:
            return False
        if a.relation != b.relation:
            return False
        if a.host_id is None or a.host_id != b.host_id:
            return False
        ta, tb = _obs_ts(a), _obs_ts(b)
        if ta is None or tb is None:
            return False
        if abs(ta - tb) > self.tolerance_us:
            return False
        if not _outcome_compatible(a.outcome, b.outcome):
            return False

        rel = self.relation
        if rel == "SPAWN":
            if a.object_id != b.object_id:
                return False
            # 父进程若双方均为 RESOLVED 且不等则冲突
            if (
                a.subject_status == "RESOLVED"
                and b.subject_status == "RESOLVED"
                and a.subject_id != b.subject_id
            ):
                return False
            return _attr_compatible(a.attributes.get("command_line"), b.attributes.get("command_line"))

        if rel == "TERMINATE":
            return a.subject_id == b.subject_id

        if rel == "OPEN_PROCESS":
            if a.subject_id != b.subject_id or a.object_id != b.object_id:
                return False
            return _attr_compatible(a.attributes.get("granted_access"), b.attributes.get("granted_access"))

        if rel == "REMOTE_THREAD_CREATE":
            if a.subject_id != b.subject_id or a.object_id != b.object_id:
                return False
            tid_a = a.attributes.get("tgt_tid") or a.attributes.get("new_thread_id")
            tid_b = b.attributes.get("tgt_tid") or b.attributes.get("new_thread_id")
            if not _attr_compatible(tid_a, tid_b):
                return False
            return _hex_addr_compatible(a.attributes.get("start_address"), b.attributes.get("start_address"))

        if rel == "LOAD_MODULE":
            if a.subject_id != b.subject_id or a.object_id != b.object_id:
                return False
            return _attr_compatible(a.attributes.get("hashes"), b.attributes.get("hashes"))

        if rel == "CREATE_FILE":
            return a.subject_id == b.subject_id and a.object_id == b.object_id

        if rel == "MODIFY_REGISTRY":
            if a.subject_id != b.subject_id or a.object_id != b.object_id:
                return False
            val_a = a.attributes.get("details") or a.attributes.get("properties", {}).get("registry_value")
            val_b = b.attributes.get("details") or b.attributes.get("properties", {}).get("registry_value")
            return _attr_compatible(val_a, val_b)

        if rel == "LOGIN":
            if not _attr_compatible(a.attributes.get("src_ip"), b.attributes.get("src_ip")):
                return False
            if a.object_id == b.object_id:
                return True
            # 跨源补齐（如 SYSLOG login/pam_unix/sshd 与 ECAR LOGIN）：仅在涉及 SYSLOG 且主体 USER 明确一致、
            # 且不存在冲突 logon_id 时允许按同主机同用户对齐，防止把不同会话强行错并
            if "SYSLOG" not in (a.source, b.source):
                return False
            if not (
                a.subject_status == "RESOLVED"
                and b.subject_status == "RESOLVED"
                and a.subject_id == b.subject_id
            ):
                return False
            lid_a, lid_b = a.attributes.get("logon_id"), b.attributes.get("logon_id")
            if lid_a and lid_b and lid_a != lid_b:
                return False
            return True

        if rel == "LOGOUT":
            if a.subject_id == b.subject_id:
                return True
            if "SYSLOG" not in (a.source, b.source):
                return False
            if a.user_id is None or b.user_id is None or a.user_id != b.user_id:
                return False
            lid_a, lid_b = a.attributes.get("logon_id"), b.attributes.get("logon_id")
            if lid_a and lid_b and lid_a != lid_b:
                return False
            return True

        if rel == "CONNECT":
            if a.subject_status == "RESOLVED" and b.subject_status == "RESOLVED" and a.subject_id != b.subject_id:
                return False
            for k in ("src_ip", "src_port", "dst_ip", "dst_port", "proto", "direction"):
                if not _attr_compatible(a.attributes.get(k), b.attributes.get(k)):
                    return False
            return True

        return False

    def score(self, a: ResolvedObservation, b: ResolvedObservation) -> MatchScore:
        ta, tb = _obs_ts(a) or 0, _obs_ts(b) or 0
        delta = abs(ta - tb)
        time_score = max(0.0, 1.0 - (delta / max(1, self.tolerance_us)))
        id_score = 1.0 if (a.subject_id == b.subject_id and a.object_id == b.object_id) else 0.75
        attr_score = 1.0
        total = round(0.45 * id_score + 0.45 * time_score + 0.10 * attr_score, 6)
        return MatchScore(
            total=total,
            time_delta_us=delta,
            identity_strength=id_score,
            attribute_agreement=attr_score,
            basis={"delta_us": delta, "relation": self.relation},
        )

    def cluster_compatible(self, cluster: list[ResolvedObservation], obs: ResolvedObservation) -> bool:
        """全簇一致性检查：禁止同源重复，禁止 A≈B、B≈C 但 A 与 C 冲突。"""
        for member in cluster:
            if member.source == obs.source:
                return False
            if not self.hard_constraints(member, obs):
                return False
        return True


def build_default_matchers(
    tolerances_us: dict[str, int] | None = None,
) -> dict[str, CrossSourceMatcher]:
    tols = dict(DEFAULT_RELATION_TOLERANCES_US)
    if tolerances_us:
        tols.update(tolerances_us)
    return {rel: CrossSourceMatcher(rel, tol) for rel, tol in tols.items()}


# ------------------------------------------------------------------
# 1.4a 原始重复判定
# ------------------------------------------------------------------
def _collapse_raw_duplicates(
    observations: list[ResolvedObservation],
) -> tuple[list[ResolvedObservation], int]:
    """合并同一来源、同一稳定原生 ID 且内容兼容的重复观测，保留全部 physical_ids。"""
    seen: dict[tuple[str, str, str], ResolvedObservation] = {}
    output: list[ResolvedObservation] = []
    collapsed = 0

    for obs in observations:
        if obs.source in _STABLE_NATIVE_KEY_SOURCES and obs.native_key:
            key = (obs.source, obs.native_key, obs.relation)
            existing = seen.get(key)
            if (
                existing is not None
                and existing.subject_id == obs.subject_id
                and existing.object_id == obs.object_id
                and _obs_ts(existing) == _obs_ts(obs)
            ):
                # 合并所有不重复 physical_ids
                known_pids = set(existing.physical_ids)
                for pid in obs.physical_ids:
                    if pid not in known_pids:
                        existing.physical_ids.append(pid)
                        known_pids.add(pid)
                collapsed += 1
                continue
            seen[key] = obs
        output.append(obs)

    return output, collapsed


# ------------------------------------------------------------------
# 1.4b 跨源同次行为去重
# ------------------------------------------------------------------
def _dedup_relation_clusters(
    relation: str,
    obs_list: list[ResolvedObservation],
    matcher: CrossSourceMatcher | None,
) -> tuple[list[list[ResolvedObservation]], list[tuple[int, int, str]], RelationDedupStats]:
    """对单一关系执行分桶索引、相邻桶查询、互为唯一最佳与全簇检查。"""
    stats = RelationDedupStats(relation=relation, observations_in=len(obs_list))
    if not obs_list:
        return [], [], stats

    if matcher is None or len(obs_list) == 1:
        clusters = [[o] for o in obs_list]
        stats.atomic_edges_out = len(clusters)
        return clusters, [], stats

    bucket_size = max(1, matcher.tolerance_us)
    buckets: dict[tuple[str, int], list[int]] = defaultdict(list)
    for local_i, obs in enumerate(obs_list):
        ts = _obs_ts(obs)
        if ts is None:
            continue
        b_id = ts // bucket_size
        for ck in matcher.candidate_keys(obs):
            buckets[(ck, b_id)].append(local_i)

    # 收集候选对 (i < j)
    pair_scores: dict[tuple[int, int], MatchScore] = {}
    ambiguity_pairs: list[tuple[int, int, str]] = []
    seen_pairs: set[tuple[int, int]] = set()

    for (ck, b_id), indices in buckets.items():
        neighbor_indices = list(indices)
        next_bucket = buckets.get((ck, b_id + 1))
        if next_bucket:
            neighbor_indices.extend(next_bucket)
        if len(neighbor_indices) > _MAX_BUCKET_FANOUT:
            # 高频桶保护：跳过宽扇出配对，避免误合并与二次方复杂度
            continue
        n = len(neighbor_indices)
        for a_pos in range(n):
            i = neighbor_indices[a_pos]
            for b_pos in range(a_pos + 1, n):
                j = neighbor_indices[b_pos]
                if i == j:
                    continue
                pair = (i, j) if i < j else (j, i)
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                oa, ob = obs_list[pair[0]], obs_list[pair[1]]
                if oa.source == ob.source:
                    continue
                if matcher.hard_constraints(oa, ob):
                    pair_scores[pair] = matcher.score(oa, ob)

    # 按来源对 (src_a, src_b) 计算互为唯一最佳匹配
    best_by_node_target_src: dict[tuple[int, str], list[tuple[float, int]]] = defaultdict(list)
    for (i, j), sc in pair_scores.items():
        best_by_node_target_src[(i, obs_list[j].source)].append((sc.total, j))
        best_by_node_target_src[(j, obs_list[i].source)].append((sc.total, i))

    unique_best: dict[tuple[int, str], int] = {}
    for (node, tgt_src), cands in best_by_node_target_src.items():
        cands.sort(key=lambda x: (-x[0], x[1]))
        if len(cands) >= 2 and (cands[0][0] - cands[1][0]) < _AMBIGUITY_SCORE_MARGIN:
            # 第一名与第二名距离过近 -> 歧义，拒绝合并
            stats.ambiguity_pairs += 1
            ambiguity_pairs.append((node, cands[0][1], "close_runner_up"))
            continue
        unique_best[(node, tgt_src)] = cands[0][1]

    mutual_pairs: list[tuple[float, int, int, int]] = []  # (-score, delta_us, i, j)
    for (i, j), sc in pair_scores.items():
        if (
            unique_best.get((i, obs_list[j].source)) == j
            and unique_best.get((j, obs_list[i].source)) == i
        ):
            mutual_pairs.append((-sc.total, sc.time_delta_us, i, j))

    # 稳定排序后逐对执行全簇一致性合并
    mutual_pairs.sort()
    node_to_cluster: dict[int, int] = {i: i for i in range(len(obs_list))}
    clusters_map: dict[int, list[int]] = {i: [i] for i in range(len(obs_list))}
    accepted_deltas: list[int] = []

    for _, delta_us, i, j in mutual_pairs:
        ci = node_to_cluster[i]
        cj = node_to_cluster[j]
        if ci == cj:
            continue
        members_i = clusters_map[ci]
        members_j = clusters_map[cj]
        obs_i_list = [obs_list[idx] for idx in members_i]
        # 检查全簇兼容（防止 A≈B, B≈C 但 A 与 C 冲突或同源重复）
        all_ok = True
        for idx_j in members_j:
            if not matcher.cluster_compatible(obs_i_list, obs_list[idx_j]):
                all_ok = False
                break
        if all_ok:
            for idx_j in members_j:
                node_to_cluster[idx_j] = ci
                members_i.append(idx_j)
            del clusters_map[cj]
            accepted_deltas.append(delta_us)
            stats.merged_observations += 1
        else:
            stats.conflict_rejections += 1
            ambiguity_pairs.append((i, j, "cluster_conflict"))

    ordered_clusters: list[list[ResolvedObservation]] = []
    local_to_cluster_idx: dict[int, int] = {}
    for cid in sorted(clusters_map.keys()):
        m_indices = sorted(clusters_map[cid])
        c_idx = len(ordered_clusters)
        for m in m_indices:
            local_to_cluster_idx[m] = c_idx
        ordered_clusters.append([obs_list[m] for m in m_indices])

    # 将局部歧义对映射为 cluster 索引对
    mapped_ambiguities: list[tuple[int, int, str]] = []
    for a, b, reason in ambiguity_pairs:
        ca, cb = local_to_cluster_idx[a], local_to_cluster_idx[b]
        if ca != cb:
            mapped_ambiguities.append((min(ca, cb), max(ca, cb), reason))

    stats.atomic_edges_out = len(ordered_clusters)
    if accepted_deltas:
        stats.avg_time_delta_us = round(sum(accepted_deltas) / len(accepted_deltas), 2)
        stats.max_time_delta_us = max(accepted_deltas)
    return ordered_clusters, mapped_ambiguities, stats


def _materialize_edge(edge_id: int, cluster: list[ResolvedObservation]) -> AtomicEdge:
    """将同次行为簇物化为一条 AtomicEdge，保留所有观测与所有 Physical ID。"""
    # 按来源时间可信度选主观测（决定最可信 start_us）
    cluster_sorted = sorted(
        cluster,
        key=lambda o: (
            _SOURCE_TIME_PRIORITY.get(o.source, 99),
            o.precision_us if o.precision_us is not None else 9_999_999,
            o.obs_index,
        ),
    )
    primary = cluster_sorted[0]
    ts_list = [_obs_ts(o) for o in cluster if _obs_ts(o) is not None]
    obs_min = min(ts_list) if ts_list else None
    obs_max = max(ts_list) if ts_list else None
    end_list = [o.end_us for o in cluster if o.end_us is not None]
    end_us = max(end_list) if end_list else None

    # 合并上下文外键（优先非空）
    host_id = next((o.host_id for o in cluster_sorted if o.host_id is not None), None)
    user_id = next((o.user_id for o in cluster_sorted if o.user_id is not None), None)
    session_id = next((o.session_id for o in cluster_sorted if o.session_id is not None), None)
    flow_id = next((o.flow_id for o in cluster_sorted if o.flow_id is not None), None)

    outcome = primary.outcome
    if outcome == "unknown":
        for o in cluster_sorted[1:]:
            if o.outcome != "unknown":
                outcome = o.outcome
                break

    # 保留多源属性（不互相覆盖冲突字段，按来源记录）
    merged_attrs = dict(primary.attributes)
    if len(cluster_sorted) > 1:
        merged_attrs["corroborating_sources"] = [o.source for o in cluster_sorted[1:]]

    evidence: list[EdgeEvidence] = []
    seen_pids: set[str] = set()
    for idx, obs in enumerate(cluster_sorted):
        role = "DIRECT" if idx == 0 else "CORROBORATING"
        strength = "EXACT" if idx == 0 else "CROSS_SOURCE_MATCH"
        for pid in obs.physical_ids:
            if pid in seen_pids:
                continue
            seen_pids.add(pid)
            evidence.append(
                EdgeEvidence(
                    edge_id=edge_id,
                    physical_id=pid,
                    role=role,
                    match_strength=strength,
                    basis={"source": obs.source, "obs_index": obs.obs_index, "native_key": obs.native_key},
                )
            )

    return AtomicEdge(
        edge_id=edge_id,
        relation=primary.relation,
        subject_id=primary.subject_id,
        object_id=primary.object_id,
        start_us=_obs_ts(primary),
        end_us=end_us,
        observed_min_us=obs_min,
        observed_max_us=obs_max,
        precision_us=primary.precision_us,
        host_id=host_id,
        user_id=user_id,
        session_id=session_id,
        flow_id=flow_id,
        outcome=outcome,
        resolution_status=primary.resolution_status,
        attrs=merged_attrs,
        observation_indices=[o.obs_index for o in cluster_sorted],
        sources=[o.source for o in cluster_sorted],
        evidence=evidence,
    )


# ------------------------------------------------------------------
# 1.4c 跨源缝合 (edge_links)
# ------------------------------------------------------------------
def _build_cross_source_links(
    edges: list[AtomicEdge],
    registry: EntityRegistry,
    ambiguity_links: list[EdgeLink],
) -> list[EdgeLink]:
    links: list[EdgeLink] = []
    seen: set[tuple[int, int, str]] = set()

    def _add_link(from_id: int, to_id: int, ltype: str, strength: str, basis: dict[str, Any]) -> None:
        if from_id == to_id:
            return
        key = (from_id, to_id, ltype)
        if key in seen:
            return
        seen.add(key)
        links.append(EdgeLink(from_id, to_id, ltype, strength, basis))  # type: ignore[arg-type]

    for al in ambiguity_links:
        _add_link(al.from_edge_id, al.to_edge_id, al.link_type, al.strength, al.basis)

    # 1. 同 Zeek (sensor, uid) 关联：NETWORK_CONNECT -> TLS/HTTP/DNS/TRANSFER_FILE/SMTP
    zeek_conn_by_uid: dict[tuple[str, str], int] = {}
    zeek_child_by_uid: dict[tuple[str, str], list[int]] = defaultdict(list)
    zeek_conn_by_tuple: dict[tuple[str, int | None, str, int | None, str | None], list[AtomicEdge]] = defaultdict(list)

    # 2. Zeek fuid 关联：TRANSFER_FILE -> CERT_OBSERVED / CERT_STATUS / PE_OBSERVED
    file_transfer_by_fuid: dict[tuple[str, str], int] = {}
    fuid_enrich_edges: list[tuple[str, str, int, str]] = []

    # 3. DNS 解析应答索引：(client_ip, answer_ip) -> [(edge_id, start_us, ttl_us)]
    dns_resolves_by_client_ip: dict[tuple[str, str], list[tuple[int, int, int]]] = defaultdict(list)

    # 4. 文件历史索引（按 file_entity_id）
    file_ops_by_entity: dict[int, list[AtomicEdge]] = defaultdict(list)

    # 5. 跨主机认证（NETWORK_TO_AUTH）与 Web/Zeek HTTP 对齐索引
    host_net_edges: list[AtomicEdge] = []
    auth_edges_with_src_ip: list[AtomicEdge] = []
    zeek_conn_by_src_dst_host: dict[tuple[str, int], list[AtomicEdge]] = defaultdict(list)
    zeek_http_by_client_uri: dict[tuple[str, str], list[AtomicEdge]] = defaultdict(list)
    web_access_edges: list[AtomicEdge] = []

    _AUTH_LATERAL_PORTS = frozenset({22, 88, 135, 139, 389, 445, 636, 3389, 5985, 5986})

    for e in edges:
        src = e.sources[0] if e.sources else ""
        sensor = e.attrs.get("flow", {}).get("sensor") if isinstance(e.attrs.get("flow"), dict) else None
        if sensor is None:
            sensor = e.attrs.get("sensor")
        # 从 flow 实体取 sensor/uid
        if e.flow_id is not None and e.flow_id in registry.entities:
            f_attrs = registry.entities[e.flow_id].attrs
            sensor = sensor or f_attrs.get("sensor")
            uid = e.attrs.get("uid") or f_attrs.get("uid")
        else:
            uid = e.attrs.get("uid")

        if e.relation == "NETWORK_CONNECT" and src == "ZEEK_CONN":
            if sensor and uid:
                zeek_conn_by_uid[(sensor, uid)] = e.edge_id
            flow_info = e.attrs.get("flow") if isinstance(e.attrs.get("flow"), dict) else {}
            tkey = (
                flow_info.get("src_ip") or "",
                flow_info.get("src_port"),
                flow_info.get("dst_ip") or "",
                flow_info.get("dst_port"),
                flow_info.get("proto"),
            )
            if tkey[0] and tkey[2]:
                zeek_conn_by_tuple[tkey].append(e)
                dst_p = tkey[3]
                if dst_p in _AUTH_LATERAL_PORTS:
                    dst_hid = registry.resolve_host_by_ip(tkey[2], e.start_us)
                    if dst_hid is not None:
                        zeek_conn_by_src_dst_host[(tkey[0], dst_hid)].append(e)

        elif src.startswith("ZEEK_") and e.relation in {
            "TLS_HANDSHAKE",
            "HTTP_REQUEST",
            "DNS_QUERY",
            "SMTP_MESSAGE",
            "TRANSFER_FILE",
        }:
            if e.relation == "TRANSFER_FILE":
                fuid = e.attrs.get("fuid")
                # sensor 取自 object NETWORK_FILE
                nf = registry.entities.get(e.object_id)
                nf_sensor = nf.attrs.get("sensor") if nf else sensor
                if nf_sensor and fuid:
                    file_transfer_by_fuid[(nf_sensor, fuid)] = e.edge_id
                for cu in e.attrs.get("conn_uids") or []:
                    if nf_sensor and cu:
                        zeek_child_by_uid[(nf_sensor, cu)].append(e.edge_id)
            elif sensor and uid:
                zeek_child_by_uid[(sensor, uid)].append(e.edge_id)
            if e.relation == "HTTP_REQUEST":
                f_attrs = (
                    registry.entities[e.flow_id].attrs
                    if (e.flow_id is not None and e.flow_id in registry.entities)
                    else {}
                )
                c_ip = str(e.attrs.get("src_ip") or f_attrs.get("src_ip") or "").strip()
                uri = str(e.attrs.get("uri") or "").strip()
                if c_ip and uri:
                    zeek_http_by_client_uri[(c_ip, uri)].append(e)

        elif src in {"ZEEK_X509", "ZEEK_OCSP", "ZEEK_PE"}:
            fuid = e.attrs.get("id")
            ent_ref = registry.entities.get(e.subject_id) if src == "ZEEK_X509" else registry.entities.get(e.object_id)
            nf_sensor = ent_ref.attrs.get("sensor") if ent_ref else sensor
            if nf_sensor and fuid:
                fuid_enrich_edges.append((nf_sensor, fuid, e.edge_id, e.relation))

        if e.relation == "DNS_RESOLVE":
            ans_ent = registry.entities.get(e.object_id)
            ans_ip = ans_ent.attrs.get("ip") if (ans_ent and ans_ent.type == "ENDPOINT") else None
            client_ip = None
            if e.flow_id and e.flow_id in registry.entities:
                client_ip = registry.entities[e.flow_id].attrs.get("src_ip")
            ttl_sec = e.attrs.get("ttl")
            ttl_us = int(float(ttl_sec) * 1_000_000) if isinstance(ttl_sec, (int, float)) and ttl_sec > 0 else 300_000_000
            if ans_ip and client_ip and e.start_us is not None:
                dns_resolves_by_client_ip[(client_ip, ans_ip)].append((e.edge_id, e.start_us, ttl_us))

        if e.relation in {"CONNECT", "CONNECT_ATTEMPT", "FLOW_ALLOWED"}:
            host_net_edges.append(e)

        if e.relation == "HTTP_REQUEST_OBSERVED" and src == "WEB_ACCESS":
            web_access_edges.append(e)

        if e.relation in {"LOGIN", "LOGIN_FAILED", "AUTH_FAILURE", "SHARE_ACCESS"} and e.host_id is not None:
            s_ip = e.attrs.get("src_ip") or e.attrs.get("ip_address")
            if isinstance(s_ip, str) and s_ip.strip() not in ("", "-", "127.0.0.1", "::1", "0.0.0.0"):
                auth_edges_with_src_ip.append(e)

        if e.relation in {"CREATE_FILE", "WRITE_FILE", "DELETE_FILE", "LOAD_MODULE", "READ_FILE"}:
            file_ops_by_entity[e.object_id].append(e)

    # 写入 SAME_FLOW (Zeek UID)
    for (sensor, uid), conn_eid in zeek_conn_by_uid.items():
        for child_eid in zeek_child_by_uid.get((sensor, uid), []):
            _add_link(conn_eid, child_eid, "SAME_FLOW", "STRONG", {"sensor": sensor, "uid": uid})

    # 写入 SAME_FILE_TRANSFER (Zeek FUID)
    for nf_sensor, fuid, enrich_eid, rel in fuid_enrich_edges:
        ft_eid = file_transfer_by_fuid.get((nf_sensor, fuid))
        if ft_eid is not None:
            _add_link(ft_eid, enrich_eid, "SAME_FILE_TRANSFER", "STRONG", {"sensor": nf_sensor, "fuid": fuid, "relation": rel})

    # 写入主机网络边 <-> Zeek Conn 五元组关联
    for he in host_net_edges:
        tkey = (
            he.attrs.get("src_ip") or "",
            he.attrs.get("src_port"),
            he.attrs.get("dst_ip") or "",
            he.attrs.get("dst_port"),
            he.attrs.get("proto"),
        )
        if not tkey[0] or not tkey[2] or he.start_us is None:
            continue
        zeek_cands = zeek_conn_by_tuple.get(tkey)
        if not zeek_cands:
            continue
        matched_zeek: list[AtomicEdge] = []
        for zc in zeek_cands:
            if zc.start_us is None:
                continue
            z_end = zc.end_us if zc.end_us is not None else zc.start_us
            # 允许 ±5 秒传感器与主机时钟偏差
            if zc.start_us - 5_000_000 <= he.start_us <= z_end + 5_000_000:
                matched_zeek.append(zc)
        if len(matched_zeek) == 1:
            _add_link(he.edge_id, matched_zeek[0].edge_id, "SAME_FLOW", "STRONG", {"matched_by": "5tuple_time"})
        elif len(matched_zeek) > 1:
            for mz in matched_zeek[:3]:
                _add_link(he.edge_id, mz.edge_id, "SAME_FLOW", "WEAK", {"matched_by": "5tuple_multi_candidate", "candidates": len(matched_zeek)})

    # 写入 NETWORK_TO_AUTH（跨主机认证/共享访问 <-> Zeek 横向/认证端口流，±10s 内按时间最近配对）
    if auth_edges_with_src_ip and zeek_conn_by_src_dst_host:
        for ae in auth_edges_with_src_ip:
            if ae.start_us is None or ae.host_id is None:
                continue
            s_ip = str(ae.attrs.get("src_ip") or ae.attrs.get("ip_address") or "").strip()
            cands = zeek_conn_by_src_dst_host.get((s_ip, ae.host_id))
            if not cands:
                continue
            best_flow: tuple[int, int] | None = None
            for zc in cands:
                if zc.start_us is None:
                    continue
                z_end = zc.end_us if zc.end_us is not None else zc.start_us
                if zc.start_us - 10_000_000 <= ae.start_us <= z_end + 5_000_000:
                    delta = abs(ae.start_us - zc.start_us)
                    if best_flow is None or delta < best_flow[0]:
                        best_flow = (delta, zc.edge_id)
            if best_flow is not None:
                _add_link(
                    best_flow[1],
                    ae.edge_id,
                    "NETWORK_TO_AUTH",
                    "STRONG" if best_flow[0] <= 3_000_000 else "WEAK",
                    {"src_ip": s_ip, "dst_host_id": ae.host_id, "delta_us": best_flow[0]},
                )

    # 写入 web_access.log <-> Zeek http.json SAME_FLOW 关联（同 client_ip + 同 URI + ±5s）
    if web_access_edges and zeek_http_by_client_uri:
        for we in web_access_edges:
            if we.start_us is None:
                continue
            c_ip = str(we.attrs.get("client_ip") or "").strip()
            uri = str(we.attrs.get("uri") or "").strip()
            cands = zeek_http_by_client_uri.get((c_ip, uri))
            if not cands:
                continue
            best_http: tuple[int, int] | None = None
            for zh in cands:
                if zh.start_us is None:
                    continue
                delta = abs(we.start_us - zh.start_us)
                if delta <= 5_000_000 and (best_http is None or delta < best_http[0]):
                    best_http = (delta, zh.edge_id)
            if best_http is not None:
                _add_link(
                    best_http[1],
                    we.edge_id,
                    "SAME_FLOW",
                    "STRONG",
                    {"matched_by": "web_http_client_uri_time", "delta_us": best_http[0]},
                )

    # 写入 DNS_TO_FLOW（要求客户端 IP 一致、应答 IP 匹配且在 TTL 有效窗口内）
    if dns_resolves_by_client_ip:
        for zeek_list in zeek_conn_by_tuple.values():
            for zc in zeek_list:
                if zc.start_us is None:
                    continue
                flow_info = zc.attrs.get("flow") if isinstance(zc.attrs.get("flow"), dict) else {}
                c_ip = flow_info.get("src_ip")
                d_ip = flow_info.get("dst_ip")
                if not c_ip or not d_ip:
                    continue
                cands = dns_resolves_by_client_ip.get((c_ip, d_ip))
                if not cands:
                    continue
                best_dns: tuple[int, int] | None = None  # (delta, dns_edge_id)
                for dns_eid, dns_ts, ttl_us in cands:
                    if dns_ts - 1_000_000 <= zc.start_us <= dns_ts + ttl_us:
                        delta = abs(zc.start_us - dns_ts)
                        if best_dns is None or delta < best_dns[0]:
                            best_dns = (delta, dns_eid)
                if best_dns is not None:
                    _add_link(
                        best_dns[1],
                        zc.edge_id,
                        "DNS_TO_FLOW",
                        "STRONG",
                        {"client_ip": c_ip, "answer_ip": d_ip, "delta_us": best_dns[0]},
                    )

    # 写入 FILE_VERSION_CANDIDATE（严格遵守版本边界，不跨 DELETE/重写版本连线）
    for file_eid, ops in file_ops_by_entity.items():
        if len(ops) < 2:
            continue
        ops.sort(key=lambda e: (e.start_us if e.start_us is not None else -1, e.edge_id))
        current_writer_eid: int | None = None
        for op in ops:
            if op.relation == "CREATE_FILE":
                current_writer_eid = op.edge_id
            elif op.relation == "WRITE_FILE":
                current_writer_eid = op.edge_id
            elif op.relation == "DELETE_FILE":
                current_writer_eid = None
            elif op.relation in {"LOAD_MODULE", "READ_FILE"} and current_writer_eid is not None:
                _add_link(
                    current_writer_eid,
                    op.edge_id,
                    "FILE_VERSION_CANDIDATE",
                    "STRONG",
                    {"file_entity_id": file_eid},
                )

    return links


# ------------------------------------------------------------------
# 1.4d 高频可逆聚合 (edge_groups)
# ------------------------------------------------------------------
def _build_edge_groups(
    edges: list[AtomicEdge],
    registry: EntityRegistry,
    *,
    group_window_seconds: int = 300,
) -> list[EdgeGroup]:
    """按精确聚合键 + 时间桶生成可逆统计组（不删除任何 AtomicEdge）。"""
    window_us = max(1, group_window_seconds) * 1_000_000
    buckets: dict[tuple[str, int], list[AtomicEdge]] = defaultdict(list)

    for e in edges:
        bucket_us = (e.start_us // window_us) * window_us if e.start_us is not None else -1
        # 连接按目标端点/服务聚合，保留变体属性（如 command_line / granted_access）
        if e.relation in {"CONNECT", "CONNECT_ATTEMPT", "FLOW_ALLOWED", "NETWORK_CONNECT"}:
            dst_ip = e.attrs.get("dst_ip") or (e.attrs.get("flow", {}) or {}).get("dst_ip")
            dst_port = e.attrs.get("dst_port") or (e.attrs.get("flow", {}) or {}).get("dst_port")
            proto = e.attrs.get("proto") or (e.attrs.get("flow", {}) or {}).get("proto")
            target_key = f"svc:{dst_ip}:{dst_port}:{proto}"
        else:
            target_key = f"obj:{e.object_id}"

        variant_parts: list[str] = []
        if e.attrs.get("command_line"):
            variant_parts.append(f"cmd={str(e.attrs['command_line'])[:64]}")
        if e.attrs.get("granted_access"):
            variant_parts.append(f"acc={e.attrs['granted_access']}")
        variant_key = "|".join(variant_parts)

        sig = f"s:{e.subject_id}|r:{e.relation}|t:{target_key}|h:{e.host_id}|o:{e.outcome}|v:{variant_key}"
        buckets[(sig, bucket_us)].append(e)

    groups: list[EdgeGroup] = []
    gid = 1
    for (sig, bucket_us), members in sorted(buckets.items(), key=lambda x: (x[0][1], x[0][0])):
        ts_vals = [m.start_us for m in members if m.start_us is not None]
        first_us = min(ts_vals) if ts_vals else None
        last_us = max(ts_vals) if ts_vals else None
        groups.append(
            EdgeGroup(
                group_id=gid,
                signature=sig,
                relation=members[0].relation,
                bucket_us=bucket_us,
                first_us=first_us,
                last_us=last_us,
                occurrence_count=len(members),
                member_edge_ids=[m.edge_id for m in members],
                stats={
                    "distinct_sources": sorted({s for m in members for s in m.sources}),
                    "evidence_count": sum(len(m.evidence) for m in members),
                },
            )
        )
        gid += 1
    return groups


# ------------------------------------------------------------------
# 阶段 1.4 总入口
# ------------------------------------------------------------------
def deduplicate_and_stitch(
    observations: list[ResolvedObservation],
    registry: EntityRegistry,
    *,
    scenario_id: str = "",
    tolerances_us: dict[str, int] | None = None,
    group_window_seconds: int = 300,
) -> DedupResult:
    """依次执行 1.4a 原始重复 -> 1.4b 跨源同次行为去重 -> 1.4c 跨源缝合 -> 1.4d 高频聚合。"""
    t0 = time.monotonic()
    expected_pids = {pid for obs in observations for pid in obs.physical_ids}

    # 1.4a 原始重复判定
    deduped_obs, raw_collapsed = _collapse_raw_duplicates(observations)

    # 1.4b 按关系分桶并做跨源保守去重
    matchers = build_default_matchers(tolerances_us)
    obs_by_rel: dict[str, list[ResolvedObservation]] = defaultdict(list)
    for obs in deduped_obs:
        obs_by_rel[obs.relation].append(obs)

    edges: list[AtomicEdge] = []
    ambiguity_links: list[EdgeLink] = []
    by_rel_report: dict[str, dict[str, Any]] = {}
    next_edge_id = 1
    total_cross_merged = 0

    for rel in sorted(obs_by_rel.keys()):
        rel_obs = obs_by_rel[rel]
        matcher = matchers.get(rel)
        clusters, ambig_pairs, rel_stats = _dedup_relation_clusters(rel, rel_obs, matcher)
        total_cross_merged += rel_stats.merged_observations

        cluster_to_edge_id: dict[int, int] = {}
        for c_idx, cluster in enumerate(clusters):
            eid = next_edge_id
            next_edge_id += 1
            cluster_to_edge_id[c_idx] = eid
            edges.append(_materialize_edge(eid, cluster))

        for ca, cb, reason in ambig_pairs:
            ambiguity_links.append(
                EdgeLink(
                    from_edge_id=cluster_to_edge_id[ca],
                    to_edge_id=cluster_to_edge_id[cb],
                    link_type="POSSIBLE_SAME_EVENT",
                    strength="AMBIGUOUS",
                    basis={"relation": rel, "reason": reason},
                )
            )

        by_rel_report[rel] = {
            "observations_in": rel_stats.observations_in,
            "atomic_edges_out": rel_stats.atomic_edges_out,
            "merged_observations": rel_stats.merged_observations,
            "ambiguity_pairs": rel_stats.ambiguity_pairs,
            "conflict_rejections": rel_stats.conflict_rejections,
            "avg_time_delta_us": rel_stats.avg_time_delta_us,
            "max_time_delta_us": rel_stats.max_time_delta_us,
        }

    # 1.4c 跨源缝合
    links = _build_cross_source_links(edges, registry, ambiguity_links)

    # 1.4d 高频可逆聚合
    groups = _build_edge_groups(edges, registry, group_window_seconds=group_window_seconds)

    # 统计报告与 Physical ID 100% 保留核验
    retained_pids = {ev.physical_id for e in edges for ev in e.evidence}
    total_evidence = sum(len(e.evidence) for e in edges)
    link_counts = Counter(lk.link_type for lk in links)
    retention_rate = (len(retained_pids) / len(expected_pids)) if expected_pids else 1.0
    atomic_ratio = (len(edges) / len(observations)) if observations else 1.0
    group_ratio = (len(groups) / len(edges)) if edges else 1.0

    report = DedupReport(
        scenario_id=scenario_id,
        observations_in=len(observations),
        raw_duplicates_collapsed=raw_collapsed,
        deduped_observations=len(deduped_obs),
        atomic_edges=len(edges),
        cross_source_merged_obs=total_cross_merged,
        total_edge_evidence=total_evidence,
        retained_physical_ids=len(retained_pids),
        expected_physical_ids=len(expected_pids),
        physical_id_retention_rate=round(retention_rate, 6),
        edge_links_total=len(links),
        edge_links_by_type=dict(sorted(link_counts.items())),
        edge_groups_total=len(groups),
        grouped_edges_total=sum(g.occurrence_count for g in groups),
        atomic_compression_ratio=round(atomic_ratio, 6),
        group_compression_ratio=round(group_ratio, 6),
        by_relation=by_rel_report,
        elapsed_seconds=round(time.monotonic() - t0, 3),
    )
    return DedupResult(edges=edges, links=links, groups=groups, report=report)


def dedup_scenario(
    scenario_dir: Path,
    *,
    output_report_path: Path | None = None,
    group_window_seconds: int = 300,
) -> tuple[EntityRegistry, DedupResult]:
    """对整个场景执行阶段 1.1 -> 1.2 -> 1.3 -> 1.4 并输出 dedup_report.json。"""
    idx = load_scenario_index(scenario_dir)
    observations: list[ObservationCandidate] = []
    for fp in idx.indexed_files:
        for raw in iter_records(fp, idx):
            observations.extend(parse_record(raw))

    registry = EntityRegistry()
    resolved, _ = registry.resolve_all(observations, scenario_id=scenario_dir.resolve().name)
    result = deduplicate_and_stitch(
        resolved,
        registry,
        scenario_id=scenario_dir.resolve().name,
        group_window_seconds=group_window_seconds,
    )
    if output_report_path is not None:
        result.report.write_json(output_report_path)
    return registry, result
