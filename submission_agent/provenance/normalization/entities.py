"""阶段 1.3：实体统一、主机对齐、进程三遍生命周期解析、会话/文件版本与 IP Lease。"""

from __future__ import annotations

import ipaddress
import json
import ntpath
import posixpath
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.provenance.ingestion.index import load_scenario_index
from submission_agent.provenance.ingestion.reader import iter_records
from submission_agent.provenance.normalization.entity_models import (
    EntityAlias,
    EntityRecord,
    FileVersion,
    IpLease,
    ProcessInstance,
    ResolutionResult,
    ResolutionStatus,
    ResolvedObservation,
    SessionInstance,
)
from submission_agent.provenance.normalization.models import ObservationCandidate
from submission_agent.provenance.normalization.parsers import parse_record

DEFAULT_PROCESS_ALIGN_TOLERANCE_US = 2_000_000  # 初始 2 秒容差
DEFAULT_LIFECYCLE_PRE_TOLERANCE_US = 2_000_000  # 允许非创建事件比创建早 2 秒（跨源时钟差）
DEFAULT_LIFECYCLE_POST_TOLERANCE_US = 2_000_000  # 允许退出后 2 秒内延迟上报
DEFAULT_LOGOUT_ALIGN_TOLERANCE_US = 5_000_000  # 同会话跨源 LOGOUT 上报容差（5 秒）

_HIGH_FREQ_SYSTEM_USERS = frozenset(
    {"system", "local service", "network service", "root", "anonymous logon", "nt authority\\system"}
)


def _image_basename(image_key: str | None) -> str | None:
    if not image_key:
        return None
    if "\\" in image_key:
        return ntpath.basename(image_key).lower()
    return posixpath.basename(image_key).lower()


def _images_compatible(img_a: str | None, base_a: str | None, img_b: str | None, base_b: str | None) -> bool:
    """判断两个进程镜像路径是否相容（允许设备路径与盘符路径通过 basename 相容，拒绝不同可执行文件名）。"""
    if not img_a or not img_b:
        return True
    if img_a == img_b:
        return True
    if base_a and base_b:
        return base_a == base_b
    return _image_basename(img_a) == _image_basename(img_b)


def _obs_time(obs: ObservationCandidate) -> int | None:
    return obs.start_us if obs.start_us is not None else obs.observed_us


@dataclass
class _SpawnCandidate:
    obs_index: int
    source: str
    host_id: int
    pid: int
    start_us: int | None
    image_key: str | None
    image_basename: str | None
    parent_pid: int | None
    parent_guid: str | None
    ecar_uuid: str | None
    sysmon_guid: str | None
    display_name: str | None


@dataclass
class EntityResolutionReport:
    """阶段 1.3 实体统一与进程解析质量报告。"""

    scenario_id: str
    total_observations: int = 0
    total_entities: int = 0
    entities_by_type: dict[str, int] = field(default_factory=dict)
    total_aliases: int = 0
    host_count: int = 0
    host_short_to_fqdn_merged: int = 0
    host_alias_conflicts: list[dict[str, Any]] = field(default_factory=list)
    process_instances_total: int = 0
    process_cross_source_aligned: int = 0
    process_ambiguous_merges: int = 0
    process_partial_instances: int = 0
    process_binding_stats: dict[str, int] = field(default_factory=dict)
    process_guid_binding_rate: float = 0.0
    process_pid_only_binding_rate: float = 0.0
    process_ambiguity_rate: float = 0.0
    session_instances_total: int = 0
    file_versions_total: int = 0
    ip_leases_total: int = 0
    resolution_status_counts: dict[str, int] = field(default_factory=dict)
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


class EntityRegistry:
    """场景级实体注册表与三遍解析器（每个场景独立实例，不跨场景复用）。"""

    def __init__(
        self,
        *,
        process_align_tolerance_us: int = DEFAULT_PROCESS_ALIGN_TOLERANCE_US,
    ) -> None:
        self.process_align_tolerance_us = process_align_tolerance_us
        self._next_entity_id = 1
        self.entities: dict[int, EntityRecord] = {}
        self._by_canonical: dict[tuple[str, str], int] = {}
        self.aliases: list[EntityAlias] = []
        self._alias_seen: set[tuple[int, str, str]] = set()

        # 主机对齐映射：alias_name -> canonical_host_name
        self._host_canonical_map: dict[str, str] = {}
        self.host_alias_conflicts: list[dict[str, Any]] = []
        self.host_short_to_fqdn_merged: int = 0

        # 进程实例与索引
        self.process_instances: dict[int, ProcessInstance] = {}
        self._proc_by_ecar_uuid: dict[str, int] = {}
        self._proc_by_sysmon_guid: dict[str, int] = {}
        self._procs_by_host_pid: dict[tuple[int, int], list[ProcessInstance]] = defaultdict(list)
        self._partial_procs: dict[tuple[int, int, int], list[ProcessInstance]] = defaultdict(list)
        self.process_cross_source_aligned: int = 0
        self.process_ambiguous_merges: int = 0
        self._binding_stats: Counter[str] = Counter()

        # 会话、文件版本、IP Lease
        self.sessions: dict[int, SessionInstance] = {}
        self._active_sessions_by_logon: dict[tuple[int, str], SessionInstance] = {}
        self._active_sessions_by_ecar: dict[tuple[int, str], SessionInstance] = {}
        self._active_sessions_by_sid: dict[tuple[int, str], SessionInstance] = {}
        self._recently_closed_by_logon: dict[tuple[int, str], SessionInstance] = {}
        self._recently_closed_by_sid: dict[tuple[int, str], SessionInstance] = {}
        self._session_gen: Counter[tuple[int, str]] = Counter()

        self.file_versions: dict[int, list[FileVersion]] = defaultdict(list)
        self.ip_leases: list[IpLease] = []
        self._leases_by_ip: dict[str, list[IpLease]] = defaultdict(list)
        self._static_ip_host_map: dict[str, int] = {}

        self._local_unresolved_seq = 0

    def get_or_create_entity(
        self,
        etype: str,
        canonical_key: str,
        *,
        display_name: str | None = None,
        host_id: int | None = None,
        ts_us: int | None = None,
        attrs: dict[str, Any] | None = None,
    ) -> EntityRecord:
        lookup = (etype, canonical_key)
        eid = self._by_canonical.get(lookup)
        if eid is not None:
            rec = self.entities[eid]
            rec.touch_time(ts_us)
            if display_name and not rec.display_name:
                rec.display_name = display_name
            if attrs:
                for k, v in attrs.items():
                    if v is not None and k not in rec.attrs:
                        rec.attrs[k] = v
            return rec

        eid = self._next_entity_id
        self._next_entity_id += 1
        rec = EntityRecord(
            entity_id=eid,
            type=etype,
            canonical_key=canonical_key,
            display_name=display_name or canonical_key,
            host_id=host_id,
            first_us=ts_us,
            last_us=ts_us,
            attrs={k: v for k, v in (attrs or {}).items() if v is not None},
        )
        self.entities[eid] = rec
        self._by_canonical[lookup] = eid
        return rec

    def add_alias(
        self,
        entity_id: int,
        namespace: str,
        alias_key: str,
        *,
        valid_from_us: int | None = None,
        valid_to_us: int | None = None,
        status: str = "VERIFIED",
        basis: dict[str, Any] | None = None,
    ) -> None:
        if not alias_key:
            return
        dedup = (entity_id, namespace, alias_key)
        if dedup in self._alias_seen:
            return
        self._alias_seen.add(dedup)
        self.aliases.append(
            EntityAlias(
                entity_id=entity_id,
                namespace=namespace,
                alias_key=alias_key,
                valid_from_us=valid_from_us,
                valid_to_us=valid_to_us,
                status=status,
                basis=basis or {},
            )
        )

    def _create_local_unresolved(
        self,
        etype: str,
        *,
        host_id: int | None = None,
        ts_us: int | None = None,
        display_name: str | None = None,
        attrs: dict[str, Any] | None = None,
    ) -> EntityRecord:
        """为无法确知身份的对象创建局部未解析实体，绝不使用全局 UNKNOWN 节点。"""
        self._local_unresolved_seq += 1
        key = f"unresolved:{etype.lower()}:{self._local_unresolved_seq}"
        return self.get_or_create_entity(
            etype,
            key,
            display_name=display_name or key,
            host_id=host_id,
            ts_us=ts_us,
            attrs=attrs,
        )

    # ------------------------------------------------------------------
    # 步骤 1：主机名对齐
    # ------------------------------------------------------------------
    def _align_hosts(self, observations: list[ObservationCandidate]) -> None:
        all_names: set[str] = set()
        short_to_fqdns: dict[str, set[str]] = defaultdict(set)

        def _collect_name(name: str | None) -> None:
            if not name:
                return
            all_names.add(name)
            if "." in name:
                short = name.split(".", 1)[0]
                short_to_fqdns[short].add(name)

        for obs in observations:
            if obs.source.startswith("ZEEK_"):
                if obs.relation == "IP_LEASE":
                    hn = obs.attributes.get("host_name")
                    dom = obs.attributes.get("domain")
                    _collect_name(hn)
                    if hn and dom and "." not in hn:
                        _collect_name(f"{hn}.{dom}")
                continue
            _collect_name(obs.host_key)
            _collect_name(obs.context.get("dir_host"))
            comp = obs.context.get("computer")
            if isinstance(comp, str):
                _collect_name(comp.strip().rstrip(".").lower())

        for short, fqdns in sorted(short_to_fqdns.items()):
            if len(fqdns) == 1:
                fqdn = next(iter(fqdns))
                self._host_canonical_map[short] = fqdn
                self._host_canonical_map[fqdn] = fqdn
                if short in all_names:
                    self.host_short_to_fqdn_merged += 1
            else:
                # 同一短名对应多个 FQDN，存在冲突，拒绝合并并记录
                self.host_alias_conflicts.append(
                    {"short_name": short, "fqdns": sorted(fqdns), "reason": "multiple_fqdns_for_short_name"}
                )
                for fqdn in fqdns:
                    self._host_canonical_map[fqdn] = fqdn
                if short in all_names:
                    self._host_canonical_map[short] = short

        for name in sorted(all_names):
            canonical = self._host_canonical_map.get(name, name)
            self._host_canonical_map[name] = canonical
            host_ent = self.get_or_create_entity("HOST", f"host:{canonical}", display_name=canonical)
            if name != canonical:
                self.add_alias(
                    host_ent.entity_id,
                    "host_short_name",
                    name,
                    status="VERIFIED",
                    basis={"canonical": canonical, "rule": "unique_short_to_fqdn"},
                )

    def resolve_host(self, raw_host: str | None, ts_us: int | None = None) -> int | None:
        if not raw_host:
            return None
        key = raw_host.strip().rstrip(".").lower()
        if not key:
            return None
        canonical = self._host_canonical_map.get(key, key)
        ent = self.get_or_create_entity("HOST", f"host:{canonical}", display_name=canonical, ts_us=ts_us)
        return ent.entity_id

    # ------------------------------------------------------------------
    # 步骤 2 & 3：进程三遍解析
    # ------------------------------------------------------------------
    def _build_process_instances(self, observations: list[ObservationCandidate]) -> None:
        # 第一遍：收集所有 SPAWN 与 TERMINATE 观测
        spawns_by_host_pid: dict[tuple[int, int], list[_SpawnCandidate]] = defaultdict(list)
        terminates: list[tuple[int, ObservationCandidate, int]] = []  # (obs_index, obs, host_id)

        for idx, obs in enumerate(observations):
            host_id = self.resolve_host(obs.host_key, _obs_time(obs))
            if host_id is None:
                continue
            if obs.relation == "SPAWN":
                child = obs.object_hint
                pid = child.get("pid")
                if pid is None:
                    continue
                parent = obs.subject_hint
                img_key = child.get("image_key")
                spawns_by_host_pid[(host_id, pid)].append(
                    _SpawnCandidate(
                        obs_index=idx,
                        source=obs.source,
                        host_id=host_id,
                        pid=pid,
                        start_us=_obs_time(obs),
                        image_key=img_key,
                        image_basename=_image_basename(img_key),
                        parent_pid=parent.get("pid"),
                        parent_guid=parent.get("sysmon_guid") or parent.get("ecar_uuid"),
                        ecar_uuid=child.get("ecar_uuid"),
                        sysmon_guid=child.get("sysmon_guid"),
                        display_name=child.get("image_path") or f"pid:{pid}",
                    )
                )
            elif obs.relation == "TERMINATE":
                terminates.append((idx, obs, host_id))

        # 第二遍：同 (host_id, pid) 内跨源保守对齐（2 秒初始容差，互为唯一兼容才合并）
        for (host_id, pid), cands in sorted(spawns_by_host_pid.items()):
            cands.sort(key=lambda c: (c.start_us if c.start_us is not None else -1, c.source, c.obs_index))
            instances: list[ProcessInstance] = []
            inst_sources: list[set[str]] = []

            for c in cands:
                # 若同源 GUID 已注册，直接复用
                if c.ecar_uuid and c.ecar_uuid in self._proc_by_ecar_uuid:
                    continue
                if c.sysmon_guid and c.sysmon_guid in self._proc_by_sysmon_guid:
                    continue

                # 寻找可跨源合并的兼容实例
                compatible_indices: list[tuple[int, int]] = []  # (inst_idx, time_delta)
                for i, inst in enumerate(instances):
                    # 同来源不合并为跨源别名
                    if c.source in inst_sources[i]:
                        continue
                    if c.start_us is not None and inst.start_us is not None:
                        delta = abs(c.start_us - inst.start_us)
                        if delta > self.process_align_tolerance_us:
                            continue
                    else:
                        continue
                    # 镜像相容检查
                    if not _images_compatible(inst.image_key, inst.image_basename, c.image_key, c.image_basename):
                        continue
                    # 父 PID 相容检查（两者均有值时必须一致）
                    if inst.parent_pid is not None and c.parent_pid is not None and inst.parent_pid != c.parent_pid:
                        continue
                    compatible_indices.append((i, delta))

                if len(compatible_indices) == 1:
                    target_i, delta = compatible_indices[0]
                    inst = instances[target_i]
                    inst_sources[target_i].add(c.source)
                    self.process_cross_source_aligned += 1
                    if c.start_us is not None and (inst.start_us is None or c.start_us < inst.start_us):
                        inst.start_us = c.start_us
                    if not inst.image_key and c.image_key:
                        inst.image_key = c.image_key
                        inst.image_basename = c.image_basename
                    if inst.parent_pid is None and c.parent_pid is not None:
                        inst.parent_pid = c.parent_pid
                    if c.ecar_uuid:
                        inst.ecar_uuids.add(c.ecar_uuid)
                        self._proc_by_ecar_uuid[c.ecar_uuid] = inst.entity_id
                        self.add_alias(
                            inst.entity_id,
                            "ecar_uuid",
                            c.ecar_uuid,
                            valid_from_us=inst.start_us,
                            status="VERIFIED",
                            basis={"aligned_by": "host_pid_time_image", "delta_us": delta, "source": c.source},
                        )
                    if c.sysmon_guid:
                        inst.sysmon_guids.add(c.sysmon_guid)
                        self._proc_by_sysmon_guid[c.sysmon_guid] = inst.entity_id
                        self.add_alias(
                            inst.entity_id,
                            "sysmon_guid",
                            c.sysmon_guid,
                            valid_from_us=inst.start_us,
                            status="VERIFIED",
                            basis={"aligned_by": "host_pid_time_image", "delta_us": delta, "source": c.source},
                        )
                    self.entities[inst.entity_id].touch_time(c.start_us)
                    continue

                if len(compatible_indices) > 1:
                    # 多个兼容候选存在歧义，绝不自动合并
                    self.process_ambiguous_merges += 1

                # 新建独立 ProcessInstance
                gen = len(instances) + 1
                if c.sysmon_guid:
                    ckey = f"proc:{host_id}:sysmon:{c.sysmon_guid}"
                elif c.ecar_uuid:
                    ckey = f"proc:{host_id}:ecar:{c.ecar_uuid}"
                else:
                    ckey = f"proc:{host_id}:pid:{pid}:gen:{gen}:t:{c.start_us}"

                ent = self.get_or_create_entity(
                    "PROCESS",
                    ckey,
                    display_name=c.display_name,
                    host_id=host_id,
                    ts_us=c.start_us,
                    attrs={"pid": pid, "image_key": c.image_key},
                )
                inst = ProcessInstance(
                    entity_id=ent.entity_id,
                    host_id=host_id,
                    pid=pid,
                    start_us=c.start_us,
                    image_key=c.image_key,
                    image_basename=c.image_basename,
                    parent_pid=c.parent_pid,
                    status="RESOLVED",
                )
                if c.ecar_uuid:
                    inst.ecar_uuids.add(c.ecar_uuid)
                    self._proc_by_ecar_uuid[c.ecar_uuid] = ent.entity_id
                    self.add_alias(
                        ent.entity_id,
                        "ecar_uuid",
                        c.ecar_uuid,
                        valid_from_us=c.start_us,
                        status="VERIFIED",
                        basis={"source": c.source},
                    )
                if c.sysmon_guid:
                    inst.sysmon_guids.add(c.sysmon_guid)
                    self._proc_by_sysmon_guid[c.sysmon_guid] = ent.entity_id
                    self.add_alias(
                        ent.entity_id,
                        "sysmon_guid",
                        c.sysmon_guid,
                        valid_from_us=c.start_us,
                        status="VERIFIED",
                        basis={"source": c.source},
                    )
                instances.append(inst)
                inst_sources.append({c.source})
                self.process_instances[ent.entity_id] = inst

            # 按创建时间排序，设置同一 PID 复用的上界（不伪造退出事件）
            instances.sort(key=lambda x: (x.start_us if x.start_us is not None else -1, x.entity_id))
            for i in range(len(instances) - 1):
                if instances[i + 1].start_us is not None:
                    instances[i].upper_bound_us = instances[i + 1].start_us
            self._procs_by_host_pid[(host_id, pid)] = instances

        # 绑定 TERMINATE 事件更新进程实例的 end_us
        for _, obs, host_id in terminates:
            ts = _obs_time(obs)
            subj = obs.subject_hint
            ecar_uuid = subj.get("ecar_uuid")
            sysmon_guid = subj.get("sysmon_guid")
            pid = subj.get("pid")
            img_key = subj.get("image_key")
            img_base = _image_basename(img_key)

            target_inst: ProcessInstance | None = None
            if sysmon_guid and sysmon_guid in self._proc_by_sysmon_guid:
                target_inst = self.process_instances.get(self._proc_by_sysmon_guid[sysmon_guid])
            elif ecar_uuid and ecar_uuid in self._proc_by_ecar_uuid:
                target_inst = self.process_instances.get(self._proc_by_ecar_uuid[ecar_uuid])
            elif pid is not None and ts is not None:
                cands_inst = self._match_pid_candidates(host_id, pid, ts, img_key, img_base)
                if len(cands_inst) == 1:
                    target_inst = cands_inst[0]

            if target_inst is not None and ts is not None:
                if target_inst.end_us is None or ts > target_inst.end_us:
                    target_inst.end_us = ts
                self.entities[target_inst.entity_id].touch_time(ts)

    def _match_pid_candidates(
        self,
        host_id: int,
        pid: int,
        event_time: int | None,
        image_key: str | None,
        image_base: str | None,
    ) -> list[ProcessInstance]:
        instances = self._procs_by_host_pid.get((host_id, pid), [])
        if not instances:
            return []
        matched: list[ProcessInstance] = []
        for inst in instances:
            if not _images_compatible(inst.image_key, inst.image_basename, image_key, image_base):
                continue
            if event_time is not None:
                if inst.start_us is not None and event_time < inst.start_us - DEFAULT_LIFECYCLE_PRE_TOLERANCE_US:
                    continue
                upper = inst.end_us if inst.end_us is not None else inst.upper_bound_us
                if upper is not None and event_time > upper + DEFAULT_LIFECYCLE_POST_TOLERANCE_US:
                    continue
            matched.append(inst)
        return matched

    def resolve_process(
        self,
        host_id: int | None,
        pid: int | None,
        event_time: int | None,
        *,
        ecar_uuid: str | None = None,
        sysmon_guid: str | None = None,
        image_key: str | None = None,
        display_name: str | None = None,
        record_stats: bool = True,
    ) -> ResolutionResult:
        """解析进程实体，返回可解释的 ResolutionResult（RESOLVED / PARTIAL / AMBIGUOUS / UNRESOLVED）。"""
        # 1. 强标识 GUID/UUID 精确绑定
        if sysmon_guid and sysmon_guid in self._proc_by_sysmon_guid:
            eid = self._proc_by_sysmon_guid[sysmon_guid]
            self.entities[eid].touch_time(event_time)
            inst = self.process_instances.get(eid)
            if record_stats:
                self._binding_stats["guid_bound"] += 1
            return ResolutionResult(
                entity_id=eid,
                status=inst.status if inst is not None else "RESOLVED",
                candidates=(eid,),
                basis={"method": "sysmon_guid", "guid": sysmon_guid},
            )
        if ecar_uuid and ecar_uuid in self._proc_by_ecar_uuid:
            eid = self._proc_by_ecar_uuid[ecar_uuid]
            self.entities[eid].touch_time(event_time)
            inst = self.process_instances.get(eid)
            if record_stats:
                self._binding_stats["guid_bound"] += 1
            return ResolutionResult(
                entity_id=eid,
                status=inst.status if inst is not None else "RESOLVED",
                candidates=(eid,),
                basis={"method": "ecar_uuid", "guid": ecar_uuid},
            )

        # 2. 缺主机或既无 GUID 又无 PID -> 局部 UNRESOLVED
        if host_id is None or (pid is None and not ecar_uuid and not sysmon_guid):
            ent = self._create_local_unresolved(
                "PROCESS",
                host_id=host_id,
                ts_us=event_time,
                display_name=display_name or "unresolved_process",
                attrs={"pid": pid, "image_key": image_key},
            )
            if record_stats:
                self._binding_stats["unresolved"] += 1
            return ResolutionResult(
                entity_id=ent.entity_id,
                status="UNRESOLVED",
                candidates=(),
                basis={"method": "missing_host_or_pid"},
            )

        img_base = _image_basename(image_key)

        # 3. 同主机 PID + 生命周期匹配
        if pid is not None:
            cands = self._match_pid_candidates(host_id, pid, event_time, image_key, img_base)
            if len(cands) == 1:
                inst = cands[0]
                self.entities[inst.entity_id].touch_time(event_time)
                # 若本次带有未见过的源 GUID 且时间落在唯一生命周期内，可登记为 CANDIDATE 别名（不直接覆盖）
                if ecar_uuid and ecar_uuid not in self._proc_by_ecar_uuid:
                    self._proc_by_ecar_uuid[ecar_uuid] = inst.entity_id
                    inst.ecar_uuids.add(ecar_uuid)
                    self.add_alias(
                        inst.entity_id,
                        "ecar_uuid",
                        ecar_uuid,
                        valid_from_us=event_time,
                        status="VERIFIED",
                        basis={"method": "unique_pid_lifecycle"},
                    )
                if sysmon_guid and sysmon_guid not in self._proc_by_sysmon_guid:
                    self._proc_by_sysmon_guid[sysmon_guid] = inst.entity_id
                    inst.sysmon_guids.add(sysmon_guid)
                    self.add_alias(
                        inst.entity_id,
                        "sysmon_guid",
                        sysmon_guid,
                        valid_from_us=event_time,
                        status="VERIFIED",
                        basis={"method": "unique_pid_lifecycle"},
                    )
                if record_stats:
                    self._binding_stats["pid_only_bound"] += 1
                return ResolutionResult(
                    entity_id=inst.entity_id,
                    status="RESOLVED",
                    candidates=(inst.entity_id,),
                    basis={"method": "pid_lifecycle", "pid": pid},
                )
            if len(cands) > 1:
                # 多候选歧义：绝不自动合并
                cand_ids = tuple(c.entity_id for c in cands)
                ent = self._create_local_unresolved(
                    "PROCESS",
                    host_id=host_id,
                    ts_us=event_time,
                    display_name=display_name or f"ambiguous_pid:{pid}",
                    attrs={"pid": pid, "candidate_entity_ids": list(cand_ids)},
                )
                if record_stats:
                    self._binding_stats["ambiguous"] += 1
                return ResolutionResult(
                    entity_id=ent.entity_id,
                    status="AMBIGUOUS",
                    candidates=cand_ids,
                    basis={"method": "multiple_pid_lifecycle_candidates", "pid": pid},
                )

        # 4. 未见创建的常驻进程 -> 按 (host_id, pid, epoch) 与镜像相容性跨源对齐 PARTIAL 实例
        if pid is not None:
            known = self._procs_by_host_pid.get((host_id, pid), [])
            epoch = 0
            if event_time is not None:
                for k_inst in known:
                    if k_inst.start_us is not None and event_time >= k_inst.start_us:
                        epoch += 1
            pkey = (host_id, pid, epoch)
            bucket = self._partial_procs[pkey]

            # 在同 (host_id, pid, epoch) 内查找镜像相容且同源 GUID 不冲突的 PARTIAL 实例
            compat: list[ProcessInstance] = []
            for p_inst in bucket:
                if not _images_compatible(p_inst.image_key, p_inst.image_basename, image_key, img_base):
                    continue
                if ecar_uuid and p_inst.ecar_uuids and ecar_uuid not in p_inst.ecar_uuids:
                    continue
                if sysmon_guid and p_inst.sysmon_guids and sysmon_guid not in p_inst.sysmon_guids:
                    continue
                compat.append(p_inst)

            if len(compat) == 1:
                p_inst = compat[0]
                self.entities[p_inst.entity_id].touch_time(event_time)
                if not p_inst.image_key and image_key:
                    p_inst.image_key = image_key
                    p_inst.image_basename = img_base
                    self.entities[p_inst.entity_id].attrs["image_key"] = image_key
                if ecar_uuid and ecar_uuid not in self._proc_by_ecar_uuid:
                    p_inst.ecar_uuids.add(ecar_uuid)
                    self._proc_by_ecar_uuid[ecar_uuid] = p_inst.entity_id
                    self.add_alias(
                        p_inst.entity_id,
                        "ecar_uuid",
                        ecar_uuid,
                        valid_from_us=event_time,
                        status="VERIFIED",
                        basis={"method": "partial_host_pid_image_align", "epoch": epoch},
                    )
                    self.process_cross_source_aligned += 1
                if sysmon_guid and sysmon_guid not in self._proc_by_sysmon_guid:
                    p_inst.sysmon_guids.add(sysmon_guid)
                    self._proc_by_sysmon_guid[sysmon_guid] = p_inst.entity_id
                    self.add_alias(
                        p_inst.entity_id,
                        "sysmon_guid",
                        sysmon_guid,
                        valid_from_us=event_time,
                        status="VERIFIED",
                        basis={"method": "partial_host_pid_image_align", "epoch": epoch},
                    )
                    self.process_cross_source_aligned += 1
                if record_stats:
                    self._binding_stats["guid_bound" if (ecar_uuid or sysmon_guid) else "pid_only_bound"] += 1
                return ResolutionResult(
                    entity_id=p_inst.entity_id,
                    status="PARTIAL",
                    candidates=(p_inst.entity_id,),
                    basis={"method": "partial_aligned_by_pid_epoch", "pid": pid, "epoch": epoch},
                )

            # 新建 PARTIAL 实例并加入当前 (host_id, pid, epoch) 桶
            seq = len(bucket) + 1
            if sysmon_guid:
                ckey = f"proc:{host_id}:partial:sysmon:{sysmon_guid}"
            elif ecar_uuid:
                ckey = f"proc:{host_id}:partial:ecar:{ecar_uuid}"
            else:
                ckey = f"proc:{host_id}:partial:pid:{pid}:epoch:{epoch}:s{seq}"
            ent = self.get_or_create_entity(
                "PROCESS",
                ckey,
                display_name=display_name or f"pid:{pid}",
                host_id=host_id,
                ts_us=event_time,
                attrs={"pid": pid, "image_key": image_key, "partial": True},
            )
            p_inst = ProcessInstance(
                entity_id=ent.entity_id,
                host_id=host_id,
                pid=pid,
                image_key=image_key,
                image_basename=img_base,
                status="PARTIAL",
            )
            if sysmon_guid:
                p_inst.sysmon_guids.add(sysmon_guid)
                self._proc_by_sysmon_guid[sysmon_guid] = ent.entity_id
                self.add_alias(ent.entity_id, "sysmon_guid", sysmon_guid, valid_from_us=event_time, status="VERIFIED", basis={"partial": True})
            if ecar_uuid:
                p_inst.ecar_uuids.add(ecar_uuid)
                self._proc_by_ecar_uuid[ecar_uuid] = ent.entity_id
                self.add_alias(ent.entity_id, "ecar_uuid", ecar_uuid, valid_from_us=event_time, status="VERIFIED", basis={"partial": True})
            bucket.append(p_inst)
            self.process_instances[ent.entity_id] = p_inst
            if record_stats:
                self._binding_stats["guid_bound" if (ecar_uuid or sysmon_guid) else "partial_created"] += 1
            return ResolutionResult(
                entity_id=p_inst.entity_id,
                status="PARTIAL",
                candidates=(p_inst.entity_id,),
                basis={"method": "partial_created", "pid": pid, "epoch": epoch},
            )

        # 仅有 GUID 而无 PID 的极端情况
        ns = "sysmon_guid" if sysmon_guid else "ecar_uuid"
        gval = sysmon_guid or ecar_uuid or ""
        ckey = f"proc:{host_id}:partial:{ns}:{gval}"
        ent = self.get_or_create_entity(
            "PROCESS",
            ckey,
            display_name=display_name or gval,
            host_id=host_id,
            ts_us=event_time,
            attrs={"image_key": image_key, "partial": True},
        )
        if ent.entity_id not in self.process_instances:
            inst = ProcessInstance(
                entity_id=ent.entity_id,
                host_id=host_id,
                pid=None,
                image_key=image_key,
                image_basename=img_base,
                status="PARTIAL",
            )
            if sysmon_guid:
                inst.sysmon_guids.add(sysmon_guid)
                self._proc_by_sysmon_guid[sysmon_guid] = ent.entity_id
            if ecar_uuid:
                inst.ecar_uuids.add(ecar_uuid)
                self._proc_by_ecar_uuid[ecar_uuid] = ent.entity_id
            self.process_instances[ent.entity_id] = inst
            self.add_alias(ent.entity_id, ns, gval, valid_from_us=event_time, status="VERIFIED", basis={"partial": True})
        if record_stats:
            self._binding_stats["guid_bound"] += 1
        return ResolutionResult(
            entity_id=ent.entity_id,
            status="PARTIAL",
            candidates=(ent.entity_id,),
            basis={"method": "partial_by_guid_only", "namespace": ns},
        )

    # ------------------------------------------------------------------
    # 用户、会话、文件、网络实体解析
    # ------------------------------------------------------------------
    def resolve_user(self, hint: dict[str, Any], host_id: int | None, ts_us: int | None) -> ResolutionResult:
        sid = hint.get("sid")
        username = hint.get("username")
        domain = hint.get("domain")
        if sid:
            ckey = f"user:sid:{sid}"
            disp = f"{domain}\\{username}" if (domain and username) else (username or sid)
            ent = self.get_or_create_entity(
                "USER",
                ckey,
                display_name=disp,
                host_id=host_id,
                ts_us=ts_us,
                attrs={"sid": sid, "username": username, "domain": domain},
            )
            return ResolutionResult(ent.entity_id, "RESOLVED", (ent.entity_id,), {"method": "sid"})

        if username:
            # 区分域/本地主机作用域，不合并不同域同名用户
            if "\\" in username:
                scope_key = username.lower()
            elif domain:
                scope_key = f"{domain.lower()}\\{username.lower()}"
            elif host_id is not None:
                scope_key = f"host:{host_id}\\{username.lower()}"
            else:
                scope_key = f"unscoped\\{username.lower()}"
            is_high_freq = username.lower() in _HIGH_FREQ_SYSTEM_USERS or scope_key in _HIGH_FREQ_SYSTEM_USERS
            ent = self.get_or_create_entity(
                "USER",
                f"user:{scope_key}",
                display_name=f"{domain}\\{username}" if domain else username,
                host_id=host_id,
                ts_us=ts_us,
                attrs={"username": username, "domain": domain, "high_freq_system": is_high_freq},
            )
            return ResolutionResult(ent.entity_id, "RESOLVED", (ent.entity_id,), {"method": "scoped_username"})

        ent = self._create_local_unresolved("USER", host_id=host_id, ts_us=ts_us)
        return ResolutionResult(ent.entity_id, "UNRESOLVED", (), {"method": "missing_user_identity"})

    def resolve_session(
        self,
        hint: dict[str, Any],
        host_id: int | None,
        ts_us: int | None,
        *,
        is_login: bool = False,
        is_logout: bool = False,
        user_id: int | None = None,
    ) -> ResolutionResult:
        if host_id is None:
            ent = self._create_local_unresolved("SESSION", host_id=None, ts_us=ts_us)
            return ResolutionResult(ent.entity_id, "UNRESOLVED", (), {"method": "missing_host"})

        logon_id = hint.get("logon_id")
        ecar_obj_id = hint.get("ecar_object_id")
        sess_raw = hint.get("session_id")

        # 查找已存在的活跃会话
        existing: SessionInstance | None = None
        if logon_id and (host_id, logon_id) in self._active_sessions_by_logon:
            existing = self._active_sessions_by_logon[(host_id, logon_id)]
        elif ecar_obj_id and (host_id, ecar_obj_id) in self._active_sessions_by_ecar:
            existing = self._active_sessions_by_ecar[(host_id, ecar_obj_id)]
        elif sess_raw and (host_id, sess_raw) in self._active_sessions_by_sid:
            existing = self._active_sessions_by_sid[(host_id, sess_raw)]

        if existing is not None and not (is_login and existing.end_us is not None):
            self.entities[existing.entity_id].touch_time(ts_us)
            if is_logout:
                existing.end_us = ts_us
                if logon_id:
                    self._active_sessions_by_logon.pop((host_id, logon_id), None)
                    self._recently_closed_by_logon[(host_id, logon_id)] = existing
                if ecar_obj_id:
                    self._active_sessions_by_ecar.pop((host_id, ecar_obj_id), None)
                if sess_raw:
                    self._active_sessions_by_sid.pop((host_id, sess_raw), None)
                    self._recently_closed_by_sid[(host_id, sess_raw)] = existing
            return ResolutionResult(existing.entity_id, "RESOLVED", (existing.entity_id,), {"method": "active_session"})

        # 跨源 LOGOUT 对齐：同一会话在容差内由另一来源再次报告 LOGOUT 时复用刚关闭的实例
        if is_logout and ts_us is not None:
            recent: SessionInstance | None = None
            if logon_id and (host_id, logon_id) in self._recently_closed_by_logon:
                cand = self._recently_closed_by_logon[(host_id, logon_id)]
                if cand.end_us is not None and abs(ts_us - cand.end_us) <= DEFAULT_LOGOUT_ALIGN_TOLERANCE_US:
                    recent = cand
            elif sess_raw and (host_id, sess_raw) in self._recently_closed_by_sid:
                cand = self._recently_closed_by_sid[(host_id, sess_raw)]
                if cand.end_us is not None and abs(ts_us - cand.end_us) <= DEFAULT_LOGOUT_ALIGN_TOLERANCE_US:
                    recent = cand
            if recent is not None:
                self.entities[recent.entity_id].touch_time(ts_us)
                return ResolutionResult(recent.entity_id, "RESOLVED", (recent.entity_id,), {"method": "recent_closed_logout_align"})

        key_token = logon_id or ecar_obj_id or sess_raw
        if not key_token:
            ent = self._create_local_unresolved("SESSION", host_id=host_id, ts_us=ts_us)
            return ResolutionResult(ent.entity_id, "UNRESOLVED", (), {"method": "missing_session_key"})

        self._session_gen[(host_id, key_token)] += 1
        gen = self._session_gen[(host_id, key_token)]
        ckey = f"session:{host_id}:{key_token}:g{gen}"
        ent = self.get_or_create_entity(
            "SESSION",
            ckey,
            display_name=f"session:{key_token}",
            host_id=host_id,
            ts_us=ts_us,
            attrs={"logon_id": logon_id, "session_id": sess_raw, "generation": gen},
        )
        sess = SessionInstance(
            entity_id=ent.entity_id,
            host_id=host_id,
            logon_id=logon_id,
            session_id_raw=sess_raw,
            ecar_object_id=ecar_obj_id,
            generation=gen,
            start_us=ts_us if is_login else None,
            end_us=ts_us if is_logout else None,
            user_id=user_id,
        )
        self.sessions[ent.entity_id] = sess
        if is_logout:
            if logon_id:
                self._recently_closed_by_logon[(host_id, logon_id)] = sess
            if sess_raw:
                self._recently_closed_by_sid[(host_id, sess_raw)] = sess
        else:
            if logon_id:
                self._active_sessions_by_logon[(host_id, logon_id)] = sess
                self._recently_closed_by_logon.pop((host_id, logon_id), None)
            if ecar_obj_id:
                self._active_sessions_by_ecar[(host_id, ecar_obj_id)] = sess
            if sess_raw:
                self._active_sessions_by_sid[(host_id, sess_raw)] = sess
                self._recently_closed_by_sid.pop((host_id, sess_raw), None)
        status: ResolutionStatus = "RESOLVED" if (is_login or logon_id) else "PARTIAL"
        return ResolutionResult(ent.entity_id, status, (ent.entity_id,), {"method": "new_session", "generation": gen})

    def resolve_file(
        self,
        hint: dict[str, Any],
        host_id: int | None,
        ts_us: int | None,
        relation: str,
        physical_ids: list[str],
    ) -> ResolutionResult:
        path_key = hint.get("path_key")
        raw_path = hint.get("path")
        if not path_key:
            ent = self._create_local_unresolved("FILE", host_id=host_id, ts_us=ts_us)
            return ResolutionResult(ent.entity_id, "UNRESOLVED", (), {"method": "missing_file_path"})

        ckey = f"file:{host_id or 'nohost'}:{path_key}"
        ent = self.get_or_create_entity(
            "FILE",
            ckey,
            display_name=raw_path or path_key,
            host_id=host_id,
            ts_us=ts_us,
            attrs={
                "path_key": path_key,
                "unc_server": hint.get("unc_server"),
                "unc_share": hint.get("unc_share"),
            },
        )
        # 维护文件版本边界（CREATE / WRITE / DELETE）
        if relation in {"CREATE_FILE", "WRITE_FILE", "DELETE_FILE"}:
            versions = self.file_versions[ent.entity_id]
            if relation == "CREATE_FILE":
                if not versions or versions[-1].deleted_us is not None:
                    versions.append(
                        FileVersion(
                            file_entity_id=ent.entity_id,
                            version_index=len(versions) + 1,
                            start_us=ts_us,
                            evidence_ids=list(physical_ids),
                        )
                    )
                else:
                    # 同一路径在未删除状态下再次 CREATE 视为新覆盖版本
                    versions.append(
                        FileVersion(
                            file_entity_id=ent.entity_id,
                            version_index=len(versions) + 1,
                            start_us=ts_us,
                            evidence_ids=list(physical_ids),
                        )
                    )
            elif relation == "WRITE_FILE":
                if not versions or versions[-1].deleted_us is not None:
                    versions.append(
                        FileVersion(
                            file_entity_id=ent.entity_id,
                            version_index=len(versions) + 1,
                            start_us=ts_us,
                            last_write_us=ts_us,
                            evidence_ids=list(physical_ids),
                        )
                    )
                else:
                    versions[-1].last_write_us = ts_us
                    versions[-1].evidence_ids.extend(physical_ids)
            elif relation == "DELETE_FILE":
                if not versions:
                    versions.append(
                        FileVersion(
                            file_entity_id=ent.entity_id,
                            version_index=1,
                            deleted_us=ts_us,
                            evidence_ids=list(physical_ids),
                        )
                    )
                else:
                    versions[-1].deleted_us = ts_us
                    versions[-1].evidence_ids.extend(physical_ids)

        return ResolutionResult(ent.entity_id, "RESOLVED", (ent.entity_id,), {"method": "host_path"})

    def resolve_ip_to_host(self, ip: str, ts_us: int | None) -> int | None:
        """基于 DHCP 有效时间区间将 IP 解析到主机 entity_id（仅在唯一匹配时返回）。"""
        leases = self._leases_by_ip.get(ip)
        if not leases:
            return None
        matched_hosts: set[int] = set()
        for lease in leases:
            if lease.host_id is None:
                continue
            if ts_us is not None:
                if lease.valid_from_us is not None and ts_us < lease.valid_from_us:
                    continue
                if lease.valid_to_us is not None and ts_us > lease.valid_to_us:
                    continue
            matched_hosts.add(lease.host_id)
        if len(matched_hosts) == 1:
            return next(iter(matched_hosts))
        return None

    def _resolve_hint(
        self,
        hint: dict[str, Any],
        *,
        obs: ObservationCandidate,
        obs_index: int,
        host_id: int | None,
        ts_us: int | None,
        is_subject: bool,
    ) -> ResolutionResult:
        etype = (hint.get("type") or "EVENT").upper()

        if etype == "HOST":
            hid = self.resolve_host(hint.get("host_key") or obs.host_key, ts_us)
            if hid is not None:
                return ResolutionResult(hid, "RESOLVED", (hid,), {"method": "host"})
            ent = self._create_local_unresolved("HOST", ts_us=ts_us)
            return ResolutionResult(ent.entity_id, "UNRESOLVED", (), {"method": "missing_host"})

        if etype == "PROCESS":
            return self.resolve_process(
                host_id,
                hint.get("pid"),
                ts_us,
                ecar_uuid=hint.get("ecar_uuid"),
                sysmon_guid=hint.get("sysmon_guid"),
                image_key=hint.get("image_key"),
                display_name=hint.get("image_path") or (f"pid:{hint.get('pid')}" if hint.get("pid") is not None else None),
            )

        if etype == "USER":
            return self.resolve_user(hint, host_id, ts_us)

        if etype == "SESSION":
            sess_user_id: int | None = None
            if hint.get("username"):
                u_res = self.resolve_user(
                    {"type": "USER", "host_key": obs.host_key, "username": hint.get("username")},
                    host_id,
                    ts_us,
                )
                if u_res.status in {"RESOLVED", "PARTIAL"}:
                    sess_user_id = u_res.entity_id
            return self.resolve_session(
                hint,
                host_id,
                ts_us,
                is_login=(obs.relation == "LOGIN" and not is_subject),
                is_logout=(obs.relation == "LOGOUT" and is_subject),
                user_id=sess_user_id,
            )

        if etype == "FILE":
            return self.resolve_file(hint, host_id, ts_us, obs.relation, obs.physical_ids)

        if etype == "REGISTRY":
            rk = hint.get("registry_key_norm") or hint.get("registry_key")
            rv = hint.get("registry_value")
            if not rk:
                ent = self._create_local_unresolved("REGISTRY", host_id=host_id, ts_us=ts_us)
                return ResolutionResult(ent.entity_id, "UNRESOLVED", (), {"method": "missing_registry_key"})
            ckey = f"reg:{host_id or 'nohost'}:{rk}"
            ent = self.get_or_create_entity(
                "REGISTRY",
                ckey,
                display_name=hint.get("registry_key") or rk,
                host_id=host_id,
                ts_us=ts_us,
                attrs={"registry_key": hint.get("registry_key"), "registry_value": rv},
            )
            return ResolutionResult(ent.entity_id, "RESOLVED", (ent.entity_id,), {"method": "host_reg_key"})

        if etype == "ENDPOINT":
            ip = hint.get("ip")
            port = hint.get("port")
            proto = hint.get("proto")
            if not ip:
                ent = self._create_local_unresolved("ENDPOINT", host_id=host_id, ts_us=ts_us)
                return ResolutionResult(ent.entity_id, "UNRESOLVED", (), {"method": "missing_ip"})
            ckey = f"ep:{ip}:{port if port is not None else '*'}:{proto or '*'}"
            disp = f"{ip}:{port}/{proto}" if port is not None else ip
            ent = self.get_or_create_entity(
                "ENDPOINT",
                ckey,
                display_name=disp,
                ts_us=ts_us,
                attrs={"ip": ip, "port": port, "proto": proto},
            )
            return ResolutionResult(ent.entity_id, "RESOLVED", (ent.entity_id,), {"method": "endpoint_tuple"})

        if etype == "FLOW":
            sensor = hint.get("sensor") or obs.context.get("sensor")
            uid = hint.get("uid") or obs.context.get("uid")
            ecar_obj_id = hint.get("ecar_object_id")
            if sensor and uid:
                ckey = f"flow:zeek:{sensor}:{uid}"
            elif ecar_obj_id:
                ckey = f"flow:ecar:{host_id or 'nohost'}:{ecar_obj_id}"
            else:
                # 五元组可复用，无唯一流 ID 时按观测实例建立独立 FLOW
                ckey = f"flow:obs:{obs_index}"
            ent = self.get_or_create_entity(
                "FLOW",
                ckey,
                display_name=uid or ckey,
                host_id=host_id,
                ts_us=ts_us,
                attrs={
                    "sensor": sensor,
                    "uid": uid,
                    "src_ip": hint.get("src_ip"),
                    "src_port": hint.get("src_port"),
                    "dst_ip": hint.get("dst_ip"),
                    "dst_port": hint.get("dst_port"),
                    "proto": hint.get("proto"),
                    "direction": hint.get("direction"),
                },
            )
            return ResolutionResult(ent.entity_id, "RESOLVED", (ent.entity_id,), {"method": "flow_instance"})

        if etype == "DOMAIN":
            dom = hint.get("domain")
            if not dom:
                ent = self._create_local_unresolved("DOMAIN", ts_us=ts_us)
                return ResolutionResult(ent.entity_id, "UNRESOLVED", (), {"method": "missing_domain"})
            ent = self.get_or_create_entity("DOMAIN", f"domain:{dom}", display_name=dom, ts_us=ts_us)
            return ResolutionResult(ent.entity_id, "RESOLVED", (ent.entity_id,), {"method": "domain"})

        if etype == "URL":
            uh = hint.get("host")
            uri = hint.get("uri")
            port = hint.get("port")
            if not uh and not uri:
                ent = self._create_local_unresolved("URL", ts_us=ts_us)
                return ResolutionResult(ent.entity_id, "UNRESOLVED", (), {"method": "missing_url"})
            ckey = f"url:{uh or ''}:{port or ''}:{uri or ''}"
            ent = self.get_or_create_entity(
                "URL",
                ckey,
                display_name=f"{uh or ''}{uri or ''}",
                ts_us=ts_us,
                attrs={"host": uh, "uri": uri, "port": port},
            )
            return ResolutionResult(ent.entity_id, "RESOLVED", (ent.entity_id,), {"method": "url"})

        if etype == "CERTIFICATE":
            fp = hint.get("fingerprint")
            if fp:
                ent = self.get_or_create_entity(
                    "CERTIFICATE",
                    f"cert:fp:{fp}",
                    display_name=hint.get("subject") or fp,
                    ts_us=ts_us,
                    attrs={"fingerprint": fp, "subject": hint.get("subject"), "issuer": hint.get("issuer")},
                )
                return ResolutionResult(ent.entity_id, "RESOLVED", (ent.entity_id,), {"method": "cert_fingerprint"})
            # OCSP 等仅有观测引用无指纹，不把 serialNumber 当全局唯一
            ent = self._create_local_unresolved(
                "CERTIFICATE",
                ts_us=ts_us,
                display_name=hint.get("serial_number") or "cert_ref",
                attrs={"obs_id": hint.get("obs_id"), "serial_number": hint.get("serial_number")},
            )
            return ResolutionResult(ent.entity_id, "PARTIAL", (ent.entity_id,), {"method": "cert_obs_ref"})

        if etype == "NETWORK_FILE":
            sensor = hint.get("sensor") or obs.context.get("sensor")
            fuid = hint.get("fuid")
            if sensor and fuid:
                ent = self.get_or_create_entity(
                    "NETWORK_FILE",
                    f"netfile:{sensor}:{fuid}",
                    display_name=hint.get("filename") or fuid,
                    ts_us=ts_us,
                    attrs={"sensor": sensor, "fuid": fuid, "filename": hint.get("filename"), "md5": hint.get("md5")},
                )
                return ResolutionResult(ent.entity_id, "RESOLVED", (ent.entity_id,), {"method": "sensor_fuid"})
            ent = self._create_local_unresolved("NETWORK_FILE", ts_us=ts_us)
            return ResolutionResult(ent.entity_id, "UNRESOLVED", (), {"method": "missing_fuid"})

        if etype == "SERVICE":
            sname = hint.get("service_name")
            if sname:
                ent = self.get_or_create_entity(
                    "SERVICE",
                    f"svc:{host_id or 'nohost'}:{sname.lower()}",
                    display_name=sname,
                    host_id=host_id,
                    ts_us=ts_us,
                    attrs={"service_name": sname, "service_sid": hint.get("service_sid")},
                )
                return ResolutionResult(ent.entity_id, "RESOLVED", (ent.entity_id,), {"method": "service_name"})
            ent = self._create_local_unresolved("SERVICE", host_id=host_id, ts_us=ts_us)
            return ResolutionResult(ent.entity_id, "UNRESOLVED", (), {"method": "missing_service"})

        if etype in {"AUTH_ATTEMPT", "COMMAND", "EVENT"}:
            ckey = f"{etype.lower()}:{obs_index}"
            disp = hint.get("command_line") or hint.get("event_kind") or ckey
            ent = self.get_or_create_entity(
                etype,
                ckey,
                display_name=str(disp)[:120],
                host_id=host_id,
                ts_us=ts_us,
                attrs={k: v for k, v in hint.items() if k != "type"},
            )
            return ResolutionResult(ent.entity_id, "RESOLVED", (ent.entity_id,), {"method": "instance_event"})

        ent = self._create_local_unresolved(etype, host_id=host_id, ts_us=ts_us)
        return ResolutionResult(ent.entity_id, "UNRESOLVED", (), {"method": "unknown_type"})

    def _is_private_host_ip(self, ip_str: str | None) -> bool:
        if not ip_str or not isinstance(ip_str, str):
            return False
        s = ip_str.strip()
        if not s or s in ("-", "0.0.0.0", "127.0.0.1", "::1", "::"):
            return False
        try:
            addr = ipaddress.ip_address(s)
        except ValueError:
            return False
        return any(
            addr in net
            for net in (
                ipaddress.ip_network("10.0.0.0/8"),
                ipaddress.ip_network("172.16.0.0/12"),
                ipaddress.ip_network("192.168.0.0/16"),
                ipaddress.ip_network("fc00::/7"),
            )
        )

    def _collect_static_host_ips(self, observations: list[ObservationCandidate]) -> None:
        """从主机侧网络事件观测推断无 DHCP 租约的静态服务器内网 IP -> host_id 映射（仅保留唯一归属 IP）。"""
        ip_hosts: dict[str, set[int]] = defaultdict(set)
        for obs in observations:
            if not obs.host_key or obs.source.startswith("ZEEK_"):
                continue
            if obs.relation not in {"CONNECT", "CONNECT_ATTEMPT", "FLOW_ALLOWED"}:
                continue
            attrs = obs.attributes or {}
            direction = str(attrs.get("direction") or "").lower()
            # 出站取 src_ip，入站取 dst_ip，未知方向优先取 src_ip（ECAR CONNECT_ATTEMPT / Sysmon 3 均以本机为 src_ip）
            cand_ip = attrs.get("dst_ip") if direction in {"in", "inbound", "incoming"} else attrs.get("src_ip")
            if not self._is_private_host_ip(cand_ip):
                continue
            hid = self.resolve_host(obs.host_key, _obs_time(obs))
            if hid is not None:
                ip_hosts[str(cand_ip).strip()].add(hid)

        for ip_str, hids in sorted(ip_hosts.items()):
            if len(hids) != 1:
                continue
            hid = next(iter(hids))
            self._static_ip_host_map[ip_str] = hid
            if ip_str not in self._leases_by_ip:
                ent = self.entities.get(hid)
                lease = IpLease(
                    ip=ip_str,
                    host_id=hid,
                    host_name=ent.display_name if ent else None,
                    mac=None,
                    valid_from_us=None,
                    valid_to_us=None,
                    physical_ids=[],
                )
                self.ip_leases.append(lease)
                self._leases_by_ip[ip_str].append(lease)

    def resolve_host_by_ip(self, ip_str: str | None, ts_us: int | None = None) -> int | None:
        """按有效时间窗 DHCP 租约或唯一静态内网 IP 映射解析 host_id。"""
        if not ip_str or not isinstance(ip_str, str):
            return None
        s = ip_str.strip()
        leases = self._leases_by_ip.get(s)
        if leases:
            if ts_us is not None:
                for ls in leases:
                    if ls.host_id is None:
                        continue
                    ok_from = ls.valid_from_us is None or ts_us >= ls.valid_from_us - 60_000_000
                    ok_to = ls.valid_to_us is None or ts_us <= ls.valid_to_us + 60_000_000
                    if ok_from and ok_to:
                        return ls.host_id
            unique_hids = {ls.host_id for ls in leases if ls.host_id is not None}
            if len(unique_hids) == 1:
                return next(iter(unique_hids))
        return self._static_ip_host_map.get(s)

    def _infer_zeek_host_id(self, obs: ObservationCandidate, ts_us: int | None) -> int | None:
        """为无显式 host_key 的网络观测（Zeek）按 src_ip -> dst_ip 回填内网归属主机 host_id。"""
        attrs = obs.attributes or {}
        flow_attr = attrs.get("flow") if isinstance(attrs.get("flow"), dict) else {}
        subj_h = obs.subject_hint or {}
        src_ip = attrs.get("src_ip") or flow_attr.get("src_ip") or subj_h.get("src_ip") or subj_h.get("ip")
        dst_ip = attrs.get("dst_ip") or flow_attr.get("dst_ip") or subj_h.get("dst_ip")
        hid = self.resolve_host_by_ip(src_ip, ts_us)
        if hid is not None:
            return hid
        return self.resolve_host_by_ip(dst_ip, ts_us)

    # ------------------------------------------------------------------
    # 全场景三遍入口
    # ------------------------------------------------------------------
    def resolve_all(
        self,
        observations: list[ObservationCandidate],
        *,
        scenario_id: str = "",
    ) -> tuple[list[ResolvedObservation], EntityResolutionReport]:
        """对全场景观测执行实体对齐、三遍进程生命周期解析与全量绑定。"""
        t0 = time.monotonic()

        # 1. 主机对齐
        self._align_hosts(observations)

        # 2. 收集 DHCP IP Lease（供网络 IP->Host 解析）
        for obs in observations:
            if obs.relation == "IP_LEASE":
                ip = obs.attributes.get("assigned_addr")
                if not ip:
                    continue
                hn = obs.attributes.get("host_name")
                dom = obs.attributes.get("domain")
                full_name = f"{hn}.{dom}" if (hn and dom and "." not in hn) else hn
                hid = self.resolve_host(full_name or hn, _obs_time(obs))
                lease = IpLease(
                    ip=ip,
                    host_id=hid,
                    host_name=full_name or hn,
                    mac=obs.attributes.get("mac"),
                    valid_from_us=obs.start_us,
                    valid_to_us=obs.end_us,
                    physical_ids=list(obs.physical_ids),
                )
                self.ip_leases.append(lease)
                self._leases_by_ip[ip].append(lease)

        # 2b. 补齐静态内网服务器（无 DHCP 租约）的唯一 IP -> host_id 映射
        self._collect_static_host_ips(observations)

        # 3. 进程一、二遍：创建/对齐/退出生命周期
        self._build_process_instances(observations)

        # 4. 进程第三遍 + 其余实体全量解析（按时间排序以保证会话和文件版本时序）
        indexed_obs = list(enumerate(observations))
        indexed_obs.sort(key=lambda pair: (_obs_time(pair[1]) if _obs_time(pair[1]) is not None else -1, pair[0]))

        resolved_list: list[ResolvedObservation] = []
        status_counts: Counter[str] = Counter()

        for obs_index, obs in indexed_obs:
            ts = _obs_time(obs)
            host_id = self.resolve_host(obs.host_key, ts)
            if host_id is None and obs.source.startswith("ZEEK_"):
                host_id = self._infer_zeek_host_id(obs, ts)

            subj_res = self._resolve_hint(
                obs.subject_hint,
                obs=obs,
                obs_index=obs_index,
                host_id=host_id,
                ts_us=ts,
                is_subject=True,
            )
            obj_res = self._resolve_hint(
                obs.object_hint,
                obs=obs,
                obs_index=obs_index,
                host_id=host_id,
                ts_us=ts,
                is_subject=False,
            )

            # 更新 SPAWN 的 parent_id 关系
            if obs.relation == "SPAWN":
                child_inst = self.process_instances.get(obj_res.entity_id)
                if child_inst is not None and child_inst.parent_id is None and subj_res.status in {"RESOLVED", "PARTIAL"}:
                    child_inst.parent_id = subj_res.entity_id

            # 提取上下文中的 user_id / session_id / flow_id
            user_id: int | None = None
            if obs.subject_hint.get("type") == "USER":
                user_id = subj_res.entity_id
            elif obs.object_hint.get("type") == "USER":
                user_id = obj_res.entity_id
            elif obs.subject_hint.get("type") == "SESSION":
                sess_inst = self.sessions.get(subj_res.entity_id)
                if sess_inst is not None and sess_inst.user_id is not None:
                    user_id = sess_inst.user_id
                elif obs.subject_hint.get("username"):
                    u_res = self.resolve_user(
                        {"type": "USER", "host_key": obs.host_key, "username": obs.subject_hint["username"]},
                        host_id,
                        ts,
                    )
                    if u_res.status in {"RESOLVED", "PARTIAL"}:
                        user_id = u_res.entity_id

            session_id: int | None = None
            if obs.subject_hint.get("type") == "SESSION":
                session_id = subj_res.entity_id
            elif obs.object_hint.get("type") == "SESSION":
                session_id = obj_res.entity_id
            elif host_id is not None:
                ctx_lid = obs.context.get("logon_id") or obs.context.get("subject_logon_id")
                if ctx_lid and (host_id, ctx_lid) in self._active_sessions_by_logon:
                    session_id = self._active_sessions_by_logon[(host_id, ctx_lid)].entity_id

            flow_id: int | None = None
            if obs.subject_hint.get("type") == "FLOW":
                flow_id = subj_res.entity_id
            elif obs.object_hint.get("type") == "FLOW":
                flow_id = obj_res.entity_id
            elif obs.relation == "NETWORK_CONNECT" and isinstance(obs.attributes.get("flow"), dict):
                f_res = self._resolve_hint(
                    obs.attributes["flow"],
                    obs=obs,
                    obs_index=obs_index,
                    host_id=host_id,
                    ts_us=ts,
                    is_subject=False,
                )
                flow_id = f_res.entity_id

            # 组合整体解析状态（取较弱者）
            rank = {"RESOLVED": 0, "PARTIAL": 1, "AMBIGUOUS": 2, "UNRESOLVED": 3}
            overall: ResolutionStatus = (
                subj_res.status if rank[subj_res.status] >= rank[obj_res.status] else obj_res.status
            )
            status_counts[overall] += 1

            resolved_list.append(
                ResolvedObservation(
                    obs_index=obs_index,
                    source=obs.source,
                    native_key=obs.native_key,
                    observed_us=obs.observed_us,
                    start_us=obs.start_us,
                    end_us=obs.end_us,
                    precision_us=obs.precision_us,
                    relation=obs.relation,
                    subject_id=subj_res.entity_id,
                    object_id=obj_res.entity_id,
                    host_id=host_id,
                    user_id=user_id,
                    session_id=session_id,
                    flow_id=flow_id,
                    outcome=obs.outcome,
                    resolution_status=overall,
                    subject_status=subj_res.status,
                    object_status=obj_res.status,
                    subject_basis=subj_res.basis,
                    object_basis=obj_res.basis,
                    context=obs.context,
                    attributes=obs.attributes,
                    physical_ids=obs.physical_ids,
                    parse_status=obs.parse_status,
                    warnings=obs.warnings,
                )
            )

        # 汇总统计报告
        ent_by_type = Counter(e.type for e in self.entities.values())
        total_proc_bindings = sum(self._binding_stats.values())
        guid_rate = (self._binding_stats["guid_bound"] / total_proc_bindings) if total_proc_bindings else 0.0
        pid_rate = (self._binding_stats["pid_only_bound"] / total_proc_bindings) if total_proc_bindings else 0.0
        ambig_rate = (self._binding_stats["ambiguous"] / total_proc_bindings) if total_proc_bindings else 0.0
        partial_procs = sum(1 for p in self.process_instances.values() if p.status == "PARTIAL")

        report = EntityResolutionReport(
            scenario_id=scenario_id,
            total_observations=len(observations),
            total_entities=len(self.entities),
            entities_by_type=dict(sorted(ent_by_type.items())),
            total_aliases=len(self.aliases),
            host_count=ent_by_type.get("HOST", 0),
            host_short_to_fqdn_merged=self.host_short_to_fqdn_merged,
            host_alias_conflicts=self.host_alias_conflicts,
            process_instances_total=len(self.process_instances),
            process_cross_source_aligned=self.process_cross_source_aligned,
            process_ambiguous_merges=self.process_ambiguous_merges,
            process_partial_instances=partial_procs,
            process_binding_stats=dict(sorted(self._binding_stats.items())),
            process_guid_binding_rate=round(guid_rate, 6),
            process_pid_only_binding_rate=round(pid_rate, 6),
            process_ambiguity_rate=round(ambig_rate, 6),
            session_instances_total=len(self.sessions),
            file_versions_total=sum(len(v) for v in self.file_versions.values()),
            ip_leases_total=len(self.ip_leases),
            resolution_status_counts=dict(sorted(status_counts.items())),
            elapsed_seconds=round(time.monotonic() - t0, 3),
        )
        return resolved_list, report


def resolve_scenario_entities(
    scenario_dir: Path,
    *,
    output_report_path: Path | None = None,
) -> tuple[EntityRegistry, list[ResolvedObservation], EntityResolutionReport]:
    """对整个场景执行阶段 1.1 -> 1.2 -> 1.3 并输出实体解析报告。"""
    idx = load_scenario_index(scenario_dir)
    observations: list[ObservationCandidate] = []
    for fp in idx.indexed_files:
        for raw in iter_records(fp, idx):
            observations.extend(parse_record(raw))

    registry = EntityRegistry()
    resolved, report = registry.resolve_all(observations, scenario_id=scenario_dir.resolve().name)
    if output_report_path is not None:
        report.write_json(output_report_path)
    return registry, resolved, report
