"""阶段 1.3：实体统一、别名、进程生命周期、文件版本与 IP Lease 数据模型。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

ResolutionStatus = Literal["RESOLVED", "PARTIAL", "AMBIGUOUS", "UNRESOLVED"]


@dataclass
class EntityRecord:
    """规范实体（对应 SQLite entities 表）。"""

    entity_id: int
    type: str
    canonical_key: str
    display_name: str | None = None
    host_id: int | None = None
    first_us: int | None = None
    last_us: int | None = None
    attrs: dict[str, Any] = field(default_factory=dict)

    def touch_time(self, ts_us: int | None) -> None:
        if ts_us is None:
            return
        if self.first_us is None or ts_us < self.first_us:
            self.first_us = ts_us
        if self.last_us is None or ts_us > self.last_us:
            self.last_us = ts_us


@dataclass
class EntityAlias:
    """实体别名记录（对应 SQLite entity_aliases 表）。"""

    entity_id: int
    namespace: str
    alias_key: str
    valid_from_us: int | None = None
    valid_to_us: int | None = None
    status: str = "VERIFIED"  # VERIFIED / CANDIDATE / CONFLICT
    basis: dict[str, Any] = field(default_factory=dict)


@dataclass
class ProcessInstance:
    """主机内单个进程实例及其生命周期（对应 SQLite process_instances 表）。"""

    entity_id: int
    host_id: int
    pid: int | None
    start_us: int | None = None
    end_us: int | None = None
    upper_bound_us: int | None = None
    image_key: str | None = None
    image_basename: str | None = None
    parent_id: int | None = None
    parent_pid: int | None = None
    status: ResolutionStatus = "RESOLVED"
    ecar_uuids: set[str] = field(default_factory=set)
    sysmon_guids: set[str] = field(default_factory=set)


@dataclass
class SessionInstance:
    """主机内登录会话实例（区分 generation，失败登录不生成会话）。"""

    entity_id: int
    host_id: int
    logon_id: str | None = None
    session_id_raw: str | None = None
    ecar_object_id: str | None = None
    generation: int = 1
    start_us: int | None = None
    end_us: int | None = None
    user_id: int | None = None


@dataclass
class FileVersion:
    """同一文件路径上的版本边界（按 CREATE/WRITE/DELETE 划分）。"""

    file_entity_id: int
    version_index: int
    start_us: int | None = None
    last_write_us: int | None = None
    deleted_us: int | None = None
    evidence_ids: list[str] = field(default_factory=list)


@dataclass
class IpLease:
    """带有效时间区间的 DHCP IP -> Host 映射。"""

    ip: str
    host_id: int | None
    host_name: str | None
    mac: str | None
    valid_from_us: int | None
    valid_to_us: int | None
    physical_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ResolutionResult:
    """实体解析返回结果（可解释，含候选与依据）。"""

    entity_id: int
    status: ResolutionStatus
    candidates: tuple[int, ...] = ()
    basis: dict[str, Any] = field(default_factory=dict)


@dataclass
class ResolvedObservation:
    """完成实体绑定的单条观测（供阶段 1.4 去重缝合与阶段 1.5 落库使用）。"""

    obs_index: int
    source: str
    native_key: str | None
    observed_us: int | None
    start_us: int | None
    end_us: int | None
    precision_us: int | None
    relation: str
    subject_id: int
    object_id: int
    host_id: int | None
    user_id: int | None
    session_id: int | None
    flow_id: int | None
    outcome: str
    resolution_status: ResolutionStatus
    subject_status: ResolutionStatus
    object_status: ResolutionStatus
    subject_basis: dict[str, Any]
    object_basis: dict[str, Any]
    context: dict[str, Any]
    attributes: dict[str, Any]
    physical_ids: list[str]
    parse_status: str
    warnings: list[str]
