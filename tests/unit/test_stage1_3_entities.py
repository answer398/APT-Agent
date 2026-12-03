"""阶段 1.3 单元测试：主机对齐、进程三遍生命周期、PID 复用、歧义不合并、会话、文件版本与 IP Lease。"""

from __future__ import annotations

from submission_agent.provenance.normalization.entities import EntityRegistry
from submission_agent.provenance.normalization.models import ObservationCandidate


def _spawn(
    *,
    source: str,
    host: str,
    ts_us: int,
    pid: int,
    ppid: int,
    image_key: str,
    ecar_uuid: str | None = None,
    sysmon_guid: str | None = None,
    physical_id: str = "pr-1",
) -> ObservationCandidate:
    obj_hint = {"type": "PROCESS", "host_key": host, "pid": pid, "image_key": image_key, "image_path": image_key}
    if ecar_uuid:
        obj_hint["ecar_uuid"] = ecar_uuid
    if sysmon_guid:
        obj_hint["sysmon_guid"] = sysmon_guid
    return ObservationCandidate(
        source=source,
        observed_us=ts_us,
        start_us=ts_us,
        precision_us=1000,
        relation="SPAWN",
        host_key=host,
        subject_hint={"type": "PROCESS", "host_key": host, "pid": ppid},
        object_hint=obj_hint,
        physical_ids=[physical_id],
    )


class TestHostAlignment:
    def test_unique_short_to_fqdn_merges(self) -> None:
        obs = [
            _spawn(source="ECAR", host="dc-01", ts_us=10_000_000, pid=100, ppid=4, image_key="c:\\a.exe", ecar_uuid="u1"),
            _spawn(source="WINDOWS_SYSMON", host="dc-01.example.local", ts_us=10_500_000, pid=100, ppid=4, image_key="c:\\a.exe", sysmon_guid="g1"),
        ]
        reg = EntityRegistry()
        resolved, report = reg.resolve_all(obs, scenario_id="T_HOST")
        assert report.host_count == 1
        assert report.host_short_to_fqdn_merged == 1
        assert report.host_alias_conflicts == []
        # 跨源进程应因为主机对齐+PID+时间相容而合并到同一 entity_id
        assert resolved[0].object_id == resolved[1].object_id
        assert report.process_cross_source_aligned == 1

    def test_conflicting_short_name_does_not_merge(self) -> None:
        obs = [
            _spawn(source="ECAR", host="web-01", ts_us=10_000_000, pid=100, ppid=4, image_key="c:\\a.exe", ecar_uuid="u1"),
            _spawn(source="WINDOWS_SYSMON", host="web-01.corp.local", ts_us=10_100_000, pid=100, ppid=4, image_key="c:\\a.exe", sysmon_guid="g1"),
            _spawn(source="WINDOWS_SYSMON", host="web-01.dmz.local", ts_us=10_200_000, pid=100, ppid=4, image_key="c:\\a.exe", sysmon_guid="g2"),
        ]
        reg = EntityRegistry()
        resolved, report = reg.resolve_all(obs, scenario_id="T_CONFLICT")
        assert len(report.host_alias_conflicts) == 1
        assert report.host_count == 3
        assert len({r.object_id for r in resolved}) == 3


class TestProcessLifecycle:
    def test_pid_reuse_gets_distinct_entity_ids(self) -> None:
        obs = [
            _spawn(source="ECAR", host="h1", ts_us=10_000_000, pid=500, ppid=4, image_key="c:\\cmd.exe", ecar_uuid="u1"),
            ObservationCandidate(
                source="ECAR",
                observed_us=20_000_000,
                start_us=20_000_000,
                relation="TERMINATE",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 500, "ecar_uuid": "u1"},
                object_hint={"type": "EVENT", "event_kind": "PROCESS_TERMINATE"},
                physical_ids=["pr-2"],
            ),
            _spawn(source="ECAR", host="h1", ts_us=50_000_000, pid=500, ppid=4, image_key="c:\\cmd.exe", ecar_uuid="u2"),
            # PID-only 事件分别落在两个生命周期内
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                observed_us=15_000_000,
                start_us=15_000_000,
                relation="FLOW_ALLOWED",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 500},
                object_hint={"type": "FLOW", "host_key": "h1"},
                physical_ids=["pr-3"],
            ),
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                observed_us=55_000_000,
                start_us=55_000_000,
                relation="FLOW_ALLOWED",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 500},
                object_hint={"type": "FLOW", "host_key": "h1"},
                physical_ids=["pr-4"],
            ),
        ]
        reg = EntityRegistry()
        resolved, _ = reg.resolve_all(obs)
        by_pid = {r.physical_ids[0]: r for r in resolved}
        p1 = by_pid["pr-1"].object_id
        # 第二个 spawn 也用了默认 pr-1，改为按时间索引
        spawns = [r for r in resolved if r.relation == "SPAWN"]
        assert spawns[0].object_id != spawns[1].object_id
        assert by_pid["pr-3"].subject_id == spawns[0].object_id
        assert by_pid["pr-4"].subject_id == spawns[1].object_id

    def test_same_pid_different_hosts_stay_separate(self) -> None:
        obs = [
            _spawn(source="ECAR", host="h1", ts_us=10_000_000, pid=800, ppid=4, image_key="c:\\a.exe", ecar_uuid="u1"),
            _spawn(source="ECAR", host="h2", ts_us=10_000_000, pid=800, ppid=4, image_key="c:\\a.exe", ecar_uuid="u2"),
        ]
        reg = EntityRegistry()
        resolved, _ = reg.resolve_all(obs)
        assert resolved[0].object_id != resolved[1].object_id

    def test_ambiguous_double_candidate_not_merged(self) -> None:
        # 两个同源短时间创建的同 PID 实例都与某 PID-only 事件时间重叠 -> AMBIGUOUS
        obs = [
            _spawn(source="ECAR", host="h1", ts_us=10_000_000, pid=900, ppid=4, image_key="c:\\a.exe", ecar_uuid="u1", physical_id="p1"),
            _spawn(source="ECAR", host="h1", ts_us=11_000_000, pid=900, ppid=4, image_key="c:\\a.exe", ecar_uuid="u2", physical_id="p2"),
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                observed_us=10_500_000,
                start_us=10_500_000,
                relation="FLOW_ALLOWED",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 900},
                object_hint={"type": "FLOW", "host_key": "h1"},
                physical_ids=["p3"],
            ),
        ]
        reg = EntityRegistry()
        resolved, report = reg.resolve_all(obs)
        flow_obs = [r for r in resolved if r.physical_ids == ["p3"]][0]
        assert flow_obs.subject_status == "AMBIGUOUS"
        assert report.process_binding_stats.get("ambiguous", 0) == 1

    def test_unseen_spawn_creates_partial_and_flow_without_pid_stays_host(self) -> None:
        obs = [
            ObservationCandidate(
                source="ECAR",
                observed_us=10_000_000,
                start_us=10_000_000,
                relation="READ_FILE",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 777},
                object_hint={"type": "FILE", "host_key": "h1", "path": "/etc/passwd", "path_key": "/etc/passwd"},
                physical_ids=["p1"],
            ),
            ObservationCandidate(
                source="ECAR",
                observed_us=11_000_000,
                start_us=11_000_000,
                relation="CONNECT_ATTEMPT",
                host_key="h1",
                subject_hint={"type": "HOST", "host_key": "h1"},
                object_hint={"type": "FLOW", "host_key": "h1", "ecar_object_id": "f1"},
                physical_ids=["p2"],
            ),
        ]
        reg = EntityRegistry()
        resolved, report = reg.resolve_all(obs)
        assert resolved[0].subject_status == "PARTIAL"
        assert report.process_partial_instances == 1
        assert reg.entities[resolved[1].subject_id].type == "HOST"

    def test_preexisting_partial_process_aligns_across_ecar_and_sysmon(self) -> None:
        # 采集窗口前已常驻的进程（无 SPAWN），ECAR UUID 与 Sysmon GUID 同 host+pid+image 应跨源对齐
        obs = [
            ObservationCandidate(
                source="ECAR",
                observed_us=10_000_000,
                start_us=10_000_000,
                relation="OPEN_PROCESS",
                host_key="dc-01",
                subject_hint={"type": "PROCESS", "host_key": "dc-01", "pid": 2252, "ecar_uuid": "ecar-u1", "image_key": "c:\\windows\\system32\\csrss.exe"},
                object_hint={"type": "PROCESS", "host_key": "dc-01", "pid": 2572, "ecar_uuid": "ecar-u2", "image_key": "c:\\windows\\explorer.exe"},
                physical_ids=["p1"],
            ),
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                observed_us=10_050_000,
                start_us=10_050_000,
                relation="OPEN_PROCESS",
                host_key="dc-01.example.local",
                subject_hint={"type": "PROCESS", "host_key": "dc-01.example.local", "pid": 2252, "sysmon_guid": "sysmon-g1", "image_key": "c:\\windows\\system32\\csrss.exe"},
                object_hint={"type": "PROCESS", "host_key": "dc-01.example.local", "pid": 2572, "sysmon_guid": "sysmon-g2", "image_key": "c:\\windows\\explorer.exe"},
                physical_ids=["p2"],
            ),
            # 同 host+pid 但镜像冲突的不同进程不应误合
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                observed_us=10_100_000,
                start_us=10_100_000,
                relation="OPEN_PROCESS",
                host_key="dc-01.example.local",
                subject_hint={"type": "PROCESS", "host_key": "dc-01.example.local", "pid": 2252, "sysmon_guid": "sysmon-g-diff", "image_key": "c:\\windows\\system32\\other.exe"},
                object_hint={"type": "PROCESS", "host_key": "dc-01.example.local", "pid": 2572, "sysmon_guid": "sysmon-g2", "image_key": "c:\\windows\\explorer.exe"},
                physical_ids=["p3"],
            ),
        ]
        reg = EntityRegistry()
        resolved, _ = reg.resolve_all(obs)
        assert resolved[0].subject_id == resolved[1].subject_id
        assert resolved[0].object_id == resolved[1].object_id
        assert resolved[2].subject_id != resolved[0].subject_id

    def test_cross_source_logout_reuses_recently_closed_session(self) -> None:
        obs = [
            ObservationCandidate(
                source="ECAR",
                observed_us=20_000_000,
                start_us=20_000_000,
                relation="LOGOUT",
                host_key="dc-01",
                subject_hint={"type": "SESSION", "host_key": "dc-01", "logon_id": "0x999"},
                object_hint={"type": "EVENT", "event_kind": "SESSION_LOGOUT"},
                physical_ids=["p1"],
            ),
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                observed_us=20_800_000,
                start_us=20_800_000,
                relation="LOGOUT",
                host_key="dc-01.example.local",
                subject_hint={"type": "SESSION", "host_key": "dc-01.example.local", "logon_id": "0x999"},
                object_hint={"type": "EVENT", "event_kind": "SESSION_LOGOUT"},
                physical_ids=["p2"],
            ),
        ]
        reg = EntityRegistry()
        resolved, report = reg.resolve_all(obs)
        assert resolved[0].subject_id == resolved[1].subject_id
        assert report.session_instances_total == 1


class TestSessionFileAndDhcp:
    def test_failed_login_does_not_create_session_and_logout_increments_generation(self) -> None:
        obs = [
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                observed_us=10_000_000,
                start_us=10_000_000,
                relation="LOGIN_FAILED",
                host_key="h1",
                subject_hint={"type": "USER", "host_key": "h1", "username": "alice", "domain": "EX"},
                object_hint={"type": "AUTH_ATTEMPT", "host_key": "h1"},
                outcome="failure",
                physical_ids=["p1"],
            ),
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                observed_us=20_000_000,
                start_us=20_000_000,
                relation="LOGIN",
                host_key="h1",
                subject_hint={"type": "USER", "host_key": "h1", "username": "alice", "domain": "EX"},
                object_hint={"type": "SESSION", "host_key": "h1", "logon_id": "0x100"},
                outcome="success",
                physical_ids=["p2"],
            ),
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                observed_us=30_000_000,
                start_us=30_000_000,
                relation="LOGOUT",
                host_key="h1",
                subject_hint={"type": "SESSION", "host_key": "h1", "logon_id": "0x100"},
                object_hint={"type": "EVENT", "event_kind": "SESSION_LOGOUT"},
                outcome="success",
                physical_ids=["p3"],
            ),
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                observed_us=40_000_000,
                start_us=40_000_000,
                relation="LOGIN",
                host_key="h1",
                subject_hint={"type": "USER", "host_key": "h1", "username": "alice", "domain": "EX"},
                object_hint={"type": "SESSION", "host_key": "h1", "logon_id": "0x100"},
                outcome="success",
                physical_ids=["p4"],
            ),
        ]
        reg = EntityRegistry()
        resolved, report = reg.resolve_all(obs)
        assert reg.entities[resolved[0].object_id].type == "AUTH_ATTEMPT"
        assert resolved[1].object_id == resolved[2].subject_id
        assert resolved[3].object_id != resolved[1].object_id
        assert report.session_instances_total == 2

    def test_file_version_boundaries_and_dhcp_lease_window(self) -> None:
        obs = [
            ObservationCandidate(
                source="ZEEK_DHCP",
                observed_us=10_000_000,
                start_us=10_000_000,
                end_us=20_000_000,
                relation="IP_LEASE",
                host_key="wks-1",
                subject_hint={"type": "HOST", "host_key": "wks-1"},
                object_hint={"type": "ENDPOINT", "ip": "10.0.0.5"},
                attributes={"assigned_addr": "10.0.0.5", "host_name": "wks-1", "domain": "example.local"},
                physical_ids=["p-dhcp"],
            ),
            ObservationCandidate(
                source="ECAR",
                observed_us=11_000_000,
                start_us=11_000_000,
                relation="CREATE_FILE",
                host_key="wks-1.example.local",
                subject_hint={"type": "HOST", "host_key": "wks-1.example.local"},
                object_hint={"type": "FILE", "host_key": "wks-1.example.local", "path": "C:\\a.dll", "path_key": "c:\\a.dll"},
                physical_ids=["p-f1"],
            ),
            ObservationCandidate(
                source="ECAR",
                observed_us=12_000_000,
                start_us=12_000_000,
                relation="DELETE_FILE",
                host_key="wks-1.example.local",
                subject_hint={"type": "HOST", "host_key": "wks-1.example.local"},
                object_hint={"type": "FILE", "host_key": "wks-1.example.local", "path": "C:\\a.dll", "path_key": "c:\\a.dll"},
                physical_ids=["p-f2"],
            ),
            ObservationCandidate(
                source="ECAR",
                observed_us=13_000_000,
                start_us=13_000_000,
                relation="CREATE_FILE",
                host_key="wks-1.example.local",
                subject_hint={"type": "HOST", "host_key": "wks-1.example.local"},
                object_hint={"type": "FILE", "host_key": "wks-1.example.local", "path": "C:\\a.dll", "path_key": "c:\\a.dll"},
                physical_ids=["p-f3"],
            ),
        ]
        reg = EntityRegistry()
        resolved, report = reg.resolve_all(obs)
        # DHCP 有效时间内能解析，超出租约时间返回 None
        hid = reg.resolve_ip_to_host("10.0.0.5", 15_000_000)
        assert hid is not None
        assert reg.resolve_ip_to_host("10.0.0.5", 25_000_000) is None
        # 同一文件路径按 CREATE -> DELETE -> CREATE 形成 2 个版本
        file_eid = [r for r in resolved if r.physical_ids == ["p-f1"]][0].object_id
        assert len(reg.file_versions[file_eid]) == 2
        assert reg.file_versions[file_eid][0].deleted_us == 12_000_000
        assert report.file_versions_total == 2
