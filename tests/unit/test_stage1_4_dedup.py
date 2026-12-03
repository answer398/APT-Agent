"""阶段 1.4 单元测试：覆盖开发文档 1.4 节全部 8 种合成验收用例与原始重复去重。"""

from __future__ import annotations

from submission_agent.provenance.normalization.dedup import deduplicate_and_stitch
from submission_agent.provenance.normalization.entities import EntityRegistry
from submission_agent.provenance.normalization.models import ObservationCandidate


def _run_pipeline(observations: list[ObservationCandidate]):
    reg = EntityRegistry()
    resolved, _ = reg.resolve_all(observations, scenario_id="SYNTH_1_4")
    return reg, deduplicate_and_stitch(resolved, reg, scenario_id="SYNTH_1_4")


class TestStage14AcceptanceCases:
    def test_case1_three_source_spawn_merges_to_one_edge_with_3_physical_ids(self) -> None:
        """用例 1：同次进程创建被 ECAR/Sysmon/Security 记录 3 次，时间差 0.8s -> 1 条 SPAWN、3 个 Physical ID。"""
        obs = [
            ObservationCandidate(
                source="ECAR",
                native_key="h1:e1",
                observed_us=10_000_000,
                start_us=10_000_000,
                precision_us=1000,
                relation="SPAWN",
                host_key="dc-01",
                subject_hint={"type": "PROCESS", "host_key": "dc-01", "pid": 100},
                object_hint={"type": "PROCESS", "host_key": "dc-01", "pid": 500, "ecar_uuid": "u-500", "image_key": "c:\\cmd.exe"},
                attributes={"command_line": "cmd.exe /c whoami"},
                physical_ids=["pr-ecar"],
            ),
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key="h1:sysmon:1",
                observed_us=10_400_000,
                start_us=10_400_000,
                precision_us=1000,
                relation="SPAWN",
                host_key="dc-01.example.local",
                subject_hint={"type": "PROCESS", "host_key": "dc-01.example.local", "pid": 100},
                object_hint={"type": "PROCESS", "host_key": "dc-01.example.local", "pid": 500, "sysmon_guid": "g-500", "image_key": "c:\\cmd.exe"},
                attributes={"command_line": "cmd.exe /c whoami"},
                physical_ids=["pr-sysmon"],
            ),
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key="h1:sec:1",
                observed_us=10_800_000,
                start_us=10_800_000,
                precision_us=1,
                relation="SPAWN",
                host_key="dc-01.example.local",
                subject_hint={"type": "PROCESS", "host_key": "dc-01.example.local", "pid": 100},
                object_hint={"type": "PROCESS", "host_key": "dc-01.example.local", "pid": 500, "image_key": "c:\\cmd.exe"},
                attributes={"command_line": "cmd.exe /c whoami"},
                physical_ids=["pr-sec"],
            ),
        ]
        _, res = _run_pipeline(obs)
        assert len(res.edges) == 1
        assert {ev.physical_id for ev in res.edges[0].evidence} == {"pr-ecar", "pr-sysmon", "pr-sec"}
        assert res.report.physical_id_retention_rate == 1.0

    def test_case2_pid_reuse_same_image_does_not_merge(self) -> None:
        """用例 2：同一 PID 先后重用、进程名相同 -> 不同实例，不合并。"""
        obs = [
            ObservationCandidate(
                source="ECAR",
                native_key="h1:e1",
                observed_us=10_000_000,
                start_us=10_000_000,
                relation="SPAWN",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 4},
                object_hint={"type": "PROCESS", "host_key": "h1", "pid": 600, "ecar_uuid": "u1", "image_key": "c:\\cmd.exe"},
                physical_ids=["pr-1"],
            ),
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key="h1:s2",
                observed_us=50_000_000,
                start_us=50_000_000,
                relation="SPAWN",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 4},
                object_hint={"type": "PROCESS", "host_key": "h1", "pid": 600, "sysmon_guid": "g2", "image_key": "c:\\cmd.exe"},
                physical_ids=["pr-2"],
            ),
        ]
        _, res = _run_pipeline(obs)
        assert len(res.edges) == 2

    def test_case3_same_source_multiple_file_creates_stay_separate(self) -> None:
        """用例 3：同一进程 1 秒内对同一文件多次创建（不同原生事件）-> 多条独立边。"""
        obs = [
            ObservationCandidate(
                source="ECAR",
                native_key="h1:e1",
                observed_us=10_000_000,
                start_us=10_000_000,
                relation="CREATE_FILE",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 100, "ecar_uuid": "u1"},
                object_hint={"type": "FILE", "host_key": "h1", "path": "C:\\a.txt", "path_key": "c:\\a.txt"},
                physical_ids=["pr-1"],
            ),
            ObservationCandidate(
                source="ECAR",
                native_key="h1:e2",
                observed_us=10_500_000,
                start_us=10_500_000,
                relation="CREATE_FILE",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 100, "ecar_uuid": "u1"},
                object_hint={"type": "FILE", "host_key": "h1", "path": "C:\\a.txt", "path_key": "c:\\a.txt"},
                physical_ids=["pr-2"],
            ),
        ]
        _, res = _run_pipeline(obs)
        assert len(res.edges) == 2

    def test_case4_same_zeek_uid_conn_http_tls_files_linked_not_merged(self) -> None:
        """用例 4：同一网络 UID 的 Conn、HTTP 事务 1/2、TLS、Files -> 不同行为边，UID 强关联。"""
        flow_hint = {"type": "FLOW", "sensor": "s1", "uid": "C123", "src_ip": "10.0.0.1", "src_port": 50000, "dst_ip": "10.0.0.2", "dst_port": 443, "proto": "tcp"}
        obs = [
            ObservationCandidate(
                source="ZEEK_CONN",
                native_key="s1:C123",
                observed_us=10_000_000,
                start_us=10_000_000,
                relation="NETWORK_CONNECT",
                subject_hint={"type": "ENDPOINT", "ip": "10.0.0.1", "port": 50000, "proto": "tcp"},
                object_hint={"type": "ENDPOINT", "ip": "10.0.0.2", "port": 443, "proto": "tcp"},
                context={"sensor": "s1", "uid": "C123"},
                attributes={"uid": "C123", "flow": flow_hint},
                physical_ids=["pr-conn"],
            ),
            ObservationCandidate(
                source="ZEEK_HTTP",
                native_key="s1:C123:1:10001000",
                observed_us=10_001_000,
                start_us=10_001_000,
                relation="HTTP_REQUEST",
                subject_hint=flow_hint,
                object_hint={"type": "URL", "host": "a.local", "uri": "/1"},
                context={"sensor": "s1", "uid": "C123"},
                attributes={"uid": "C123", "trans_depth": 1},
                physical_ids=["pr-http1"],
            ),
            ObservationCandidate(
                source="ZEEK_HTTP",
                native_key="s1:C123:2:10002000",
                observed_us=10_002_000,
                start_us=10_002_000,
                relation="HTTP_REQUEST",
                subject_hint=flow_hint,
                object_hint={"type": "URL", "host": "a.local", "uri": "/2"},
                context={"sensor": "s1", "uid": "C123"},
                attributes={"uid": "C123", "trans_depth": 2},
                physical_ids=["pr-http2"],
            ),
            ObservationCandidate(
                source="ZEEK_SSL",
                native_key="s1:C123:10000500",
                observed_us=10_000_500,
                start_us=10_000_500,
                relation="TLS_HANDSHAKE",
                subject_hint=flow_hint,
                object_hint={"type": "EVENT", "event_kind": "TLS_HANDSHAKE"},
                context={"sensor": "s1", "uid": "C123"},
                attributes={"uid": "C123"},
                physical_ids=["pr-ssl"],
            ),
            ObservationCandidate(
                source="ZEEK_FILES",
                native_key="s1:file:F99",
                observed_us=10_003_000,
                start_us=10_003_000,
                relation="TRANSFER_FILE",
                subject_hint=flow_hint,
                object_hint={"type": "NETWORK_FILE", "sensor": "s1", "fuid": "F99"},
                context={"sensor": "s1", "fuid": "F99", "conn_uids": ["C123"]},
                attributes={"fuid": "F99", "conn_uids": ["C123"]},
                physical_ids=["pr-file"],
            ),
        ]
        _, res = _run_pipeline(obs)
        assert len(res.edges) == 5
        same_flow_links = [lk for lk in res.links if lk.link_type == "SAME_FLOW"]
        assert len(same_flow_links) == 4

    def test_case5_four_connections_to_same_endpoint_form_4_edges_and_1_group(self) -> None:
        """用例 5：同一端点 4 次连接 -> 4 条 atomic edge，1 个 group（成员数 4）。"""
        obs = [
            ObservationCandidate(
                source="ZEEK_CONN",
                native_key=f"s1:C{i}",
                observed_us=10_000_000 + i * 1_000_000,
                start_us=10_000_000 + i * 1_000_000,
                relation="NETWORK_CONNECT",
                subject_hint={"type": "ENDPOINT", "ip": "10.0.0.1", "port": 50000, "proto": "tcp"},
                object_hint={"type": "ENDPOINT", "ip": "10.0.0.2", "port": 443, "proto": "tcp"},
                context={"sensor": "s1", "uid": f"C{i}"},
                attributes={
                    "uid": f"C{i}",
                    "flow": {"type": "FLOW", "sensor": "s1", "uid": f"C{i}", "src_ip": "10.0.0.1", "src_port": 50000, "dst_ip": "10.0.0.2", "dst_port": 443, "proto": "tcp"},
                },
                outcome="success",
                physical_ids=[f"pr-{i}"],
            )
            for i in range(4)
        ]
        _, res = _run_pipeline(obs)
        assert len(res.edges) == 4
        assert len(res.groups) == 1
        assert res.groups[0].occurrence_count == 4
        assert len(res.groups[0].member_edge_ids) == 4

    def test_case6_non_transitive_cluster_conflict_blocked(self) -> None:
        """用例 6：A-B 兼容、B-C 兼容，但 A-C 属性冲突 -> 不允许全簇合并。"""
        obs = [
            ObservationCandidate(
                source="ECAR",
                native_key="h1:e1",
                observed_us=10_000_000,
                start_us=10_000_000,
                relation="SPAWN",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 100},
                object_hint={"type": "PROCESS", "host_key": "h1", "pid": 500, "ecar_uuid": "u-500", "image_key": "c:\\cmd.exe"},
                attributes={"command_line": "cmd.exe /c alpha"},
                physical_ids=["pr-A"],
            ),
            ObservationCandidate(
                source="WINDOWS_SYSMON",
                native_key="h1:s1",
                observed_us=10_100_000,
                start_us=10_100_000,
                relation="SPAWN",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 100},
                object_hint={"type": "PROCESS", "host_key": "h1", "pid": 500, "sysmon_guid": "g-500", "image_key": "c:\\cmd.exe"},
                attributes={"command_line": None},  # 缺失命令行，分别与 A、C 兼容
                physical_ids=["pr-B"],
            ),
            ObservationCandidate(
                source="WINDOWS_SECURITY",
                native_key="h1:sec1",
                observed_us=10_200_000,
                start_us=10_200_000,
                relation="SPAWN",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 100},
                object_hint={"type": "PROCESS", "host_key": "h1", "pid": 500, "image_key": "c:\\cmd.exe"},
                attributes={"command_line": "cmd.exe /c beta"},  # 与 A 冲突
                physical_ids=["pr-C"],
            ),
        ]
        _, res = _run_pipeline(obs)
        # 不能合成 1 条，必须保持至少 2 条边
        assert len(res.edges) >= 2
        assert res.report.physical_id_retention_rate == 1.0

    def test_case7_dns_different_client_or_expired_ttl_no_strong_link(self) -> None:
        """用例 7：DNS 到公网 IP，但请求者不同或超 TTL -> 不产生强 DNS_TO_FLOW 关联。"""
        dns_flow = {"type": "FLOW", "sensor": "s1", "uid": "CDNS", "src_ip": "10.0.0.10", "src_port": 55555, "dst_ip": "10.0.0.53", "dst_port": 53, "proto": "udp"}
        obs = [
            ObservationCandidate(
                source="ZEEK_DNS",
                native_key="s1:CDNS:1:ex.com:10000000:a:0",
                observed_us=10_000_000,
                start_us=10_000_000,
                relation="DNS_RESOLVE",
                subject_hint={"type": "DOMAIN", "domain": "ex.com"},
                object_hint={"type": "ENDPOINT", "ip": "93.184.216.34"},
                context={"sensor": "s1", "uid": "CDNS"},
                attributes={"ttl": 10, "flow": dns_flow},
                physical_ids=["pr-dns"],
            ),
            # 不同客户端 IP
            ObservationCandidate(
                source="ZEEK_CONN",
                native_key="s1:C_OTHER",
                observed_us=12_000_000,
                start_us=12_000_000,
                relation="NETWORK_CONNECT",
                subject_hint={"type": "ENDPOINT", "ip": "10.0.0.99", "port": 51000, "proto": "tcp"},
                object_hint={"type": "ENDPOINT", "ip": "93.184.216.34", "port": 443, "proto": "tcp"},
                attributes={"uid": "C_OTHER", "flow": {"type": "FLOW", "sensor": "s1", "uid": "C_OTHER", "src_ip": "10.0.0.99", "src_port": 51000, "dst_ip": "93.184.216.34", "dst_port": 443, "proto": "tcp"}},
                physical_ids=["pr-c1"],
            ),
            # 同客户端但超出 TTL (10s)
            ObservationCandidate(
                source="ZEEK_CONN",
                native_key="s1:C_LATE",
                observed_us=100_000_000,
                start_us=100_000_000,
                relation="NETWORK_CONNECT",
                subject_hint={"type": "ENDPOINT", "ip": "10.0.0.10", "port": 52000, "proto": "tcp"},
                object_hint={"type": "ENDPOINT", "ip": "93.184.216.34", "port": 443, "proto": "tcp"},
                attributes={"uid": "C_LATE", "flow": {"type": "FLOW", "sensor": "s1", "uid": "C_LATE", "src_ip": "10.0.0.10", "src_port": 52000, "dst_ip": "93.184.216.34", "dst_port": 443, "proto": "tcp"}},
                physical_ids=["pr-c2"],
            ),
        ]
        _, res = _run_pipeline(obs)
        dns_links = [lk for lk in res.links if lk.link_type == "DNS_TO_FLOW"]
        assert dns_links == []

    def test_case8_file_overwrite_respects_version_boundary(self) -> None:
        """用例 8：同文件路径 CREATE1 -> DELETE -> CREATE2 -> LOAD 只连 CREATE2，不把旧版本连到 LOAD。"""
        obs = [
            ObservationCandidate(
                source="ECAR",
                native_key="h1:1",
                observed_us=10_000_000,
                start_us=10_000_000,
                relation="CREATE_FILE",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 100, "ecar_uuid": "u1"},
                object_hint={"type": "FILE", "host_key": "h1", "path": "C:\\x.dll", "path_key": "c:\\x.dll"},
                physical_ids=["pr-c1"],
            ),
            ObservationCandidate(
                source="ECAR",
                native_key="h1:2",
                observed_us=20_000_000,
                start_us=20_000_000,
                relation="DELETE_FILE",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 100, "ecar_uuid": "u1"},
                object_hint={"type": "FILE", "host_key": "h1", "path": "C:\\x.dll", "path_key": "c:\\x.dll"},
                physical_ids=["pr-del"],
            ),
            ObservationCandidate(
                source="ECAR",
                native_key="h1:3",
                observed_us=30_000_000,
                start_us=30_000_000,
                relation="CREATE_FILE",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 200, "ecar_uuid": "u2"},
                object_hint={"type": "FILE", "host_key": "h1", "path": "C:\\x.dll", "path_key": "c:\\x.dll"},
                physical_ids=["pr-c2"],
            ),
            ObservationCandidate(
                source="ECAR",
                native_key="h1:4",
                observed_us=40_000_000,
                start_us=40_000_000,
                relation="LOAD_MODULE",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 300, "ecar_uuid": "u3"},
                object_hint={"type": "FILE", "host_key": "h1", "path": "C:\\x.dll", "path_key": "c:\\x.dll"},
                physical_ids=["pr-load"],
            ),
        ]
        _, res = _run_pipeline(obs)
        pid_to_eid = {ev.physical_id: e.edge_id for e in res.edges for ev in e.evidence}
        fv_links = [lk for lk in res.links if lk.link_type == "FILE_VERSION_CANDIDATE"]
        assert len(fv_links) == 1
        assert fv_links[0].from_edge_id == pid_to_eid["pr-c2"]
        assert fv_links[0].to_edge_id == pid_to_eid["pr-load"]

    def test_raw_duplicate_collapses_while_retaining_both_physical_ids(self) -> None:
        """原始重复观测合并为一条，但两个 Physical ID 均保留。"""
        obs = [
            ObservationCandidate(
                source="ECAR",
                native_key="h1:dup-id",
                observed_us=10_000_000,
                start_us=10_000_000,
                relation="READ_FILE",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 100, "ecar_uuid": "u1"},
                object_hint={"type": "FILE", "host_key": "h1", "path": "/etc/hosts", "path_key": "/etc/hosts"},
                physical_ids=["pr-dup-1"],
            ),
            ObservationCandidate(
                source="ECAR",
                native_key="h1:dup-id",
                observed_us=10_000_000,
                start_us=10_000_000,
                relation="READ_FILE",
                host_key="h1",
                subject_hint={"type": "PROCESS", "host_key": "h1", "pid": 100, "ecar_uuid": "u1"},
                object_hint={"type": "FILE", "host_key": "h1", "path": "/etc/hosts", "path_key": "/etc/hosts"},
                physical_ids=["pr-dup-2"],
            ),
        ]
        _, res = _run_pipeline(obs)
        assert res.report.raw_duplicates_collapsed == 1
        assert len(res.edges) == 1
        assert {ev.physical_id for ev in res.edges[0].evidence} == {"pr-dup-1", "pr-dup-2"}
