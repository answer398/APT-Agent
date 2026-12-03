"""阶段 3.1：关系约束前因后果检索工具单元测试。

覆盖验收重点：
- 文件版本边界（跨删除/重写版本隔离）
- PID 复用隔离（同 host 同 PID 不同进程实例不串链）
- 跨小时进程生命周期（创建/退出不受 5 分钟弱窗口截断）
- 公网 IP / 公共节点不盲目扩散（Flow 隔离与高连接度降权）
- READ_FILE / LOAD_MODULE 行为方向与信息流方向区分
- 会话活动、进程访问、跨主机 DHCP 认证、时间倒序拒绝与稳定分页
- ReadOnlyToolExecutor 集成与白名单控制
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from submission_agent.provenance.config import TraceConfig
from submission_agent.provenance.storage.db import (
    create_secondary_indexes,
    init_schema,
    open_writer_connection,
    verify_and_finalize_db,
)
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.tools.readonly import (
    ALLOWED_SEED_TOOLS,
    ALLOWED_TRACE_TOOLS,
    ReadOnlyToolExecutor,
)
from submission_agent.provenance.tracing import (
    TEMPLATE_CROSS_HOST_AUTH,
    TEMPLATE_FILE_HISTORY,
    TEMPLATE_FLOW_CONTEXT,
    TEMPLATE_PROCESS_ACCESS,
    TEMPLATE_PROCESS_HISTORY,
    TEMPLATE_SESSION_ACTIVITY,
    CausalRetriever,
)

SEC = 1_000_000
HOUR = 3600 * SEC
BASE_T = 1_717_000_000 * SEC


class _TraceFactDB:
    """构造最小合规只读事实库，精确控制实体、版本、租约、流与跨源关联。"""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.conn = open_writer_connection(db_path)
        init_schema(self.conn, enable_fts5=False)
        self.conn.executemany(
            "INSERT INTO meta(key, value) VALUES (?, ?);",
            [
                ("scenario_id", "SYNTH-31"),
                ("build_id", "build-31"),
                ("fts5_enabled", "false"),
            ],
        )
        self._eid = 1
        self._edge_id = 1
        self._rec = 1

    def add_entity(
        self,
        etype: str,
        key: str,
        name: str | None = None,
        *,
        host_id: int | None = None,
        attrs: dict[str, Any] | None = None,
    ) -> int:
        eid = self._eid
        self._eid += 1
        self.conn.execute(
            "INSERT INTO entities(entity_id, type, canonical_key, display_name, host_id, attrs_json) "
            "VALUES (?, ?, ?, ?, ?, ?);",
            (eid, etype, key, name or key, host_id, json.dumps(attrs or {}, ensure_ascii=False)),
        )
        return eid

    def add_process(
        self,
        host_id: int,
        pid: int,
        image: str,
        *,
        parent_id: int | None = None,
        start_us: int | None = None,
        end_us: int | None = None,
        upper_bound_us: int | None = None,
    ) -> int:
        eid = self.add_entity(
            "PROCESS",
            f"proc:{host_id}:{pid}:{self._eid}",
            image,
            host_id=host_id,
            attrs={"pid": pid, "image_key": image.lower()},
        )
        self.conn.execute(
            "INSERT INTO process_instances(entity_id, host_id, pid, start_us, end_us, upper_bound_us, image_key, parent_id, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'RESOLVED');",
            (eid, host_id, pid, start_us, end_us, upper_bound_us, image.lower(), parent_id),
        )
        return eid

    def add_session(
        self,
        host_id: int,
        logon_id: str,
        user_id: int,
        *,
        generation: int = 1,
        start_us: int | None = None,
        end_us: int | None = None,
    ) -> int:
        eid = self.add_entity(
            "SESSION",
            f"sess:{host_id}:{logon_id}:{generation}",
            f"logon:{logon_id}#{generation}",
            host_id=host_id,
        )
        self.conn.execute(
            "INSERT INTO sessions(entity_id, host_id, logon_id, generation, start_us, end_us, user_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?);",
            (eid, host_id, logon_id, generation, start_us, end_us, user_id),
        )
        return eid

    def add_flow(
        self,
        sensor: str,
        uid: str,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        *,
        proto: str = "tcp",
        start_us: int | None = None,
        end_us: int | None = None,
    ) -> int:
        eid = self.add_entity(
            "FLOW",
            f"flow:{sensor}:{uid}",
            f"{src_ip}:{src_port}->{dst_ip}:{dst_port}",
        )
        self.conn.execute(
            "INSERT INTO flows(flow_id, sensor, uid, src_ip, src_port, dst_ip, dst_port, proto, start_us, end_us) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
            (eid, sensor, uid, src_ip, src_port, dst_ip, dst_port, proto, start_us, end_us),
        )
        return eid

    def add_file_version(
        self,
        file_entity_id: int,
        version_index: int,
        *,
        start_us: int | None = None,
        last_write_us: int | None = None,
        deleted_us: int | None = None,
    ) -> None:
        self.conn.execute(
            "INSERT INTO file_versions(file_entity_id, version_index, start_us, last_write_us, deleted_us) "
            "VALUES (?, ?, ?, ?, ?);",
            (file_entity_id, version_index, start_us, last_write_us, deleted_us),
        )

    def add_ip_lease(
        self,
        ip: str,
        host_id: int,
        host_name: str,
        *,
        valid_from_us: int | None = None,
        valid_to_us: int | None = None,
    ) -> None:
        self.conn.execute(
            "INSERT INTO ip_leases(ip, host_id, host_name, valid_from_us, valid_to_us) "
            "VALUES (?, ?, ?, ?, ?);",
            (ip, host_id, host_name, valid_from_us, valid_to_us),
        )

    def add_edge(
        self,
        relation: str,
        subject_id: int,
        object_id: int,
        *,
        host_id: int | None = None,
        user_id: int | None = None,
        session_id: int | None = None,
        flow_id: int | None = None,
        start_us: int | None = None,
        end_us: int | None = None,
        outcome: str = "success",
        attrs: dict[str, Any] | None = None,
        rank_score: float = 50.0,
    ) -> int:
        edge_id = self._edge_id
        self._edge_id += 1
        pid = f"pr-s31-{edge_id:05d}"
        rec = self._rec
        self._rec += 1
        self.conn.execute(
            "INSERT INTO raw_evidence(physical_id, filepath, record_index, source, observed_us, raw_text, raw_hash, parse_status) "
            "VALUES (?, 'data/h1/ecar.json', ?, 'ECAR', ?, '{}', 'hash', 'OK');",
            (pid, rec, start_us),
        )
        self.conn.execute(
            "INSERT INTO edges(edge_id, relation, subject_id, object_id, start_us, end_us, observed_min_us, observed_max_us, "
            "precision_us, host_id, user_id, session_id, flow_id, outcome, resolution_status, attrs_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1000, ?, ?, ?, ?, ?, 'RESOLVED', ?);",
            (
                edge_id,
                relation,
                subject_id,
                object_id,
                start_us,
                end_us,
                start_us,
                end_us or start_us,
                host_id,
                user_id,
                session_id,
                flow_id,
                outcome,
                json.dumps(attrs or {}, ensure_ascii=False),
            ),
        )
        self.conn.execute(
            "INSERT INTO edge_evidence(edge_id, physical_id, role, match_strength, basis_json) "
            "VALUES (?, ?, 'DIRECT', 'EXACT', '{}');",
            (edge_id, pid),
        )
        self.conn.execute(
            "INSERT INTO edge_features(feature_version, edge_id, rule_score, rarity_score, context_score, rank_score, feature_json) "
            "VALUES ('v1', ?, ?, ?, 0.0, ?, '{}');",
            (edge_id, rank_score, rank_score, rank_score),
        )
        return edge_id

    def add_link(
        self,
        from_edge_id: int,
        to_edge_id: int,
        link_type: str,
        strength: str = "STRONG",
    ) -> None:
        self.conn.execute(
            "INSERT INTO edge_links(from_edge_id, to_edge_id, link_type, strength, basis_json) "
            "VALUES (?, ?, ?, ?, '{}');",
            (from_edge_id, to_edge_id, link_type, strength),
        )

    def finalize(self) -> Path:
        self.conn.commit()
        create_secondary_indexes(self.conn)
        verify_and_finalize_db(self.conn)
        self.conn.close()
        return self.db_path


def test_file_version_boundary_and_read_information_flow(tmp_path: Path) -> None:
    """跨版本文件不得跨删除边界连线；LOAD_MODULE / READ_FILE 反向查文件创建者，正向查进程后续活动。"""
    db = _TraceFactDB(tmp_path / "provenance.sqlite")
    h1 = db.add_entity("HOST", "win-01.lab")
    p_init = db.add_process(h1, 100, "explorer.exe", start_us=BASE_T)
    p_writer1 = db.add_process(h1, 200, "updater.exe", parent_id=p_init, start_us=BASE_T + 1 * SEC)
    p_writer2 = db.add_process(h1, 300, "powershell.exe", parent_id=p_init, start_us=BASE_T + 50 * SEC)
    p_loader = db.add_process(h1, 400, "rundll32.exe", parent_id=p_writer2, start_us=BASE_T + 60 * SEC)
    f_dll = db.add_entity("FILE", f"{h1}:c:\\temp\\plugin.dll", "C:\\Temp\\plugin.dll", host_id=h1)
    f_out = db.add_entity("FILE", f"{h1}:c:\\temp\\exfil.dat", "C:\\Temp\\exfil.dat", host_id=h1)

    # 版本 1：[T+10s, T+40s] 被删除
    db.add_file_version(f_dll, 1, start_us=BASE_T + 10 * SEC, last_write_us=BASE_T + 15 * SEC, deleted_us=BASE_T + 40 * SEC)
    # 版本 2：[T+55s, None]
    db.add_file_version(f_dll, 2, start_us=BASE_T + 55 * SEC, last_write_us=BASE_T + 56 * SEC, deleted_us=None)

    e_v1_create = db.add_edge("CREATE_FILE", p_writer1, f_dll, host_id=h1, start_us=BASE_T + 10 * SEC)
    e_v1_del = db.add_edge("DELETE_FILE", p_writer1, f_dll, host_id=h1, start_us=BASE_T + 40 * SEC)
    e_v2_create = db.add_edge("CREATE_FILE", p_writer2, f_dll, host_id=h1, start_us=BASE_T + 55 * SEC)
    e_loader_spawn = db.add_edge("SPAWN", p_writer2, p_loader, host_id=h1, start_us=BASE_T + 60 * SEC)
    e_v2_load = db.add_edge("LOAD_MODULE", p_loader, f_dll, host_id=h1, start_us=BASE_T + 65 * SEC)
    e_loader_after = db.add_edge("WRITE_FILE", p_loader, f_out, host_id=h1, start_us=BASE_T + 70 * SEC)

    db.finalize()

    with ProvenanceRepository(tmp_path / "provenance.sqlite") as repo:
        ret = CausalRetriever(repo)

        # 反向查 LOAD_MODULE (v2)：信息流 文件 -> 进程，必须命中 v2 创建者，不得跨删除边界命中 v1 创建者
        pred = ret.get_predecessors(e_v2_load)
        pred_ids = {c.edge_id for c in pred.items}
        assert e_v2_create in pred_ids
        assert e_loader_spawn in pred_ids
        assert e_v1_create not in pred_ids
        assert e_v1_del not in pred_ids

        # 校验信息流角色与证据字段
        v2_item = next(c for c in pred.items if c.edge_id == e_v2_create)
        assert v2_item.causal_role == "FILE_PRODUCER"
        assert v2_item.fact_or_inferred == "OBSERVED_FACT"
        assert v2_item.identity_strength == "STRONG"
        assert v2_item.evidence_physical_ids

        # 正向查 LOAD_MODULE：返回加载进程 p_loader 的后续行为 e_loader_after
        succ = ret.get_successors(e_v2_load)
        succ_ids = {c.edge_id for c in succ.items}
        assert e_loader_after in succ_ids
        assert e_v2_create not in succ_ids

        # 正向查 v1 CREATE_FILE：只能看到 v1 的删除，不得跨版本连到 v2 的 LOAD_MODULE
        v1_fwd = ret.get_successors(e_v1_create, template=TEMPLATE_FILE_HISTORY)
        v1_fwd_ids = {c.edge_id for c in v1_fwd.items}
        assert e_v1_del in v1_fwd_ids
        assert e_v2_load not in v1_fwd_ids


def test_pid_reuse_isolation_and_cross_hour_terminate(tmp_path: Path) -> None:
    """同 host 同 PID 复用必须完全隔离；跨 6 小时的同实例 TERMINATE 不能因 5 分钟弱窗口漏掉。"""
    db = _TraceFactDB(tmp_path / "provenance.sqlite")
    h1 = db.add_entity("HOST", "srv-01.lab")
    p_parent = db.add_process(h1, 10, "services.exe", start_us=BASE_T)
    # 两个不同实例共用 PID=4200
    p_old = db.add_process(h1, 4200, "benign.exe", parent_id=p_parent, start_us=BASE_T + 1 * SEC, end_us=BASE_T + 30 * SEC)
    p_new = db.add_process(h1, 4200, "implant.exe", parent_id=p_parent, start_us=BASE_T + 100 * SEC, end_us=BASE_T + 6 * HOUR)
    p_child = db.add_process(h1, 5100, "whoami.exe", parent_id=p_new, start_us=BASE_T + 2 * HOUR)
    f_old = db.add_entity("FILE", f"{h1}:c:\\old.log", "C:\\old.log", host_id=h1)
    evt_end = db.add_entity("EVENT", "term:p_new", "terminate")

    e_old_spawn = db.add_edge("SPAWN", p_parent, p_old, host_id=h1, start_us=BASE_T + 1 * SEC)
    e_old_act = db.add_edge("WRITE_FILE", p_old, f_old, host_id=h1, start_us=BASE_T + 10 * SEC)
    e_new_spawn = db.add_edge("SPAWN", p_parent, p_new, host_id=h1, start_us=BASE_T + 100 * SEC)
    e_child_spawn = db.add_edge("SPAWN", p_new, p_child, host_id=h1, start_us=BASE_T + 2 * HOUR)
    e_new_term = db.add_edge("TERMINATE", p_new, evt_end, host_id=h1, start_us=BASE_T + 6 * HOUR)

    db.finalize()

    with ProvenanceRepository(tmp_path / "provenance.sqlite") as repo:
        ret = CausalRetriever(repo, config=TraceConfig(weak_window_seconds=300))

        # 从 e_new_spawn 正向查子进程与 6 小时后的退出（远超 300s 弱窗口）
        succ = ret.get_successors(e_new_spawn, template=TEMPLATE_PROCESS_HISTORY)
        succ_ids = {c.edge_id for c in succ.items}
        assert e_child_spawn in succ_ids
        assert e_new_term in succ_ids
        assert e_old_spawn not in succ_ids
        assert e_old_act not in succ_ids

        term_cand = next(c for c in succ.items if c.edge_id == e_new_term)
        assert term_cand.is_strong_anchor is True
        assert term_cand.time_relation == "AFTER"
        assert term_cand.time_delta_seconds is not None and term_cand.time_delta_seconds > 20000

        # TERMINATE 正向默认终止，不扩展
        term_fwd = ret.get_successors(e_new_term)
        assert term_fwd.items == []
        assert term_fwd.template == "TERMINAL"


def test_flow_context_does_not_expand_via_common_public_ip(tmp_path: Path) -> None:
    """共享同一公网 IP 的两条独立 Flow 不得互相扩散；同 Flow 及已建 edge_links 正常返回。"""
    db = _TraceFactDB(tmp_path / "provenance.sqlite")
    h1 = db.add_entity("HOST", "wk-01.lab")
    p1 = db.add_process(h1, 1001, "curl.exe", start_us=BASE_T)
    p2 = db.add_process(h1, 1002, "chrome.exe", start_us=BASE_T)
    ep_pub = db.add_entity("ENDPOINT", "ext:203.0.113.10:443:tcp", "203.0.113.10:443")
    dom = db.add_entity("DOMAIN", "cdn.example.net")

    flow1 = db.add_flow("sensor-1", "Cflow1", "10.0.0.5", 50001, "203.0.113.10", 443, start_us=BASE_T + 10 * SEC, end_us=BASE_T + 20 * SEC)
    flow2 = db.add_flow("sensor-1", "Cflow2", "10.0.0.5", 50002, "203.0.113.10", 443, start_us=BASE_T + 11 * SEC, end_us=BASE_T + 19 * SEC)

    e_p1_conn = db.add_edge("CONNECT", p1, flow1, host_id=h1, flow_id=flow1, start_us=BASE_T + 10 * SEC)
    e_f1_http = db.add_edge("HTTP_REQUEST", flow1, ep_pub, flow_id=flow1, start_us=BASE_T + 12 * SEC)
    e_f1_dns = db.add_edge("DNS_QUERY", p1, dom, host_id=h1, start_us=BASE_T + 9 * SEC)
    db.add_link(e_f1_dns, e_p1_conn, "DNS_TO_FLOW", strength="STRONG")

    # 另一进程同秒访问同一公网 IP 的独立连接
    e_p2_conn = db.add_edge("CONNECT", p2, flow2, host_id=h1, flow_id=flow2, start_us=BASE_T + 11 * SEC)
    e_f2_http = db.add_edge("HTTP_REQUEST", flow2, ep_pub, flow_id=flow2, start_us=BASE_T + 12 * SEC)

    db.finalize()

    with ProvenanceRepository(tmp_path / "provenance.sqlite") as repo:
        ret = CausalRetriever(repo)
        ctx = ret.get_flow_context(flow1, anchor_edge=repo.get_edge(e_p1_conn))
        ids = {c.edge_id for c in ctx.items}
        assert e_f1_http in ids
        assert e_f1_dns in ids
        assert e_p2_conn not in ids
        assert e_f2_http not in ids

        dns_item = next(c for c in ctx.items if c.edge_id == e_f1_dns)
        assert dns_item.fact_or_inferred == "INFERRED_LINK"
        assert dns_item.link_type == "DNS_TO_FLOW"


def test_session_cross_host_auth_process_access_and_pagination(tmp_path: Path) -> None:
    """验证会话活动、跨主机 DHCP 认证、进程访问、时间倒序拒绝与稳定分页。"""
    db = _TraceFactDB(tmp_path / "provenance.sqlite")
    h_src = db.add_entity("HOST", "wk-src.lab")
    h_dst = db.add_entity("HOST", "srv-dst.lab")
    u_alice = db.add_entity("USER", "lab\\alice", "alice")
    sess = db.add_session(h_dst, "0x99a1", u_alice, start_us=BASE_T + 20 * SEC, end_us=BASE_T + 2 * HOUR)
    p_src = db.add_process(h_src, 700, "psexec.exe", start_us=BASE_T + 10 * SEC)
    p_dst = db.add_process(h_dst, 800, "cmd.exe", start_us=BASE_T + 25 * SEC)
    p_tgt = db.add_process(h_dst, 900, "lsass.exe", start_us=BASE_T)
    f_drop = db.add_entity("FILE", f"{h_dst}:c:\\dump.dmp", "C:\\dump.dmp", host_id=h_dst)
    ep_dst = db.add_entity("ENDPOINT", "int:10.0.1.20:445:tcp")

    # DHCP 租约：10.0.1.10 在 [T, T+1h] 属于 h_src
    db.add_ip_lease("10.0.1.10", h_src, "wk-src.lab", valid_from_us=BASE_T, valid_to_us=BASE_T + HOUR)

    e_src_conn = db.add_edge("CONNECT", p_src, ep_dst, host_id=h_src, start_us=BASE_T + 18 * SEC)
    e_login = db.add_edge(
        "LOGIN",
        u_alice,
        sess,
        host_id=h_dst,
        user_id=u_alice,
        session_id=sess,
        start_us=BASE_T + 20 * SEC,
        attrs={"src_ip": "10.0.1.10"},
    )
    e_sess_spawn = db.add_edge("SPAWN", p_dst, p_tgt, host_id=h_dst, session_id=sess, start_us=BASE_T + 25 * SEC)
    # 注入与目标进程后续行为（同时放一条明显早于注入的边验证倒序过滤）
    e_tgt_before = db.add_edge("READ_FILE", p_tgt, f_drop, host_id=h_dst, start_us=BASE_T + 5 * SEC)
    e_inject = db.add_edge("REMOTE_THREAD_CREATE", p_dst, p_tgt, host_id=h_dst, start_us=BASE_T + 30 * SEC)
    e_tgt_after = db.add_edge("WRITE_FILE", p_tgt, f_drop, host_id=h_dst, start_us=BASE_T + 35 * SEC)

    # 批量写入 6 条会话内活动用于验证分页
    extra_eids = [
        db.add_edge("READ_FILE", p_dst, f_drop, host_id=h_dst, session_id=sess, start_us=BASE_T + (40 + i) * SEC)
        for i in range(6)
    ]

    db.finalize()

    with ProvenanceRepository(tmp_path / "provenance.sqlite") as repo:
        ret = CausalRetriever(repo)

        # 1) 跨主机认证反向追溯：通过有效 DHCP 租约定位到 h_src 的 CONNECT
        auth_back = ret.get_predecessors(e_login, template=TEMPLATE_CROSS_HOST_AUTH)
        assert e_src_conn in {c.edge_id for c in auth_back.items}

        # 2) REMOTE_THREAD_CREATE 正向检索：命中后续 e_tgt_after，拒绝早于注入 25s 的 e_tgt_before
        inj_fwd = ret.get_successors(e_inject, template=TEMPLATE_PROCESS_ACCESS)
        inj_ids = {c.edge_id for c in inj_fwd.items}
        assert e_tgt_after in inj_ids
        assert e_tgt_before not in inj_ids

        # 3) 会话活动分页：每页 3 条，无重复无遗漏
        collected: list[int] = []
        cursor: str | None = None
        pages = 0
        while True:
            resp = ret.get_session_activity(sess, cursor=cursor, limit=3)
            collected.extend(c.edge_id for c in resp.items)
            pages += 1
            if not resp.truncated:
                assert resp.next_cursor is None
                break
            cursor = resp.next_cursor
            assert pages < 10
        assert len(collected) == len(set(collected))
        assert e_login in collected
        assert e_sess_spawn in collected
        for eid in extra_eids:
            assert eid in collected

        # 4) ReadOnlyToolExecutor 白名单与集成验证
        executor = ReadOnlyToolExecutor(repo, stage="trace")
        # Seed 白名单不允许直接调用 get_predecessors
        denied, _ = executor.execute("get_predecessors", {"anchor_edge_id": e_login}, allowed_tools=ALLOWED_SEED_TOOLS)
        assert denied["ok"] is False

        # Trace 白名单可正常调用并返回合法 edge_id 集合
        ok_res, returned_ids = executor.execute(
            "get_predecessors",
            {"anchor_edge_id": e_login, "template": TEMPLATE_CROSS_HOST_AUTH},
            allowed_tools=ALLOWED_TRACE_TOOLS,
        )
        assert ok_res["ok"] is True
        assert e_src_conn in returned_ids
