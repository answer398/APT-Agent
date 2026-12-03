"""阶段 3.2：队列调度、图状态管理、严格校验、幂等提交、子图合并与崩溃恢复单元测试。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from submission_agent.provenance.config import TraceConfig
from submission_agent.provenance.storage.db import (
    create_secondary_indexes,
    init_schema,
    open_writer_connection,
    verify_and_finalize_db,
)
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.tracing import (
    CausalLinkInput,
    MemberDecisionInput,
    NextTaskInput,
    TEMPLATE_FILE_HISTORY,
    TEMPLATE_PROCESS_HISTORY,
    TraceStateManager,
)

SEC = 1_000_000
BASE_T = 1_720_000_000 * SEC


def _build_synth_fact_db(db_path: Path) -> dict[str, int]:
    """构造通用合成事实库（不依赖任何训练集名称或特征）。"""
    conn = open_writer_connection(db_path)
    init_schema(conn, enable_fts5=False)
    conn.executemany(
        "INSERT INTO meta(key, value) VALUES (?, ?);",
        [("scenario_id", "BLIND-SIM-01"), ("build_id", "build-blind-01"), ("fts5_enabled", "false")],
    )

    def add_ent(eid: int, etype: str, key: str, host_id: int | None = None) -> None:
        conn.execute(
            "INSERT INTO entities(entity_id, type, canonical_key, display_name, host_id, attrs_json) "
            "VALUES (?, ?, ?, ?, ?, '{}');",
            (eid, etype, key, key, host_id),
        )

    add_ent(1, "HOST", "node-alpha.corp")
    add_ent(2, "PROCESS", "proc:1:101", 1)
    add_ent(3, "PROCESS", "proc:1:202", 1)
    add_ent(4, "FILE", "file:1:/tmp/payload.bin", 1)
    add_ent(5, "PROCESS", "proc:1:303", 1)
    add_ent(6, "FILE", "file:1:/tmp/drop2.bin", 1)

    edges_spec = [
        (10, "SPAWN", 2, 3, BASE_T + 10 * SEC),
        (11, "CREATE_FILE", 3, 4, BASE_T + 20 * SEC),
        (12, "LOAD_MODULE", 3, 4, BASE_T + 30 * SEC),
        (13, "SPAWN", 3, 5, BASE_T + 40 * SEC),
        (14, "WRITE_FILE", 5, 6, BASE_T + 50 * SEC),
    ]
    for idx, (eid, rel, subj, obj, ts) in enumerate(edges_spec, start=1):
        pid = f"pr-blind-{eid:04d}"
        conn.execute(
            "INSERT INTO raw_evidence(physical_id, filepath, record_index, source, observed_us, raw_text, raw_hash, parse_status) "
            "VALUES (?, 'data/node-alpha/log.json', ?, 'ECAR', ?, '{}', 'h', 'OK');",
            (pid, idx, ts),
        )
        conn.execute(
            "INSERT INTO edges(edge_id, relation, subject_id, object_id, start_us, end_us, observed_min_us, observed_max_us, "
            "precision_us, host_id, outcome, resolution_status, attrs_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1000, 1, 'success', 'RESOLVED', '{}');",
            (eid, rel, subj, obj, ts, ts, ts, ts),
        )
        conn.execute(
            "INSERT INTO edge_evidence(edge_id, physical_id, role, match_strength, basis_json) "
            "VALUES (?, ?, 'DIRECT', 'EXACT', '{}');",
            (eid, pid),
        )

    conn.commit()
    create_secondary_indexes(conn)
    verify_and_finalize_db(conn)
    conn.close()
    return {"e10": 10, "e11": 11, "e12": 12, "e13": 13, "e14": 14}


def _init_run_with_seeds(run_store: RunStore, run_id: str, seed_specs: list[tuple[int, float]]) -> list[int]:
    run_store.init_run(
        run_id=run_id,
        scenario_id="BLIND-SIM-01",
        build_id="build-blind-01",
        feature_version="v1",
        config_hash="cfg-hash-01",
    )
    graph_ids: list[int] = []
    for eid, prio in seed_specs:
        gid, _ = run_store.commit_seed_decision(
            run_id=run_id,
            edge_id=eid,
            verdict="SUSPICIOUS",
            confidence="HIGH",
            priority=prio,
            hypothesis=f"seed {eid}",
            support_edge_ids=[],
            questions=[f"what caused {eid}?"],
            reason="initial seed",
            detection_basis={},
            model="glm-5.3-flash",
            prompt_version="seed-v1",
            create_trace_tasks=True,
        )
        assert gid is not None
        graph_ids.append(gid)
    return graph_ids


def test_dedup_expanded_window_and_loop_depth_guard(tmp_path: Path) -> None:
    """重复任务去重、扩大时间窗允许再查、循环与最大深度拦截。"""
    fact_path = tmp_path / "provenance.sqlite"
    run_path = tmp_path / "run.sqlite"
    _build_synth_fact_db(fact_path)

    with ProvenanceRepository(fact_path) as repo, RunStore(run_path) as store:
        gids = _init_run_with_seeds(store, "run-loop", [(12, 90.0)])
        mgr = TraceStateManager(repo, store, run_id="run-loop", config=TraceConfig(initial_depth=2, max_depth=2))

        # 相同 (graph, anchor, dir, template, time_window) 重复入队被去重
        t_dup, err_dup = mgr.enqueue_task(graph_id=gids[0], anchor_edge_id=12, direction="backward", template="AUTO", depth=0)
        assert t_dup is None and err_dup is not None

        # 扩大时间窗或换模板允许再查
        t_win, err_win = mgr.enqueue_task(
            graph_id=gids[0],
            anchor_edge_id=12,
            direction="backward",
            template=TEMPLATE_FILE_HISTORY,
            depth=1,
            time_start_us=BASE_T - 3600 * SEC,
            time_end_us=BASE_T + 3600 * SEC,
        )
        assert t_win is not None and err_win is None

        # 超过 max_depth=2 被拦截
        t_deep, err_deep = mgr.enqueue_task(
            graph_id=gids[0],
            anchor_edge_id=11,
            direction="backward",
            template=TEMPLATE_PROCESS_HISTORY,
            depth=3,
        )
        assert t_deep is None and err_deep is not None and "深度" in err_deep


def test_multi_seed_fairness_and_stagnation_stop(tmp_path: Path) -> None:
    """多 seed 公平轮询（不让高优 seed 饿死低优 seed）及连续 2 轮无新增转 QUIESCENT。"""
    fact_path = tmp_path / "provenance.sqlite"
    run_path = tmp_path / "run.sqlite"
    _build_synth_fact_db(fact_path)

    with ProvenanceRepository(fact_path) as repo, RunStore(run_path) as store:
        g1, g2 = _init_run_with_seeds(store, "run-fair", [(11, 95.0), (14, 40.0)])
        mgr = TraceStateManager(
            repo,
            store,
            run_id="run-fair",
            config=TraceConfig(max_depth=4, max_tasks=20, stagnation_rounds=2),
        )

        # 第 1 次弹出：两图 tasks_executed 均为 0，高优先级 g1 先执行
        t1 = mgr.pop_next_task()
        assert t1 is not None and t1["graph_id"] == g1
        # 给 g1 追加 1 个新任务并提交（无新增事实 -> stagnation=1）
        res1 = mgr.commit_step(
            task_id=t1["task_id"],
            model="glm-5.3-flash",
            prompt_version="trace-v1",
            input_refs={},
            output_payload={},
            member_updates=[],
            causal_links=[],
            next_tasks=[NextTaskInput(anchor_edge_id=10, direction="backward", template=TEMPLATE_PROCESS_HISTORY, priority=99.0)],
        )
        assert res1.stagnation_rounds == 1
        assert res1.graph_status == "ACTIVE"

        # 第 2 次弹出：虽然 g1 仍有优先级 99 的任务，但 g2 已执行数为 0，公平轮询必须先选 g2
        t2 = mgr.pop_next_task()
        assert t2 is not None and t2["graph_id"] == g2
        mgr.commit_step(
            task_id=t2["task_id"],
            model="glm-5.3-flash",
            prompt_version="trace-v1",
            input_refs={},
            output_payload={},
            member_updates=[MemberDecisionInput(edge_id=13, role="ATTACK", confidence="HIGH", reason="spawned writer")],
            causal_links=[],
            next_tasks=[],
        )

        # 第 3 次弹出回到 g1（两图均为 1，g1 优先级高），再次无新增事实 -> stagnation=2 -> 自动转 QUIESCENT
        t3 = mgr.pop_next_task()
        assert t3 is not None and t3["graph_id"] == g1
        res3 = mgr.commit_step(
            task_id=t3["task_id"],
            model="glm-5.3-flash",
            prompt_version="trace-v1",
            input_refs={},
            output_payload={},
            member_updates=[],
            causal_links=[],
            next_tasks=[],
        )
        assert res3.stagnation_rounds == 2
        assert res3.graph_status == "QUIESCENT"
        assert res3.stop_reason == "STAGNATION"


def test_validation_idempotent_commit_and_crash_recovery(tmp_path: Path) -> None:
    """校验非法 ID / 倒序因果 / 伪造证据，并验证崩溃恢复与幂等重放不重复写边。"""
    fact_path = tmp_path / "provenance.sqlite"
    run_path = tmp_path / "run.sqlite"
    _build_synth_fact_db(fact_path)

    with ProvenanceRepository(fact_path) as repo, RunStore(run_path) as store:
        (g1,) = _init_run_with_seeds(store, "run-rec", [(12, 80.0)])
        mgr = TraceStateManager(repo, store, run_id="run-rec")

        # 模拟任务 1 弹出后崩溃（未提交 decision）
        t1 = mgr.pop_next_task()
        assert t1 is not None and t1["status"] == "RUNNING"
        rec = mgr.recover()
        assert rec == {"requeued": 1, "finalized": 0}

        # 恢复后可重新弹出同一任务
        t1_again = mgr.pop_next_task()
        assert t1_again is not None and t1_again["task_id"] == t1["task_id"]

        # 提交时混入合法边、不存在的边、自环、倒序因果边与伪造 physical_id
        res = mgr.commit_step(
            task_id=t1_again["task_id"],
            model="glm-5.3-flash",
            prompt_version="trace-v1",
            input_refs={"anchor": 12},
            output_payload={"ok": True},
            member_updates=[
                MemberDecisionInput(edge_id=11, role="ATTACK", confidence="HIGH", reason="file creator"),
                MemberDecisionInput(edge_id=99999, role="ATTACK", confidence="HIGH", reason="hallucinated"),
            ],
            causal_links=[
                # 合法：11 (T+20s) -> 12 (T+30s)，附带一条真实 ID 与一条伪造 ID
                CausalLinkInput(
                    from_edge_id=11,
                    to_edge_id=12,
                    link_type="FILE_PRODUCER",
                    strength="STRONG",
                    evidence_ids=["pr-blind-0011", "pr-fake-9999"],
                    reason="same file version",
                ),
                # 倒序：14 (T+50s) -> 12 (T+30s) 必须被拒绝
                CausalLinkInput(
                    from_edge_id=14,
                    to_edge_id=12,
                    link_type="INVALID_TIME",
                    strength="WEAK",
                    evidence_ids=["pr-blind-0014"],
                    reason="out of order",
                ),
                # 自环必须被拒绝
                CausalLinkInput(from_edge_id=12, to_edge_id=12, link_type="SELF", strength="WEAK"),
            ],
            next_tasks=[],
            allowed_edge_ids={11, 12, 14},
        )
        assert res.idempotent_replay is False
        assert res.added_members == 1
        assert res.added_links == 1
        assert len(res.rejected_members) == 1
        assert len(res.rejected_links) == 2

        links = store.list_causal_links(g1)
        assert len(links) == 1
        assert links[0]["evidence_ids"] == ["pr-blind-0011"]

        # 幂等重放同一 task_id：不重复增加成员、因果边或任务计数
        replay = mgr.commit_step(
            task_id=t1_again["task_id"],
            model="glm-5.3-flash",
            prompt_version="trace-v1",
            input_refs={"anchor": 12},
            output_payload={"ok": True},
            member_updates=[MemberDecisionInput(edge_id=11, role="ATTACK", confidence="HIGH", reason="dup")],
            causal_links=[],
            next_tasks=[],
        )
        assert replay.idempotent_replay is True
        assert replay.decision_id == res.decision_id
        assert len(store.list_causal_links(g1)) == 1
        assert store.get_graph(g1)["tasks_executed"] == 1


def test_graph_merge_only_on_shared_attack_edge(tmp_path: Path) -> None:
    """共享明确 ATTACK 边才提出合并提案；仅共享 CONTEXT 边不合并；事务合并保留成员与问题。"""
    fact_path = tmp_path / "provenance.sqlite"
    run_path = tmp_path / "run.sqlite"
    _build_synth_fact_db(fact_path)

    with ProvenanceRepository(fact_path) as repo, RunStore(run_path) as store:
        g1, g2 = _init_run_with_seeds(store, "run-merge", [(11, 85.0), (14, 75.0)])
        mgr = TraceStateManager(repo, store, run_id="run-merge")

        # 两个子图仅共享 CONTEXT 边 10：不得产生合并提案
        t1 = mgr.pop_next_task()
        assert t1 is not None
        mgr.commit_step(
            task_id=t1["task_id"],
            model="glm-5.3-flash",
            prompt_version="trace-v1",
            input_refs={},
            output_payload={},
            member_updates=[MemberDecisionInput(edge_id=10, role="CONTEXT", reason="shared parent")],
            causal_links=[],
            next_tasks=[],
        )
        t2 = mgr.pop_next_task()
        assert t2 is not None
        mgr.commit_step(
            task_id=t2["task_id"],
            model="glm-5.3-flash",
            prompt_version="trace-v1",
            input_refs={},
            output_payload={},
            member_updates=[MemberDecisionInput(edge_id=10, role="CONTEXT", reason="shared parent")],
            causal_links=[],
            next_tasks=[],
        )
        assert mgr.find_merge_proposals() == []

        # 将边 12 同时标为两个图的 ATTACK 成员 -> 产生合并提案
        t3 = mgr.pop_next_task()
        assert t3 is not None
        mgr.commit_step(
            task_id=t3["task_id"],
            model="glm-5.3-flash",
            prompt_version="trace-v1",
            input_refs={},
            output_payload={},
            member_updates=[MemberDecisionInput(edge_id=12, role="ATTACK", reason="shared attack step")],
            causal_links=[],
            next_tasks=[],
            new_questions=["Q_from_g1"],
        )
        t4 = mgr.pop_next_task()
        assert t4 is not None
        mgr.commit_step(
            task_id=t4["task_id"],
            model="glm-5.3-flash",
            prompt_version="trace-v1",
            input_refs={},
            output_payload={},
            member_updates=[MemberDecisionInput(edge_id=12, role="ATTACK", reason="shared attack step")],
            causal_links=[],
            next_tasks=[],
            new_questions=["Q_from_g2"],
        )

        proposals = mgr.find_merge_proposals()
        assert len(proposals) == 1
        assert proposals[0].shared_attack_edge_ids == [12]

        merge_res = mgr.merge_graphs(
            proposals[0].source_graph_id,
            proposals[0].target_graph_id,
            reason=proposals[0].reason,
        )
        assert merge_res["merged"] is True
        canon = merge_res["canonical_graph_id"]
        assert store.resolve_canonical_graph_id(proposals[0].source_graph_id) == canon

        summary = mgr.get_graph_summary(canon)
        # C3-0: 初始 Seed 边 11/14 未建立因果链前保持 DEFER，共享已确认 ATTACK 边 12 触发合并且所有成员归并入目标图
        assert set(summary["attack_edge_ids"]) >= {12}
        assert set(summary["defer_edge_ids"]) >= {11, 14}
        assert "Q_from_g1" in summary["open_questions"]
        assert "Q_from_g2" in summary["open_questions"]
