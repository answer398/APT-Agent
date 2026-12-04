"""C2 单元测试：并发预算锁、429 指数退避、25/50/25 时间护栏、Seed/Trace/Audit 受控并发与单写入者安全。

全部测试使用通用合成图数据，不依赖任何 A1—A3 场景。
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from submission_agent.provenance.agents.audit import AuditAgent
from submission_agent.provenance.agents.model_client import (
    MockModelBackend,
    ModelClient,
    RawBackendReply,
)
from submission_agent.provenance.agents.seed import run_seed_stage
from submission_agent.provenance.agents.trace import TraceAgent
from submission_agent.provenance.audit.deterministic import DeterministicAuditor
from submission_agent.provenance.budget import BudgetExhaustedError, BudgetManager
from submission_agent.provenance.config import (
    AppConfig,
    AuditConfig,
    BudgetConfig,
    ModelConfig,
    SeedConfig,
    TraceConfig,
)
from submission_agent.provenance.detection.engine import run_rule_detection
from submission_agent.provenance.detection.features import compute_edge_features
from submission_agent.provenance.storage.db import (
    create_secondary_indexes,
    init_schema,
    open_writer_connection,
    verify_and_finalize_db,
)
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.tracing.state_manager import TraceStateManager
from submission_agent.provenance.workflow.graph import run_scenario_workflow
from submission_agent.provenance.workflow.nodes import compute_stage_time_guardrails


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self._lock = threading.Lock()
        self.now = start

    def __call__(self) -> float:
        with self._lock:
            return self.now

    def advance(self, seconds: float) -> None:
        with self._lock:
            self.now += seconds


class _RateLimit429Error(RuntimeError):
    def __init__(self, message: str = "429 Too Many Requests", retry_after: str | None = None) -> None:
        super().__init__(message)
        self.status_code = 429
        self.response = type(
            "_Resp",
            (),
            {"status_code": 429, "headers": {"Retry-After": retry_after} if retry_after else {}},
        )()


class _Auth401Error(RuntimeError):
    def __init__(self, message: str = "401 Unauthorized") -> None:
        super().__init__(message)
        self.status_code = 401


def _build_multi_graph_blind_db(db_path: Path, *, num_chains: int = 6) -> tuple[list[int], set[str]]:
    """构造通用多分支盲测事实库：每条独立链含 SPAWN -> CREATE_FILE -> CONNECT 三跳，无任何 A1—A3 字段。"""
    conn = open_writer_connection(db_path)
    init_schema(conn, enable_fts5=False)
    conn.executemany(
        "INSERT INTO meta(key, value) VALUES (?, ?);",
        [
            ("scenario_id", "BLIND-C2-UNIT"),
            ("build_id", "build-c2-unit"),
            ("fts5_enabled", "false"),
        ],
    )
    base_us = 1_745_000_000_000_000
    sec = 1_000_000

    conn.execute("INSERT INTO entities VALUES (1,'HOST','host:node-c2','node-c2',NULL,NULL,NULL,'{}');")
    conn.execute("INSERT INTO entities VALUES (2,'PROCESS','proc:1:100:init','/usr/sbin/launcher',1,NULL,NULL,'{\"pid\":100}');")
    conn.execute(
        "INSERT INTO process_instances VALUES (2,1,100,?,NULL,NULL,'/usr/sbin/launcher',NULL,'RESOLVED');",
        (base_us,),
    )

    next_ent = 10
    next_edge = 100
    seed_edge_ids: list[int] = []
    valid_pids: set[str] = set()

    for idx in range(num_chains):
        ts = base_us + (idx + 1) * 20 * sec
        p_id = next_ent
        f_id = next_ent + 1
        fl_id = next_ent + 2
        next_ent += 3
        pid_num = 5000 + idx

        conn.execute(
            "INSERT INTO entities VALUES (?,?,?,?,1,?,?,?);",
            (p_id, "PROCESS", f"proc:1:{pid_num}:w{idx}", f"/var/tmp/worker_{idx}.bin", ts, ts + 5 * sec, json.dumps({"pid": pid_num})),
        )
        conn.execute(
            "INSERT INTO process_instances VALUES (?,1,?,?,NULL,NULL,?,2,'RESOLVED');",
            (p_id, pid_num, ts, f"/var/tmp/worker_{idx}.bin"),
        )
        conn.execute(
            "INSERT INTO entities VALUES (?,?,?,?,1,?,?,?);",
            (f_id, "FILE", f"file:1:/tmp/drop_{idx}.sh", f"/tmp/drop_{idx}.sh", ts + sec, ts + 2 * sec, "{}"),
        )
        conn.execute(
            "INSERT INTO entities VALUES (?,?,?,?,1,?,?,?);",
            (
                fl_id,
                "FLOW",
                f"flow:c2:{idx}",
                f"10.88.0.5:{41000 + idx}->198.51.100.{10 + idx}:8443",
                ts + 2 * sec,
                ts + 3 * sec,
                json.dumps(
                    {
                        "src_ip": "10.88.0.5",
                        "src_port": 41000 + idx,
                        "dst_ip": f"198.51.100.{10 + idx}",
                        "dst_port": 8443,
                        "proto": "tcp",
                    }
                ),
            ),
        )

        chain_edges = [
            (
                next_edge,
                "SPAWN",
                2,
                p_id,
                ts,
                None,
                {"command_line": f"/var/tmp/worker_{idx}.bin --stage {idx}", "image_path": f"/var/tmp/worker_{idx}.bin"},
            ),
            (
                next_edge + 1,
                "CREATE_FILE",
                p_id,
                f_id,
                ts + sec,
                None,
                {"file_path": f"/tmp/drop_{idx}.sh"},
            ),
            (
                next_edge + 2,
                "CONNECT_ATTEMPT",
                p_id,
                fl_id,
                ts + 2 * sec,
                fl_id,
                {
                    "src_ip": "10.88.0.5",
                    "src_port": 41000 + idx,
                    "dst_ip": f"198.51.100.{10 + idx}",
                    "dst_port": 8443,
                    "proto": "tcp",
                    "direction": "outbound",
                },
            ),
        ]
        seed_edge_ids.append(next_edge)
        for eid, rel, s_id, o_id, ets, fl_ref, attrs in chain_edges:
            phys_id = f"pr-c2u-{eid:04d}"
            valid_pids.add(phys_id)
            raw_json = json.dumps({"edge": eid, "relation": rel}, separators=(",", ":"))
            raw_hash = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
            conn.execute(
                "INSERT INTO raw_evidence VALUES (?,'data/node-c2/ecar.json',?,'ECAR','node-c2',?,?,?,'OK',NULL);",
                (phys_id, eid, ets, raw_json, raw_hash),
            )
            conn.execute(
                "INSERT INTO edges VALUES (?,?,?,?,?,?,?, ?,1000,1,NULL,NULL,?, 'success','RESOLVED',?);",
                (eid, rel, s_id, o_id, ets, ets, ets, ets, fl_ref, json.dumps(attrs)),
            )
            conn.execute(
                "INSERT INTO edge_evidence VALUES (?,?,'DIRECT','EXACT','{}');",
                (eid, phys_id),
            )
        next_edge += 3

    create_secondary_indexes(conn)
    ok, errs = verify_and_finalize_db(conn)
    assert ok, errs
    conn.close()

    run_rule_detection(db_path, feature_version="v3", enable_external_kb=False, persist=True)
    compute_edge_features(db_path, feature_version="v3", persist=True, top_k_per_relation=0)
    return seed_edge_ids, valid_pids


def test_c2_budget_concurrent_reservation_respects_global_and_scenario_soft_caps() -> None:
    """并发压测：24 线程同时争抢预算预留，绝不突破全局软限或单场景费用配额。"""
    clock = FakeClock()
    cfg = AppConfig(
        budget=BudgetConfig(
            global_hard_cost_cny=2.0,
            global_soft_cost_cny=1.0,
            max_model_calls_per_scenario=100,
        )
    )
    bm = BudgetManager(cfg.budget, cfg.model, clock=clock)
    barrier = threading.Barrier(24)

    # 1) 单场景配额 0.50 元、每次预留 0.10 元 -> 严格只允许 5 次成功预留
    def _reserve_scenario(_: int) -> bool:
        barrier.wait()
        try:
            bm.reserve("SC-1", estimated_cost_cny=0.10, scenario_cost_cap=0.50)
            return True
        except BudgetExhaustedError:
            return False

    with ThreadPoolExecutor(max_workers=24) as pool:
        outcomes = list(pool.map(_reserve_scenario, range(24)))

    assert sum(outcomes) == 5
    assert bm.committed_cost_cny() == pytest.approx(0.50, abs=1e-9)

    # 2) 另一场景继续争抢剩余全局软限（剩余 0.50 元，单次 0.10 元）-> 严格只允许再成功 5 次
    barrier2 = threading.Barrier(24)

    def _reserve_global(_: int) -> bool:
        barrier2.wait()
        try:
            bm.reserve("SC-2", estimated_cost_cny=0.10, scenario_cost_cap=2.0)
            return True
        except BudgetExhaustedError:
            return False

    with ThreadPoolExecutor(max_workers=24) as pool:
        outcomes2 = list(pool.map(_reserve_global, range(24)))

    assert sum(outcomes2) == 5
    assert bm.committed_cost_cny() == pytest.approx(1.00, abs=1e-9)
    assert bm.committed_cost_cny() <= cfg.budget.global_soft_cost_cny + 1e-9


def test_c2_model_client_429_exponential_backoff_and_nonretryable_fast_fail() -> None:
    """429 限流执行指数退避并在恢复后成功；401 等非瞬态错误立即失败不浪费重试。"""
    clock = FakeClock(start=500.0)
    sleeps: list[float] = []

    def fake_sleep(sec: float) -> None:
        sleeps.append(sec)
        clock.advance(sec)

    cfg = AppConfig(
        model=ModelConfig(retries=2, backoff_base_seconds=1.0, backoff_max_seconds=8.0),
    )
    bm = BudgetManager(cfg.budget, cfg.model, clock=clock)
    calls = {"n": 0}

    def handler(msgs: list[dict[str, str]], mt: int, eff: str) -> RawBackendReply:
        calls["n"] += 1
        if calls["n"] == 1:
            raise _RateLimit429Error("429 Too Many Requests", retry_after="1.5")
        if calls["n"] == 2:
            raise _RateLimit429Error("429 Too Many Requests")
        return RawBackendReply(
            content=json.dumps({"ok": True}),
            prompt_tokens=20,
            completion_tokens=10,
            usage_complete=True,
        )

    client = ModelClient.from_env(
        cfg.model,
        bm,
        mock_backend=MockModelBackend(handler),
        sleep_fn=fake_sleep,
        clock_fn=clock,
    )
    resp = client.complete_json(
        scenario="BLIND-429",
        messages=[{"role": "user", "content": "ping"}],
        scenario_deadline=clock() + 100.0,
    )
    assert resp.ok is True
    assert calls["n"] == 3
    assert len(sleeps) == 2
    assert sleeps[0] >= 1.5  # 尊重 Retry-After
    assert sleeps[1] >= 3.0  # 指数退避递增

    # 401 非瞬态错误必须快速失败（只调用 1 次、不睡眠）
    sleeps.clear()
    auth_calls = {"n": 0}

    def auth_fail(msgs: list[dict[str, str]], mt: int, eff: str) -> RawBackendReply:
        auth_calls["n"] += 1
        raise _Auth401Error("401 invalid key")

    client_auth = ModelClient.from_env(
        cfg.model,
        bm,
        mock_backend=MockModelBackend(auth_fail),
        sleep_fn=fake_sleep,
        clock_fn=clock,
    )
    resp_auth = client_auth.complete_json(
        scenario="BLIND-401",
        messages=[{"role": "user", "content": "ping"}],
        scenario_deadline=clock() + 100.0,
    )
    assert resp_auth.ok is False
    assert auth_calls["n"] == 1
    assert sleeps == []


def test_c2_stage_time_guardrails_25_50_25_and_audit_reserve() -> None:
    """验证 25%/50%/25% 子阶段时间护栏在宽松/中等/极紧不同窗口下的数学保真。"""
    bcfg = BudgetConfig()

    # 1) 宽松窗口 400s：精确 25% (100s) / 50% (200s) / 25% (100s >= 90s)
    g400 = compute_stage_time_guardrails(1000.0, 1400.0, bcfg)
    assert g400.seed_deadline - g400.workflow_start == pytest.approx(100.0)
    assert g400.trace_deadline - g400.workflow_start == pytest.approx(300.0)
    assert g400.audit_reserve_seconds == pytest.approx(100.0)
    assert g400.feedback_deadline < g400.scenario_deadline

    # 2) 中等窗口 300s：Audit 硬性获得 90s（> 25%=75s），Seed <= 25% (75s)，Trace 截至 210s
    g300 = compute_stage_time_guardrails(1000.0, 1300.0, bcfg)
    assert g300.audit_reserve_seconds == pytest.approx(90.0)
    assert g300.seed_deadline - g300.workflow_start <= 75.0 + 1e-6
    assert g300.trace_deadline - g300.workflow_start == pytest.approx(210.0)

    # 3) 紧张窗口 120s（如 21 场景盲测大场景入库后剩余时间）：Audit 拿到 40% (48s >= 25%)，
    #    同时仍给 Seed/Trace 保留 60% (72s) 避免空图饿死
    g120 = compute_stage_time_guardrails(1000.0, 1120.0, bcfg)
    assert g120.audit_reserve_seconds == pytest.approx(48.0)
    assert g120.trace_deadline - g120.workflow_start == pytest.approx(72.0)
    assert g120.seed_deadline - g120.workflow_start == pytest.approx(30.0)
    assert g120.seed_deadline <= g120.trace_deadline <= g120.scenario_deadline


def test_c2_seed_concurrent_waves_single_batch_degradation_and_deterministic_order(tmp_path: Path) -> None:
    """Seed 3 批并发：验证真实并发、工作线程只读工具无锁冲突、单批 429 降级不拖垮其余批次、主线程按序提交。"""
    db_path = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    _build_multi_graph_blind_db(db_path, num_chains=6)

    cfg = AppConfig(
        seed=SeedConfig(batch_size=2, max_context_rounds=1, max_concurrency=3),
        model=ModelConfig(retries=0, backoff_base_seconds=0.0),
    )
    bm = BudgetManager(cfg.budget, cfg.model)

    active_lock = threading.Lock()
    state = {"active": 0, "peak": 0, "context_done": set()}

    def handler(messages: list[dict[str, str]], mt: int, eff: str) -> dict[str, Any]:
        payload = json.loads(messages[-1]["content"])
        cands = payload["candidates"]
        eids = [int(c["edge_id"]) for c in cands]

        with active_lock:
            state["active"] += 1
            state["peak"] = max(state["peak"], state["active"])
        try:
            time.sleep(0.06)
            # 模拟仅含 edge 103 的单个批次持续 429 限流 -> 触发单批降级为 UNCERTAIN，但不阻断其他批次
            if 103 in eids:
                raise _RateLimit429Error("429 simulated single batch throttle")
            # 模拟某批次首轮请求只读工具 get_neighbors（验证工作线程只读连接 + tool_call_sink 单写入者落盘）
            if payload["round"] == 0 and 100 in eids and 100 not in state["context_done"]:
                state["context_done"].add(100)
                return {
                    "decisions": [
                        {
                            "edge_id": c["edge_id"],
                            "verdict": "NEED_CONTEXT" if c["edge_id"] == 100 else "BENIGN",
                            "confidence": "LOW" if c["edge_id"] == 100 else "MEDIUM",
                            "reason": "check neighbors" if c["edge_id"] == 100 else "benign",
                            "context_queries": (
                                [{"tool": "get_neighbors", "params": {"entity_id": 2, "direction": "out", "limit": 5}}]
                                if c["edge_id"] == 100
                                else []
                            ),
                        }
                        for c in cands
                    ]
                }
            return {
                "decisions": [
                    {
                        "edge_id": c["edge_id"],
                        "verdict": "SUSPICIOUS",
                        "confidence": "HIGH",
                        "reason": f"confirmed suspicious edge {c['edge_id']}",
                        "hypothesis": "suspicious chain",
                        "questions": ["trace chain"],
                    }
                    for c in cands
                ]
            }
        finally:
            with active_lock:
                state["active"] -= 1

    client = ModelClient.from_env(cfg.model, bm, mock_backend=MockModelBackend(handler))
    summary = run_seed_stage(
        db_path,
        run_db,
        model_client=client,
        config=cfg,
        run_id="run-c2-seed-conc",
        feature_version="v3",
        max_candidates=6,
    )

    assert state["peak"] >= 2, f"期望 Seed 多批次并发执行，但 peak={state['peak']}"
    assert summary.total_candidates_evaluated == 6
    assert summary.context_tool_calls >= 1
    assert summary.verdict_counts.get("SUSPICIOUS", 0) >= 2
    assert summary.verdict_counts.get("UNCERTAIN", 0) >= 1  # 单批降级未判 BENIGN

    with RunStore(run_db) as store:
        decs = store.list_decisions("run-c2-seed-conc", stage="seed")
        # 严格按 batch_index 升序提交
        op_keys = [d["operation_key"] for d in decs]
        assert [int(k.split(":")[2]) for k in op_keys] == sorted(int(k.split(":")[2]) for k in op_keys)
        # 工作线程捕获的只读 tool_calls 已由主线程无冲突写入
        tool_logs = store.list_tool_calls("run-c2-seed-conc")
        assert len(tool_logs) == summary.context_tool_calls


def test_c2_trace_pop_distinct_graphs_and_concurrent_execution_no_sqlite_locks(tmp_path: Path) -> None:
    """Trace 弹出互不相同 graph_id 的 K=3 任务并并发检索+推理，主线程单写入者串行提交无锁冲突。"""
    db_path = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    seed_eids, _ = _build_multi_graph_blind_db(db_path, num_chains=4)

    cfg = AppConfig(
        trace=TraceConfig(max_concurrency=3, max_tasks=40, stagnation_rounds=2),
        model=ModelConfig(retries=0, backoff_base_seconds=0.0),
    )
    bm = BudgetManager(cfg.budget, cfg.model)

    with ProvenanceRepository(db_path) as repo, RunStore(run_db) as store:
        store.init_run(
            run_id="run-c2-trace-conc",
            scenario_id="BLIND-C2-UNIT",
            build_id="build-c2-unit",
            feature_version="v3",
            config_hash=cfg.config_hash(),
        )
        for idx, seid in enumerate(seed_eids):
            store.commit_seed_decision(
                run_id="run-c2-trace-conc",
                edge_id=seid,
                verdict="SUSPICIOUS",
                confidence="HIGH",
                priority=90.0 - idx,
                hypothesis="chain",
                support_edge_ids=[],
                questions=["trace"],
                reason="seed",
                detection_basis={},
                model="glm-5.3-flash",
                prompt_version="seed-v2",
                create_trace_tasks=True,
            )

        mgr = TraceStateManager(repo, store, run_id="run-c2-trace-conc", config=cfg.trace)
        popped = mgr.pop_next_tasks(limit=3)
        assert len(popped) == 3
        # 严格互不相同 graph_id
        assert len({t["graph_id"] for t in popped}) == 3
        # 再次弹出只能选出第 4 个未在 RUNNING 的图（绝不重复弹已 RUNNING 的图）
        popped_more = mgr.pop_next_tasks(limit=3)
        assert len(popped_more) == 1
        assert popped_more[0]["graph_id"] not in {t["graph_id"] for t in popped}
        # 恢复全部 RUNNING 以便 TraceAgent.run() 完整跑并发波次
        mgr.recover()

        active_lock = threading.Lock()
        conc_stats = {"active": 0, "peak": 0}

        def trace_handler(messages: list[dict[str, str]], mt: int, eff: str) -> dict[str, Any]:
            payload = json.loads(messages[-1]["content"])
            if "merge_proposals" in payload:
                return {"judgments": []}
            with active_lock:
                conc_stats["active"] += 1
                conc_stats["peak"] = max(conc_stats["peak"], conc_stats["active"])
            try:
                time.sleep(0.05)
                anchor = payload["anchor_edge"]
                cands = payload.get("candidates") or []
                direction = payload["task"]["direction"]
                decs = []
                links = []
                for c in cands[:3]:
                    decs.append(
                        {
                            "edge_id": c["edge_id"],
                            "verdict": "ACCEPT_ATTACK",
                            "confidence": "HIGH",
                            "reason": "linked chain",
                        }
                    )
                    if direction == "forward" and c["time_relation"] in ("AFTER", "SIMULTANEOUS", "OVERLAP"):
                        links.append(
                            {
                                "from_edge_id": anchor["edge_id"],
                                "to_edge_id": c["edge_id"],
                                "type": c["causal_role"],
                                "strength": c["identity_strength"],
                                "evidence_ids": anchor["evidence_physical_ids"][:1],
                                "reason": "causal forward",
                            }
                        )
                return {
                    "decisions": decs,
                    "causal_links": links,
                    "next_queries": [],
                    "unresolved_questions": [],
                }
            finally:
                with active_lock:
                    conc_stats["active"] -= 1

        client = ModelClient.from_env(cfg.model, bm, mock_backend=MockModelBackend(trace_handler))
        agent = TraceAgent(
            repo=repo,
            run_store=store,
            model_client=client,
            config=cfg,
            run_id="run-c2-trace-conc",
            feature_version="v3",
        )
        summary = agent.run(max_steps=12)
        assert summary.stop_reason == "COMPLETE"
        assert conc_stats["peak"] >= 2, f"期望跨子图并发执行 Trace，但 peak={conc_stats['peak']}"
        assert summary.tasks_failed == 0
        assert summary.added_members >= 4
        assert summary.added_links >= 4


def test_c2_workflow_time_guardrail_forces_audit_execution_under_tight_deadline(tmp_path: Path) -> None:
    """时间护栏端到端验证：即使 Trace 任务繁重且耗时不断推进，到达 trace_deadline 后强制停下并把预留窗口交给 Audit。"""
    db_path = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    ckpt_db = tmp_path / "ckpt.sqlite"
    pred_out = tmp_path / "predict.json"
    seed_eids, valid_pids = _build_multi_graph_blind_db(db_path, num_chains=5)

    clock = FakeClock(start=2000.0)
    cfg = AppConfig(
        seed=SeedConfig(batch_size=3, max_concurrency=2),
        trace=TraceConfig(max_concurrency=2, max_tasks=40),
        budget=BudgetConfig(
            global_hard_wall_seconds=3600.0,
            global_soft_wall_seconds=3450.0,
            seed_time_fraction=0.25,
            trace_time_fraction=0.50,
            audit_time_fraction=0.25,
            min_audit_reserve_seconds=90.0,
            max_audit_reserve_fraction=0.40,
            min_call_headroom_seconds=5.0,
        ),
        model=ModelConfig(retries=0, backoff_base_seconds=0.0),
    )
    bm = BudgetManager(cfg.budget, cfg.model, clock=clock)
    audit_enter_remaining: list[float] = []
    scenario_deadline = clock() + 120.0  # total_avail=120s -> audit_reserve=48s, trace_deadline=2072s

    def wf_handler(messages: list[dict[str, str]], mt: int, eff: str) -> dict[str, Any]:
        payload = json.loads(messages[-1]["content"])
        if "deterministic_findings" in payload:
            audit_enter_remaining.append(scenario_deadline - clock())
            clock.advance(15.0)
            g_list = payload.get("graphs") or []
            steps = []
            issues = []
            for idx, g in enumerate(g_list[:2], start=1):
                for m in g.get("members") or []:
                    if m["role"] in ("ATTACK", "DEFER"):
                        if m["role"] == "DEFER":
                            issues.append(
                                {
                                    "type": "CONFIRMED_ATTACK",
                                    "severity": "HIGH",
                                    "graph_id": g["graph_id"],
                                    "edge_ids": [m["edge_id"]],
                                    "evidence_ids": m["evidence_physical_ids"][:1],
                                    "reason": "confirmed malicious launch",
                                    "action": "PROMOTE_TO_ATTACK",
                                    "query": {},
                                }
                            )
                        steps.append(
                            {
                                "step_id": f"S{idx}",
                                "tactic": "TA0002",
                                "edge_ids": [m["edge_id"]],
                                "evidence_ids": m["evidence_physical_ids"][:1],
                                "confidence": "HIGH",
                                "description": "malicious binary execution",
                            }
                        )
                        break
            return {
                "verdict": "PASS",
                "summary": "audited within reserved window",
                "issues": issues,
                "attack_steps": steps,
                "unresolved_questions": [],
            }
        if "merge_proposals" in payload:
            return {"judgments": []}
        if "anchor_edge" in payload:
            # 模拟并发波次中单次调用消耗 10s 墙钟时间（2 并发合计 20s），触发 trace_deadline 护栏
            clock.advance(10.0)
            cands = payload.get("candidates") or []
            return {
                "decisions": [
                    {
                        "edge_id": c["edge_id"],
                        "verdict": "ACCEPT_ATTACK",
                        "confidence": "HIGH",
                        "reason": "trace hit",
                    }
                    for c in cands[:2]
                ],
                "causal_links": [],
                "next_queries": [],
                "unresolved_questions": [],
            }
        # Seed 调用消耗 12s
        clock.advance(12.0)
        return {
            "decisions": [
                {
                    "edge_id": c["edge_id"],
                    "verdict": "SUSPICIOUS" if c["edge_id"] in seed_eids else "BENIGN",
                    "confidence": "HIGH",
                    "reason": "seed hit",
                    "hypothesis": "chain",
                    "questions": ["trace"],
                }
                for c in payload.get("candidates") or []
            ]
        }

    client = ModelClient.from_env(cfg.model, bm, mock_backend=MockModelBackend(wf_handler), clock_fn=clock)
    final_state = run_scenario_workflow(
        db_path,
        run_db,
        ckpt_db,
        model_client=client,
        run_id="wf-c2-guardrail",
        config=cfg,
        feature_version="v3",
        max_seed_candidates=12,
        max_trace_steps=40,
        scenario_deadline=scenario_deadline,
        prediction_output_path=pred_out,
        valid_physical_ids=valid_pids,
        clock=clock,
    )

    stats = final_state["stats"]
    assert stats["audit_model_calls"] >= 1, "时间护栏必须强制保障 Audit Agent 至少执行 1 次"
    # Audit 至少获得 >= 25% 剩余窗口（30s+）；Mock 未按真实并发时钟折半时仍远高于 30s
    assert audit_enter_remaining and audit_enter_remaining[0] >= 30.0
    assert stats["time_guardrails"]["audit_reserve_seconds"] == pytest.approx(48.0)
    # 校验传给 Trace 底层 HTTP 请求的 timeout_seconds 严格受 trace_deadline 封顶，绝不侵入 Audit 窗口
    trace_calls = [
        c for c in client._backend.calls  # type: ignore[union-attr]
        if "anchor_edge" in json.loads(c["messages"][-1]["content"])
    ]
    assert trace_calls
    assert all(c["timeout_seconds"] <= 72.0 for c in trace_calls)
    assert pred_out.is_file()
    pred = json.loads(pred_out.read_text(encoding="utf-8"))
    assert pred["ta_physical_ids"]
    assert pred["physical_id_set"]


def test_c2_audit_concurrent_multi_batch_deterministic_merge(tmp_path: Path) -> None:
    """超过单批子图上限时，Audit Agent 多批次受控并发调用模型并按批序确定性合并。"""
    db_path = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    seed_eids, valid_pids = _build_multi_graph_blind_db(db_path, num_chains=5)

    cfg = AppConfig(
        audit=AuditConfig(graphs_per_batch=2, max_batches_per_round=6, max_concurrency=2),
        model=ModelConfig(retries=0, backoff_base_seconds=0.0),
    )
    bm = BudgetManager(cfg.budget, cfg.model)

    active_lock = threading.Lock()
    conc = {"active": 0, "peak": 0}

    def audit_handler(messages: list[dict[str, str]], mt: int, eff: str) -> dict[str, Any]:
        payload = json.loads(messages[-1]["content"])
        with active_lock:
            conc["active"] += 1
            conc["peak"] = max(conc["peak"], conc["active"])
        try:
            time.sleep(0.05)
            b_idx = payload["coverage"]["batch_index"]
            g = payload["graphs"][0]
            m = g["members"][0]
            return {
                "verdict": "PASS",
                "summary": f"batch-{b_idx}",
                "issues": [],
                "attack_steps": [
                    {
                        "step_id": "S1",
                        "tactic": "TA0002",
                        "edge_ids": [m["edge_id"]],
                        "evidence_ids": m["evidence_physical_ids"][:1],
                        "confidence": "HIGH",
                        "description": f"batch {b_idx} step",
                    }
                ],
                "unresolved_questions": [],
            }
        finally:
            with active_lock:
                conc["active"] -= 1

    client = ModelClient.from_env(cfg.model, bm, mock_backend=MockModelBackend(audit_handler))
    with ProvenanceRepository(db_path) as repo, RunStore(run_db) as store:
        store.init_run(
            run_id="run-c2-aud-conc",
            scenario_id="BLIND-C2-UNIT",
            build_id="build-c2-unit",
            feature_version="v3",
            config_hash=cfg.config_hash(),
        )
        for idx, seid in enumerate(seed_eids):
            gid, _ = store.commit_seed_decision(
                run_id="run-c2-aud-conc",
                edge_id=seid,
                verdict="SUSPICIOUS",
                confidence="HIGH",
                priority=90.0 - idx,
                hypothesis="h",
                support_edge_ids=[],
                questions=[],
                reason="seed",
                detection_basis={},
                model="glm-5.3-flash",
                prompt_version="seed-v2",
                create_trace_tasks=True,
            )
            assert gid is not None
            store.apply_audit_member_role(
                run_id="run-c2-aud-conc",
                graph_id=gid,
                edge_id=seid,
                new_role="ATTACK",
                reason="confirmed",
            )

        det = DeterministicAuditor(
            repo, store, run_id="run-c2-aud-conc", config=cfg.audit, feature_version="v3", valid_physical_ids=valid_pids
        ).audit(audit_round=1, persist=True)
        agent = AuditAgent(
            repo=repo,
            run_store=store,
            model_client=client,
            config=cfg,
            run_id="run-c2-aud-conc",
            feature_version="v3",
            valid_physical_ids=valid_pids,
        )
        record, apply_res = agent.run_audit_round(
            det_report=det,
            remaining_calls=10,
            seen_requery_keys=set(),
            seen_reseed_keys=set(),
        )

    assert conc["peak"] >= 2, f"期望 Audit 多批次并发执行，但 peak={conc['peak']}"
    assert record.model_calls == 3  # 5 graphs / 2 per batch = 3 batches
    assert record.summary == "batch-0; batch-1; batch-2"  # 严格按批次序合并
    assert len(apply_res.attack_steps) == 3


def test_c2_pass2_snapshot_dominance_never_downgrades_audited_ta() -> None:
    """二轮快照防护：禁止用无 TA 或审计异常的二轮降级结果覆盖首轮已审计含 TA 快照。"""
    from submission_agent.provenance.models import Prediction
    from submission_agent.provenance.scheduler import _should_upgrade_snapshot

    pass1 = Prediction(
        ta_physical_ids={"TA0002": ["pr-1"], "TA0011": ["pr-2"]},
        physical_id_set=["pr-1", "pr-2"],
    )
    degraded_no_ta = Prediction(
        ta_physical_ids={},
        physical_id_set=["pr-1", "pr-2", "pr-3"],
    )
    degraded_err = Prediction(
        ta_physical_ids={"TA0002": ["pr-1"], "TA0011": ["pr-2"]},
        physical_id_set=["pr-1", "pr-2", "pr-3"],
    )
    strictly_better = Prediction(
        ta_physical_ids={"TA0002": ["pr-1"], "TA0005": ["pr-3"], "TA0011": ["pr-2"]},
        physical_id_set=["pr-1", "pr-2", "pr-3"],
    )

    assert _should_upgrade_snapshot(pass1, degraded_no_ta, new_stop_reason="TRACE_TIME_GUARDRAIL") is False
    assert _should_upgrade_snapshot(pass1, degraded_err, new_stop_reason="AUDIT_MODEL_ERROR:timeout") is False
    assert _should_upgrade_snapshot(pass1, strictly_better, new_stop_reason="COMPLETE") is True


def test_c2_model_client_unbounded_default_and_lifts_max_tokens_on_truncation() -> None:
    """默认不设客户端 max_tokens 上限；若显式设限触发 length 截断，重试自动解除上限。"""
    cfg = AppConfig(model=ModelConfig(retries=2, backoff_base_seconds=0.0))
    bm = BudgetManager(cfg.budget, cfg.model)
    seen_max_tokens: list[int | None] = []

    def trunc_handler(_msgs: list[dict[str, str]], mt: int | None, _eff: str) -> RawBackendReply:
        seen_max_tokens.append(mt)
        if mt is not None and mt < 4800:
            return RawBackendReply(
                content='{"verdict": "PASS", "summary": "truncated...',
                prompt_tokens=100,
                completion_tokens=mt,
                reasoning_tokens=120,
                usage_complete=True,
                finish_reason="length",
            )
        return RawBackendReply(
            content='{"verdict": "PASS", "summary": "complete"}',
            prompt_tokens=100,
            completion_tokens=420,
            reasoning_tokens=120,
            usage_complete=True,
            finish_reason="stop",
        )

    client = ModelClient.from_env(cfg.model, bm, mock_backend=MockModelBackend(trunc_handler))
    # 1) 默认调用不传 max_tokens（None）
    resp_default = client.complete_json(
        scenario="BLIND-UNBOUNDED",
        messages=[{"role": "user", "content": "audit"}],
    )
    assert resp_default.ok is True
    assert seen_max_tokens == [None]

    # 2) 若显式传入较小的 max_tokens 触发 length 截断，重试自动解除上限为 None
    seen_max_tokens.clear()
    resp = client.complete_json(
        scenario="BLIND-TRUNC",
        messages=[{"role": "user", "content": "audit"}],
        max_tokens=2400,
    )
    assert resp.ok is True
    assert resp.parsed == {"verdict": "PASS", "summary": "complete"}
    assert seen_max_tokens == [2400, None]
    assert resp.usage.api_calls == 2
    assert resp.usage.usage_complete is True


