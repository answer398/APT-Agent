"""通用架构回归单元测试：专职 LLM TA 标注器、导出战术-关系亲和度、非 TERMINATE 种子证实与已知跳过防停滞。"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from submission_agent.provenance.agents.model_client import MockModelBackend, ModelClient
from submission_agent.provenance.agents.ta_tagger import TaTaggerAgent, load_ta_tagger_prompt
from submission_agent.provenance.audit.deterministic import DeterministicAuditor
from submission_agent.provenance.audit.exporter import StorylineExporter
from submission_agent.provenance.budget import BudgetManager
from submission_agent.provenance.config import FIXED_MODEL_NAME, AppConfig, ExportConfig, TraceConfig
from submission_agent.provenance.storage.db import init_schema
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.tracing.state_manager import (
    CausalLinkInput,
    MemberDecisionInput,
    NextTaskInput,
    TraceStateManager,
)


def _build_minimal_fact_db(db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    init_schema(conn, enable_fts5=False)
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('scenario_id', 'SIM-GEN'), ('build_id', 'b-gen');"
        )
        ents = [
            (1, "HOST", "host:srv-gen-01", "srv-gen-01", "{}"),
            (2, "USER", "user:op1", "op1", "{}"),
            (3, "PROCESS", "proc:srv-gen-01:100", "/usr/bin/app_loader", "{}"),
            (4, "FILE", "file:srv-gen-01:/opt/app/helper.dll", "/opt/app/helper.dll", "{}"),
            (5, "PROCESS", "proc:srv-gen-01:101", "/bin/sh", "{}"),
            (6, "FILE", "file:srv-gen-01:/tmp/stage.sh", "/tmp/stage.sh", "{}"),
            (7, "SESSION", "sess:srv-gen-01:s1", "sess-1", "{}"),
            (8, "PROCESS", "proc:srv-gen-01:102", "/usr/local/bin/custom_ctl", "{}"),
            (9, "PROCESS", "proc:srv-gen-01:103", "PROCESS_TERMINATE", "{}"),
        ]
        conn.executemany(
            "INSERT INTO entities(entity_id, type, canonical_key, display_name, attrs_json) VALUES (?, ?, ?, ?, ?);",
            ents,
        )
        t0 = 1_700_000_000_000_000
        edges = [
            (101, "LOGIN", 2, 7, t0, "pr-gen-0101", "SYSLOG", "{}"),
            (102, "SPAWN", 3, 5, t0 + 1_000_000, "pr-gen-0102", "ECAR", '{"command_line": "/bin/sh -c /tmp/stage.sh"}'),
            (103, "LOAD_MODULE", 3, 4, t0 + 2_000_000, "pr-gen-0103", "ECAR", '{"file_path": "/opt/app/helper.dll"}'),
            (104, "CREATE_FILE", 5, 6, t0 + 3_000_000, "pr-gen-0104", "ECAR", '{"file_path": "/tmp/stage.sh"}'),
            (105, "SPAWN", 5, 8, t0 + 4_000_000, "pr-gen-0105", "ECAR", '{"command_line": "/usr/local/bin/custom_ctl"}'),
            (106, "TERMINATE", 8, 9, t0 + 5_000_000, "pr-gen-0106", "ECAR", "{}"),
        ]
        for idx, (eid, rel, subj, obj, ts, pid, src, attrs) in enumerate(edges, start=1):
            raw_text = json.dumps({"eid": eid, "rel": rel})
            conn.execute(
                "INSERT INTO raw_evidence(physical_id, filepath, record_index, source, observed_us, "
                "raw_text, raw_hash, parse_status) VALUES (?, 'data/srv-gen-01/log.json', ?, ?, ?, ?, ?, 'OK');",
                (pid, idx, src, ts, raw_text, hashlib.sha256(raw_text.encode()).hexdigest()),
            )
            conn.execute(
                "INSERT INTO edges(edge_id, relation, subject_id, object_id, start_us, end_us, "
                "observed_min_us, observed_max_us, precision_us, host_id, outcome, resolution_status, attrs_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1000, 1, 'success', 'RESOLVED', ?);",
                (eid, rel, subj, obj, ts, ts, ts, ts, attrs),
            )
            conn.execute(
                "INSERT INTO edge_evidence(edge_id, physical_id, role, match_strength) VALUES (?, ?, 'DIRECT', 'STRONG');",
                (eid, pid),
            )
    conn.close()


def _make_fake_client(reply_obj: dict[str, Any]) -> ModelClient:
    def _handler(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return reply_obj

    cfg = AppConfig()
    budget = BudgetManager(cfg.budget, cfg.model)
    return ModelClient.from_env(cfg.model, budget, mock_backend=MockModelBackend(_handler))


def test_ta_tagger_agent_validates_and_strips_out_of_scope_ids(tmp_path: Path) -> None:
    """专职 LLM TA 标注器仅输出已确认 ATTACK 边与合法可导出 physical_id，越界 ID 自动剥离。"""
    prompt_text, prompt_ver = load_ta_tagger_prompt()
    assert prompt_ver == "ta-tagger-v1"
    assert "TA0005" in prompt_text and "TA0112" in prompt_text

    fact_db = tmp_path / "fact.sqlite"
    run_db = tmp_path / "run.sqlite"
    _build_minimal_fact_db(fact_db)

    valid_pids = {f"pr-gen-010{i}" for i in range(1, 7)}
    with ProvenanceRepository(fact_db) as repo, RunStore(run_db) as store:
        store.init_run(run_id="r-ta-1", scenario_id="SIM-GEN", build_id="b-gen", feature_version="v3", config_hash="cfg")
        gid, tasks = store.commit_seed_decision(
            run_id="r-ta-1",
            edge_id=103,
            verdict="SUSPICIOUS",
            confidence="HIGH",
            priority=95.0,
            hypothesis="sideload",
            support_edge_ids=[],
            questions=[],
            reason="seed",
            detection_basis={},
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v5",
            create_trace_tasks=True,
        )
        assert gid is not None and tasks
        mgr = TraceStateManager(repo, store, run_id="r-ta-1")
        mgr.commit_step(
            task_id=tasks[0],
            model=FIXED_MODEL_NAME,
            prompt_version="trace-v7",
            input_refs={},
            output_payload={},
            member_updates=[
                MemberDecisionInput(edge_id=102, role="ATTACK", confidence="HIGH", reason="spawn shell"),
                MemberDecisionInput(edge_id=103, role="ATTACK", confidence="HIGH", reason="sideload dll"),
                MemberDecisionInput(edge_id=104, role="ATTACK", confidence="HIGH", reason="drop stage"),
            ],
            causal_links=[
                CausalLinkInput(
                    from_edge_id=102,
                    to_edge_id=103,
                    link_type="PROCESS_LIFECYCLE",
                    strength="STRONG",
                    evidence_ids=["pr-gen-0102"],
                    reason="exec then load",
                )
            ],
            next_tasks=[],
        )

        det_report = DeterministicAuditor(
            repo, store, run_id="r-ta-1", valid_physical_ids=valid_pids
        ).audit(audit_round=1, persist=False)

        fake_client = _make_fake_client(
            {
                "summary": "DLL 侧载与脚本执行链",
                "tactic_assignments": [
                    {
                        "tactic": "TA0002",
                        "edge_ids": [102, 999999],
                        "evidence_ids": ["pr-gen-0102", "pr-hallucinated"],
                        "confidence": "HIGH",
                        "description": "执行恶意脚本",
                    },
                    {
                        "tactic": "TA0005",
                        "edge_ids": [103, 104],
                        "evidence_ids": ["pr-gen-0103", "pr-gen-0104"],
                        "confidence": "HIGH",
                        "description": "侧载非系统路径 DLL 并写入脚本",
                    },
                ],
            }
        )
        tagger = TaTaggerAgent(
            repo=repo,
            run_store=store,
            model_client=fake_client,
            config=AppConfig(),
            run_id="r-ta-1",
            valid_physical_ids=valid_pids,
        )
        out_json = tmp_path / "ta_tagger.json"
        rec, steps = tagger.run(det_report=det_report, remaining_calls=3, output_path=out_json)
        assert rec.ok is True
        assert out_json.is_file()
        assert steps is not None and len(steps) == 2
        assert steps[0]["edge_ids"] == [102]
        assert steps[0]["evidence_ids"] == ["pr-gen-0102"]
        assert steps[1]["tactic"] == "TA0005"
        assert steps[1]["evidence_ids"] == ["pr-gen-0103", "pr-gen-0104"]


def test_exporter_ta_affinity_and_step_diversity_keeps_load_module_in_ta0005(tmp_path: Path) -> None:
    """即使 LOAD_MODULE 被误同时引用到 TA0002 与 TA0005，战术-关系亲和度与步骤多样性也保障其入选 TA0005 Top-3。"""
    fact_db = tmp_path / "fact.sqlite"
    run_db = tmp_path / "run.sqlite"
    _build_minimal_fact_db(fact_db)
    valid_pids = {f"pr-gen-010{i}" for i in range(1, 7)}

    with ProvenanceRepository(fact_db) as repo, RunStore(run_db) as store:
        store.init_run(run_id="r-exp-aff", scenario_id="SIM-GEN", build_id="b-gen", feature_version="v3", config_hash="cfg")
        gid, tasks = store.commit_seed_decision(
            run_id="r-exp-aff",
            edge_id=103,
            verdict="SUSPICIOUS",
            confidence="HIGH",
            priority=95.0,
            hypothesis="sideload",
            support_edge_ids=[],
            questions=[],
            reason="seed",
            detection_basis={},
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v5",
            create_trace_tasks=True,
        )
        assert gid is not None and tasks
        mgr = TraceStateManager(repo, store, run_id="r-exp-aff")
        mgr.commit_step(
            task_id=tasks[0],
            model=FIXED_MODEL_NAME,
            prompt_version="trace-v7",
            input_refs={},
            output_payload={},
            member_updates=[
                MemberDecisionInput(edge_id=102, role="ATTACK", confidence="HIGH", reason="spawn"),
                MemberDecisionInput(edge_id=103, role="ATTACK", confidence="HIGH", reason="load dll"),
                MemberDecisionInput(edge_id=104, role="ATTACK", confidence="HIGH", reason="drop file"),
                MemberDecisionInput(edge_id=105, role="ATTACK", confidence="HIGH", reason="spawn ctl"),
            ],
            causal_links=[],
            next_tasks=[],
        )
        det_report = DeterministicAuditor(
            repo, store, run_id="r-exp-aff", valid_physical_ids=valid_pids
        ).audit(audit_round=1, persist=False)

        exporter = StorylineExporter(
            repo, store, run_id="r-exp-aff", config=ExportConfig(), valid_physical_ids=valid_pids
        )
        bundle = exporter.build_export_bundle(
            det_report=det_report,
            audit_attack_steps=[
                {
                    "step_id": "S1",
                    "tactic": "TA0002",
                    "edge_ids": [102, 103, 105],
                    "evidence_ids": ["pr-gen-0102", "pr-gen-0103", "pr-gen-0105"],
                    "confidence": "HIGH",
                    "description": "exec",
                },
                {
                    "step_id": "S2",
                    "tactic": "TA0005",
                    "edge_ids": [103],
                    "evidence_ids": ["pr-gen-0103"],
                    "confidence": "HIGH",
                    "description": "dll sideload",
                },
                {
                    "step_id": "S3",
                    "tactic": "TA0005",
                    "edge_ids": [102, 104, 105],
                    "evidence_ids": ["pr-gen-0102", "pr-gen-0104", "pr-gen-0105"],
                    "confidence": "HIGH",
                    "description": "drop & run",
                },
            ],
            persist_selected=False,
        )
        ta5_pids = bundle.prediction.ta_physical_ids.get("TA0005", [])
        assert "pr-gen-0103" in ta5_pids


def test_terminate_cannot_corroborate_defer_seed_and_known_skip_does_not_stagnate(tmp_path: Path) -> None:
    """1) 仅靠 TERMINATE 绝不能把 DEFER 种子晋升为 ATTACK；2) ALL_CANDIDATES_KNOWN 跳过不累计停滞。"""
    fact_db = tmp_path / "fact.sqlite"
    run_db = tmp_path / "run.sqlite"
    _build_minimal_fact_db(fact_db)

    with ProvenanceRepository(fact_db) as repo, RunStore(run_db) as store:
        store.init_run(run_id="r-inv-1", scenario_id="SIM-GEN", build_id="b-gen", feature_version="v3", config_hash="cfg")
        gid, tasks = store.commit_seed_decision(
            run_id="r-inv-1",
            edge_id=105,
            verdict="SUSPICIOUS",
            confidence="MEDIUM",
            priority=80.0,
            hypothesis="check proc",
            support_edge_ids=[],
            questions=[],
            reason="seed",
            detection_basis={},
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v5",
            create_trace_tasks=True,
        )
        assert gid is not None and len(tasks) == 2
        mgr = TraceStateManager(
            repo, store, run_id="r-inv-1", config=TraceConfig(stagnation_rounds=2)
        )
        # 仅关联自身 TERMINATE(106) 并建议 LOGIN backward SESSION_ACTIVITY -> 105 不应被自动证实为 ATTACK，也不应强行翻转为 forward
        res = mgr.commit_step(
            task_id=tasks[0],
            model=FIXED_MODEL_NAME,
            prompt_version="trace-v7",
            input_refs={},
            output_payload={},
            member_updates=[
                MemberDecisionInput(edge_id=106, role="ATTACK", confidence="MEDIUM", reason="term only")
            ],
            causal_links=[
                CausalLinkInput(
                    from_edge_id=105,
                    to_edge_id=106,
                    link_type="PROCESS_LIFECYCLE",
                    strength="STRONG",
                    evidence_ids=["pr-gen-0105"],
                    reason="exit",
                )
            ],
            next_tasks=[
                NextTaskInput(anchor_edge_id=101, direction="backward", template="SESSION_ACTIVITY")
            ],
        )
        members = {m["edge_id"]: m["role"] for m in store.list_graph_members(gid)}
        assert members[105] == "DEFER"
        # 核验 LOGIN backward 在 0 非 TERMINATE ATTACK 边时未被盲目翻转为 forward
        login_tasks = [t for t in store.list_trace_tasks("r-inv-1") if t["anchor_edge_id"] == 101]
        assert login_tasks and login_tasks[0]["direction"] == "backward"
        assert res.stagnation_rounds == 0

        # ALL_CANDIDATES_KNOWN 快速跳过不得增加 stagnation_rounds
        skip_res = mgr.commit_step(
            task_id=tasks[1],
            model=FIXED_MODEL_NAME,
            prompt_version="trace-v7",
            input_refs={},
            output_payload={"skipped_reason": "ALL_CANDIDATES_KNOWN"},
            member_updates=[],
            causal_links=[],
            next_tasks=[],
        )
        assert skip_res.stagnation_rounds == 0
        assert skip_res.graph_status == "ACTIVE"
