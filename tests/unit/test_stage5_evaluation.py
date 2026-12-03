"""阶段 5 自动化测试：离线分阶段诊断器、指标解析与调度器二轮快照/耗时保护。"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
from pathlib import Path
from typing import Any

from submission_agent.provenance.agents.model_client import MockModelBackend, ModelClient
from submission_agent.provenance.budget import BudgetAllocation, BudgetManager
from submission_agent.provenance.config import FIXED_MODEL_NAME, AppConfig, BudgetConfig
from submission_agent.provenance.detection.engine import run_rule_detection
from submission_agent.provenance.detection.features import compute_edge_features
from submission_agent.provenance.metrics import METRICS_PREFIX
from submission_agent.provenance.models import (
    Prediction,
    ScenarioContext,
    ScenarioResult,
    empty_prediction,
)
from submission_agent.provenance.scheduler import run_scenarios
from submission_agent.provenance.storage.builder import build_scenario_db
from submission_agent.provenance.storage.run_store import RunStore

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def _load_script_module(name: str, rel_path: str) -> Any:
    path = PROJECT_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_blind_eval_scenario(root: Path) -> tuple[Path, Path, Path]:
    """构造完全脱离 A1—A3 的通用盲测场景（含 ECAR 与独立 Label.json）。"""
    sc_dir = root / "BLIND-E5"
    data_dir = sc_dir / "data" / "srv-eval.corp.local"
    data_dir.mkdir(parents=True)

    ecar_lines = [
        {
            "id": "ev-e5-1",
            "hostname": "srv-eval.corp.local",
            "timestamp": 1717000100000,
            "object": "PROCESS",
            "action": "CREATE",
            "actorID": "proc-parent-1",
            "objectID": "proc-child-1",
            "pid": 4100,
            "ppid": 1200,
            "principal": "CORP\\svc_web",
            "properties": {
                "image_path": "C:\\Windows\\System32\\cmd.exe",
                "parent_image_path": "C:\\inetpub\\w3wp.exe",
                "command_line": "cmd.exe /c powershell -enc SQBFAFgA",
            },
        },
        {
            "id": "ev-e5-2",
            "hostname": "srv-eval.corp.local",
            "timestamp": 1717000105000,
            "object": "FILE",
            "action": "CREATE",
            "actorID": "proc-child-1",
            "objectID": "file-drop-1",
            "pid": 4100,
            "principal": "CORP\\svc_web",
            "properties": {
                "image_path": "C:\\Windows\\System32\\cmd.exe",
                "file_path": "C:\\Users\\Public\\payload.dll",
            },
        },
        {
            "id": "ev-e5-3",
            "hostname": "srv-eval.corp.local",
            "timestamp": 1717000110000,
            "object": "MODULE",
            "action": "LOAD",
            "actorID": "proc-child-1",
            "objectID": "mod-drop-1",
            "pid": 4100,
            "principal": "CORP\\svc_web",
            "properties": {
                "image_path": "C:\\Windows\\System32\\cmd.exe",
                "file_path": "C:\\Users\\Public\\payload.dll",
            },
        },
    ]
    ecar_path = data_dir / "ecar.json"
    ecar_path.write_text(
        "\n".join(json.dumps(x) for x in ecar_lines) + "\n", encoding="utf-8"
    )

    index_doc = {
        "pr-e5-0001": {"filepath": "data/srv-eval.corp.local/ecar.json", "linenumber": 1},
        "pr-e5-0002": {"filepath": "data/srv-eval.corp.local/ecar.json", "linenumber": 2},
        "pr-e5-0003": {"filepath": "data/srv-eval.corp.local/ecar.json", "linenumber": 3},
    }
    index_path = sc_dir / "Label_Index.json"
    index_path.write_text(json.dumps(index_doc, indent=2), encoding="utf-8")

    gold_doc = {
        "ta_physical_ids": {
            "TA0002": ["pr-e5-0001"],
            "TA0003": ["pr-e5-0002", "pr-e5-0003"],
        },
        "physical_id_set": ["pr-e5-0001", "pr-e5-0002", "pr-e5-0003"],
        "storyline_attack_steps": {
            "S1": ["pr-e5-0001"],
            "S2": ["pr-e5-0002", "pr-e5-0003"],
        },
    }
    gold_path = sc_dir / "Label.json"
    gold_path.write_text(json.dumps(gold_doc, indent=2), encoding="utf-8")
    return sc_dir, index_path, gold_path


def test_stage5_offline_diagnose_funnel_and_markdown(tmp_path: Path) -> None:
    diag_mod = _load_script_module("diagnose_e2e_test", "scripts/diagnose_e2e.py")
    sc_dir, index_path, gold_path = _make_blind_eval_scenario(tmp_path)

    build_dir = tmp_path / "build"
    report = build_scenario_db(sc_dir, build_dir, enable_fts5=False, run_benchmark=False)
    assert report.status == "PUBLISHED"
    db_path = build_dir / "provenance.sqlite"
    run_rule_detection(db_path, feature_version="v3", persist=True)
    compute_edge_features(db_path, feature_version="v3", persist=True, top_k_per_relation=0)

    # 构造模拟运行库：边 1 在 ATTACK，边 2 被留在 CONTEXT，边 3 未覆盖
    run_db_path = tmp_path / "run.sqlite"
    with RunStore(run_db_path) as rs:
        rs.init_run(
            run_id="r_e5",
            scenario_id="BLIND-E5",
            build_id=report.build_id,
            feature_version="v3",
            config_hash="cfg",
        )
        gid, _ = rs.commit_seed_decision(
            run_id="r_e5",
            edge_id=1,
            verdict="SUSPICIOUS",
            confidence="HIGH",
            priority=90.0,
            hypothesis="webshell",
            support_edge_ids=[],
            questions=[],
            reason="suspicious spawn",
            detection_basis={},
            model=FIXED_MODEL_NAME,
            prompt_version="seed-v1",
            create_trace_tasks=True,
        )
        assert gid is not None
        with rs._conn:
            rs._conn.execute(
                "INSERT INTO graph_members (graph_id, edge_id, role, confidence, reason) "
                "VALUES (?, ?, 'CONTEXT', 'MEDIUM', 'kept as context');",
                (gid, 2),
            )

    pred_path = tmp_path / "predict.json"
    pred_path.write_text(
        json.dumps(
            {
                "ta_physical_ids": {"TA0002": ["pr-e5-0001"]},
                "physical_id_set": ["pr-e5-0001"],
            }
        ),
        encoding="utf-8",
    )

    diag = diag_mod.diagnose_scenario(
        project_root=PROJECT_ROOT,
        scenario="BLIND-E5",
        gold_path=gold_path,
        index_path=index_path,
        prediction_path=pred_path,
        build_db_path=db_path,
        run_db_path=run_db_path,
        metrics={
            "elapsed_seconds": 12.3,
            "model_calls": 3,
            "input_tokens": 1000,
            "output_tokens": 300,
            "known_cost_cny": 0.00164,
            "stop_reason": "COMPLETE",
        },
    )

    assert diag["official"]["status"] == "ok"
    assert diag["official"]["overall_score_100"] > 0.0
    assert diag["stage1_data"]["gold_raw_coverage"] == 1.0
    assert diag["stage1_data"]["gold_edge_coverage"] == 1.0
    assert diag["stage2_detection"]["candidate_pool_size"] >= 3
    assert diag["stage3_tracing"]["gold_pids_stuck_in_context"] == 1
    assert any("CONTEXT" in b for b in diag["bottlenecks"])

    md = diag_mod.render_markdown_report(
        {
            "mean_score": diag["official"]["overall_score_100"],
            "mean_subscores": {
                "ta_score_30": diag["official"]["ta_score_30"],
                "id_score_20": diag["official"]["id_score_20"],
                "step_score_50": diag["official"]["step_score_50"],
            },
            "container_seconds": 12.3,
            "deadline_seconds": 514,
            "known_cost_cny": 0.00164,
            "usage_complete": True,
            "budget_cny": 2.86,
        },
        [diag],
    )
    assert "BLIND-E5" in md
    assert "分阶段漏斗诊断" in md


def test_stage5_scheduler_second_pass_preserves_nonempty_and_accumulates_stages(tmp_path: Path) -> None:
    sc_dir, index_path, _ = _make_blind_eval_scenario(tmp_path)
    cfg = AppConfig(
        budget=BudgetConfig(
            global_hard_cost_cny=5.0,
            global_soft_cost_cny=4.5,
            global_hard_wall_seconds=600.0,
            global_soft_wall_seconds=540.0,
            second_pass_fraction=0.2,
        )
    )
    clock = {"t": 0.0}
    budget = BudgetManager(cfg.budget, cfg.model, clock=lambda: clock["t"])
    client = ModelClient.from_env(cfg.model, budget, mock_backend=MockModelBackend())
    ctx = ScenarioContext(
        name="BLIND-E5",
        index_path=index_path,
        data_dir=sc_dir / "data",
        work_dir=tmp_path / "work",
        answer_path=tmp_path / "answers" / "BLIND-E5" / "predict.json",
        run_id="r_p2",
        config=cfg,
        budget=budget,
        model_client=client,
    )

    allocs: list[BudgetAllocation] = []

    def analyzer(c: ScenarioContext, alloc: BudgetAllocation, pass_index: int) -> ScenarioResult:
        allocs.append(alloc)
        clock["t"] += 5.0
        resp = c.model_client.complete_json(
            scenario=c.name,
            messages=[{"role": "user", "content": f"pass {pass_index}"}],
            scenario_deadline=alloc.deadline_monotonic,
            scenario_cost_cap=alloc.cost_limit_cny,
        )
        assert resp.ok
        if pass_index == 1:
            return ScenarioResult(
                scenario=c.name,
                prediction=Prediction(
                    ta_physical_ids={"TA0002": ["pr-e5-0001"]},
                    physical_id_set=["pr-e5-0001"],
                ),
                model=FIXED_MODEL_NAME,
                status="PARTIAL",
                stop_reason="MAX_TRACE_STEPS_REACHED",
                stage_seconds={"ingest": 2.0, "seed": 1.0, "trace": 1.5, "audit": 0.5},
            )
        # 模拟二轮返回空预测：不得覆盖首轮已验证的非空快照
        return ScenarioResult(
            scenario=c.name,
            prediction=empty_prediction(),
            model=FIXED_MODEL_NAME,
            status="COMPLETE",
            stop_reason="COMPLETE",
            stage_seconds={"ingest": 0.0, "seed": 0.5, "trace": 1.0, "audit": 0.5},
        )

    buf = io.StringIO()
    rc, results = run_scenarios([ctx], analyzer=analyzer, enable_second_pass=True, metrics_stream=buf)
    assert rc == 0
    assert len(allocs) == 2
    assert allocs[1].cost_limit_cny > allocs[0].cost_limit_cny - 1e-6 or allocs[1].cost_limit_cny > 0

    saved = json.loads(ctx.answer_path.read_text(encoding="utf-8"))
    assert saved["physical_id_set"] == ["pr-e5-0001"]
    assert saved["ta_physical_ids"] == {"TA0002": ["pr-e5-0001"]}

    # 验证阶段耗时正确累加并写入最后一条 PROVENANCE_METRICS
    res = results["BLIND-E5"]
    assert res.stage_seconds["ingest"] == 2.0
    assert res.stage_seconds["seed"] == 1.5
    assert res.stage_seconds["trace"] == 2.5
    assert res.stage_seconds["audit"] == 1.0

    lines = [ln for ln in buf.getvalue().splitlines() if ln.startswith(METRICS_PREFIX)]
    assert len(lines) == 2
    last_m = json.loads(lines[-1][len(METRICS_PREFIX) :])
    assert last_m["stage_seconds"]["trace"] == 2.5


def test_stage5_e2e_train_metrics_parser(tmp_path: Path) -> None:
    e2e_mod = _load_script_module("e2e_train_test", "scripts/e2e_train.py")
    log_path = tmp_path / "container.log"
    m1 = json.dumps(
        {
            "scenario": "A1",
            "model": "glm-5.3-flash",
            "status": "PARTIAL",
            "elapsed_seconds": 10.0,
            "stage_seconds": {"ingest": 4.0, "seed": 2.0, "trace": 3.0, "audit": 1.0},
            "model_calls": 4,
            "input_tokens": 1000,
            "output_tokens": 200,
            "reasoning_tokens": 50,
            "usage_complete": True,
            "stop_reason": "PARTIAL",
        }
    )
    m2 = json.dumps(
        {
            "scenario": "A1",
            "model": "glm-5.3-flash",
            "status": "COMPLETE",
            "elapsed_seconds": 15.5,
            "stage_seconds": {"ingest": 4.0, "seed": 3.0, "trace": 6.0, "audit": 2.5},
            "model_calls": 6,
            "input_tokens": 1500,
            "output_tokens": 350,
            "reasoning_tokens": 70,
            "usage_complete": True,
            "stop_reason": "COMPLETE",
        }
    )
    log_path.write_text(
        f"noise line\nPROVENANCE_METRICS {m1}\nPROVENANCE_METRICS {m2}\n",
        encoding="utf-8",
    )
    metrics = e2e_mod.load_metrics(log_path, ["A1", "A2"])
    assert "A1" in metrics and "A2" not in metrics
    row = dict.fromkeys(e2e_mod.FIELDS)
    e2e_mod.attach_metrics(row, metrics["A1"])
    assert row["elapsed_seconds"] == 15.5
    assert row["ingest_seconds"] == 4.0
    assert row["trace_seconds"] == 6.0
    assert row["usage_complete"] is True
    assert row["model_status"] == "ok"
    assert abs(row["known_cost_cny"] - ((1500 * 0.8 + 350 * 2.8) / 1_000_000)) < 1e-12
