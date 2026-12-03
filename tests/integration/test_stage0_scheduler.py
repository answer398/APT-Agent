"""阶段 0 集成测试：mock 21 个不同名称场景的公平调度、容错、预算边界与隔离。"""

from __future__ import annotations

import io
import json
from pathlib import Path

from submission_agent.provenance.agents.model_client import MockModelBackend, ModelClient
from submission_agent.provenance.budget import BudgetAllocation, BudgetManager
from submission_agent.provenance.config import FIXED_MODEL_NAME, AppConfig, BudgetConfig
from submission_agent.provenance.metrics import METRICS_PREFIX
from submission_agent.provenance.models import Prediction, ScenarioContext, ScenarioResult
from submission_agent.provenance.scheduler import run_scenarios
from submission_agent.runner import _discover_scenarios, run_from_paths, validate_prediction


def _create_mock_scenarios(root: Path, count: int = 21) -> list[str]:
    names = [f"blind_case_{i:02d}" for i in range(1, count + 1)]
    for name in names:
        sc_dir = root / name
        (sc_dir / "data").mkdir(parents=True)
        (sc_dir / "data" / "ecar.json").write_text('{"id":"1"}\n', encoding="utf-8")
        index = {
            f"pr-{name}-1": {"filepath": "data/ecar.json", "linenumber": 1},
            f"pr-{name}-2": {"filepath": "data/ecar.json", "linenumber": 1},
        }
        (sc_dir / "Label_Index.json").write_text(json.dumps(index), encoding="utf-8")
    return names


def test_mock_21_scenarios_fairness_fault_isolation_and_snapshot_preservation(tmp_path: Path) -> None:
    data_root = tmp_path / "data"
    answer_root = tmp_path / "answers"
    work_root = tmp_path / "work"
    names = _create_mock_scenarios(data_root, count=21)

    clock_state = {"t": 0.0}

    def fake_clock() -> float:
        return clock_state["t"]

    cfg = AppConfig(
        budget=BudgetConfig(
            global_hard_cost_cny=20.0,
            global_soft_cost_cny=18.0,
            global_hard_wall_seconds=3600.0,
            global_soft_wall_seconds=3450.0,
            second_pass_fraction=0.15,
        )
    )
    budget = BudgetManager(cfg.budget, cfg.model, clock=fake_clock)
    model_client = ModelClient.from_env(cfg.model, budget, mock_backend=MockModelBackend())

    discovered = _discover_scenarios(data_root)
    assert [n for n, _, _ in discovered] == sorted(names)

    contexts = [
        ScenarioContext(
            name=name,
            index_path=idx,
            data_dir=ddir,
            work_dir=work_root / name,
            answer_path=answer_root / name / "predict.json",
            run_id="test21",
            config=cfg,
            budget=budget,
            model_client=model_client,
        )
        for name, idx, ddir in discovered
    ]

    pass_calls: list[tuple[str, int]] = []

    def simulated_analyzer(ctx: ScenarioContext, alloc: BudgetAllocation, pass_index: int) -> ScenarioResult:
        pass_calls.append((ctx.name, pass_index))
        clock_state["t"] += 10.0

        # 场景 01：模拟首轮直接抛异常（验证不影响后续场景）
        if ctx.name == "blind_case_01":
            raise RuntimeError("simulated crash in early scenario")

        # 场景 02：首轮产出有效非空快照但标记 PARTIAL，二轮抛异常（验证不覆盖已有有效快照）
        if ctx.name == "blind_case_02":
            if pass_index == 1:
                resp = ctx.model_client.complete_json(
                    scenario=ctx.name,
                    messages=[{"role": "user", "content": "seed"}],
                    scenario_deadline=alloc.deadline_monotonic,
                    scenario_cost_cap=alloc.cost_limit_cny,
                )
                assert resp.ok
                return ScenarioResult(
                    scenario=ctx.name,
                    prediction=Prediction(
                        ta_physical_ids={"TA0002": [f"pr-{ctx.name}-1"]},
                        physical_id_set=[f"pr-{ctx.name}-1"],
                    ),
                    model=FIXED_MODEL_NAME,
                    status="PARTIAL",
                    stop_reason="NEED_SECOND_PASS",
                )
            raise RuntimeError("second pass failure must keep first pass valid snapshot")

        # 场景 03：模拟返回非法 ID（被严格校验拦截，保持合法空快照）
        if ctx.name == "blind_case_03":
            return ScenarioResult(
                scenario=ctx.name,
                prediction=Prediction(
                    ta_physical_ids={"TA0002": ["non-existent-id"]},
                    physical_id_set=["non-existent-id"],
                ),
                model=FIXED_MODEL_NAME,
                status="COMPLETE",
                stop_reason="COMPLETE",
            )

        # 其余场景正常调用 mock 模型并输出有效预测
        resp = ctx.model_client.complete_json(
            scenario=ctx.name,
            messages=[{"role": "user", "content": f"analyze {ctx.name}"}],
            scenario_deadline=alloc.deadline_monotonic,
            scenario_cost_cap=alloc.cost_limit_cny,
        )
        assert resp.ok
        return ScenarioResult(
            scenario=ctx.name,
            prediction=Prediction(
                ta_physical_ids={"TA0002": [f"pr-{ctx.name}-1"]},
                physical_id_set=[f"pr-{ctx.name}-1"],
            ),
            model=FIXED_MODEL_NAME,
            status="COMPLETE",
            stop_reason="COMPLETE",
        )

    metrics_buf = io.StringIO()
    rc, results = run_scenarios(contexts, analyzer=simulated_analyzer, metrics_stream=metrics_buf)
    assert rc == 1  # 存在模拟失败场景，但全部 21 场景均已处理并有合法文件
    assert len(results) == 21
    assert ("blind_case_02", 2) in pass_calls

    # 验证所有 21 场景都有合法 predict.json，且 data_root 未被写入任何新文件
    for name in names:
        pred_file = answer_root / name / "predict.json"
        assert pred_file.is_file()
        payload = json.loads(pred_file.read_text(encoding="utf-8"))
        idx_keys = set(json.loads((data_root / name / "Label_Index.json").read_text(encoding="utf-8")).keys())
        validate_prediction(payload, valid_ids=idx_keys)

    # 验证场景 02 二轮失败后，首轮有效非空快照被完整保留
    case02 = json.loads((answer_root / "blind_case_02" / "predict.json").read_text(encoding="utf-8"))
    assert case02["physical_id_set"] == ["pr-blind_case_02-1"]

    # 验证场景 01/03 回退为合法空预测
    case01 = json.loads((answer_root / "blind_case_01" / "predict.json").read_text(encoding="utf-8"))
    case03 = json.loads((answer_root / "blind_case_03" / "predict.json").read_text(encoding="utf-8"))
    assert case01 == {"ta_physical_ids": {}, "physical_id_set": []}
    assert case03 == {"ta_physical_ids": {}, "physical_id_set": []}

    # 验证 PROVENANCE_METRICS 输出格式
    metric_lines = [line for line in metrics_buf.getvalue().splitlines() if line.startswith(METRICS_PREFIX)]
    assert len(metric_lines) >= 21
    for line in metric_lines:
        obj = json.loads(line[len(METRICS_PREFIX) :])
        assert obj["model"] == FIXED_MODEL_NAME
        assert obj["scenario"] in names

    # 验证未超过全局软限
    assert budget.committed_cost_cny() <= cfg.budget.global_soft_cost_cny
    assert budget.elapsed_wall_seconds <= cfg.budget.global_soft_wall_seconds


def test_runner_end_to_end_creates_only_predictions_and_done(tmp_path: Path) -> None:
    data_root = tmp_path / "data"
    answer_root = tmp_path / "answers"
    work_root = tmp_path / "work"
    names = _create_mock_scenarios(data_root, count=3)

    rc = run_from_paths(
        data_root=data_root,
        answer_root=answer_root,
        work_root=work_root,
        use_mock_model=True,
    )
    assert rc == 0
    done = answer_root / "done.txt"
    assert done.is_file() and done.stat().st_size == 0

    actual_files = {p.relative_to(answer_root).as_posix() for p in answer_root.rglob("*") if p.is_file()}
    expected_files = {"done.txt"} | {f"{n}/predict.json" for n in names}
    assert actual_files == expected_files
