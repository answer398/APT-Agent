#!/usr/bin/env python3
"""本地 Python 不限时全链路端到端基线脚本（不构建 Docker，不修改业务代码）。

用于 C1—C3 优化前采集完整基线产物与各环节量化指标：
- 仅暴露各场景 data/ 与 Label_Index.json（不触碰 Label.json）
- 保持 default.yaml 全部业务与费用配置不变，仅解除墙钟 deadline 限制以确保完整跑完 Seed/Trace/Audit/Export
- 保留全部工作产物（provenance.sqlite、run.sqlite、audit.json、attack_graph.json、predict.json）
- 运行结束后在宿主机调用官方 scoring/score_predictions_v2.py 与 scripts/diagnose_e2e.py
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import sys
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.diagnose_e2e import diagnose_e2e_run
from scripts.e2e_train import FIELDS, attach_metrics, load_metrics, score_one, show
from submission_agent.provenance.agents.model_client import ModelClient
from submission_agent.provenance.budget import BudgetAllocation, BudgetManager
from submission_agent.provenance.config import FIXED_MODEL_NAME, load_config
from submission_agent.provenance.metrics import emit_metrics
from submission_agent.provenance.models import ScenarioContext, empty_prediction
from submission_agent.provenance.scheduler import (
    default_analyze_scenario,
    load_valid_physical_ids,
    validate_prediction_strict,
    write_prediction_atomic,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=PROJECT_ROOT / ".local-output" / "baseline_pre_opt",
        help="保留本次基线产物的目录",
    )
    parser.add_argument(
        "--scenario",
        action="append",
        choices=["A1", "A2", "A3"],
        help="指定场景子集；默认 A1 A2 A3 全部",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="运行前清空 --output-dir 目录下的旧产物",
    )
    args = parser.parse_args()

    names = list(dict.fromkeys(args.scenario or ["A1", "A2", "A3"]))
    out = args.output_dir.resolve()
    if args.clean and out.exists():
        shutil.rmtree(out)
    answers = out / "answers"
    work = out / "work"
    reports = out / "scores"
    input_view = out / "input_view"
    for d in (answers, work, reports, input_view):
        d.mkdir(parents=True, exist_ok=True)

    # 构造严格隔离的只读视图（仅链接 data/ 与 Label_Index.json，不含 Label.json）
    for name in names:
        src = PROJECT_ROOT / "data" / "train" / name
        dst = input_view / name
        dst.mkdir(parents=True, exist_ok=True)
        for entry in ("data", "Label_Index.json"):
            link = dst / entry
            if not link.exists():
                link.symlink_to(src / entry)

    cfg = load_config()
    # 仅在本地不限预算基线测试中放开费用、时间与单场景调用次数上限（不修改生产 config.py 硬约束）
    cfg.budget.max_model_calls_per_scenario = 10000
    object.__setattr__(cfg.budget, "global_hard_cost_cny", 1_000_000.0)
    object.__setattr__(cfg.budget, "global_soft_cost_cny", 1_000_000.0)
    object.__setattr__(cfg.budget, "global_hard_wall_seconds", 1_000_000.0)
    object.__setattr__(cfg.budget, "global_soft_wall_seconds", 1_000_000.0)
    run_id = "baseline_pre_opt"
    budget = BudgetManager(cfg.budget, cfg.model, clock=lambda: 0.0, run_id=run_id)
    model_client = ModelClient.from_env(cfg.model, budget, use_mock=False)
    if not model_client.is_available:
        print(f"[baseline] 模型不可用: {model_client.unavailable_reason}", file=sys.stderr)
        return 1

    log_path = out / "container.log"
    t_wall_start = time.monotonic()
    stage_detail: dict[str, Any] = {}

    with log_path.open("w", encoding="utf-8") as log_f:
        log_f.write(
            f"[baseline] local_python no_deadline no_budget_cap scenarios={names} model={FIXED_MODEL_NAME}\n"
        )
        log_f.flush()

        for name in names:
            ans_path = answers / name / "predict.json"
            write_prediction_atomic(ans_path, empty_prediction())
            ctx = ScenarioContext(
                name=name,
                index_path=input_view / name / "Label_Index.json",
                data_dir=input_view / name / "data",
                work_dir=work / name,
                answer_path=ans_path,
                run_id=run_id,
                config=cfg,
                budget=budget,
                model_client=model_client,
            )
            alloc = BudgetAllocation(
                scenario=name,
                pass_index=1,
                cost_limit_cny=1_000_000.0,
                wall_limit_seconds=86400.0,
                deadline_monotonic=time.monotonic() + 86400.0,
                max_model_calls=10000,
            )
            msg = f"[baseline] >>> 开始场景 {name} (time={time.strftime('%H:%M:%S')})"
            print(msg, flush=True)
            log_f.write(msg + "\n")
            log_f.flush()

            valid_ids = load_valid_physical_ids(ctx.index_path)
            res = default_analyze_scenario(ctx, alloc, pass_index=1)
            checked = validate_prediction_strict(res.prediction, valid_ids)
            write_prediction_atomic(ans_path, checked)
            emit_metrics(res, stream=log_f)
            emit_metrics(res, stream=sys.stderr)

            stage_detail[name] = {
                "status": res.status,
                "stop_reason": res.stop_reason,
                "elapsed_seconds": res.elapsed_seconds,
                "stage_seconds": res.stage_seconds,
                "model_calls": res.model_calls,
                "input_tokens": res.input_tokens,
                "output_tokens": res.output_tokens,
                "reasoning_tokens": res.reasoning_tokens,
                "usage_complete": res.usage_complete,
            }
            done_msg = (
                f"[baseline] <<< 完成场景 {name}: status={res.status} stop={res.stop_reason} "
                f"elapsed={res.elapsed_seconds:.1f}s stages={res.stage_seconds} calls={res.model_calls}"
            )
            print(done_msg, flush=True)
            log_f.write(done_msg + "\n")
            log_f.flush()

    (answers / "done.txt").write_text("", encoding="utf-8")
    wall = time.monotonic() - t_wall_start

    # 官方评分与汇总（完全复用 e2e_train.py 逻辑）
    metrics = load_metrics(log_path, names)
    rows = []
    for name in names:
        row = score_one(PROJECT_ROOT, name, answers / name / "predict.json", reports)
        attach_metrics(row, metrics.get(name, {}))
        rows.append(row)

    costs = [r["known_cost_cny"] for r in rows if r["known_cost_cny"] is not None]
    usage_complete = all(r["usage_complete"] is True for r in rows)

    def sum_known(key: str) -> Any:
        vals = [r[key] for r in rows if r[key] is not None]
        return sum(vals) if vals else None

    summary = {
        "mode": "local_python_no_deadline_baseline",
        "model": FIXED_MODEL_NAME,
        "scenarios": names,
        "mean_score": sum(r["total_score"] for r in rows) / len(rows),
        "mean_subscores": {
            k: sum(r[k] for r in rows) / len(rows)
            for k in ("ta_score_30", "id_score_20", "step_score_50")
        },
        "container_seconds": round(wall, 3),
        "build_seconds": 0.0,
        "returncode": 0,
        "timed_out": False,
        "done_ok": True,
        "unexpected_answer_files": [],
        "budget_cny": cfg.budget.global_hard_cost_cny,
        "deadline_seconds": None,
        "usage_complete": usage_complete,
        "known_cost_cny": round(sum(costs), 6) if costs else None,
        "input_tokens_known": sum_known("input_tokens"),
        "output_tokens_known": sum_known("output_tokens"),
        "model_calls_known": sum_known("model_calls"),
        "config_hash": cfg.config_hash(),
    }

    with (out / "report.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    (out / "report.json").write_text(
        json.dumps({"summary": summary, "scenarios": rows}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    show(rows, summary)
    diag = diagnose_e2e_run(out, project_root=PROJECT_ROOT, work_root=work)
    print(f"\n[baseline] 产物保留在: {out}")
    print(f"[baseline] 诊断报告: {out / 'diagnostics.md'} ({len(diag['scenarios'])} 场景)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
