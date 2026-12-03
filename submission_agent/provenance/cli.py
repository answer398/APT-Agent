"""阶段调试 CLI（不读取 Label.json，不替代官方 runner 入口）。"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any

from langgraph.checkpoint.sqlite import SqliteSaver

from submission_agent.provenance.config import load_config


def check_environment() -> dict[str, Any]:
    """校验 SQLite 外键、JSON1、FTS5 及 LangGraph SqliteSaver 兼容性。"""
    result: dict[str, Any] = {
        "python_version": sys.version.split()[0],
        "sqlite_version": sqlite3.sqlite_version,
        "foreign_keys": False,
        "json1": False,
        "fts5": False,
        "langgraph_sqlite_checkpointer": False,
    }

    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("PRAGMA foreign_keys=ON;")
        fk = conn.execute("PRAGMA foreign_keys;").fetchone()
        result["foreign_keys"] = bool(fk and fk[0] == 1)

        try:
            row = conn.execute("SELECT json_extract('{\"a\":1}', '$.a');").fetchone()
            result["json1"] = bool(row and row[0] == 1)
        except sqlite3.OperationalError:
            result["json1"] = False

        try:
            conn.execute("CREATE VIRTUAL TABLE _fts5_probe USING fts5(content);")
            result["fts5"] = True
        except sqlite3.OperationalError:
            result["fts5"] = False
    finally:
        conn.close()

    with tempfile.TemporaryDirectory(prefix="provenance_ckpt_probe_") as tmpdir:
        ckpt_path = Path(tmpdir) / "checkpoints.sqlite"
        with SqliteSaver.from_conn_string(str(ckpt_path)) as saver:
            saver.setup()
            result["langgraph_sqlite_checkpointer"] = ckpt_path.is_file()

    cfg = load_config()
    result["config_version"] = cfg.config_version
    result["config_hash"] = cfg.config_hash()
    result["model"] = cfg.model.name
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m submission_agent.provenance.cli",
        description="攻击日志溯源 Harness 阶段调试 CLI（严禁读取 Label.json）",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("check-env", help="校验 SQLite、LangGraph checkpoint 与默认配置")

    p_inspect = sub.add_parser("inspect", help="阶段 1.1：文件清点、索引加载与逻辑记录计数核对")
    p_inspect.add_argument("--input", type=Path, required=True, help="场景目录（含 data/ 与 Label_Index.json）")
    p_inspect.add_argument("--output", type=Path, default=None, help="inspect_report.json 输出路径")

    p_parse = sub.add_parser("parse-report", help="阶段 1.2：流式语义解析并输出覆盖与缺字段统计")
    p_parse.add_argument("--input", type=Path, required=True, help="场景目录（含 data/ 与 Label_Index.json）")
    p_parse.add_argument("--output", type=Path, default=None, help="parse_report.json 输出路径")

    p_ent = sub.add_parser("entity-report", help="阶段 1.3：实体统一、进程三遍生命周期对齐与统计报告")
    p_ent.add_argument("--input", type=Path, required=True, help="场景目录（含 data/ 与 Label_Index.json）")
    p_ent.add_argument("--output", type=Path, default=None, help="entity_report.json 输出路径")

    p_dedup = sub.add_parser("dedup-report", help="阶段 1.4：行为去重、跨源缝合、高频聚合与统计报告")
    p_dedup.add_argument("--input", type=Path, required=True, help="场景目录（含 data/ 与 Label_Index.json）")
    p_dedup.add_argument("--output", type=Path, default=None, help="dedup_report.json 输出路径")

    p_ingest = sub.add_parser("ingest", help="阶段 1：完整结构化解析、去重缝合并发布只读 provenance.sqlite")
    p_ingest.add_argument("--input", type=Path, required=True, help="场景目录（含 data/ 与 Label_Index.json）")
    p_ingest.add_argument("--work-dir", type=Path, default=None, help="事实库输出目录（默认 .local-output/builds/<场景名>）")
    p_ingest.add_argument("--no-fts5", action="store_true", help="禁用 FTS5 索引（仅用于降级测试）")
    p_ingest.add_argument("--no-benchmark", action="store_true", help="跳过发布后的查询性能抽样基准")

    p_rank = sub.add_parser("rank", help="阶段 2：规则检测与候选排序（阶段 2 实现）")
    p_rank.add_argument("--build", type=Path, required=True, help="阶段 1 事实库目录")

    p_run = sub.add_parser("run", help="运行场景调度器（支持 --mock-model）")
    p_run.add_argument("--data-root", type=Path, required=True, help="包含多个场景的只读根目录")
    p_run.add_argument("--answer-root", type=Path, required=True, help="预测结果输出目录")
    p_run.add_argument("--work-dir", type=Path, default=None, help="工作目录（默认 /tmp/provenance/<run_id>）")
    p_run.add_argument("--config", type=Path, default=None, help="自定义 YAML 配置文件路径")
    p_run.add_argument("--mock-model", action="store_true", help="使用本地 Mock 模型，不调用真实网关")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "check-env":
        report = check_environment()
        print(json.dumps(report, ensure_ascii=False, indent=2))
        ok = report["foreign_keys"] and report["json1"] and report["langgraph_sqlite_checkpointer"]
        return 0 if ok else 1

    if args.command == "inspect":
        from submission_agent.provenance.ingestion.inspector import inspect_scenario

        _, report = inspect_scenario(args.input, output_report_path=args.output)
        summary = {
            "scenario_id": report.scenario_id,
            "status": report.status,
            "index_count": report.index_count,
            "valid_index_count": report.valid_index_count,
            "indexed_file_count": report.indexed_file_count,
            "total_actual_records": report.total_actual_records,
            "bound_physical_id_count": report.bound_physical_id_count,
            "id_mapping_coverage": report.id_mapping_coverage,
            "all_files_count_matched": report.all_files_count_matched,
            "parse_error_count": report.parse_error_count,
            "duplicate_locations": len(report.duplicate_locations),
            "missing_physical_ids": len(report.missing_physical_ids),
            "elapsed_seconds": report.elapsed_seconds,
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0 if report.status == "OK" else 1

    if args.command == "parse-report":
        from submission_agent.provenance.normalization.parsers import parse_scenario_report

        report = parse_scenario_report(args.input, output_report_path=args.output)
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        return 0 if report.by_parse_status.get("ERROR", 0) == 0 else 1

    if args.command == "entity-report":
        from submission_agent.provenance.normalization.entities import resolve_scenario_entities

        _, _, report = resolve_scenario_entities(args.input, output_report_path=args.output)
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        return 0

    if args.command == "dedup-report":
        from submission_agent.provenance.normalization.dedup import dedup_scenario

        _, res = dedup_scenario(args.input, output_report_path=args.output)
        print(json.dumps(res.report.to_dict(), ensure_ascii=False, indent=2))
        return 0 if res.report.physical_id_retention_rate == 1.0 else 1

    if args.command == "ingest":
        from submission_agent.provenance.storage.builder import build_scenario_db

        work_dir = args.work_dir or (Path(".local-output") / "builds" / args.input.resolve().name)
        report = build_scenario_db(
            args.input,
            work_dir,
            enable_fts5=not args.no_fts5,
            run_benchmark=not args.no_benchmark,
        )
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        return 0 if report.status == "PUBLISHED" else 1

    if args.command == "rank":
        print("rank 将在阶段 2 实现。", file=sys.stderr)
        return 2

    if args.command == "run":
        from submission_agent.runner import run_from_paths

        return run_from_paths(
            data_root=args.data_root,
            answer_root=args.answer_root,
            work_root=args.work_dir,
            config_path=args.config,
            use_mock_model=args.mock_model,
        )

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
