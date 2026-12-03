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
    p_ingest.add_argument("--workers", type=int, default=None, help="并发解析进程数（默认按配置自动 min(4, cpu_count)）")

    p_rules = sub.add_parser("detect-rules", help="阶段 2.1：运行通用规则检测并持久化 rule_hits")
    p_rules.add_argument("--build", type=Path, required=True, help="阶段 1 事实库目录或 provenance.sqlite 路径")
    p_rules.add_argument("--rules", type=Path, default=None, help="自定义规则 YAML 路径（默认 rules_v2.yaml）")
    p_rules.add_argument("--feature-version", type=str, default="v3", help="特征/规则结果版本标识")
    p_rules.add_argument("--no-external-kb", action="store_true", help="禁用预编译外部规则与威胁知识库（仅跑核心 YAML 规则）")
    p_rules.add_argument("--no-persist", action="store_true", help="仅评估不写入 rule_hits 表")
    p_rules.add_argument("--output", type=Path, default=None, help="规则检测报告 JSON 输出路径")

    p_feat = sub.add_parser("compute-features", help="阶段 2.2：计算行为签名、稀有度分位数、数值异常与 rank_score")
    p_feat.add_argument("--build", type=Path, required=True, help="阶段 1 事实库目录或 provenance.sqlite 路径")
    p_feat.add_argument("--feature-version", type=str, default="v3", help="特征版本标识")
    p_feat.add_argument("--top-k", type=int, default=20, help="每种关系导出的 Top-K 供人工核验")
    p_feat.add_argument("--no-persist", action="store_true", help="仅计算不写入 edge_features 表")
    p_feat.add_argument("--output", type=Path, default=None, help="特征报告 JSON 输出路径")

    p_rank = sub.add_parser("rank", help="阶段 2.3：多池候选排名、去重合并与覆盖报告（可选重算 2.1/2.2）")
    p_rank.add_argument("--build", type=Path, required=True, help="阶段 1 事实库目录或 provenance.sqlite 路径")
    p_rank.add_argument("--feature-version", type=str, default="v3", help="特征版本标识")
    p_rank.add_argument("--recompute", action="store_true", help="排名前自动重跑阶段 2.1 规则与 2.2 特征")
    p_rank.add_argument("--output-jsonl", type=Path, default=None, help="seed_candidates.jsonl 输出路径")
    p_rank.add_argument("--output-report", type=Path, default=None, help="池覆盖报告 JSON 输出路径")

    p_seed = sub.add_parser("seed", help="阶段 2.4：运行 Seed Agent 研判候选并写入 run.sqlite")
    p_seed.add_argument("--build", type=Path, required=True, help="阶段 1 事实库目录或 provenance.sqlite 路径")
    p_seed.add_argument("--run-db", type=Path, default=None, help="run.sqlite 输出路径（默认 <build目录>/run.sqlite）")
    p_seed.add_argument("--run-id", type=str, default=None, help="运行 ID（默认自动生成）")
    p_seed.add_argument("--feature-version", type=str, default="v1", help="特征版本标识")
    p_seed.add_argument("--max-candidates", type=int, default=48, help="首轮送入 Seed Agent 的最大候选数")
    p_seed.add_argument("--batch-size", type=int, default=None, help="单批送审候选数（默认读取配置 12）")
    p_seed.add_argument("--mock-model", action="store_true", help="使用本地 Mock 模型（不调用真实网关）")
    p_seed.add_argument("--output", type=Path, default=None, help="Seed 运行摘要 JSON 输出路径")

    p_trq = sub.add_parser("trace-query", help="阶段 3.1：关系约束前因/后果单跳检索调试")
    p_trq.add_argument("--build", type=Path, required=True, help="阶段 1 事实库目录或 provenance.sqlite 路径")
    p_trq.add_argument("--edge-id", type=int, required=True, help="锚点 edge_id")
    p_trq.add_argument("--direction", choices=("backward", "forward"), default="backward", help="检索方向")
    p_trq.add_argument("--template", type=str, default=None, help="指定检索模板（默认按关系自动选择）")
    p_trq.add_argument("--limit", type=int, default=25, help="每页最大返回条数")
    p_trq.add_argument("--cursor", type=str, default=None, help="分页游标")

    p_trace = sub.add_parser("trace", help="阶段 3.3：运行 Trace Agent 双向因果溯源并更新 run.sqlite")
    p_trace.add_argument("--build", type=Path, required=True, help="阶段 1 事实库目录或 provenance.sqlite 路径")
    p_trace.add_argument("--run-db", type=Path, required=True, help="已有种子任务的 run.sqlite 路径")
    p_trace.add_argument("--run-id", type=str, required=True, help="对应的 run_id")
    p_trace.add_argument("--feature-version", type=str, default="v1", help="特征版本标识")
    p_trace.add_argument("--max-steps", type=int, default=20, help="本次运行最多执行的 trace 任务数")
    p_trace.add_argument("--mock-model", action="store_true", help="使用本地 Mock 模型（不调用真实网关）")
    p_trace.add_argument("--output", type=Path, default=None, help="Trace 运行摘要 JSON 输出路径")

    p_audit = sub.add_parser("audit-tools", help="阶段 4.1：确定性攻击图审计与原文证据硬校验")
    p_audit.add_argument("--build", type=Path, required=True, help="阶段 1 事实库目录或 provenance.sqlite 路径")
    p_audit.add_argument("--run-db", type=Path, required=True, help="已有图状态的 run.sqlite 路径")
    p_audit.add_argument("--run-id", type=str, required=True, help="对应的 run_id")
    p_audit.add_argument("--feature-version", type=str, default="v1", help="候选覆盖检查的特征版本")
    p_audit.add_argument("--audit-round", type=int, default=1, help="确定性审计轮次（同轮幂等替换）")
    p_audit.add_argument("--index", type=Path, default=None, help="可选 Label_Index.json，用于严格索引归属和位置校验")
    p_audit.add_argument("--stop-reason", type=str, default=None, help="可选运行停止原因（预算/模型降级等）")
    p_audit.add_argument("--no-persist", action="store_true", help="不写入 audit_issues，只输出报告")
    p_audit.add_argument("--output", type=Path, default=None, help="完整内部审计报告 JSON 输出路径")

    p_audit_agent = sub.add_parser("audit", help="阶段 4.2：运行确定性审计 + 独立 Audit Agent 核验并输出 audit.json")
    p_audit_agent.add_argument("--build", type=Path, required=True, help="阶段 1 事实库目录或 provenance.sqlite 路径")
    p_audit_agent.add_argument("--run-db", type=Path, required=True, help="已有图状态的 run.sqlite 路径")
    p_audit_agent.add_argument("--run-id", type=str, required=True, help="对应的 run_id")
    p_audit_agent.add_argument("--feature-version", type=str, default="v1", help="特征版本标识")
    p_audit_agent.add_argument("--audit-round", type=int, default=1, help="审计轮次")
    p_audit_agent.add_argument("--index", type=Path, default=None, help="可选 Label_Index.json，用于索引归属校验")
    p_audit_agent.add_argument("--mock-model", action="store_true", help="使用本地 Mock 模型（不调用真实网关）")
    p_audit_agent.add_argument("--output", type=Path, default=None, help="audit.json 输出路径")

    p_export = sub.add_parser("export", help="阶段 4.3：组织内部攻击故事线并导出严格两字段 predict.json")
    p_export.add_argument("--build", type=Path, required=True, help="阶段 1 事实库目录或 provenance.sqlite 路径")
    p_export.add_argument("--run-db", type=Path, required=True, help="已有审计结果的 run.sqlite 路径")
    p_export.add_argument("--run-id", type=str, required=True, help="对应的 run_id")
    p_export.add_argument("--feature-version", type=str, default="v1", help="特征版本标识")
    p_export.add_argument("--index", type=Path, default=None, help="可选 Label_Index.json，用于严格成员与位置校验")
    p_export.add_argument("--audit-json", type=Path, default=None, help="可选阶段 4.2 audit.json，读取独立攻击步骤")
    p_export.add_argument("--output-prediction", type=Path, required=True, help="正式两字段 predict.json 输出路径")
    p_export.add_argument("--output-attack-graph", type=Path, default=None, help="内部 attack_graph.json 输出路径")

    p_wf = sub.add_parser("workflow", help="阶段 3.4：运行或恢复 LangGraph 阶段 2—4 端到端工作流")
    p_wf.add_argument("--build", type=Path, required=True, help="阶段 1 事实库目录或 provenance.sqlite 路径")
    p_wf.add_argument("--work-dir", type=Path, default=None, help="运行库与 checkpoint 输出目录（默认 <build目录>/workflow）")
    p_wf.add_argument("--run-id", type=str, required=True, help="运行与 LangGraph thread_id")
    p_wf.add_argument("--feature-version", type=str, default="v1", help="特征版本标识")
    p_wf.add_argument("--index", type=Path, default=None, help="可选 Label_Index.json，用于严格索引归属校验")
    p_wf.add_argument("--max-seed-candidates", type=int, default=16, help="首轮送入 Seed Agent 的最大候选数")
    p_wf.add_argument("--max-trace-steps", type=int, default=12, help="溯源最多执行的任务步数")
    p_wf.add_argument("--max-calls", type=int, default=None, help="单场景模型调用保护上限")
    p_wf.add_argument("--resume", action="store_true", help="从已有 checkpoint 断点恢复")
    p_wf.add_argument("--mock-model", action="store_true", help="使用本地 Mock 模型（不调用真实网关）")
    p_wf.add_argument("--output-prediction", type=Path, default=None, help="可选 predict.json 导出路径")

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
            max_workers=args.workers,
        )
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        return 0 if report.status == "PUBLISHED" else 1

    if args.command == "detect-rules":
        from submission_agent.provenance.detection.engine import run_rule_detection

        db_path = args.build / "provenance.sqlite" if args.build.is_dir() else args.build
        _, report = run_rule_detection(
            db_path,
            rules_path=args.rules,
            feature_version=args.feature_version,
            enable_external_kb=False if args.no_external_kb else None,
            persist=not args.no_persist,
            output_report_path=args.output,
        )
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        return 0

    if args.command == "compute-features":
        from submission_agent.provenance.detection.features import compute_edge_features

        db_path = args.build / "provenance.sqlite" if args.build.is_dir() else args.build
        cfg = load_config()
        report = compute_edge_features(
            db_path,
            feature_version=args.feature_version,
            weights=cfg.detection.weights,
            rule_frequency_pivot=cfg.detection.rule_frequency_pivot,
            persist=not args.no_persist,
            top_k_per_relation=args.top_k,
            output_report_path=args.output,
        )
        summary = {
            "scenario_id": report.scenario_id,
            "build_id": report.build_id,
            "feature_version": report.feature_version,
            "total_edges": report.total_edges,
            "rule_hit_edges": report.rule_hit_edges,
            "low_support_edges": report.low_support_edges,
            "numeric_anomaly_edges": report.numeric_anomaly_edges,
            "persisted": report.persisted,
            "elapsed_seconds": report.elapsed_seconds,
            "relations": len(report.by_relation),
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    if args.command == "rank":
        from submission_agent.provenance.detection.engine import run_rule_detection
        from submission_agent.provenance.detection.features import compute_edge_features
        from submission_agent.provenance.detection.ranking import rank_seed_candidates

        db_path = args.build / "provenance.sqlite" if args.build.is_dir() else args.build
        cfg = load_config()
        if args.recompute:
            run_rule_detection(db_path, feature_version=args.feature_version, persist=True)
            compute_edge_features(
                db_path,
                feature_version=args.feature_version,
                weights=cfg.detection.weights,
                rule_frequency_pivot=cfg.detection.rule_frequency_pivot,
                persist=True,
                top_k_per_relation=0,
            )
        _, _, report = rank_seed_candidates(
            db_path,
            feature_version=args.feature_version,
            detection_config=cfg.detection,
            output_jsonl_path=args.output_jsonl,
            output_report_path=args.output_report,
        )
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        return 0

    if args.command == "seed":
        from submission_agent.provenance.agents.model_client import ModelClient
        from submission_agent.provenance.agents.seed import run_seed_stage
        from submission_agent.provenance.budget import BudgetManager

        db_path = args.build / "provenance.sqlite" if args.build.is_dir() else args.build
        run_db_path = args.run_db or (db_path.parent / "run.sqlite")
        cfg = load_config()
        if args.batch_size is not None:
            cfg.seed.batch_size = args.batch_size
        budget = BudgetManager(cfg.budget, cfg.model)
        client = ModelClient.from_env(cfg.model, budget, use_mock=args.mock_model)
        summary = run_seed_stage(
            db_path,
            run_db_path,
            model_client=client,
            config=cfg,
            run_id=args.run_id,
            feature_version=args.feature_version,
            max_candidates=args.max_candidates,
            output_summary_path=args.output,
        )
        print(json.dumps(summary.to_dict(), ensure_ascii=False, indent=2))
        return 0 if summary.stop_reason in ("COMPLETE", "NO_CANDIDATES") else 1

    if args.command == "trace-query":
        from submission_agent.provenance.storage.repository import ProvenanceRepository
        from submission_agent.provenance.tracing.retrieval import CausalRetriever

        db_path = args.build / "provenance.sqlite" if args.build.is_dir() else args.build
        cfg = load_config()
        with ProvenanceRepository(db_path) as repo:
            retriever = CausalRetriever(repo, config=cfg.trace, feature_version=cfg.detection.feature_version)
            if args.direction == "backward":
                resp = retriever.get_predecessors(
                    args.edge_id, template=args.template, cursor=args.cursor, limit=args.limit
                )
            else:
                resp = retriever.get_successors(
                    args.edge_id, template=args.template, cursor=args.cursor, limit=args.limit
                )
        print(json.dumps(resp.model_dump(mode="json"), ensure_ascii=False, indent=2))
        return 0

    if args.command == "trace":
        from submission_agent.provenance.agents.model_client import ModelClient
        from submission_agent.provenance.agents.trace import run_trace_stage
        from submission_agent.provenance.budget import BudgetManager

        db_path = args.build / "provenance.sqlite" if args.build.is_dir() else args.build
        cfg = load_config()
        budget = BudgetManager(cfg.budget, cfg.model)
        client = ModelClient.from_env(cfg.model, budget, use_mock=args.mock_model)
        summary = run_trace_stage(
            db_path,
            args.run_db,
            model_client=client,
            run_id=args.run_id,
            config=cfg,
            feature_version=args.feature_version,
            max_steps=args.max_steps,
            output_summary_path=args.output,
        )
        print(json.dumps(summary.to_dict(), ensure_ascii=False, indent=2))
        return 0 if summary.stop_reason in ("COMPLETE", "MAX_STEPS_REACHED") else 1

    if args.command == "audit-tools":
        from submission_agent.provenance.audit.deterministic import (
            DeterministicAuditor,
            write_audit_report_atomic,
        )
        from submission_agent.provenance.storage.repository import ProvenanceRepository
        from submission_agent.provenance.storage.run_store import RunStore

        db_path = args.build / "provenance.sqlite" if args.build.is_dir() else args.build
        valid_ids: set[str] | None = None
        locations: dict[str, tuple[str, int]] | None = None
        if args.index is not None:
            raw_index = json.loads(args.index.read_text(encoding="utf-8"))
            if not isinstance(raw_index, dict):
                raise ValueError("Label_Index.json 必须为 physical_id 键的字典")
            valid_ids = set(raw_index)
            locations = {}
            for physical_id, entry in raw_index.items():
                if not isinstance(entry, dict):
                    raise ValueError(f"Label_Index 条目格式错误: {physical_id!r}")
                locations[physical_id] = (str(entry["filepath"]), int(entry["linenumber"]))

        cfg = load_config()
        with ProvenanceRepository(db_path, busy_timeout_ms=cfg.storage.busy_timeout_ms) as repo:
            with RunStore(args.run_db, busy_timeout_ms=cfg.storage.busy_timeout_ms) as store:
                auditor = DeterministicAuditor(
                    repo,
                    store,
                    run_id=args.run_id,
                    config=cfg.audit,
                    feature_version=args.feature_version,
                    valid_physical_ids=valid_ids,
                    index_locations=locations,
                )
                report = auditor.audit(
                    audit_round=args.audit_round,
                    stop_reason=args.stop_reason,
                    persist=not args.no_persist,
                )
        if args.output is not None:
            write_audit_report_atomic(args.output, report)
        print(json.dumps(report.model_dump(mode="json"), ensure_ascii=False, indent=2))
        return 0

    if args.command == "audit":
        from submission_agent.provenance.agents.audit import run_audit_stage
        from submission_agent.provenance.agents.model_client import ModelClient
        from submission_agent.provenance.budget import BudgetManager

        db_path = args.build / "provenance.sqlite" if args.build.is_dir() else args.build
        valid_ids = None
        if args.index is not None:
            raw_index = json.loads(args.index.read_text(encoding="utf-8"))
            if not isinstance(raw_index, dict):
                raise ValueError("Label_Index.json 必须为 physical_id 键的字典")
            valid_ids = set(raw_index)

        cfg = load_config()
        budget = BudgetManager(cfg.budget, cfg.model)
        client = ModelClient.from_env(cfg.model, budget, use_mock=args.mock_model)
        _, record, _ = run_audit_stage(
            db_path,
            args.run_db,
            model_client=client,
            run_id=args.run_id,
            config=cfg,
            feature_version=args.feature_version,
            audit_round=args.audit_round,
            valid_physical_ids=valid_ids,
            output_path=args.output,
        )
        print(json.dumps(record.to_dict(), ensure_ascii=False, indent=2))
        return 0

    if args.command == "export":
        from submission_agent.provenance.audit.exporter import run_export_stage

        db_path = args.build / "provenance.sqlite" if args.build.is_dir() else args.build
        valid_ids = None
        locations = None
        if args.index is not None:
            raw_index = json.loads(args.index.read_text(encoding="utf-8"))
            if not isinstance(raw_index, dict):
                raise ValueError("Label_Index.json 必须为 physical_id 键的字典")
            valid_ids = set(raw_index)
            locations = {
                pid: (str(entry["filepath"]), int(entry["linenumber"]))
                for pid, entry in raw_index.items()
                if isinstance(entry, dict)
            }

        audit_steps: list[dict[str, Any]] = []
        audit_round = 1
        audit_status: str | None = None
        stop_reason = "COMPLETE"
        if args.audit_json is not None and args.audit_json.is_file():
            audit_doc = json.loads(args.audit_json.read_text(encoding="utf-8"))
            if isinstance(audit_doc, dict):
                audit_steps = list(audit_doc.get("attack_steps") or [])
                audit_round = int(audit_doc.get("audit_round") or 1)
                audit_status = str(audit_doc.get("status") or "PARTIAL")
                stop_reason = str(audit_doc.get("stop_reason") or "COMPLETE")

        cfg = load_config()
        bundle = run_export_stage(
            db_path,
            args.run_db,
            run_id=args.run_id,
            feature_version=args.feature_version,
            export_config=cfg.export,
            valid_physical_ids=valid_ids,
            index_locations=locations,
            audit_attack_steps=audit_steps,
            audit_round=audit_round,
            audit_status=audit_status,
            stop_reason=stop_reason,
            prediction_output_path=args.output_prediction,
            attack_graph_output_path=args.output_attack_graph,
            busy_timeout_ms=cfg.storage.busy_timeout_ms,
        )
        print(json.dumps(bundle.attack_graph.prediction_summary, ensure_ascii=False, indent=2))
        return 0

    if args.command == "workflow":
        from submission_agent.provenance.agents.model_client import ModelClient
        from submission_agent.provenance.budget import BudgetManager
        from submission_agent.provenance.workflow.graph import run_scenario_workflow

        db_path = args.build / "provenance.sqlite" if args.build.is_dir() else args.build
        work_dir = args.work_dir or (db_path.parent / "workflow")
        work_dir.mkdir(parents=True, exist_ok=True)
        run_db_path = work_dir / "run.sqlite"
        ckpt_path = work_dir / "checkpoints.sqlite"

        valid_ids = None
        if args.index is not None:
            raw_index = json.loads(args.index.read_text(encoding="utf-8"))
            if not isinstance(raw_index, dict):
                raise ValueError("Label_Index.json 必须为 physical_id 键的字典")
            valid_ids = set(raw_index)

        cfg = load_config()
        budget = BudgetManager(cfg.budget, cfg.model)
        client = ModelClient.from_env(cfg.model, budget, use_mock=args.mock_model)
        final_state = run_scenario_workflow(
            db_path,
            run_db_path,
            ckpt_path,
            model_client=client,
            run_id=args.run_id,
            config=cfg,
            feature_version=args.feature_version,
            max_seed_candidates=args.max_seed_candidates,
            max_trace_steps=args.max_trace_steps,
            remaining_calls=args.max_calls,
            prediction_output_path=args.output_prediction,
            valid_physical_ids=valid_ids,
            resume=args.resume,
        )
        print(json.dumps(final_state, ensure_ascii=False, indent=2))
        return 0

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
