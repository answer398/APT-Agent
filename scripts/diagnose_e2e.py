#!/usr/bin/env python3
"""阶段 5 宿主机离线诊断器：分阶段漏斗分析与失败归因。

严格运行于宿主机离线评估阶段，绝不打包进参赛 Docker 镜像，也不向 Agent 暴露任何标准答案。
官方总分与 30/20/50 子分直接调用/复用 ``scoring/score_predictions_v2.py``，不重写比赛计分逻辑。
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _safe_ratio(num: int, den: int) -> float:
    return round(num / den, 4) if den > 0 else 0.0


def _score_with_official_scorer(
    project_root: Path,
    gold_path: Path,
    prediction_path: Path,
    eval_output_path: Path | None = None,
) -> dict[str, Any]:
    """直接调用官方 scoring/score_predictions_v2.py 获取权威评分，不重写计分公式。"""
    cmd = [
        sys.executable,
        str(project_root / "scoring" / "score_predictions_v2.py"),
        "--gold",
        str(gold_path),
        "--prediction",
        str(prediction_path),
        "--ta-evidence-limit",
        "3",
    ]
    if eval_output_path is not None:
        eval_output_path.parent.mkdir(parents=True, exist_ok=True)
        cmd.extend(["--output", str(eval_output_path)])
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if eval_output_path is not None and eval_output_path.is_file():
        return _load_json(eval_output_path)
    return json.loads(proc.stdout)


def _find_scenario_artifacts(work_root: Path | None, scenario: str) -> dict[str, Path | None]:
    """在宿主机保存的工作目录中定位单场景的 provenance.sqlite、run.sqlite、audit.json 与 attack_graph.json。"""
    found: dict[str, Path | None] = {
        "build_db": None,
        "run_db": None,
        "audit_json": None,
        "attack_graph_json": None,
    }
    if work_root is None or not work_root.is_dir():
        return found

    # 兼容两种布局：<work_root>/<run_id>/<scenario>/... 或 <work_root>/<scenario>/...
    candidates: list[Path] = []
    direct = work_root / scenario
    if direct.is_dir():
        candidates.append(direct)
    for child in sorted(work_root.iterdir()):
        if child.is_dir() and (child / scenario).is_dir():
            candidates.append(child / scenario)

    for sc_dir in candidates:
        b = sc_dir / "build" / "provenance.sqlite"
        if b.is_file():
            found["build_db"] = b
        r = sc_dir / "workflow" / "run.sqlite"
        if r.is_file():
            found["run_db"] = r
        a = sc_dir / "workflow" / "audit.json"
        if a.is_file():
            found["audit_json"] = a
        g = sc_dir / "workflow" / "attack_graph.json"
        if g.is_file():
            found["attack_graph_json"] = g
        if found["build_db"] or found["run_db"]:
            break
    return found


def _compute_step_coverage(
    gold_steps: dict[str, list[str]],
    covered_pids: set[str],
) -> dict[str, Any]:
    total = len(gold_steps)
    hit_names: list[str] = []
    missed_names: list[str] = []
    for step_name, step_pids in gold_steps.items():
        if any(pid in covered_pids for pid in step_pids):
            hit_names.append(step_name)
        else:
            missed_names.append(step_name)
    return {
        "hit_steps": len(hit_names),
        "total_steps": total,
        "step_recall": _safe_ratio(len(hit_names), total),
        "hit_step_names": hit_names,
        "missed_step_names": missed_names,
    }


def diagnose_scenario(
    *,
    project_root: Path,
    scenario: str,
    gold_path: Path,
    index_path: Path,
    prediction_path: Path,
    eval_path: Path | None = None,
    build_db_path: Path | None = None,
    run_db_path: Path | None = None,
    audit_json_path: Path | None = None,
    attack_graph_path: Path | None = None,
    metrics: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """对单个场景执行全链路离线分阶段诊断，定位数据/候选/种子/溯源/审计/导出层瓶颈。"""
    gold_doc = _load_json(gold_path)
    index_doc = _load_json(index_path)
    pred_doc = _load_json(prediction_path) if prediction_path.is_file() else {
        "ta_physical_ids": {},
        "physical_id_set": [],
    }

    gold_id_set: set[str] = set(gold_doc.get("physical_id_set") or [])
    gold_ta: dict[str, set[str]] = {
        k: set(v if isinstance(v, list) else [v])
        for k, v in (gold_doc.get("ta_physical_ids") or {}).items()
    }
    raw_steps = gold_doc.get("storyline_attack_steps") or {}
    gold_steps: dict[str, list[str]] = {}
    if isinstance(raw_steps, dict):
        for k, v in raw_steps.items():
            gold_steps[str(k)] = list(v if isinstance(v, list) else [v])
    elif isinstance(raw_steps, list):
        for idx, item in enumerate(raw_steps, start=1):
            if isinstance(item, dict):
                sid = str(item.get("step_id") or f"S{idx}")
                pids = item.get("physical_ids") or item.get("evidence_ids") or []
                gold_steps[sid] = list(pids)
            elif isinstance(item, list):
                gold_steps[f"S{idx}"] = list(item)

    # 1. 官方评分
    if eval_path is not None and eval_path.is_file():
        official = _load_json(eval_path)
    elif prediction_path.is_file():
        official = _score_with_official_scorer(project_root, gold_path, prediction_path)
    else:
        official = {"status": "missing", "overall_score_100": 0.0}

    pred_id_set = set(pred_doc.get("physical_id_set") or [])
    pred_ta_map = {
        k: (v if isinstance(v, list) else [v])
        for k, v in (pred_doc.get("ta_physical_ids") or {}).items()
    }
    tp_ids = sorted(gold_id_set & pred_id_set)
    fp_ids = sorted(pred_id_set - gold_id_set)
    fn_ids = sorted(gold_id_set - pred_id_set)

    # TA 命中明细
    ta_breakdown: dict[str, Any] = {"tp_tactics": [], "fp_tactics": [], "fn_tactics": []}
    for ta, g_pids in sorted(gold_ta.items()):
        p_pids = pred_ta_map.get(ta)
        if p_pids and any(pid in g_pids for pid in p_pids[:3]):
            ta_breakdown["tp_tactics"].append(ta)
        else:
            ta_breakdown["fn_tactics"].append(
                {
                    "tactic": ta,
                    "predicted": p_pids[:3] if p_pids else [],
                    "gold_count": len(g_pids),
                }
            )
    for ta in sorted(set(pred_ta_map) - set(gold_ta)):
        ta_breakdown["fp_tactics"].append({"tactic": ta, "predicted": pred_ta_map[ta][:3]})

    diag: dict[str, Any] = {
        "scenario": scenario,
        "official": {
            "status": official.get("status"),
            "overall_score_100": official.get("overall_score_100", 0.0),
            "ta_score_30": round(100.0 * official.get("weighted_contributions", {}).get("ta_stage", 0.0), 2),
            "id_score_20": round(100.0 * official.get("weighted_contributions", {}).get("physical_id_f1", 0.0), 2),
            "step_score_50": round(100.0 * official.get("weighted_contributions", {}).get("attack_step", 0.0), 2),
            "ta_f1": official.get("ta_stage", {}).get("f1"),
            "id_precision": official.get("physical_id_set", {}).get("precision"),
            "id_recall": official.get("physical_id_set", {}).get("recall"),
            "id_f1": official.get("physical_id_set", {}).get("f1"),
            "step_recall": official.get("storyline_attack_steps", {}).get("recall"),
            "hit_steps": official.get("storyline_attack_steps", {}).get("hit_steps"),
            "total_steps": official.get("storyline_attack_steps", {}).get("total_steps"),
        },
        "gold_counts": {
            "physical_ids": len(gold_id_set),
            "tactics": len(gold_ta),
            "steps": len(gold_steps),
            "gold_in_index": sum(1 for pid in gold_id_set if pid in index_doc),
        },
        "prediction_counts": {
            "physical_ids": len(pred_id_set),
            "tactics": len(pred_ta_map),
            "tp": len(tp_ids),
            "fp": len(fp_ids),
            "fn": len(fn_ids),
        },
        "ta_breakdown": ta_breakdown,
        "metrics": metrics or {},
        "stage1_data": {},
        "stage2_detection": {},
        "stage3_tracing": {},
        "stage4_audit_export": {},
        "bottlenecks": [],
    }

    # 2. 若有 provenance.sqlite，执行阶段 1 & 2 漏斗诊断
    gold_edge_ids: set[int] = set()
    edge_to_gold_pids: dict[int, set[str]] = {}
    pid_to_edges: dict[str, set[int]] = {}
    fp_relation_dist: Counter[str] = Counter()
    fn_relation_dist: Counter[str] = Counter()

    if build_db_path is not None and build_db_path.is_file():
        conn = sqlite3.connect(f"file:{build_db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            raw_total = conn.execute("SELECT COUNT(*) FROM raw_evidence").fetchone()[0]
            edge_total = conn.execute("SELECT COUNT(*) FROM edges").fetchone()[0]
            group_total = conn.execute("SELECT COUNT(*) FROM edge_groups").fetchone()[0]

            # 分批查 raw_evidence 与 edge_evidence
            gold_list = sorted(gold_id_set)
            raw_found: set[str] = set()
            for i in range(0, len(gold_list), 500):
                chunk = gold_list[i : i + 500]
                ph = ",".join("?" for _ in chunk)
                for row in conn.execute(
                    f"SELECT physical_id FROM raw_evidence WHERE physical_id IN ({ph})", chunk
                ):
                    raw_found.add(row[0])
                for row in conn.execute(
                    f"""
                    SELECT ee.physical_id, ee.edge_id, e.relation
                    FROM edge_evidence ee
                    JOIN edges e ON e.edge_id = ee.edge_id
                    WHERE ee.physical_id IN ({ph})
                    """,
                    chunk,
                ):
                    pid = row["physical_id"]
                    eid = int(row["edge_id"])
                    gold_edge_ids.add(eid)
                    edge_to_gold_pids.setdefault(eid, set()).add(pid)
                    pid_to_edges.setdefault(pid, set()).add(eid)
                    if pid in fn_ids:
                        fn_relation_dist[row["relation"]] += 1

            # FP 关系分布
            for i in range(0, len(fp_ids), 500):
                chunk = fp_ids[i : i + 500]
                ph = ",".join("?" for _ in chunk)
                for row in conn.execute(
                    f"""
                    SELECT ee.physical_id, e.relation
                    FROM edge_evidence ee
                    JOIN edges e ON e.edge_id = ee.edge_id
                    WHERE ee.physical_id IN ({ph})
                    """,
                    chunk,
                ):
                    fp_relation_dist[row["relation"]] += 1

            diag["stage1_data"] = {
                "raw_evidence_total": raw_total,
                "atomic_edges_total": edge_total,
                "edge_groups_total": group_total,
                "gold_in_raw_evidence": len(raw_found),
                "gold_raw_coverage": _safe_ratio(len(raw_found), len(gold_id_set)),
                "gold_in_edge_evidence": len(pid_to_edges),
                "gold_edge_coverage": _safe_ratio(len(pid_to_edges), len(gold_id_set)),
                "gold_distinct_edges": len(gold_edge_ids),
            }

            # 阶段 2：规则命中 + 多池候选 Recall@K 与 Step Coverage@K
            rule_hit_gold_edges: set[int] = set()
            rule_counts: Counter[str] = Counter()
            gold_edge_list = sorted(gold_edge_ids)
            for i in range(0, len(gold_edge_list), 500):
                chunk = gold_edge_list[i : i + 500]
                ph = ",".join("?" for _ in chunk)
                for row in conn.execute(
                    f"SELECT edge_id, rule_id FROM rule_hits WHERE edge_id IN ({ph})", chunk
                ):
                    rule_hit_gold_edges.add(int(row["edge_id"]))
                    rule_counts[row["rule_id"]] += 1

            rule_hit_pids = {
                pid for eid in rule_hit_gold_edges for pid in edge_to_gold_pids.get(eid, set())
            }
            rule_step_cov = _compute_step_coverage(gold_steps, rule_hit_pids)

            # 复算确定性多池候选，计算 Top-48 / Top-72 / 全池 Recall@K
            from submission_agent.provenance.config import load_config
            from submission_agent.provenance.detection.ranking import rank_seed_candidates

            cfg = load_config()
            cands, _, _ = rank_seed_candidates(
                build_db_path,
                feature_version=cfg.detection.feature_version,
                detection_config=cfg.detection,
            )
            recall_at: dict[str, Any] = {}
            for k in (16, 48, 72, len(cands)):
                label = f"top_{k}" if k < len(cands) else f"all_{len(cands)}"
                top_eids = {c.edge_id for c in cands[:k]}
                hit_eids = top_eids & gold_edge_ids
                hit_pids = {pid for eid in hit_eids for pid in edge_to_gold_pids.get(eid, set())}
                step_cov = _compute_step_coverage(gold_steps, hit_pids)
                recall_at[label] = {
                    "gold_edges_hit": len(hit_eids),
                    "gold_pids_hit": len(hit_pids),
                    "evidence_recall": _safe_ratio(len(hit_pids), len(gold_id_set)),
                    "step_hits": step_cov["hit_steps"],
                    "step_total": step_cov["total_steps"],
                    "step_coverage": step_cov["step_recall"],
                }

            diag["stage2_detection"] = {
                "gold_edges_with_rule_hit": len(rule_hit_gold_edges),
                "gold_rule_edge_recall": _safe_ratio(len(rule_hit_gold_edges), len(gold_edge_ids)),
                "gold_rule_step_coverage": rule_step_cov["step_recall"],
                "top_gold_rules": dict(rule_counts.most_common(10)),
                "candidate_pool_size": len(cands),
                "candidate_recall_at_k": recall_at,
            }
        finally:
            conn.close()

    # 3. 若有 run.sqlite，执行阶段 2.4 Seed Agent / 阶段 3 Trace / 阶段 4 Audit 漏斗诊断
    if run_db_path is not None and run_db_path.is_file():
        rconn = sqlite3.connect(f"file:{run_db_path}?mode=ro", uri=True)
        rconn.row_factory = sqlite3.Row
        try:
            seed_rows = rconn.execute("SELECT edge_id, verdict FROM seeds").fetchall()
            seed_verdict_all = Counter(row["verdict"] for row in seed_rows)
            seed_verdict_gold = Counter(
                row["verdict"] for row in seed_rows if int(row["edge_id"]) in gold_edge_ids
            )
            suspicious_seed_eids = {
                int(row["edge_id"])
                for row in seed_rows
                if row["verdict"] in ("SUSPICIOUS", "UNCERTAIN")
            }
            seed_gold_pids = {
                pid
                for eid in (suspicious_seed_eids & gold_edge_ids)
                for pid in edge_to_gold_pids.get(eid, set())
            }
            seed_step_cov = _compute_step_coverage(gold_steps, seed_gold_pids)
            diag["stage2_detection"]["seed_agent"] = {
                "total_evaluated": len(seed_rows),
                "verdict_counts": dict(seed_verdict_all),
                "gold_verdict_counts": dict(seed_verdict_gold),
                "gold_seed_pids_hit": len(seed_gold_pids),
                "gold_seed_step_coverage": seed_step_cov["step_recall"],
            }

            # 阶段 3：graph_members & trace_tasks
            member_rows = rconn.execute(
                "SELECT graph_id, edge_id, role FROM graph_members"
            ).fetchall()
            role_all = Counter(row["role"] for row in member_rows)
            gold_roles: dict[int, set[str]] = {}
            for row in member_rows:
                eid = int(row["edge_id"])
                if eid in gold_edge_ids:
                    gold_roles.setdefault(eid, set()).add(row["role"])

            attack_eids = {int(row["edge_id"]) for row in member_rows if row["role"] == "ATTACK"}
            context_eids = {int(row["edge_id"]) for row in member_rows if row["role"] == "CONTEXT"}
            attack_gold_pids = {
                pid
                for eid in (attack_eids & gold_edge_ids)
                for pid in edge_to_gold_pids.get(eid, set())
            }
            context_gold_pids = {
                pid
                for eid in ((context_eids - attack_eids) & gold_edge_ids)
                for pid in edge_to_gold_pids.get(eid, set())
            }
            trace_step_cov = _compute_step_coverage(gold_steps, attack_gold_pids)

            task_rows = rconn.execute("SELECT status, COUNT(*) AS cnt FROM trace_tasks GROUP BY status").fetchall()
            graph_rows = rconn.execute("SELECT status, COUNT(*) AS cnt FROM attack_graphs GROUP BY status").fetchall()
            causal_count = rconn.execute("SELECT COUNT(*) FROM causal_links").fetchone()[0]
            tool_call_count = rconn.execute("SELECT COUNT(*) FROM tool_calls").fetchone()[0]

            diag["stage3_tracing"] = {
                "graphs_by_status": {row["status"]: row["cnt"] for row in graph_rows},
                "tasks_by_status": {row["status"]: row["cnt"] for row in task_rows},
                "member_counts_by_role": dict(role_all),
                "causal_links_total": causal_count,
                "tool_calls_total": tool_call_count,
                "attack_edges_total": len(attack_eids),
                "gold_edges_in_attack": len(attack_eids & gold_edge_ids),
                "gold_edges_only_in_context": len((context_eids - attack_eids) & gold_edge_ids),
                "trace_attack_evidence_recall": _safe_ratio(len(attack_gold_pids), len(gold_id_set)),
                "trace_attack_step_coverage": trace_step_cov["step_recall"],
                "trace_missed_steps": trace_step_cov["missed_step_names"],
                "gold_pids_stuck_in_context": len(context_gold_pids),
            }

            # 阶段 4：selected_evidence & audit_issues
            audit_rows = rconn.execute(
                "SELECT severity, action, COUNT(*) AS cnt FROM audit_issues GROUP BY severity, action"
            ).fetchall()
            sel_count = rconn.execute("SELECT COUNT(*) FROM selected_evidence").fetchone()[0]
            diag["stage4_audit_export"] = {
                "audit_issues_breakdown": [
                    {"severity": r["severity"], "action": r["action"], "count": r["cnt"]}
                    for r in audit_rows
                ],
                "selected_evidence_rows": sel_count,
                "fp_relation_distribution": dict(fp_relation_dist.most_common(10)),
                "fn_relation_distribution": dict(fn_relation_dist.most_common(10)),
            }
        finally:
            rconn.close()

    if audit_json_path is not None and audit_json_path.is_file():
        audit_doc = _load_json(audit_json_path)
        diag["stage4_audit_export"]["audit_status"] = audit_doc.get("status")
        diag["stage4_audit_export"]["audit_stop_reason"] = audit_doc.get("stop_reason")
        diag["stage4_audit_export"]["audit_summary"] = audit_doc.get("summary")

    if attack_graph_path is not None and attack_graph_path.is_file():
        ag_doc = _load_json(attack_graph_path)
        diag["stage4_audit_export"]["internal_storyline_steps"] = len(
            ag_doc.get("storyline_attack_steps") or []
        )

    # 4. 自动瓶颈定位（对应开发文档 5.3 节失败归因表）
    bottlenecks: list[str] = []
    s1 = diag["stage1_data"]
    s2 = diag["stage2_detection"]
    s3 = diag["stage3_tracing"]
    off = diag["official"]

    if s1 and s1.get("gold_raw_coverage", 1.0) < 1.0:
        bottlenecks.append(
            f"[数据层] raw_evidence 覆盖不足 ({s1['gold_in_raw_evidence']}/{len(gold_id_set)})，"
            "需排查 reader 编号与索引绑定"
        )
    if s1 and s1.get("gold_edge_coverage", 1.0) < 1.0:
        bottlenecks.append(
            f"[数据层] edge_evidence 覆盖不足 ({s1['gold_in_edge_evidence']}/{len(gold_id_set)})，"
            "部分记录未映射到行为边"
        )
    if s2:
        rec_map = s2.get("candidate_recall_at_k") or {}
        top48 = rec_map.get("top_48") or {}
        if top48 and top48.get("step_coverage", 1.0) < 0.5:
            bottlenecks.append(
                f"[候选层] Top-48 候选步骤覆盖偏低 "
                f"({top48['step_hits']}/{top48['step_total']} = {top48['step_coverage']:.2%})，"
                "需优化规则覆盖、签名稀有度或分池配额"
            )
        sa = s2.get("seed_agent") or {}
        benign_gold = (sa.get("gold_verdict_counts") or {}).get("BENIGN", 0)
        if benign_gold > 0:
            bottlenecks.append(
                f"[种子层] Seed Agent 将 {benign_gold} 条金标边误判为 BENIGN，需检查 Seed Prompt 与上下文补查"
            )
    if s3:
        if s3.get("gold_pids_stuck_in_context", 0) > 0:
            bottlenecks.append(
                f"[溯源层] {s3['gold_pids_stuck_in_context']} 条金标证据被标为 CONTEXT 而非 ATTACK，未进入最终预测"
            )
        pending_tasks = (s3.get("tasks_by_status") or {}).get("PENDING", 0)
        if pending_tasks > 0 and (off.get("step_recall") or 0.0) < 0.8:
            stop_str = metrics.get("stop_reason") if metrics else "N/A"
            bottlenecks.append(
                f"[预算/溯源层] 仍有 {pending_tasks} 个 PENDING 追踪任务未展开"
                f"（stop_reason={stop_str}），可能受步数或时间/调用上限截断"
            )
    id_p = off.get("id_precision")
    if isinstance(id_p, (int, float)) and id_p < 0.5 and len(pred_id_set) > 0:
        fp_top = dict(fp_relation_dist.most_common(5))
        bottlenecks.append(
            f"[审计/导出层] 物理记录精确率偏低 (P_ID={id_p:.2%}, FP={len(fp_ids)})，"
            f"同时拉低 ID 分与占 50 分的 StepScore；FP 集中关系: {fp_top}"
        )
    if ta_breakdown["fn_tactics"] and not ta_breakdown["tp_tactics"]:
        fn_cnt = len(ta_breakdown["fn_tactics"])
        fp_cnt = len(ta_breakdown["fp_tactics"])
        bottlenecks.append(
            f"[战术分类层] 未命中任何真实 ATT&CK 战术（缺失 {fn_cnt} 个，误报 {fp_cnt} 个）"
        )
    if not bottlenecks:
        bottlenecks.append("未发现显著单层硬瓶颈，可继续按具体误报/漏报样本微调。")

    diag["bottlenecks"] = bottlenecks
    return diag


def render_markdown_report(summary: dict[str, Any], scenario_diags: list[dict[str, Any]]) -> str:
    """渲染人类可读的阶段 5 端到端评估与分阶段诊断报告（Markdown）。"""
    lines: list[str] = [
        "# 阶段 5 端到端评估与分阶段漏斗诊断报告",
        "",
        "## 1. 官方评分与资源消耗总览",
        "",
        (
            "| 场景 | 总分/100 | TA/30 | ID/20 | Step/50 | ID P/R/F1 "
            "| Step命中 | 耗时(s) | 调用 | Token(入/出) | 费用(元) | 停止 |"
        ),
        "|---|---:|---:|---:|---:|---|---|---:|---:|---|---:|---|",
    ]
    for d in scenario_diags:
        o = d["official"]
        m = d.get("metrics") or {}
        id_prf = (
            f"{o['id_precision']:.2%}/{o['id_recall']:.2%}/{o['id_f1']:.2%}"
            if o.get("id_precision") is not None
            else "N/A"
        )
        step_str = f"{o['hit_steps']}/{o['total_steps']}" if o.get("hit_steps") is not None else "N/A"
        elapsed = f"{m['elapsed_seconds']:.1f}" if isinstance(m.get("elapsed_seconds"), (int, float)) else "N/A"
        calls = str(m.get("model_calls", "N/A"))
        tok = (
            f"{m['input_tokens']}/{m['output_tokens']}"
            if m.get("input_tokens") is not None and m.get("output_tokens") is not None
            else "N/A"
        )
        cost = (
            f"{m['known_cost_cny']:.4f}"
            if isinstance(m.get("known_cost_cny"), (int, float))
            else "N/A"
        )
        lines.append(
            f"| {d['scenario']} | {o['overall_score_100']:.2f} | {o['ta_score_30']:.2f} | "
            f"{o['id_score_20']:.2f} | {o['step_score_50']:.2f} | {id_prf} | {step_str} | "
            f"{elapsed} | {calls} | {tok} | {cost} | {m.get('stop_reason', 'N/A')} |"
        )

    lines.extend(
        [
            "",
            f"- **平均总分**: {summary.get('mean_score', 0.0):.2f} / 100",
            f"- **三项平均子分**: TA={summary.get('mean_subscores', {}).get('ta_score_30', 0.0):.2f}/30, "
            f"ID={summary.get('mean_subscores', {}).get('id_score_20', 0.0):.2f}/20, "
            f"Step={summary.get('mean_subscores', {}).get('step_score_50', 0.0):.2f}/50",
            f"- **容器墙钟耗时**: {summary.get('container_seconds', 0.0):.2f}s"
            f"（预算 {summary.get('deadline_seconds')}s）",
            f"- **已知总费用**: {summary.get('known_cost_cny')} 元"
            f"（usage_complete={summary.get('usage_complete')}，预算 {summary.get('budget_cny')} 元）",
            "",
            "## 2. 分阶段漏斗诊断（数据层 → 候选层 → 种子层 → 溯源层 → 导出层）",
            "",
        ]
    )

    for d in scenario_diags:
        s1 = d.get("stage1_data") or {}
        s2 = d.get("stage2_detection") or {}
        s3 = d.get("stage3_tracing") or {}
        pc = d.get("prediction_counts") or {}
        lines.append(f"### 场景 {d['scenario']}")
        if s1:
            lines.append(
                f"- **阶段 1（数据层）**: 金标 ID={d['gold_counts']['physical_ids']}，"
                f"raw_evidence 覆盖={s1['gold_raw_coverage']:.2%}，"
                f"edge_evidence 覆盖={s1['gold_edge_coverage']:.2%}（对应 {s1['gold_distinct_edges']} 条独立行为边）。"
            )
        if s2:
            rec = s2.get("candidate_recall_at_k") or {}
            rec_parts = [
                f"{k}: EvR={v['evidence_recall']:.2%}, "
                f"StepCov={v['step_hits']}/{v['step_total']}({v['step_coverage']:.2%})"
                for k, v in rec.items()
            ]
            lines.append(
                f"- **阶段 2（规则与候选）**: 规则命中金标边={s2['gold_edges_with_rule_hit']} "
                f"(StepCov={s2['gold_rule_step_coverage']:.2%})；多池候选召回 → {'；'.join(rec_parts)}。"
            )
            sa = s2.get("seed_agent") or {}
            if sa:
                lines.append(
                    f"- **阶段 2.4（Seed Agent）**: 研判 {sa['total_evaluated']} 条，分布={sa['verdict_counts']}，"
                    f"金标分布={sa['gold_verdict_counts']}，Seed 步骤覆盖={sa['gold_seed_step_coverage']:.2%}。"
                )
        if s3:
            lines.append(
                f"- **阶段 3（Trace 溯源）**: 确认 ATTACK 边={s3['attack_edges_total']}"
                f"（命中金标边 {s3['gold_edges_in_attack']}），"
                f"金标被标 CONTEXT={s3['gold_edges_only_in_context']}，"
                f"Trace 步骤覆盖={s3['trace_attack_step_coverage']:.2%}，"
                f"任务状态={s3['tasks_by_status']}。"
            )
        lines.append(
            f"- **阶段 4（审计与导出）**: 预测 ID={pc['physical_ids']}（TP={pc['tp']}, FP={pc['fp']}, FN={pc['fn']}），"
            f"TA 命中={len(d['ta_breakdown']['tp_tactics'])}/{d['gold_counts']['tactics']}。"
        )
        lines.append("- **主要瓶颈归因**:")
        for b in d["bottlenecks"]:
            lines.append(f"  - {b}")
        lines.append("")

    return "\n".join(lines) + "\n"


def diagnose_e2e_run(
    e2e_dir: Path,
    *,
    project_root: Path = PROJECT_ROOT,
    work_root: Path | None = None,
) -> dict[str, Any]:
    """对 scripts/e2e_train.py 产出的完整运行目录进行分阶段离线诊断。"""
    report_path = e2e_dir / "report.json"
    if not report_path.is_file():
        raise FileNotFoundError(f"未找到 e2e report.json: {report_path}")
    report = _load_json(report_path)
    summary = report.get("summary") or {}
    rows_by_name = {r["scenario"]: r for r in (report.get("scenarios") or [])}
    resolved_work_root = work_root or ((e2e_dir / "work") if (e2e_dir / "work").is_dir() else None)

    scenario_diags: list[dict[str, Any]] = []
    for name in summary.get("scenarios") or sorted(rows_by_name):
        sc_train_dir = project_root / "data" / "train" / name
        pred_path = e2e_dir / "answers" / name / "predict.json"
        eval_path = e2e_dir / "scores" / name / "evaluation.json"
        artifacts = _find_scenario_artifacts(resolved_work_root, name)
        diag = diagnose_scenario(
            project_root=project_root,
            scenario=name,
            gold_path=sc_train_dir / "Label.json",
            index_path=sc_train_dir / "Label_Index.json",
            prediction_path=pred_path,
            eval_path=eval_path if eval_path.is_file() else None,
            build_db_path=artifacts["build_db"],
            run_db_path=artifacts["run_db"],
            audit_json_path=artifacts["audit_json"],
            attack_graph_path=artifacts["attack_graph_json"],
            metrics=rows_by_name.get(name),
        )
        scenario_diags.append(diag)

    output = {"summary": summary, "scenarios": scenario_diags}
    (e2e_dir / "diagnostics.json").write_text(
        json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    md = render_markdown_report(summary, scenario_diags)
    (e2e_dir / "diagnostics.md").write_text(md, encoding="utf-8")
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--e2e-dir", type=Path, required=True, help="scripts/e2e_train.py 产出的运行目录")
    parser.add_argument("--project-root", type=Path, default=PROJECT_ROOT)
    parser.add_argument("--work-root", type=Path, default=None, help="可选的宿主机工作目录（默认 <e2e-dir>/work）")
    args = parser.parse_args()

    result = diagnose_e2e_run(
        args.e2e_dir.resolve(),
        project_root=args.project_root.resolve(),
        work_root=args.work_root.resolve() if args.work_root else None,
    )
    print(render_markdown_report(result["summary"], result["scenarios"]))
    print(f"已写出诊断报告: {args.e2e_dir / 'diagnostics.json'} 及 {args.e2e_dir / 'diagnostics.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
