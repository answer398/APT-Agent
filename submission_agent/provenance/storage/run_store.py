"""运行态黑板数据库 run.sqlite（与只读事实库 provenance.sqlite 严格分离）。

所有写操作仅由受控 Python 函数执行，LLM 绝不直接写 SQLite。
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

RUN_SCHEMA_DDL = """
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    scenario_id TEXT NOT NULL,
    build_id TEXT NOT NULL,
    feature_version TEXT NOT NULL,
    config_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'RUNNING',
    stop_reason TEXT,
    budget_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS seeds (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    edge_id INTEGER NOT NULL,
    verdict TEXT NOT NULL CHECK(verdict IN ('SUSPICIOUS','BENIGN','NEED_CONTEXT','UNCERTAIN')),
    confidence TEXT NOT NULL CHECK(confidence IN ('HIGH','MEDIUM','LOW')),
    priority REAL NOT NULL DEFAULT 0.0,
    hypothesis TEXT,
    support_edge_ids_json TEXT NOT NULL DEFAULT '[]',
    questions_json TEXT NOT NULL DEFAULT '[]',
    reason TEXT NOT NULL,
    detection_basis_json TEXT NOT NULL DEFAULT '{}',
    model TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY(run_id, edge_id)
);

CREATE TABLE IF NOT EXISTS attack_graphs (
    graph_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    seed_edge_id INTEGER NOT NULL,
    seed_verdict TEXT NOT NULL DEFAULT '',
    seed_priority REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    canonical_graph_id INTEGER REFERENCES attack_graphs(graph_id),
    stagnation_rounds INTEGER NOT NULL DEFAULT 0,
    tasks_executed INTEGER NOT NULL DEFAULT 0,
    stop_reason TEXT,
    open_questions_json TEXT NOT NULL DEFAULT '[]',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL DEFAULT 0.0,
    UNIQUE(run_id, seed_edge_id)
);

CREATE TABLE IF NOT EXISTS graph_members (
    graph_id INTEGER NOT NULL REFERENCES attack_graphs(graph_id),
    edge_id INTEGER NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('ATTACK','CONTEXT','DEFER','REJECT')),
    confidence TEXT NOT NULL DEFAULT 'MEDIUM',
    decision_id INTEGER,
    reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(graph_id, edge_id)
);

CREATE TABLE IF NOT EXISTS causal_links (
    link_id INTEGER PRIMARY KEY AUTOINCREMENT,
    graph_id INTEGER NOT NULL REFERENCES attack_graphs(graph_id),
    from_edge_id INTEGER NOT NULL,
    to_edge_id INTEGER NOT NULL,
    link_type TEXT NOT NULL,
    strength TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    reason TEXT NOT NULL DEFAULT '',
    UNIQUE(graph_id, from_edge_id, to_edge_id, link_type)
);

CREATE TABLE IF NOT EXISTS trace_tasks (
    task_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    graph_id INTEGER NOT NULL REFERENCES attack_graphs(graph_id),
    anchor_edge_id INTEGER NOT NULL,
    direction TEXT NOT NULL CHECK(direction IN ('backward','forward','both')),
    template TEXT NOT NULL,
    entity_id INTEGER,
    time_start_us INTEGER,
    time_end_us INTEGER,
    depth INTEGER NOT NULL DEFAULT 0,
    cursor TEXT,
    priority REAL NOT NULL DEFAULT 0.0,
    task_source TEXT NOT NULL DEFAULT 'trace',
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','RUNNING','DONE','FAILED')),
    dedup_key TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE(run_id, dedup_key)
);

CREATE TABLE IF NOT EXISTS decisions (
    decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    stage TEXT NOT NULL,
    task_id INTEGER,
    operation_key TEXT,
    model TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    input_refs_json TEXT NOT NULL DEFAULT '{}',
    output_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    UNIQUE(run_id, operation_key)
);

CREATE TABLE IF NOT EXISTS audit_issues (
    issue_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    graph_id INTEGER REFERENCES attack_graphs(graph_id),
    audit_round INTEGER NOT NULL DEFAULT 1,
    rule_id TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    reason TEXT NOT NULL,
    edge_ids_json TEXT NOT NULL DEFAULT '[]',
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    entity_ids_json TEXT NOT NULL DEFAULT '[]',
    link_ids_json TEXT NOT NULL DEFAULT '[]',
    facts_json TEXT NOT NULL DEFAULT '{}',
    hard_error INTEGER NOT NULL DEFAULT 0,
    blocks_export INTEGER NOT NULL DEFAULT 0,
    query_plan_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS selected_evidence (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    physical_id TEXT NOT NULL,
    step_id TEXT NOT NULL DEFAULT '',
    tactic TEXT NOT NULL DEFAULT '',
    support_edge_id INTEGER,
    reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(run_id, physical_id, tactic)
);

CREATE TABLE IF NOT EXISTS tool_calls (
    query_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    stage TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '{}',
    returned_ids_json TEXT NOT NULL DEFAULT '[]',
    elapsed_ms REAL NOT NULL DEFAULT 0.0,
    error TEXT,
    truncated INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_trace_tasks_queue
    ON trace_tasks(run_id, status, priority DESC, task_id);
CREATE INDEX IF NOT EXISTS idx_seeds_verdict
    ON seeds(run_id, verdict, priority DESC, edge_id);
CREATE INDEX IF NOT EXISTS idx_audit_issues_run_round
    ON audit_issues(run_id, audit_round, issue_id);
"""


def _jdump(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def _jload(raw: str | None) -> Any:
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {}


def make_task_dedup_key(
    *,
    graph_id: int,
    anchor_edge_id: int,
    direction: str,
    template: str,
    entity_id: int | None = None,
    time_start_us: int | None = None,
    time_end_us: int | None = None,
    cursor: str | None = None,
) -> str:
    """构造确定性任务去重键（含 graph、anchor、direction、template、entity、时间窗与游标）。"""
    ent_part = "-" if entity_id is None else str(int(entity_id))
    ts_part = "-" if time_start_us is None else str(int(time_start_us))
    te_part = "-" if time_end_us is None else str(int(time_end_us))
    cur_part = cursor if cursor else "-"
    return f"g{int(graph_id)}:e{int(anchor_edge_id)}:{direction}:{template}:ent{ent_part}:t{ts_part}_{te_part}:c{cur_part}"


class RunStore:
    """运行态黑板仓储，管理 run.sqlite 的事务写入与幂等恢复。"""

    def __init__(self, db_path: Path, *, busy_timeout_ms: int = 5000) -> None:
        self.db_path = db_path.resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)};")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.executescript(RUN_SCHEMA_DDL)
        self._migrate_schema()
        self._conn.commit()

    def _migrate_schema(self) -> None:
        """向后兼容已存在的 run.sqlite，按需补充新增列。"""
        cols = {
            r["name"]
            for r in self._conn.execute("PRAGMA table_info(attack_graphs);").fetchall()
        }
        additions = [
            ("seed_verdict", "TEXT NOT NULL DEFAULT ''"),
            ("seed_priority", "REAL NOT NULL DEFAULT 0.0"),
            ("stagnation_rounds", "INTEGER NOT NULL DEFAULT 0"),
            ("tasks_executed", "INTEGER NOT NULL DEFAULT 0"),
            ("stop_reason", "TEXT"),
            ("open_questions_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("updated_at", "REAL NOT NULL DEFAULT 0.0"),
        ]
        for col_name, col_def in additions:
            if col_name not in cols:
                self._conn.execute(f"ALTER TABLE attack_graphs ADD COLUMN {col_name} {col_def};")

        task_cols = {
            r["name"]
            for r in self._conn.execute("PRAGMA table_info(trace_tasks);").fetchall()
        }
        if "task_source" not in task_cols:
            self._conn.execute("ALTER TABLE trace_tasks ADD COLUMN task_source TEXT NOT NULL DEFAULT 'trace';")

        audit_cols = {
            r["name"]
            for r in self._conn.execute("PRAGMA table_info(audit_issues);").fetchall()
        }
        audit_additions = [
            ("rule_id", "TEXT NOT NULL DEFAULT ''"),
            ("edge_ids_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("evidence_ids_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("entity_ids_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("link_ids_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("facts_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("hard_error", "INTEGER NOT NULL DEFAULT 0"),
            ("blocks_export", "INTEGER NOT NULL DEFAULT 0"),
        ]
        for col_name, col_def in audit_additions:
            if col_name not in audit_cols:
                self._conn.execute(f"ALTER TABLE audit_issues ADD COLUMN {col_name} {col_def};")

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> RunStore:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def init_run(
        self,
        *,
        run_id: str,
        scenario_id: str,
        build_id: str,
        feature_version: str,
        config_hash: str,
        budget_info: dict[str, Any] | None = None,
    ) -> None:
        now = time.time()
        with self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO runs "
                "(run_id, scenario_id, build_id, feature_version, config_hash, status, budget_json, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, 'RUNNING', ?, ?, ?);",
                (
                    run_id,
                    scenario_id,
                    build_id,
                    feature_version,
                    config_hash,
                    _jdump(budget_info or {}),
                    now,
                    now,
                ),
            )

    def update_run_status(
        self,
        run_id: str,
        *,
        status: str,
        stop_reason: str | None = None,
        budget_info: dict[str, Any] | None = None,
    ) -> None:
        now = time.time()
        with self._conn:
            if budget_info is not None:
                self._conn.execute(
                    "UPDATE runs SET status = ?, stop_reason = ?, budget_json = ?, updated_at = ? WHERE run_id = ?;",
                    (status, stop_reason, _jdump(budget_info), now, run_id),
                )
            else:
                self._conn.execute(
                    "UPDATE runs SET status = ?, stop_reason = ?, updated_at = ? WHERE run_id = ?;",
                    (status, stop_reason, now, run_id),
                )

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM runs WHERE run_id = ?;", (run_id,)).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["budget"] = _jload(result.pop("budget_json", "{}"))
        return result

    def record_tool_call(
        self,
        *,
        query_id: str,
        run_id: str,
        stage: str,
        tool_name: str,
        params: dict[str, Any],
        returned_ids: list[Any],
        elapsed_ms: float,
        error: str | None = None,
        truncated: bool = False,
    ) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO tool_calls "
                "(query_id, run_id, stage, tool_name, params_json, returned_ids_json, elapsed_ms, error, truncated, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
                (
                    query_id,
                    run_id,
                    stage,
                    tool_name,
                    _jdump(params),
                    _jdump(returned_ids),
                    round(elapsed_ms, 2),
                    error,
                    1 if truncated else 0,
                    time.time(),
                ),
            )

    def record_decision(
        self,
        *,
        run_id: str,
        stage: str,
        model: str,
        prompt_version: str,
        input_refs: dict[str, Any],
        output: dict[str, Any],
        task_id: int | None = None,
        operation_key: str | None = None,
    ) -> int:
        with self._conn:
            if operation_key is not None:
                existing = self._conn.execute(
                    "SELECT decision_id FROM decisions WHERE run_id = ? AND operation_key = ?;",
                    (run_id, operation_key),
                ).fetchone()
                if existing is not None:
                    return int(existing["decision_id"])
            cur = self._conn.execute(
                "INSERT INTO decisions "
                "(run_id, stage, task_id, operation_key, model, prompt_version, input_refs_json, output_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);",
                (
                    run_id,
                    stage,
                    task_id,
                    operation_key,
                    model,
                    prompt_version,
                    _jdump(input_refs),
                    _jdump(output),
                    time.time(),
                ),
            )
            return int(cur.lastrowid or 0)

    def commit_seed_decision(
        self,
        *,
        run_id: str,
        edge_id: int,
        verdict: str,
        confidence: str,
        priority: float,
        hypothesis: str | None,
        support_edge_ids: list[int],
        questions: list[str],
        reason: str,
        detection_basis: dict[str, Any],
        model: str,
        prompt_version: str,
        create_trace_tasks: bool,
        decision_id: int | None = None,
    ) -> tuple[int | None, list[int]]:
        """原子提交单条种子决策；若需追踪则幂等创建初始子图与正反向 trace_tasks。"""
        now = time.time()
        graph_id: int | None = None
        created_task_ids: list[int] = []

        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO seeds "
                "(run_id, edge_id, verdict, confidence, priority, hypothesis, support_edge_ids_json, "
                " questions_json, reason, detection_basis_json, model, prompt_version, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
                (
                    run_id,
                    int(edge_id),
                    verdict,
                    confidence,
                    float(priority),
                    hypothesis,
                    _jdump(support_edge_ids),
                    _jdump(questions),
                    reason,
                    _jdump(detection_basis),
                    model,
                    prompt_version,
                    now,
                ),
            )

            if create_trace_tasks:
                self._conn.execute(
                    "INSERT OR IGNORE INTO attack_graphs "
                    "(run_id, seed_edge_id, seed_verdict, seed_priority, status, open_questions_json, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?, ?);",
                    (run_id, int(edge_id), verdict, float(priority), _jdump(questions), now, now),
                )
                row = self._conn.execute(
                    "SELECT graph_id FROM attack_graphs WHERE run_id = ? AND seed_edge_id = ?;",
                    (run_id, int(edge_id)),
                ).fetchone()
                graph_id = int(row["graph_id"])
                self._conn.execute(
                    "UPDATE attack_graphs SET canonical_graph_id = COALESCE(canonical_graph_id, ?), "
                    "seed_verdict = ?, seed_priority = ?, open_questions_json = ?, updated_at = ? "
                    "WHERE graph_id = ?;",
                    (graph_id, verdict, float(priority), _jdump(questions), now, graph_id),
                )

                # C3-0: 未经 Trace 因果证实或独立 Audit 核验的 Seed 一律落盘为待核验 DEFER，
                # 严禁直接写成已确认 ATTACK；若已存在成员（如重放/合并）则不覆盖其已有状态。
                existing_member = self._conn.execute(
                    "SELECT role FROM graph_members WHERE graph_id = ? AND edge_id = ?;",
                    (graph_id, int(edge_id)),
                ).fetchone()
                if existing_member is None:
                    self._conn.execute(
                        "INSERT INTO graph_members (graph_id, edge_id, role, confidence, decision_id, reason) "
                        "VALUES (?, ?, 'DEFER', ?, ?, ?);",
                        (graph_id, int(edge_id), confidence, decision_id, reason),
                    )

                for direction in ("backward", "forward"):
                    dedup_key = make_task_dedup_key(
                        graph_id=graph_id,
                        anchor_edge_id=int(edge_id),
                        direction=direction,
                        template="AUTO",
                    )
                    cur = self._conn.execute(
                        "INSERT OR IGNORE INTO trace_tasks "
                        "(run_id, graph_id, anchor_edge_id, direction, template, depth, priority, task_source, status, dedup_key, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, 'AUTO', 0, ?, 'seed', 'PENDING', ?, ?, ?);",
                        (run_id, graph_id, int(edge_id), direction, float(priority), dedup_key, now, now),
                    )
                    if cur.rowcount > 0 and cur.lastrowid:
                        created_task_ids.append(int(cur.lastrowid))

        return graph_id, created_task_ids

    def list_seeds(self, run_id: str, *, verdicts: list[str] | None = None) -> list[dict[str, Any]]:
        clauses = ["run_id = ?"]
        params: list[Any] = [run_id]
        if verdicts:
            ph = ",".join("?" for _ in verdicts)
            clauses.append(f"verdict IN ({ph})")
            params.extend(verdicts)
        rows = self._conn.execute(
            f"SELECT * FROM seeds WHERE {' AND '.join(clauses)} ORDER BY priority DESC, edge_id;",
            params,
        ).fetchall()
        return [
            {
                "run_id": r["run_id"],
                "edge_id": r["edge_id"],
                "verdict": r["verdict"],
                "confidence": r["confidence"],
                "priority": r["priority"],
                "hypothesis": r["hypothesis"],
                "support_edge_ids": _jload(r["support_edge_ids_json"]),
                "questions": _jload(r["questions_json"]),
                "reason": r["reason"],
                "detection_basis": _jload(r["detection_basis_json"]),
                "model": r["model"],
                "prompt_version": r["prompt_version"],
            }
            for r in rows
        ]

    def list_trace_tasks(self, run_id: str, *, status: str | None = None) -> list[dict[str, Any]]:
        clauses = ["run_id = ?"]
        params: list[Any] = [run_id]
        if status:
            clauses.append("status = ?")
            params.append(status)
        rows = self._conn.execute(
            f"SELECT * FROM trace_tasks WHERE {' AND '.join(clauses)} ORDER BY priority DESC, task_id;",
            params,
        ).fetchall()
        return [dict(r) for r in rows]

    def list_tool_calls(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM tool_calls WHERE run_id = ? ORDER BY created_at;",
            (run_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_graph(self, graph_id: int) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM attack_graphs WHERE graph_id = ?;",
            (int(graph_id),),
        ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["open_questions"] = _jload(d.pop("open_questions_json", "[]")) or []
        return d

    def resolve_canonical_graph_id(self, graph_id: int) -> int:
        """若子图已合并，解析到其最终 canonical_graph_id。"""
        cur = int(graph_id)
        seen: set[int] = set()
        while cur not in seen:
            seen.add(cur)
            row = self._conn.execute(
                "SELECT canonical_graph_id, status FROM attack_graphs WHERE graph_id = ?;",
                (cur,),
            ).fetchone()
            if row is None:
                raise ValueError(f"graph_id={cur} 不存在")
            canon = row["canonical_graph_id"]
            if canon is None or int(canon) == cur or row["status"] != "MERGED":
                return cur
            cur = int(canon)
        return cur

    def list_graphs(self, run_id: str, *, statuses: list[str] | None = None) -> list[dict[str, Any]]:
        clauses = ["run_id = ?"]
        params: list[Any] = [run_id]
        if statuses:
            ph = ",".join("?" for _ in statuses)
            clauses.append(f"status IN ({ph})")
            params.extend(statuses)
        rows = self._conn.execute(
            f"SELECT * FROM attack_graphs WHERE {' AND '.join(clauses)} ORDER BY graph_id;",
            params,
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["open_questions"] = _jload(d.pop("open_questions_json", "[]")) or []
            out.append(d)
        return out

    def list_graph_members(self, graph_id: int, *, roles: list[str] | None = None) -> list[dict[str, Any]]:
        clauses = ["graph_id = ?"]
        params: list[Any] = [int(graph_id)]
        if roles:
            ph = ",".join("?" for _ in roles)
            clauses.append(f"role IN ({ph})")
            params.extend(roles)
        rows = self._conn.execute(
            f"SELECT * FROM graph_members WHERE {' AND '.join(clauses)} ORDER BY edge_id;",
            params,
        ).fetchall()
        return [dict(r) for r in rows]

    def list_causal_links(self, graph_id: int) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM causal_links WHERE graph_id = ? ORDER BY link_id;",
            (int(graph_id),),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["evidence_ids"] = _jload(d.pop("evidence_ids_json", "[]")) or []
            out.append(d)
        return out

    def get_trace_task(self, task_id: int) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM trace_tasks WHERE task_id = ?;",
            (int(task_id),),
        ).fetchone()
        return dict(row) if row is not None else None

    def list_decisions(self, run_id: str, *, stage: str | None = None) -> list[dict[str, Any]]:
        clauses = ["run_id = ?"]
        params: list[Any] = [run_id]
        if stage:
            clauses.append("stage = ?")
            params.append(stage)
        rows = self._conn.execute(
            f"SELECT * FROM decisions WHERE {' AND '.join(clauses)} ORDER BY decision_id;",
            params,
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["input_refs"] = _jload(d.pop("input_refs_json", "{}"))
            d["output"] = _jload(d.pop("output_json", "{}"))
            out.append(d)
        return out

    def has_decision_operation(self, run_id: str, operation_key: str) -> int | None:
        row = self._conn.execute(
            "SELECT decision_id FROM decisions WHERE run_id = ? AND operation_key = ?;",
            (run_id, operation_key),
        ).fetchone()
        return int(row["decision_id"]) if row is not None else None

    def list_decision_stages(self, run_id: str) -> dict[int, str]:
        """返回本次运行所有 decision_id -> stage 的轻量映射（供导出器核验成员来源）。"""
        rows = self._conn.execute(
            "SELECT decision_id, stage FROM decisions WHERE run_id = ?;",
            (run_id,),
        ).fetchall()
        return {int(r["decision_id"]): str(r["stage"]) for r in rows}

    def replace_audit_findings(
        self,
        *,
        run_id: str,
        audit_round: int,
        findings: list[dict[str, Any]],
    ) -> None:
        """幂等替换同一确定性审计轮的发现，不影响其他审计轮次。"""
        now = time.time()
        with self._conn:
            self._conn.execute(
                "DELETE FROM audit_issues WHERE run_id = ? AND audit_round = ?;",
                (run_id, int(audit_round)),
            )
            self._conn.executemany(
                "INSERT INTO audit_issues "
                "(run_id, graph_id, audit_round, rule_id, severity, action, status, reason, "
                " edge_ids_json, evidence_ids_json, entity_ids_json, link_ids_json, facts_json, "
                " hard_error, blocks_export, query_plan_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
                [
                    (
                        run_id,
                        f.get("graph_id"),
                        int(audit_round),
                        str(f["rule_id"]),
                        str(f["severity"]),
                        str(f["action"]),
                        str(f["reason"]),
                        _jdump(f.get("edge_ids") or []),
                        _jdump(f.get("evidence_ids") or []),
                        _jdump(f.get("entity_ids") or []),
                        _jdump(f.get("link_ids") or []),
                        _jdump(f.get("facts") or {}),
                        1 if f.get("hard_error") else 0,
                        1 if f.get("blocks_export") else 0,
                        _jdump(f.get("query") or {}),
                        now,
                    )
                    for f in findings
                ],
            )

    def list_audit_issues(
        self,
        run_id: str,
        *,
        audit_round: int | None = None,
    ) -> list[dict[str, Any]]:
        clauses = ["run_id = ?"]
        params: list[Any] = [run_id]
        if audit_round is not None:
            clauses.append("audit_round = ?")
            params.append(int(audit_round))
        rows = self._conn.execute(
            f"SELECT * FROM audit_issues WHERE {' AND '.join(clauses)} ORDER BY issue_id;",
            params,
        ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            for source, target in (
                ("edge_ids_json", "edge_ids"),
                ("evidence_ids_json", "evidence_ids"),
                ("entity_ids_json", "entity_ids"),
                ("link_ids_json", "link_ids"),
                ("facts_json", "facts"),
                ("query_plan_json", "query"),
            ):
                item[target] = _jload(item.pop(source, "[]" if source.endswith("ids_json") else "{}"))
            item["hard_error"] = bool(item["hard_error"])
            item["blocks_export"] = bool(item["blocks_export"])
            result.append(item)
        return result

    def apply_audit_member_role(
        self,
        *,
        run_id: str,
        graph_id: int,
        edge_id: int,
        new_role: str,
        reason: str,
        decision_id: int | None = None,
        confidence: str | None = None,
    ) -> dict[str, Any]:
        """受控审计接口：显式更新图成员角色（支持降级 ATTACK -> CONTEXT/REJECT 及晋升 CONTEXT/DEFER -> ATTACK），不修改事实库。"""
        if new_role not in ("ATTACK", "CONTEXT", "DEFER", "REJECT"):
            raise ValueError(f"非法图成员角色: {new_role!r}")
        now = time.time()
        canon_gid = self.resolve_canonical_graph_id(graph_id)
        with self._conn:
            g_row = self._conn.execute(
                "SELECT run_id FROM attack_graphs WHERE graph_id = ?;",
                (canon_gid,),
            ).fetchone()
            if g_row is None or str(g_row["run_id"]) != run_id:
                raise ValueError(f"graph_id={canon_gid} 不属于 run_id={run_id}")
            prev = self._conn.execute(
                "SELECT role, confidence FROM graph_members WHERE graph_id = ? AND edge_id = ?;",
                (canon_gid, int(edge_id)),
            ).fetchone()
            if prev is None:
                return {"changed": False, "previous_role": None, "new_role": new_role}
            prev_role = str(prev["role"])
            if prev_role == new_role:
                return {"changed": False, "previous_role": prev_role, "new_role": new_role}
            self._conn.execute(
                "UPDATE graph_members SET role = ?, confidence = COALESCE(?, confidence), "
                "decision_id = COALESCE(?, decision_id), reason = ? "
                "WHERE graph_id = ? AND edge_id = ?;",
                (new_role, confidence, decision_id, reason, canon_gid, int(edge_id)),
            )
            self._conn.execute(
                "UPDATE attack_graphs SET updated_at = ? WHERE graph_id = ?;",
                (now, canon_gid),
            )
            return {"changed": True, "previous_role": prev_role, "new_role": new_role}

    def create_verified_attack_graph(
        self,
        *,
        run_id: str,
        edge_ids: list[int],
        decision_id: int,
        confidence: str = "HIGH",
        reason: str = "verified_by_auditor",
    ) -> int | None:
        """为 V6 独立核验后的攻击边集合原子创建已确认攻击图，供 Stage 4 确定性审计与导出器直接消费。"""
        clean_ids = list(dict.fromkeys(int(e) for e in edge_ids if int(e) > 0))
        if not clean_ids:
            return None
        now = time.time()
        seed_eid = clean_ids[0]
        with self._conn:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO attack_graphs "
                "(run_id, seed_edge_id, seed_verdict, seed_priority, status, created_at, updated_at) "
                "VALUES (?, ?, 'SUSPICIOUS', 100.0, 'COMPLETED', ?, ?);",
                (run_id, seed_eid, now, now),
            )
            if cur.lastrowid:
                gid = int(cur.lastrowid)
            else:
                row = self._conn.execute(
                    "SELECT graph_id FROM attack_graphs WHERE run_id = ? AND seed_edge_id = ?;",
                    (run_id, seed_eid),
                ).fetchone()
                gid = int(row["graph_id"])
            for eid in clean_ids:
                self._conn.execute(
                    "INSERT OR REPLACE INTO graph_members "
                    "(graph_id, edge_id, role, confidence, decision_id, reason) "
                    "VALUES (?, ?, 'ATTACK', ?, ?, ?);",
                    (gid, eid, confidence, decision_id, reason),
                )
            return gid

    def reactivate_graph_for_requery(self, *, run_id: str, graph_id: int) -> bool:
        """审计补充新 REQUERY 任务后，将 QUIESCENT/BUDGET_EXHAUSTED 子图重新激活以便继续追踪。"""
        now = time.time()
        canon_gid = self.resolve_canonical_graph_id(graph_id)
        with self._conn:
            cur = self._conn.execute(
                "UPDATE attack_graphs SET status = 'ACTIVE', stop_reason = NULL, "
                "stagnation_rounds = 0, updated_at = ? "
                "WHERE run_id = ? AND graph_id = ? AND status != 'MERGED';",
                (now, run_id, canon_gid),
            )
            return cur.rowcount > 0

    def close_graph_as_rejected(
        self,
        *,
        run_id: str,
        graph_id: int,
        reason: str = "AUDIT_REMOVED_ALL_ATTACKS",
    ) -> bool:
        """审计清空某子图全部攻击/待审边后将其关闭，阻止反馈轮继续对其浪费 Trace/Audit 配额。"""
        now = time.time()
        canon_gid = self.resolve_canonical_graph_id(graph_id)
        with self._conn:
            cur = self._conn.execute(
                "UPDATE attack_graphs SET status = 'AUDIT_REJECTED', stop_reason = ?, updated_at = ? "
                "WHERE run_id = ? AND graph_id = ? AND status != 'MERGED';",
                (reason, now, run_id, canon_gid),
            )
            return cur.rowcount > 0

    def append_audit_issues(
        self,
        *,
        run_id: str,
        audit_round: int,
        issues: list[dict[str, Any]],
    ) -> int:
        """追加 Audit Agent 产出的结构化问题与处理状态（不覆盖工具硬检查记录）。"""
        if not issues:
            return 0
        now = time.time()
        with self._conn:
            self._conn.executemany(
                "INSERT INTO audit_issues "
                "(run_id, graph_id, audit_round, rule_id, severity, action, status, reason, "
                " edge_ids_json, evidence_ids_json, entity_ids_json, link_ids_json, facts_json, "
                " hard_error, blocks_export, query_plan_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
                [
                    (
                        run_id,
                        item.get("graph_id"),
                        int(audit_round),
                        str(item.get("rule_id") or item.get("type") or "AGENT_AUDIT"),
                        str(item.get("severity") or "MEDIUM"),
                        str(item.get("action") or "MARK_UNRESOLVED"),
                        str(item.get("status") or "OPEN"),
                        str(item.get("reason") or ""),
                        _jdump(item.get("edge_ids") or []),
                        _jdump(item.get("evidence_ids") or []),
                        _jdump(item.get("entity_ids") or []),
                        _jdump(item.get("link_ids") or []),
                        _jdump(item.get("facts") or {}),
                        1 if item.get("hard_error") else 0,
                        1 if item.get("blocks_export") else 0,
                        _jdump(item.get("query") or {}),
                        now,
                    )
                    for item in issues
                ],
            )
        return len(issues)

    def replace_selected_evidence(
        self,
        *,
        run_id: str,
        entries: list[dict[str, Any]],
    ) -> int:
        """幂等替换某次运行的最终导出证据选择记录（含 TA 与 physical_id_set 独立条目）。"""
        with self._conn:
            self._conn.execute(
                "DELETE FROM selected_evidence WHERE run_id = ?;",
                (run_id,),
            )
            if not entries:
                return 0
            self._conn.executemany(
                "INSERT OR REPLACE INTO selected_evidence "
                "(run_id, physical_id, step_id, tactic, support_edge_id, reason) "
                "VALUES (?, ?, ?, ?, ?, ?);",
                [
                    (
                        run_id,
                        str(item["physical_id"]),
                        str(item.get("step_id") or ""),
                        str(item.get("tactic") or ""),
                        int(item["support_edge_id"]) if item.get("support_edge_id") is not None else None,
                        str(item.get("reason") or ""),
                    )
                    for item in entries
                ],
            )
        return len(entries)

    def list_selected_evidence(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM selected_evidence WHERE run_id = ? ORDER BY tactic, physical_id;",
            (run_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def recover_interrupted_tasks(self, run_id: str) -> dict[str, int]:
        """崩溃恢复：已幂等提交 decision 的 RUNNING 任务标 DONE，未提交的重置为 PENDING。"""
        now = time.time()
        requeued = 0
        finalized = 0
        with self._conn:
            running_rows = self._conn.execute(
                "SELECT task_id FROM trace_tasks WHERE run_id = ? AND status = 'RUNNING' ORDER BY task_id;",
                (run_id,),
            ).fetchall()
            for r in running_rows:
                tid = int(r["task_id"])
                op_key = f"trace:task:{tid}"
                committed = self._conn.execute(
                    "SELECT 1 FROM decisions WHERE run_id = ? AND operation_key = ?;",
                    (run_id, op_key),
                ).fetchone()
                if committed is not None:
                    self._conn.execute(
                        "UPDATE trace_tasks SET status = 'DONE', updated_at = ? WHERE task_id = ?;",
                        (now, tid),
                    )
                    finalized += 1
                else:
                    self._conn.execute(
                        "UPDATE trace_tasks SET status = 'PENDING', updated_at = ? WHERE task_id = ?;",
                        (now, tid),
                    )
                    requeued += 1
        return {"requeued": requeued, "finalized": finalized}

    def enqueue_trace_task(
        self,
        *,
        run_id: str,
        graph_id: int,
        anchor_edge_id: int,
        direction: str,
        template: str,
        depth: int,
        priority: float,
        entity_id: int | None = None,
        time_start_us: int | None = None,
        time_end_us: int | None = None,
        cursor: str | None = None,
        task_source: str = "trace",
    ) -> int | None:
        """幂等入队一条溯源任务；若 dedup_key 已存在则返回 None。"""
        now = time.time()
        canon_gid = self.resolve_canonical_graph_id(graph_id)
        dedup_key = make_task_dedup_key(
            graph_id=canon_gid,
            anchor_edge_id=int(anchor_edge_id),
            direction=direction,
            template=template,
            entity_id=entity_id,
            time_start_us=time_start_us,
            time_end_us=time_end_us,
            cursor=cursor,
        )
        with self._conn:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO trace_tasks "
                "(run_id, graph_id, anchor_edge_id, direction, template, entity_id, "
                " time_start_us, time_end_us, depth, cursor, priority, task_source, status, dedup_key, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?);",
                (
                    run_id,
                    canon_gid,
                    int(anchor_edge_id),
                    direction,
                    template,
                    int(entity_id) if entity_id is not None else None,
                    int(time_start_us) if time_start_us is not None else None,
                    int(time_end_us) if time_end_us is not None else None,
                    int(depth),
                    cursor,
                    float(priority),
                    str(task_source or "trace"),
                    dedup_key,
                    now,
                    now,
                ),
            )
            if cur.rowcount > 0 and cur.lastrowid:
                return int(cur.lastrowid)
        return None

    def count_executed_tasks(self, run_id: str) -> int:
        row = self._conn.execute(
            "SELECT COUNT(*) FROM trace_tasks WHERE run_id = ? AND status IN ('RUNNING', 'DONE', 'FAILED');",
            (run_id,),
        ).fetchone()
        return int(row[0]) if row else 0

    def pop_next_trace_tasks(
        self,
        run_id: str,
        *,
        limit: int = 1,
        max_total_tasks: int | None = None,
        max_tasks_per_graph: int | None = None,
        core_graph_depth_quota: int = 4,
    ) -> list[dict[str, Any]]:
        """分层公平调度一次性弹出至多 limit 条互不相同 graph_id 的 PENDING 任务：
        1. Audit 定向 REQUERY 高优通道（task_source='audit_requery'）优先出队，不被 0 步噪声图饿死；
        2. 已发现有效因果链且未停滞的核心子图优先获得 core_graph_depth_quota 跳深挖配额；
        3. 其余常规子图按 tasks_executed ASC, priority DESC 公平轮询；
        4. 同波次内严格保证互不相同 graph_id 且跳过已有 RUNNING 任务的图，避免同图并发写冲突。
        """
        eff_limit = max(1, int(limit))
        now = time.time()
        quota = max(1, int(core_graph_depth_quota))
        with self._conn:
            if max_total_tasks is not None:
                done_total = self.count_executed_tasks(run_id)
                remaining_budget = max_total_tasks - done_total
                if remaining_budget <= 0:
                    self._conn.execute(
                        "UPDATE attack_graphs SET status = 'BUDGET_EXHAUSTED', "
                        "stop_reason = COALESCE(stop_reason, 'MAX_TASKS_REACHED'), updated_at = ? "
                        "WHERE run_id = ? AND status = 'ACTIVE';",
                        (now, run_id),
                    )
                    return []
                eff_limit = min(eff_limit, remaining_budget)

            # 若有单图任务上限，把超限且无待执行 audit_requery 的 ACTIVE 子图标为 BUDGET_EXHAUSTED
            if max_tasks_per_graph is not None:
                self._conn.execute(
                    "UPDATE attack_graphs SET status = 'BUDGET_EXHAUSTED', "
                    "stop_reason = COALESCE(stop_reason, 'GRAPH_TASK_LIMIT'), updated_at = ? "
                    "WHERE run_id = ? AND status = 'ACTIVE' AND tasks_executed >= ? "
                    "AND NOT EXISTS ("
                    "  SELECT 1 FROM trace_tasks t WHERE t.graph_id = attack_graphs.graph_id "
                    "  AND t.status = 'PENDING' AND t.task_source = 'audit_requery'"
                    ");",
                    (now, run_id, int(max_tasks_per_graph)),
                )

            rows = self._conn.execute(
                "SELECT t.* FROM trace_tasks t "
                "JOIN attack_graphs g ON g.graph_id = t.graph_id "
                "LEFT JOIN ("
                "  SELECT graph_id, COUNT(*) AS strong_link_cnt "
                "  FROM causal_links WHERE UPPER(strength) IN ('STRONG', 'MEDIUM') "
                "  GROUP BY graph_id"
                ") cl ON cl.graph_id = g.graph_id "
                "LEFT JOIN ("
                "  SELECT graph_id, "
                "         SUM(CASE WHEN role = 'ATTACK' THEN 1 ELSE 0 END) AS attack_cnt "
                "  FROM graph_members GROUP BY graph_id"
                ") gm ON gm.graph_id = g.graph_id "
                "WHERE t.run_id = ? AND t.status = 'PENDING' AND g.status = 'ACTIVE' "
                "AND NOT EXISTS ("
                "  SELECT 1 FROM trace_tasks rt "
                "  WHERE rt.run_id = t.run_id AND rt.graph_id = t.graph_id AND rt.status = 'RUNNING'"
                ") "
                "ORDER BY "
                "  CASE WHEN t.task_source = 'audit_requery' THEN 0 ELSE 1 END ASC, "
                "  CASE "
                "    WHEN t.task_source = 'audit_requery' THEN 0 "
                "    WHEN COALESCE(gm.attack_cnt, 0) > 0 AND COALESCE(cl.strong_link_cnt, 0) > 0 AND g.tasks_executed < ? THEN 0 "
                "    WHEN g.tasks_executed < 2 THEN 1 "
                "    WHEN COALESCE(gm.attack_cnt, 0) > 0 THEN 2 "
                "    ELSE 3 "
                "  END ASC, "
                "  CASE WHEN t.task_source = 'audit_requery' THEN 0 ELSE g.tasks_executed END ASC, "
                "  t.priority DESC, t.depth ASC, t.task_id ASC;",
                (run_id, quota),
            ).fetchall()

            if not rows:
                # 将没有 PENDING/RUNNING 任务的 ACTIVE 子图标为 QUIESCENT
                self._conn.execute(
                    "UPDATE attack_graphs SET status = 'QUIESCENT', "
                    "stop_reason = COALESCE(stop_reason, 'QUEUE_EMPTY'), updated_at = ? "
                    "WHERE run_id = ? AND status = 'ACTIVE' AND NOT EXISTS ("
                    "  SELECT 1 FROM trace_tasks t WHERE t.graph_id = attack_graphs.graph_id AND t.status IN ('PENDING','RUNNING')"
                    ");",
                    (now, run_id),
                )
                return []

            picked_tasks: list[dict[str, Any]] = []
            seen_graphs: set[int] = set()
            for row in rows:
                gid = int(row["graph_id"])
                if gid in seen_graphs:
                    continue
                seen_graphs.add(gid)
                task_id = int(row["task_id"])
                self._conn.execute(
                    "UPDATE trace_tasks SET status = 'RUNNING', updated_at = ? WHERE task_id = ?;",
                    (now, task_id),
                )
                task = dict(row)
                task["status"] = "RUNNING"
                task["updated_at"] = now
                picked_tasks.append(task)
                if len(picked_tasks) >= eff_limit:
                    break
            return picked_tasks

    def pop_next_trace_task(
        self,
        run_id: str,
        *,
        max_total_tasks: int | None = None,
        max_tasks_per_graph: int | None = None,
        core_graph_depth_quota: int = 4,
    ) -> dict[str, Any] | None:
        """兼容单任务弹出接口：委托至 pop_next_trace_tasks(limit=1)。"""
        tasks = self.pop_next_trace_tasks(
            run_id,
            limit=1,
            max_total_tasks=max_total_tasks,
            max_tasks_per_graph=max_tasks_per_graph,
            core_graph_depth_quota=core_graph_depth_quota,
        )
        return tasks[0] if tasks else None

    def fail_trace_task(self, task_id: int, *, reason: str = "") -> None:
        now = time.time()
        with self._conn:
            row = self._conn.execute(
                "SELECT graph_id FROM trace_tasks WHERE task_id = ?;",
                (int(task_id),),
            ).fetchone()
            self._conn.execute(
                "UPDATE trace_tasks SET status = 'FAILED', updated_at = ? WHERE task_id = ?;",
                (now, int(task_id)),
            )
            if row is not None:
                self._conn.execute(
                    "UPDATE attack_graphs SET tasks_executed = tasks_executed + 1, updated_at = ? WHERE graph_id = ?;",
                    (now, int(row["graph_id"])),
                )

    def mark_trace_task_done(self, task_id: int) -> None:
        """将已被生命周期闭环或去重覆盖的冗余 PENDING 任务标记为 DONE，不计入失败或停滞。"""
        now = time.time()
        with self._conn:
            self._conn.execute(
                "UPDATE trace_tasks SET status = 'DONE', updated_at = ? WHERE task_id = ? AND status = 'PENDING';",
                (now, int(task_id)),
            )

    def commit_trace_step(
        self,
        *,
        run_id: str,
        task_id: int,
        graph_id: int,
        model: str,
        prompt_version: str,
        input_refs: dict[str, Any],
        output_payload: dict[str, Any],
        member_updates: list[dict[str, Any]],
        causal_links: list[dict[str, Any]],
        new_tasks: list[dict[str, Any]],
        new_questions: list[str],
        stagnation_limit: int = 2,
        operation_key: str | None = None,
    ) -> dict[str, Any]:
        """单事务原子幂等提交单次溯源决策、图成员、因果边、新任务与停滞状态。"""
        now = time.time()
        op_key = operation_key or f"trace:task:{int(task_id)}"
        canon_gid = self.resolve_canonical_graph_id(graph_id)

        role_rank = {"ATTACK": 4, "CONTEXT": 3, "DEFER": 2, "REJECT": 1}

        with self._conn:
            existing_dec = self._conn.execute(
                "SELECT decision_id FROM decisions WHERE run_id = ? AND operation_key = ?;",
                (run_id, op_key),
            ).fetchone()
            if existing_dec is not None:
                # 幂等重放：确保任务状态已为 DONE，不重复写图或累加计数
                self._conn.execute(
                    "UPDATE trace_tasks SET status = 'DONE', updated_at = ? WHERE task_id = ?;",
                    (now, int(task_id)),
                )
                return {
                    "idempotent_replay": True,
                    "decision_id": int(existing_dec["decision_id"]),
                    "graph_id": canon_gid,
                    "added_members": 0,
                    "added_links": 0,
                    "enqueued_tasks": 0,
                }

            cur = self._conn.execute(
                "INSERT INTO decisions "
                "(run_id, stage, task_id, operation_key, model, prompt_version, input_refs_json, output_json, created_at) "
                "VALUES (?, 'trace', ?, ?, ?, ?, ?, ?, ?);",
                (
                    run_id,
                    int(task_id),
                    op_key,
                    model,
                    prompt_version,
                    _jdump(input_refs),
                    _jdump(output_payload),
                    now,
                ),
            )
            decision_id = int(cur.lastrowid or 0)

            added_facts = 0
            added_members = 0
            for m in member_updates:
                eid = int(m["edge_id"])
                new_role = str(m["role"])
                conf = str(m.get("confidence", "MEDIUM"))
                reason = str(m.get("reason", ""))
                prev = self._conn.execute(
                    "SELECT role FROM graph_members WHERE graph_id = ? AND edge_id = ?;",
                    (canon_gid, eid),
                ).fetchone()
                if prev is None:
                    self._conn.execute(
                        "INSERT INTO graph_members (graph_id, edge_id, role, confidence, decision_id, reason) "
                        "VALUES (?, ?, ?, ?, ?, ?);",
                        (canon_gid, eid, new_role, conf, decision_id, reason),
                    )
                    added_members += 1
                    if new_role in ("ATTACK", "CONTEXT"):
                        added_facts += 1
                else:
                    prev_role = str(prev["role"])
                    # 仅当新角色优先级高于旧角色，或待核验 DEFER 成员得到明确 Trace 定性时更新，避免误降级已确认 ATTACK/CONTEXT
                    if role_rank.get(new_role, 0) > role_rank.get(prev_role, 0) or (
                        prev_role == "DEFER" and new_role == "REJECT"
                    ):
                        self._conn.execute(
                            "UPDATE graph_members SET role = ?, confidence = ?, decision_id = ?, reason = ? "
                            "WHERE graph_id = ? AND edge_id = ?;",
                            (new_role, conf, decision_id, reason, canon_gid, eid),
                        )
                        if new_role in ("ATTACK", "CONTEXT"):
                            added_facts += 1

            added_links = 0
            for lk in causal_links:
                c_lk = self._conn.execute(
                    "INSERT OR IGNORE INTO causal_links "
                    "(graph_id, from_edge_id, to_edge_id, link_type, strength, evidence_ids_json, reason) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?);",
                    (
                        canon_gid,
                        int(lk["from_edge_id"]),
                        int(lk["to_edge_id"]),
                        str(lk["link_type"]),
                        str(lk.get("strength", "MEDIUM")),
                        _jdump(lk.get("evidence_ids") or []),
                        str(lk.get("reason", "")),
                    ),
                )
                if c_lk.rowcount > 0:
                    added_links += 1

            enqueued_tasks = 0
            for nt in new_tasks:
                d_key = make_task_dedup_key(
                    graph_id=canon_gid,
                    anchor_edge_id=int(nt["anchor_edge_id"]),
                    direction=str(nt["direction"]),
                    template=str(nt.get("template", "AUTO")),
                    entity_id=nt.get("entity_id"),
                    time_start_us=nt.get("time_start_us"),
                    time_end_us=nt.get("time_end_us"),
                    cursor=nt.get("cursor"),
                )
                c_t = self._conn.execute(
                    "INSERT OR IGNORE INTO trace_tasks "
                    "(run_id, graph_id, anchor_edge_id, direction, template, entity_id, "
                    " time_start_us, time_end_us, depth, cursor, priority, task_source, status, dedup_key, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?);",
                    (
                        run_id,
                        canon_gid,
                        int(nt["anchor_edge_id"]),
                        str(nt["direction"]),
                        str(nt.get("template", "AUTO")),
                        int(nt["entity_id"]) if nt.get("entity_id") is not None else None,
                        int(nt["time_start_us"]) if nt.get("time_start_us") is not None else None,
                        int(nt["time_end_us"]) if nt.get("time_end_us") is not None else None,
                        int(nt.get("depth", 1)),
                        nt.get("cursor"),
                        float(nt.get("priority", 50.0)),
                        str(nt.get("task_source") or "trace"),
                        d_key,
                        now,
                        now,
                    ),
                )
                if c_t.rowcount > 0:
                    enqueued_tasks += 1

            # 合并开放问题并计算是否停滞
            g_row = self._conn.execute(
                "SELECT open_questions_json, stagnation_rounds, tasks_executed FROM attack_graphs WHERE graph_id = ?;",
                (canon_gid,),
            ).fetchone()
            prev_qs: list[str] = _jload(g_row["open_questions_json"]) if g_row else []
            prev_q_set = set(prev_qs)
            added_qs = [q.strip() for q in new_questions if q and q.strip() and q.strip() not in prev_q_set]
            merged_qs = prev_qs + added_qs

            prev_stag = int(g_row["stagnation_rounds"]) if g_row else 0
            # 若仅因合图/重复查询导致的 ALL_CANDIDATES_KNOWN 快速跳过（零模型调用），不计入停滞轮次，
            # 防止重复旧任务提前触发 STAGNATION 饿死同图内尚未执行的高价值新任务（如 READ_FILE 写入链追查）。
            is_known_skip = (
                isinstance(output_payload, dict)
                and output_payload.get("skipped_reason") == "ALL_CANDIDATES_KNOWN"
            )
            if is_known_skip:
                new_stag = prev_stag
                new_exec = int(g_row["tasks_executed"]) if g_row else 0
            else:
                new_stag = 0 if (added_facts > 0 or added_links > 0 or len(added_qs) > 0) else (prev_stag + 1)
                new_exec = (int(g_row["tasks_executed"]) if g_row else 0) + 1

            self._conn.execute(
                "UPDATE trace_tasks SET status = 'DONE', updated_at = ? WHERE task_id = ?;",
                (now, int(task_id)),
            )

            # 良性噪声子图早停止损：
            # 1) 单步全拒且主动放弃追查（added_facts=0, added_links=0, new_tasks=[], att_cnt=0, rej_cnt>=3）；
            # 2) 单步批量全拒纯噪声（added_facts=0, added_links=0, att_cnt=0, rej_cnt>=8，整个邻域 8+ 边全被拒且无任何上下文/因果）；
            # 3) 已跑满双方向初始探查（new_exec>=2）仍 0 ATTACK 边且累计 >=4 条明确 REJECT 边、本步无新 ATTACK 发现，
            #    立即关闭该死胡同噪声子图的剩余猜测任务，将波次预算集中留给真实攻击链。
            att_cnt = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM graph_members WHERE graph_id = ? AND role = 'ATTACK';",
                    (canon_gid,),
                ).fetchone()[0]
            )
            rej_cnt = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM graph_members WHERE graph_id = ? AND role = 'REJECT';",
                    (canon_gid,),
                ).fetchone()[0]
            )
            has_new_attack_update = any(str(m.get("role")) == "ATTACK" for m in member_updates)
            benign_rejected_stop = (
                (
                    added_facts == 0
                    and added_links == 0
                    and len(new_tasks) == 0
                    and att_cnt == 0
                    and rej_cnt >= 3
                )
                or (
                    added_facts == 0
                    and added_links == 0
                    and att_cnt == 0
                    and rej_cnt >= 8
                    and not has_new_attack_update
                )
                or (
                    new_exec >= 2
                    and att_cnt == 0
                    and rej_cnt >= 4
                    and not has_new_attack_update
                )
            )
            if benign_rejected_stop:
                self._conn.execute(
                    "UPDATE trace_tasks SET status = 'DONE', updated_at = ? "
                    "WHERE graph_id = ? AND status = 'PENDING';",
                    (now, canon_gid),
                )

            # 检查是否还有剩余 PENDING 任务
            pending_cnt = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM trace_tasks WHERE graph_id = ? AND status = 'PENDING';",
                    (canon_gid,),
                ).fetchone()[0]
            )
            new_status = "ACTIVE"
            stop_reason: str | None = None
            if benign_rejected_stop:
                new_status = "QUIESCENT"
                stop_reason = "BENIGN_REJECTED"
            elif new_stag >= stagnation_limit:
                new_status = "QUIESCENT"
                stop_reason = "STAGNATION"
            elif pending_cnt == 0:
                new_status = "QUIESCENT"
                stop_reason = "QUEUE_EMPTY"

            self._conn.execute(
                "UPDATE attack_graphs SET status = ?, stop_reason = ?, stagnation_rounds = ?, "
                "tasks_executed = ?, open_questions_json = ?, updated_at = ? WHERE graph_id = ?;",
                (new_status, stop_reason, new_stag, new_exec, _jdump(merged_qs), now, canon_gid),
            )

        return {
            "idempotent_replay": False,
            "decision_id": decision_id,
            "graph_id": canon_gid,
            "added_members": added_members,
            "added_links": added_links,
            "enqueued_tasks": enqueued_tasks,
            "stagnation_rounds": new_stag,
            "graph_status": new_status,
            "stop_reason": stop_reason,
        }

    def merge_graphs(
        self,
        *,
        run_id: str,
        source_graph_id: int,
        target_graph_id: int,
        reason: str = "",
    ) -> dict[str, Any]:
        """事务合并两个攻击子图，保留原图记录、成员（取高优先级角色）、因果边、问题与未完成任务。"""
        now = time.time()
        src = self.resolve_canonical_graph_id(source_graph_id)
        dst = self.resolve_canonical_graph_id(target_graph_id)
        if src == dst:
            return {"merged": False, "canonical_graph_id": dst, "reason": "已是同一子图"}

        role_rank = {"ATTACK": 4, "CONTEXT": 3, "DEFER": 2, "REJECT": 1}

        with self._conn:
            src_row = self._conn.execute("SELECT * FROM attack_graphs WHERE graph_id = ?;", (src,)).fetchone()
            dst_row = self._conn.execute("SELECT * FROM attack_graphs WHERE graph_id = ?;", (dst,)).fetchone()
            if src_row is None or dst_row is None:
                raise ValueError(f"合并失败：子图不存在 ({src} -> {dst})")
            if src_row["run_id"] != run_id or dst_row["run_id"] != run_id:
                raise ValueError("禁止跨 run 合并子图")

            # 1) 合并图成员
            moved_members = 0
            for m in self._conn.execute("SELECT * FROM graph_members WHERE graph_id = ?;", (src,)).fetchall():
                prev = self._conn.execute(
                    "SELECT role FROM graph_members WHERE graph_id = ? AND edge_id = ?;",
                    (dst, m["edge_id"]),
                ).fetchone()
                if prev is None:
                    self._conn.execute(
                        "INSERT INTO graph_members (graph_id, edge_id, role, confidence, decision_id, reason) "
                        "VALUES (?, ?, ?, ?, ?, ?);",
                        (dst, m["edge_id"], m["role"], m["confidence"], m["decision_id"], m["reason"]),
                    )
                    moved_members += 1
                elif role_rank.get(str(m["role"]), 0) > role_rank.get(str(prev["role"]), 0):
                    self._conn.execute(
                        "UPDATE graph_members SET role = ?, confidence = ?, decision_id = ?, reason = ? "
                        "WHERE graph_id = ? AND edge_id = ?;",
                        (m["role"], m["confidence"], m["decision_id"], m["reason"], dst, m["edge_id"]),
                    )

            # 2) 合并因果边
            moved_links = 0
            for lk in self._conn.execute("SELECT * FROM causal_links WHERE graph_id = ?;", (src,)).fetchall():
                c_lk = self._conn.execute(
                    "INSERT OR IGNORE INTO causal_links "
                    "(graph_id, from_edge_id, to_edge_id, link_type, strength, evidence_ids_json, reason) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?);",
                    (
                        dst,
                        lk["from_edge_id"],
                        lk["to_edge_id"],
                        lk["link_type"],
                        lk["strength"],
                        lk["evidence_ids_json"],
                        lk["reason"],
                    ),
                )
                if c_lk.rowcount > 0:
                    moved_links += 1

            # 3) 迁移 PENDING 任务（按目标图重写 dedup_key，避免重复）
            migrated_tasks = 0
            for t in self._conn.execute(
                "SELECT * FROM trace_tasks WHERE graph_id = ? AND status = 'PENDING';",
                (src,),
            ).fetchall():
                new_dkey = make_task_dedup_key(
                    graph_id=dst,
                    anchor_edge_id=int(t["anchor_edge_id"]),
                    direction=str(t["direction"]),
                    template=str(t["template"]),
                    entity_id=t["entity_id"],
                    time_start_us=t["time_start_us"],
                    time_end_us=t["time_end_us"],
                    cursor=t["cursor"],
                )
                c_t = self._conn.execute(
                    "INSERT OR IGNORE INTO trace_tasks "
                    "(run_id, graph_id, anchor_edge_id, direction, template, entity_id, "
                    " time_start_us, time_end_us, depth, cursor, priority, task_source, status, dedup_key, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?);",
                    (
                        run_id,
                        dst,
                        t["anchor_edge_id"],
                        t["direction"],
                        t["template"],
                        t["entity_id"],
                        t["time_start_us"],
                        t["time_end_us"],
                        t["depth"],
                        t["cursor"],
                        t["priority"],
                        t["task_source"] if "task_source" in t.keys() else "trace",
                        new_dkey,
                        now,
                        now,
                    ),
                )
                if c_t.rowcount > 0:
                    migrated_tasks += 1
                self._conn.execute(
                    "UPDATE trace_tasks SET status = 'DONE', updated_at = ? WHERE task_id = ?;",
                    (now, t["task_id"]),
                )

            # 4) 合并开放问题与更新状态
            src_qs = _jload(src_row["open_questions_json"]) or []
            dst_qs = _jload(dst_row["open_questions_json"]) or []
            merged_qs = list(dict.fromkeys([*dst_qs, *src_qs]))

            self._conn.execute(
                "UPDATE attack_graphs SET status = 'MERGED', canonical_graph_id = ?, "
                "stop_reason = ?, updated_at = ? WHERE graph_id = ?;",
                (dst, f"MERGED_INTO:{dst}" + (f" ({reason})" if reason else ""), now, src),
            )
            # 若目标图因原任务迁移获得新 PENDING 任务，恢复为 ACTIVE
            new_dst_status = dst_row["status"]
            if migrated_tasks > 0 and new_dst_status == "QUIESCENT":
                new_dst_status = "ACTIVE"
            self._conn.execute(
                "UPDATE attack_graphs SET status = ?, open_questions_json = ?, stagnation_rounds = 0, updated_at = ? "
                "WHERE graph_id = ?;",
                (new_dst_status, _jdump(merged_qs), now, dst),
            )

        return {
            "merged": True,
            "source_graph_id": src,
            "canonical_graph_id": dst,
            "moved_members": moved_members,
            "moved_links": moved_links,
            "migrated_tasks": migrated_tasks,
        }
