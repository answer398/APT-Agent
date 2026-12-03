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
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    canonical_graph_id INTEGER REFERENCES attack_graphs(graph_id),
    created_at REAL NOT NULL,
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
    severity TEXT NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    reason TEXT NOT NULL,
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
        self._conn.commit()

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
                    "INSERT OR IGNORE INTO attack_graphs (run_id, seed_edge_id, status, created_at) "
                    "VALUES (?, ?, 'ACTIVE', ?);",
                    (run_id, int(edge_id), now),
                )
                row = self._conn.execute(
                    "SELECT graph_id FROM attack_graphs WHERE run_id = ? AND seed_edge_id = ?;",
                    (run_id, int(edge_id)),
                ).fetchone()
                graph_id = int(row["graph_id"])
                self._conn.execute(
                    "UPDATE attack_graphs SET canonical_graph_id = COALESCE(canonical_graph_id, ?) WHERE graph_id = ?;",
                    (graph_id, graph_id),
                )

                role = "ATTACK" if verdict == "SUSPICIOUS" else "DEFER"
                self._conn.execute(
                    "INSERT OR REPLACE INTO graph_members (graph_id, edge_id, role, confidence, decision_id, reason) "
                    "VALUES (?, ?, ?, ?, ?, ?);",
                    (graph_id, int(edge_id), role, confidence, decision_id, reason),
                )

                for direction in ("backward", "forward"):
                    dedup_key = f"g{graph_id}:e{edge_id}:{direction}:AUTO:d0"
                    cur = self._conn.execute(
                        "INSERT OR IGNORE INTO trace_tasks "
                        "(run_id, graph_id, anchor_edge_id, direction, template, depth, priority, status, dedup_key, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, 'AUTO', 0, ?, 'PENDING', ?, ?, ?);",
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
