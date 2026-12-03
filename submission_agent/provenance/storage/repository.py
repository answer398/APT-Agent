"""阶段 1.5：只读事实库 Repository（参数化查询、稳定分页、EXPLAIN 校验与性能基准）。"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from submission_agent.provenance.storage.db import open_readonly_connection

DEFAULT_LIMIT = 20
MAX_LIMIT = 50
DEFAULT_RAW_MAX_BYTES = 16384


def _clamp_limit(limit: int | None) -> int:
    if limit is None:
        return DEFAULT_LIMIT
    return max(1, min(int(limit), MAX_LIMIT))


def _decode_json(raw: str | None) -> Any:
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {}


def _encode_cursor(start_us: int | None, edge_id: int) -> str:
    return f"{'' if start_us is None else start_us}:{edge_id}"


def _decode_cursor(cursor: str | None) -> tuple[int | None, int] | None:
    if not cursor:
        return None
    parts = cursor.split(":", 1)
    if len(parts) != 2:
        raise ValueError(f"非法游标格式: {cursor!r}")
    ts_str, eid_str = parts
    return (int(ts_str) if ts_str != "" else None), int(eid_str)


def _row_to_edge_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "edge_id": row["edge_id"],
        "relation": row["relation"],
        "subject_id": row["subject_id"],
        "object_id": row["object_id"],
        "start_us": row["start_us"],
        "end_us": row["end_us"],
        "observed_min_us": row["observed_min_us"],
        "observed_max_us": row["observed_max_us"],
        "precision_us": row["precision_us"],
        "host_id": row["host_id"],
        "user_id": row["user_id"],
        "session_id": row["session_id"],
        "flow_id": row["flow_id"],
        "outcome": row["outcome"],
        "resolution_status": row["resolution_status"],
        "attrs": _decode_json(row["attrs_json"]),
    }


class ProvenanceRepository:
    """只读事实库查询接口，供阶段 2—4 工具与 Agent 消费。"""

    def __init__(self, db_path: Path, *, busy_timeout_ms: int = 5000) -> None:
        self.db_path = db_path.resolve()
        self._conn = open_readonly_connection(self.db_path, busy_timeout_ms=busy_timeout_ms)
        self._meta_cache: dict[str, str] | None = None

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> ProvenanceRepository:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    @property
    def meta(self) -> dict[str, str]:
        if self._meta_cache is None:
            rows = self._conn.execute("SELECT key, value FROM meta;").fetchall()
            self._meta_cache = {r["key"]: r["value"] for r in rows}
        return dict(self._meta_cache)

    def get_edge(self, edge_id: int) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM edges WHERE edge_id = ?;", (int(edge_id),)).fetchone()
        if row is None:
            return None
        edge = _row_to_edge_dict(row)
        ev_rows = self._conn.execute(
            "SELECT physical_id, role, match_strength, basis_json FROM edge_evidence WHERE edge_id = ? ORDER BY physical_id;",
            (int(edge_id),),
        ).fetchall()
        edge["evidence"] = [
            {
                "physical_id": r["physical_id"],
                "role": r["role"],
                "match_strength": r["match_strength"],
                "basis": _decode_json(r["basis_json"]),
            }
            for r in ev_rows
        ]
        return edge

    def get_entity(self, entity_id: int) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM entities WHERE entity_id = ?;", (int(entity_id),)).fetchone()
        if row is None:
            return None
        aliases = self._conn.execute(
            "SELECT namespace, alias_key, valid_from_us, valid_to_us, status, basis_json "
            "FROM entity_aliases WHERE entity_id = ? ORDER BY alias_id;",
            (int(entity_id),),
        ).fetchall()
        result: dict[str, Any] = {
            "entity_id": row["entity_id"],
            "type": row["type"],
            "canonical_key": row["canonical_key"],
            "display_name": row["display_name"],
            "host_id": row["host_id"],
            "first_us": row["first_us"],
            "last_us": row["last_us"],
            "attrs": _decode_json(row["attrs_json"]),
            "aliases": [
                {
                    "namespace": a["namespace"],
                    "alias_key": a["alias_key"],
                    "valid_from_us": a["valid_from_us"],
                    "valid_to_us": a["valid_to_us"],
                    "status": a["status"],
                    "basis": _decode_json(a["basis_json"]),
                }
                for a in aliases
            ],
        }
        if row["type"] == "PROCESS":
            proc = self._conn.execute(
                "SELECT host_id, pid, start_us, end_us, upper_bound_us, image_key, parent_id, status "
                "FROM process_instances WHERE entity_id = ?;",
                (int(entity_id),),
            ).fetchone()
            if proc is not None:
                result["process"] = dict(proc)
        return result

    def get_evidence(
        self,
        edge_id: int,
        *,
        cursor: str | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        lim = _clamp_limit(limit)
        params: list[Any] = [int(edge_id)]
        where = "edge_id = ?"
        if cursor:
            where += " AND physical_id > ?"
            params.append(cursor)
        params.append(lim + 1)
        rows = self._conn.execute(
            f"SELECT edge_id, physical_id, role, match_strength, basis_json "
            f"FROM edge_evidence WHERE {where} ORDER BY physical_id LIMIT ?;",
            params,
        ).fetchall()
        truncated = len(rows) > lim
        items = [
            {
                "edge_id": r["edge_id"],
                "physical_id": r["physical_id"],
                "role": r["role"],
                "match_strength": r["match_strength"],
                "basis": _decode_json(r["basis_json"]),
            }
            for r in rows[:lim]
        ]
        next_cursor = items[-1]["physical_id"] if (truncated and items) else None
        return {"items": items, "next_cursor": next_cursor, "truncated": truncated}

    def get_raw_record(
        self,
        physical_id: str,
        *,
        max_bytes: int = DEFAULT_RAW_MAX_BYTES,
    ) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT physical_id, filepath, record_index, source, host, observed_us, "
            "raw_text, raw_hash, parse_status, parse_error "
            "FROM raw_evidence WHERE physical_id = ?;",
            (physical_id,),
        ).fetchone()
        if row is None:
            return None
        raw_text: str = row["raw_text"]
        encoded = raw_text.encode("utf-8")
        truncated = len(encoded) > max_bytes
        if truncated:
            raw_text = encoded[:max_bytes].decode("utf-8", errors="ignore")
        return {
            "physical_id": row["physical_id"],
            "filepath": row["filepath"],
            "record_index": row["record_index"],
            "source": row["source"],
            "host": row["host"],
            "observed_us": row["observed_us"],
            "raw_text": raw_text,
            "raw_hash": row["raw_hash"],
            "parse_status": row["parse_status"],
            "parse_error": row["parse_error"],
            "truncated": truncated,
        }

    def find_edges_by_physical_id(self, physical_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT edge_id, role, match_strength FROM edge_evidence WHERE physical_id = ? ORDER BY edge_id;",
            (physical_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def _query_edges_by_column(
        self,
        column: str,
        value: int,
        *,
        relations: list[str] | None = None,
        time_range: tuple[int | None, int | None] | None = None,
        unknown_time_only: bool = False,
        cursor: str | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        if column not in {"subject_id", "object_id", "session_id", "flow_id", "host_id"}:
            raise ValueError(f"不允许按该列查询: {column!r}")

        lim = _clamp_limit(limit)
        clauses = [f"{column} = ?"]
        params: list[Any] = [int(value)]

        if relations:
            placeholders = ",".join("?" for _ in relations)
            clauses.append(f"relation IN ({placeholders})")
            params.extend(relations)

        if unknown_time_only:
            clauses.append("start_us IS NULL")
        elif time_range is not None:
            t_start, t_end = time_range
            if t_start is not None:
                clauses.append("start_us >= ?")
                params.append(int(t_start))
            if t_end is not None:
                clauses.append("start_us <= ?")
                params.append(int(t_end))

        if cursor:
            c_ts, c_eid = _decode_cursor(cursor) or (None, 0)
            if unknown_time_only or c_ts is None:
                clauses.append("edge_id > ?")
                params.append(c_eid)
            else:
                clauses.append("(start_us > ? OR (start_us = ? AND edge_id > ?))")
                params.extend([c_ts, c_ts, c_eid])

        where_sql = " AND ".join(clauses)
        params.append(lim + 1)
        rows = self._conn.execute(
            f"SELECT * FROM edges WHERE {where_sql} ORDER BY start_us, edge_id LIMIT ?;",
            params,
        ).fetchall()
        truncated = len(rows) > lim
        items = [_row_to_edge_dict(r) for r in rows[:lim]]
        next_cursor = (
            _encode_cursor(items[-1]["start_us"], items[-1]["edge_id"])
            if (truncated and items)
            else None
        )
        return {"items": items, "next_cursor": next_cursor, "truncated": truncated}

    def find_by_subject(
        self,
        subject_id: int,
        *,
        relations: list[str] | None = None,
        time_range: tuple[int | None, int | None] | None = None,
        unknown_time_only: bool = False,
        cursor: str | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        return self._query_edges_by_column(
            "subject_id",
            subject_id,
            relations=relations,
            time_range=time_range,
            unknown_time_only=unknown_time_only,
            cursor=cursor,
            limit=limit,
        )

    def find_by_object(
        self,
        object_id: int,
        *,
        relations: list[str] | None = None,
        time_range: tuple[int | None, int | None] | None = None,
        unknown_time_only: bool = False,
        cursor: str | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        return self._query_edges_by_column(
            "object_id",
            object_id,
            relations=relations,
            time_range=time_range,
            unknown_time_only=unknown_time_only,
            cursor=cursor,
            limit=limit,
        )

    def find_by_session(
        self,
        session_id: int,
        *,
        time_range: tuple[int | None, int | None] | None = None,
        cursor: str | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        return self._query_edges_by_column(
            "session_id", session_id, time_range=time_range, cursor=cursor, limit=limit
        )

    def find_by_flow(
        self,
        flow_id: int,
        *,
        time_range: tuple[int | None, int | None] | None = None,
        cursor: str | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        return self._query_edges_by_column(
            "flow_id", flow_id, time_range=time_range, cursor=cursor, limit=limit
        )

    def find_links(
        self,
        edge_id: int,
        *,
        direction: str = "both",
        link_types: list[str] | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        lim = _clamp_limit(limit)
        results: list[dict[str, Any]] = []
        seen_ids: set[int] = set()

        def _fetch(col: str) -> None:
            clauses = [f"{col} = ?"]
            params: list[Any] = [int(edge_id)]
            if link_types:
                placeholders = ",".join("?" for _ in link_types)
                clauses.append(f"link_type IN ({placeholders})")
                params.extend(link_types)
            params.append(lim)
            rows = self._conn.execute(
                f"SELECT link_id, from_edge_id, to_edge_id, link_type, strength, basis_json "
                f"FROM edge_links WHERE {' AND '.join(clauses)} ORDER BY link_id LIMIT ?;",
                params,
            ).fetchall()
            for r in rows:
                if r["link_id"] in seen_ids:
                    continue
                seen_ids.add(r["link_id"])
                results.append(
                    {
                        "link_id": r["link_id"],
                        "from_edge_id": r["from_edge_id"],
                        "to_edge_id": r["to_edge_id"],
                        "link_type": r["link_type"],
                        "strength": r["strength"],
                        "basis": _decode_json(r["basis_json"]),
                    }
                )

        if direction in {"out", "both"}:
            _fetch("from_edge_id")
        if direction in {"in", "both"}:
            _fetch("to_edge_id")

        results.sort(key=lambda x: x["link_id"])
        truncated = len(results) > lim
        return {"items": results[:lim], "truncated": truncated}

    def expand_group(
        self,
        group_id: int,
        *,
        cursor: int | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        lim = _clamp_limit(limit)
        params: list[Any] = [int(group_id)]
        where = "gm.group_id = ?"
        if cursor is not None:
            where += " AND gm.edge_id > ?"
            params.append(int(cursor))
        params.append(lim + 1)
        rows = self._conn.execute(
            f"SELECT e.* FROM group_members gm JOIN edges e ON e.edge_id = gm.edge_id "
            f"WHERE {where} ORDER BY gm.edge_id LIMIT ?;",
            params,
        ).fetchall()
        truncated = len(rows) > lim
        items = [_row_to_edge_dict(r) for r in rows[:lim]]
        next_cursor = items[-1]["edge_id"] if (truncated and items) else None
        return {"items": items, "next_cursor": next_cursor, "truncated": truncated}

    def search_edges(
        self,
        text: str,
        *,
        relation: str | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        lim = _clamp_limit(limit)
        cleaned = text.strip()
        if not cleaned:
            return {"items": [], "truncated": False}

        has_fts = self.meta.get("fts5_enabled") == "true"
        if has_fts:
            # 转义 FTS5 特殊字符为短语查询
            safe_phrase = '"' + cleaned.replace('"', '""') + '"'
            clauses = ["edge_search_fts MATCH ?"]
            params: list[Any] = [safe_phrase]
            if relation:
                clauses.append("e.relation = ?")
                params.append(relation)
            params.append(lim + 1)
            rows = self._conn.execute(
                f"SELECT e.* FROM edge_search_fts f JOIN edges e ON e.edge_id = f.edge_id "
                f"WHERE {' AND '.join(clauses)} ORDER BY e.start_us, e.edge_id LIMIT ?;",
                params,
            ).fetchall()
        else:
            clauses = ["attrs_json LIKE ?"]
            params = [f"%{cleaned}%"]
            if relation:
                clauses.append("relation = ?")
                params.append(relation)
            params.append(lim + 1)
            rows = self._conn.execute(
                f"SELECT * FROM edges WHERE {' AND '.join(clauses)} ORDER BY start_us, edge_id LIMIT ?;",
                params,
            ).fetchall()

        truncated = len(rows) > lim
        return {"items": [_row_to_edge_dict(r) for r in rows[:lim]], "truncated": truncated}

    def get_rule_hits(
        self,
        *,
        feature_version: str = "v1",
        rule_id: str | None = None,
        edge_id: int | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        """按 feature_version / rule_id / edge_id 读取已持久化的规则命中。"""
        lim = _clamp_limit(limit)
        clauses = ["feature_version = ?"]
        params: list[Any] = [feature_version]
        if rule_id is not None:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        if edge_id is not None:
            clauses.append("edge_id = ?")
            params.append(int(edge_id))
        params.append(lim + 1)
        rows = self._conn.execute(
            f"SELECT feature_version, edge_id, rule_id, severity, detail_json "
            f"FROM rule_hits WHERE {' AND '.join(clauses)} "
            f"ORDER BY severity DESC, edge_id, rule_id LIMIT ?;",
            params,
        ).fetchall()
        truncated = len(rows) > lim
        items = [
            {
                "feature_version": r["feature_version"],
                "edge_id": r["edge_id"],
                "rule_id": r["rule_id"],
                "severity": r["severity"],
                "detail": _decode_json(r["detail_json"]),
            }
            for r in rows[:lim]
        ]
        return {"items": items, "truncated": truncated}

    def get_edge_features(
        self,
        *,
        feature_version: str = "v1",
        edge_id: int | None = None,
        relation: str | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        """按 feature_version 读取已持久化的特征与排序分数。"""
        lim = _clamp_limit(limit)
        clauses = ["f.feature_version = ?"]
        params: list[Any] = [feature_version]
        if edge_id is not None:
            clauses.append("f.edge_id = ?")
            params.append(int(edge_id))
        if relation is not None:
            clauses.append("e.relation = ?")
            params.append(relation)
        params.append(lim + 1)
        rows = self._conn.execute(
            f"SELECT f.feature_version, f.edge_id, e.relation, f.rule_score, f.rarity_score, "
            f"       f.context_score, f.rank_score, f.feature_json "
            f"FROM edge_features f JOIN edges e ON e.edge_id = f.edge_id "
            f"WHERE {' AND '.join(clauses)} "
            f"ORDER BY f.rank_score DESC, f.edge_id LIMIT ?;",
            params,
        ).fetchall()
        truncated = len(rows) > lim
        items = [
            {
                "feature_version": r["feature_version"],
                "edge_id": r["edge_id"],
                "relation": r["relation"],
                "rule_score": r["rule_score"],
                "rarity_score": r["rarity_score"],
                "context_score": r["context_score"],
                "rank_score": r["rank_score"],
                "features": _decode_json(r["feature_json"]),
            }
            for r in rows[:lim]
        ]
        return {"items": items, "truncated": truncated}

    def explain_core_queries(self) -> dict[str, list[str]]:
        """返回核心索引查询的 EXPLAIN QUERY PLAN，用于验收是否命中索引。"""
        queries = {
            "edge_by_subject": "EXPLAIN QUERY PLAN SELECT * FROM edges WHERE subject_id = ? AND start_us BETWEEN ? AND ? ORDER BY start_us, edge_id LIMIT 25;",
            "edge_by_object": "EXPLAIN QUERY PLAN SELECT * FROM edges WHERE object_id = ? AND start_us BETWEEN ? AND ? ORDER BY start_us, edge_id LIMIT 25;",
            "edge_by_session": "EXPLAIN QUERY PLAN SELECT * FROM edges WHERE session_id = ? ORDER BY start_us, edge_id LIMIT 25;",
            "edge_by_flow": "EXPLAIN QUERY PLAN SELECT * FROM edges WHERE flow_id = ? ORDER BY start_us, edge_id LIMIT 25;",
            "evidence_reverse": "EXPLAIN QUERY PLAN SELECT edge_id, role FROM edge_evidence WHERE physical_id = ?;",
            "flow_uid": "EXPLAIN QUERY PLAN SELECT flow_id FROM flows WHERE sensor = ? AND uid = ?;",
        }
        sample_params: dict[str, tuple[Any, ...]] = {
            "edge_by_subject": (1, 0, 9999999999999999),
            "edge_by_object": (1, 0, 9999999999999999),
            "edge_by_session": (1,),
            "edge_by_flow": (1,),
            "evidence_reverse": ("pr-example",),
            "flow_uid": ("sensor-net-01", "C123"),
        }
        plans: dict[str, list[str]] = {}
        for name, sql in queries.items():
            rows = self._conn.execute(sql, sample_params[name]).fetchall()
            plans[name] = [str(r["detail"]) for r in rows]
        return plans

    def benchmark_queries(self, *, iterations: int = 30) -> dict[str, dict[str, float]]:
        """在热缓存下抽样测量核心单跳查询的 p50 / p95 延迟（毫秒）。"""
        sample_edge = self._conn.execute(
            "SELECT edge_id, subject_id, object_id, session_id, flow_id FROM edges "
            "WHERE session_id IS NOT NULL LIMIT 1;"
        ).fetchone()
        if sample_edge is None:
            sample_edge = self._conn.execute(
                "SELECT edge_id, subject_id, object_id, session_id, flow_id FROM edges LIMIT 1;"
            ).fetchone()
        if sample_edge is None:
            return {}

        sample_pid_row = self._conn.execute("SELECT physical_id FROM raw_evidence LIMIT 1;").fetchone()
        sample_pid = sample_pid_row["physical_id"] if sample_pid_row else ""
        sample_flow_row = self._conn.execute("SELECT flow_id FROM flows LIMIT 1;").fetchone()
        sample_flow_id = sample_flow_row["flow_id"] if sample_flow_row else 0

        def _measure(fn: Any) -> dict[str, float]:
            # 预热 2 次
            for _ in range(2):
                fn()
            times_ms: list[float] = []
            for _ in range(iterations):
                t0 = time.perf_counter()
                fn()
                times_ms.append((time.perf_counter() - t0) * 1000.0)
            times_ms.sort()
            p50 = times_ms[len(times_ms) // 2]
            p95 = times_ms[min(len(times_ms) - 1, int(len(times_ms) * 0.95))]
            return {"p50_ms": round(p50, 3), "p95_ms": round(p95, 3)}

        bench: dict[str, dict[str, float]] = {
            "find_by_subject": _measure(lambda: self.find_by_subject(sample_edge["subject_id"], limit=25)),
            "find_by_object": _measure(lambda: self.find_by_object(sample_edge["object_id"], limit=25)),
            "get_edge": _measure(lambda: self.get_edge(sample_edge["edge_id"])),
            "find_edges_by_physical_id": _measure(lambda: self.find_edges_by_physical_id(sample_pid)),
            "get_raw_record": _measure(lambda: self.get_raw_record(sample_pid)),
        }
        if sample_edge["session_id"] is not None:
            bench["find_by_session"] = _measure(
                lambda: self.find_by_session(sample_edge["session_id"], limit=25)
            )
        if sample_flow_id:
            bench["find_by_flow"] = _measure(lambda: self.find_by_flow(sample_flow_id, limit=25))
        return bench
