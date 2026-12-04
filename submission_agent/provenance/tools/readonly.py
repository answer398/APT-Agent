"""阶段 2—4 共用的受控只读工具执行器（封装 ProvenanceRepository，记录 tool_calls）。"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from submission_agent.provenance.config import TraceConfig
from submission_agent.provenance.normalization.fields import enrich_compact_command_attrs
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.provenance.tracing.retrieval import CausalRetriever

ALLOWED_SEED_TOOLS = frozenset(
    {
        "get_edge",
        "get_entity",
        "get_evidence",
        "get_raw_record",
        "get_neighbors",
        "get_flow_context",
        "expand_group",
    }
)

ALLOWED_TRACE_TOOLS = frozenset(
    ALLOWED_SEED_TOOLS
    | {
        "get_predecessors",
        "get_successors",
        "get_process_tree",
        "get_file_history",
        "get_session_activity",
        "search_edges",
    }
)


def _compact_edge(edge: dict[str, Any]) -> dict[str, Any]:
    """裁剪单条边中过长的字符串属性，控制上下文 token。"""
    attrs = dict(edge.get("attrs") or {})
    compact_attrs: dict[str, Any] = {}
    for k, v in attrs.items():
        if v is None or v == "":
            continue
        if isinstance(v, str) and len(v) > 260:
            compact_attrs[k] = v[:260] + "...[truncated]"
        else:
            compact_attrs[k] = v
    enrich_compact_command_attrs(attrs, compact_attrs, max_len=260)
    out = {
        "edge_id": edge["edge_id"],
        "relation": edge["relation"],
        "subject_id": edge["subject_id"],
        "object_id": edge["object_id"],
        "start_us": edge["start_us"],
        "host_id": edge["host_id"],
        "user_id": edge["user_id"],
        "session_id": edge["session_id"],
        "flow_id": edge["flow_id"],
        "outcome": edge["outcome"],
        "attrs": compact_attrs,
    }
    if "evidence" in edge:
        out["evidence"] = [
            {"physical_id": ev["physical_id"], "role": ev["role"]}
            for ev in edge["evidence"][:8]
        ]
    return out


class ReadOnlyToolExecutor:
    """受控只读工具集：仅暴露白名单方法，禁止任意 SQL 与写入事实库。"""

    def __init__(
        self,
        repo: ProvenanceRepository,
        run_store: RunStore | None = None,
        *,
        run_id: str = "",
        stage: str = "seed",
        raw_max_bytes: int = 2048,
        trace_config: TraceConfig | None = None,
        feature_version: str = "v1",
        tool_call_sink: list[dict[str, Any]] | None = None,
        seq_prefix: str = "",
    ) -> None:
        self._repo = repo
        self._run_store = run_store
        self._run_id = run_id
        self._stage = stage
        self._raw_max_bytes = raw_max_bytes
        self._retriever = CausalRetriever(repo, config=trace_config, feature_version=feature_version)
        self._tool_call_sink = tool_call_sink
        self._seq_prefix = seq_prefix
        self._seq = 0

    def _make_query_id(self, tool_name: str, params: dict[str, Any]) -> str:
        self._seq += 1
        raw = json.dumps(
            {
                "run_id": self._run_id,
                "prefix": self._seq_prefix,
                "seq": self._seq,
                "tool": tool_name,
                "params": params,
            },
            sort_keys=True,
            default=str,
        )
        return "q_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:14]

    def execute(
        self,
        tool_name: str,
        params: dict[str, Any] | None = None,
        *,
        allowed_tools: frozenset[str] = ALLOWED_SEED_TOOLS,
    ) -> tuple[dict[str, Any], set[int]]:
        """执行单次只读工具调用，返回 (标准工具响应字典, 本次返回的合法 edge_id 集合)。"""
        p = dict(params or {})
        qid = self._make_query_id(tool_name, p)
        t0 = time.perf_counter()

        if tool_name not in allowed_tools:
            err = f"不允许调用工具: {tool_name!r}"
            self._log(qid, tool_name, p, [], t0, error=err, truncated=False)
            return {
                "ok": False,
                "query_id": qid,
                "error": err,
                "items": [],
                "truncated": False,
                "warnings": [err],
            }, set()

        returned_edge_ids: set[int] = set()
        truncated = False
        warnings: list[str] = []
        result_payload: dict[str, Any] = {}

        try:
            if tool_name == "get_edge":
                eid = int(p["edge_id"])
                edge = self._repo.get_edge(eid)
                if edge is None:
                    warnings.append(f"edge_id={eid} 不存在")
                    result_payload = {"item": None}
                else:
                    returned_edge_ids.add(edge["edge_id"])
                    result_payload = {"item": _compact_edge(edge)}

            elif tool_name == "get_entity":
                ent_id = int(p["entity_id"])
                ent = self._repo.get_entity(ent_id)
                if ent is None:
                    warnings.append(f"entity_id={ent_id} 不存在")
                result_payload = {"item": ent}

            elif tool_name == "get_evidence":
                eid = int(p["edge_id"])
                lim = min(int(p.get("limit", 10)), 20)
                res = self._repo.get_evidence(eid, cursor=p.get("cursor"), limit=lim)
                truncated = bool(res["truncated"])
                if res["items"]:
                    returned_edge_ids.add(eid)
                result_payload = res

            elif tool_name == "get_raw_record":
                pid = str(p["physical_id"])
                max_b = min(int(p.get("max_bytes", self._raw_max_bytes)), 4096)
                rec = self._repo.get_raw_record(pid, max_bytes=max_b)
                if rec is None:
                    warnings.append(f"physical_id={pid!r} 不存在")
                    result_payload = {"item": None}
                else:
                    truncated = bool(rec.get("truncated", False))
                    result_payload = {"item": rec}

            elif tool_name == "get_neighbors":
                ent_id = int(p["entity_id"])
                direction = str(p.get("direction", "both")).lower()
                relations = p.get("relations")
                if isinstance(relations, str):
                    relations = [relations]
                lim = min(int(p.get("limit", 15)), 25)
                time_range = None
                if "time_range" in p and isinstance(p["time_range"], (list, tuple)) and len(p["time_range"]) == 2:
                    time_range = (p["time_range"][0], p["time_range"][1])

                merged_items: list[dict[str, Any]] = []
                seen: set[int] = set()
                if direction in ("out", "both"):
                    r_out = self._repo.find_by_subject(
                        ent_id, relations=relations, time_range=time_range, limit=lim
                    )
                    truncated = truncated or bool(r_out["truncated"])
                    for it in r_out["items"]:
                        if it["edge_id"] not in seen:
                            seen.add(it["edge_id"])
                            merged_items.append(_compact_edge(it))
                if direction in ("in", "both"):
                    r_in = self._repo.find_by_object(
                        ent_id, relations=relations, time_range=time_range, limit=lim
                    )
                    truncated = truncated or bool(r_in["truncated"])
                    for it in r_in["items"]:
                        if it["edge_id"] not in seen:
                            seen.add(it["edge_id"])
                            merged_items.append(_compact_edge(it))
                merged_items.sort(key=lambda x: (x["start_us"] if x["start_us"] is not None else -1, x["edge_id"]))
                if len(merged_items) > lim:
                    merged_items = merged_items[:lim]
                    truncated = True
                for it in merged_items:
                    returned_edge_ids.add(it["edge_id"])
                result_payload = {"items": merged_items}

            elif tool_name == "get_flow_context":
                fid = int(p["flow_id"])
                lim = min(int(p.get("limit", 25)), 50)
                time_range = None
                if "time_range" in p and isinstance(p["time_range"], (list, tuple)) and len(p["time_range"]) == 2:
                    time_range = (p["time_range"][0], p["time_range"][1])
                resp = self._retriever.get_flow_context(
                    fid,
                    direction=str(p.get("direction", "both")),  # type: ignore[arg-type]
                    time_range=time_range,
                    cursor=p.get("cursor"),
                    limit=lim,
                )
                truncated = resp.truncated
                warnings.extend(resp.warnings)
                items = [it.model_dump(mode="json") for it in resp.items]
                for it in resp.items:
                    returned_edge_ids.add(it.edge_id)
                result_payload = {
                    "items": items,
                    "next_cursor": resp.next_cursor,
                    "total_before_limit": resp.total_before_limit,
                    "metadata": resp.metadata,
                }

            elif tool_name in ("get_predecessors", "get_successors"):
                aid = int(p["anchor_edge_id"])
                lim = min(int(p.get("limit", 25)), 50)
                time_range = None
                if "time_range" in p and isinstance(p["time_range"], (list, tuple)) and len(p["time_range"]) == 2:
                    time_range = (p["time_range"][0], p["time_range"][1])
                fn = self._retriever.get_predecessors if tool_name == "get_predecessors" else self._retriever.get_successors
                resp = fn(
                    aid,
                    template=p.get("template"),
                    time_range=time_range,
                    cursor=p.get("cursor"),
                    limit=lim,
                )
                truncated = resp.truncated
                warnings.extend(resp.warnings)
                items = [it.model_dump(mode="json") for it in resp.items]
                for it in resp.items:
                    returned_edge_ids.add(it.edge_id)
                result_payload = {
                    "template": resp.template,
                    "direction": resp.direction,
                    "items": items,
                    "next_cursor": resp.next_cursor,
                    "total_before_limit": resp.total_before_limit,
                    "metadata": resp.metadata,
                }

            elif tool_name == "get_process_tree":
                pid = int(p["process_id"])
                depth = int(p.get("depth", 2))
                lim = min(int(p.get("limit", 25)), 50)
                time_range = None
                if "time_range" in p and isinstance(p["time_range"], (list, tuple)) and len(p["time_range"]) == 2:
                    time_range = (p["time_range"][0], p["time_range"][1])
                resp = self._retriever.get_process_tree(
                    pid,
                    depth=depth,
                    direction=str(p.get("direction", "both")),  # type: ignore[arg-type]
                    time_range=time_range,
                    cursor=p.get("cursor"),
                    limit=lim,
                )
                truncated = resp.truncated
                warnings.extend(resp.warnings)
                items = [it.model_dump(mode="json") for it in resp.items]
                for it in resp.items:
                    returned_edge_ids.add(it.edge_id)
                result_payload = {
                    "items": items,
                    "next_cursor": resp.next_cursor,
                    "total_before_limit": resp.total_before_limit,
                    "metadata": resp.metadata,
                }

            elif tool_name == "get_file_history":
                fid = int(p["file_id"])
                lim = min(int(p.get("limit", 25)), 50)
                time_range = None
                if "time_range" in p and isinstance(p["time_range"], (list, tuple)) and len(p["time_range"]) == 2:
                    time_range = (p["time_range"][0], p["time_range"][1])
                anchor_time_us = int(p["anchor_time_us"]) if p.get("anchor_time_us") is not None else None
                resp = self._retriever.get_file_history(
                    fid,
                    anchor_time_us=anchor_time_us,
                    direction=str(p.get("direction", "both")),  # type: ignore[arg-type]
                    time_range=time_range,
                    cursor=p.get("cursor"),
                    limit=lim,
                )
                truncated = resp.truncated
                warnings.extend(resp.warnings)
                items = [it.model_dump(mode="json") for it in resp.items]
                for it in resp.items:
                    returned_edge_ids.add(it.edge_id)
                result_payload = {
                    "items": items,
                    "next_cursor": resp.next_cursor,
                    "total_before_limit": resp.total_before_limit,
                    "metadata": resp.metadata,
                }

            elif tool_name == "get_session_activity":
                sid = int(p["session_id"])
                lim = min(int(p.get("limit", 25)), 50)
                time_range = None
                if "time_range" in p and isinstance(p["time_range"], (list, tuple)) and len(p["time_range"]) == 2:
                    time_range = (p["time_range"][0], p["time_range"][1])
                resp = self._retriever.get_session_activity(
                    sid,
                    direction=str(p.get("direction", "both")),  # type: ignore[arg-type]
                    time_range=time_range,
                    cursor=p.get("cursor"),
                    limit=lim,
                )
                truncated = resp.truncated
                warnings.extend(resp.warnings)
                items = [it.model_dump(mode="json") for it in resp.items]
                for it in resp.items:
                    returned_edge_ids.add(it.edge_id)
                result_payload = {
                    "items": items,
                    "next_cursor": resp.next_cursor,
                    "total_before_limit": resp.total_before_limit,
                    "metadata": resp.metadata,
                }

            elif tool_name == "search_edges":
                text = str(p["text"])
                lim = min(int(p.get("limit", 20)), 50)
                res = self._repo.search_edges(text, relation=p.get("relation"), limit=lim)
                truncated = bool(res["truncated"])
                items = [_compact_edge(it) for it in res["items"]]
                for it in items:
                    returned_edge_ids.add(it["edge_id"])
                result_payload = {"items": items}

            elif tool_name == "expand_group":
                gid = int(p["group_id"])
                lim = min(int(p.get("limit", 10)), 20)
                cur = int(p["cursor"]) if p.get("cursor") is not None else None
                res = self._repo.expand_group(gid, cursor=cur, limit=lim)
                truncated = bool(res["truncated"])
                items = [_compact_edge(it) for it in res["items"]]
                for it in items:
                    returned_edge_ids.add(it["edge_id"])
                result_payload = {"items": items, "next_cursor": res["next_cursor"]}

            self._log(qid, tool_name, p, sorted(returned_edge_ids), t0, error=None, truncated=truncated)
            return {
                "ok": True,
                "query_id": qid,
                "tool": tool_name,
                "truncated": truncated,
                "warnings": warnings,
                **result_payload,
            }, returned_edge_ids

        except (KeyError, TypeError, ValueError) as exc:
            err = f"工具参数错误 ({tool_name}): {exc}"
            self._log(qid, tool_name, p, [], t0, error=err, truncated=False)
            return {
                "ok": False,
                "query_id": qid,
                "tool": tool_name,
                "error": err,
                "items": [],
                "truncated": False,
                "warnings": [err],
            }, set()

    def _log(
        self,
        query_id: str,
        tool_name: str,
        params: dict[str, Any],
        returned_ids: list[Any],
        t0: float,
        *,
        error: str | None,
        truncated: bool,
    ) -> None:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if self._run_store is not None and self._run_id:
            self._run_store.record_tool_call(
                query_id=query_id,
                run_id=self._run_id,
                stage=self._stage,
                tool_name=tool_name,
                params=params,
                returned_ids=returned_ids,
                elapsed_ms=elapsed_ms,
                error=error,
                truncated=truncated,
            )
        elif self._tool_call_sink is not None and self._run_id:
            self._tool_call_sink.append(
                {
                    "query_id": query_id,
                    "run_id": self._run_id,
                    "stage": self._stage,
                    "tool_name": tool_name,
                    "params": params,
                    "returned_ids": returned_ids,
                    "elapsed_ms": elapsed_ms,
                    "error": error,
                    "truncated": truncated,
                }
            )
