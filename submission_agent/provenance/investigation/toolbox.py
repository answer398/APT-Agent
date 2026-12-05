"""V6 8-Tool DFIR 只读工具箱：基于只读 SQLite 事实库提供全库线索检索、主机时间线、双向跨主机与强身份图查询。"""

from __future__ import annotations

import json
import sqlite3
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from submission_agent.provenance.config import TraceConfig
from submission_agent.provenance.investigation.formatting import (
    decode_json_safe,
    format_edge_compact,
    format_us_iso,
    is_ambient_relation,
    parse_time_bound_us,
)
from submission_agent.provenance.normalization.fields import decode_command_line
from submission_agent.provenance.storage.repository import ProvenanceRepository
from submission_agent.provenance.tracing.retrieval import CausalRetriever

_INTERACTIVE_SHELL_BASENAMES = frozenset(
    {"bash", "sh", "zsh", "dash", "ash", "ksh", "csh", "cmd.exe", "powershell.exe", "pwsh.exe", "pwsh"}
)

INVESTIGATION_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "search_events",
        "get_host_timeline",
        "get_cross_host_activity",
        "get_process_tree",
        "get_file_history",
        "get_flow_context",
        "get_session_activity",
        "get_raw_record",
    }
)


@dataclass
class ToolCallResult:
    tool: str
    args: dict[str, Any]
    ok: bool
    summary: str
    lines: list[str] = field(default_factory=list)
    edge_ids: set[int] = field(default_factory=set)
    physical_ids: set[str] = field(default_factory=set)
    truncated: bool = False
    elapsed_ms: float = 0.0
    error: str | None = None

    def render_for_prompt(self, *, max_lines: int = 28) -> str:
        arg_s = json.dumps(self.args, ensure_ascii=False, separators=(",", ":"))
        if len(arg_s) > 160:
            arg_s = arg_s[:157] + "..."
        header = f"[TOOL {self.tool}({arg_s}) -> {'OK' if self.ok else 'ERR'}: {self.summary}]"
        if not self.ok and self.error:
            return f"{header}\n  ERROR: {self.error}"
        shown = self.lines[:max_lines]
        body = "\n".join(f"  {ln}" for ln in shown)
        if len(self.lines) > max_lines or self.truncated:
            body += f"\n  ... (truncated; total shown={len(shown)}, refine time_range/host/relations for more)"
        return f"{header}\n{body}" if body else header


class InvestigationToolbox:
    """面向 V6 自主调查官与可查证审计官的 8 合一受控只读 DFIR 工具箱。"""

    def __init__(
        self,
        repo: ProvenanceRepository,
        *,
        feature_version: str = "v3",
        trace_config: TraceConfig | None = None,
    ) -> None:
        self._repo = repo
        self._conn: sqlite3.Connection = repo._conn
        self._fv = feature_version
        self._retriever = CausalRetriever(repo, config=trace_config, feature_version=feature_version)

        # 轻量预加载主机名与 IP 映射（仅数十条，微秒级）
        self._host_names: dict[int, str] = {}
        self._host_lookup: dict[str, int] = {}
        for r in self._conn.execute("SELECT entity_id, canonical_key, display_name FROM entities WHERE type = 'HOST';"):
            hid = int(r["entity_id"])
            disp = str(r["display_name"] or r["canonical_key"])
            self._host_names[hid] = disp
            self._host_lookup[disp.lower()] = hid
            self._host_lookup[disp.lower().split(".", 1)[0]] = hid
            self._host_lookup[f"h{hid}"] = hid

        self._ip_to_hosts: dict[str, set[int]] = defaultdict(set)
        self._host_to_ips: dict[int, set[str]] = defaultdict(set)
        ip_host_counts: dict[str, dict[int, int]] = defaultdict(lambda: defaultdict(int))
        for r in self._conn.execute(
            "SELECT ip, host_id, COUNT(*) AS cnt FROM ip_leases WHERE host_id IS NOT NULL GROUP BY ip, host_id;"
        ):
            ip_s = str(r["ip"]).strip()
            hid = int(r["host_id"])
            ip_host_counts[ip_s][hid] += int(r["cnt"])
            self._ip_to_hosts[ip_s].add(hid)
        for ip_s, hmap in ip_host_counts.items():
            # 仅将唯一归属或单主机占比 >= 80% 的 IP 静态归属给对应主机，避免 DHCP 共享池跨机污染
            tot = sum(hmap.values())
            top_hid, top_c = max(hmap.items(), key=lambda kv: (kv[1], -kv[0]))
            if len(hmap) == 1 or (tot > 0 and top_c / tot >= 0.8):
                self._host_to_ips[top_hid].add(ip_s)

        self.seen_edge_ids: set[int] = set()
        self.seen_physical_ids: set[str] = set()
        self.call_history: list[dict[str, Any]] = []

    def resolve_host_arg(self, raw: Any) -> int | None:
        if raw is None or raw == "":
            return None
        if isinstance(raw, int):
            return raw if raw in self._host_names else None
        s = str(raw).strip().lower()
        if not s:
            return None
        if s.isdigit() and int(s) in self._host_names:
            return int(s)
        if s.startswith("h") and s[1:].isdigit() and int(s[1:]) in self._host_names:
            return int(s[1:])
        if s in self._host_lookup:
            return self._host_lookup[s]
        if s in self._ip_to_hosts and len(self._ip_to_hosts[s]) == 1:
            return next(iter(self._ip_to_hosts[s]))
        for k, hid in self._host_lookup.items():
            if s in k:
                return hid
        return None

    def _resolve_time_window(self, args: dict[str, Any], *, default_before_sec: int = 120, default_after_sec: int = 300) -> tuple[int | None, int | None]:
        t_start = parse_time_bound_us(
            args.get("t_start") or args.get("start_time") or args.get("t_start_us") or args.get("after") or args.get("start")
        )
        t_end = parse_time_bound_us(
            args.get("t_end") or args.get("end_time") or args.get("t_end_us") or args.get("before") or args.get("end")
        )
        tr = args.get("time_range")
        if isinstance(tr, (list, tuple)) and len(tr) == 2:
            if t_start is None:
                t_start = parse_time_bound_us(tr[0])
            if t_end is None:
                t_end = parse_time_bound_us(tr[1])

        anchor_eid = self._parse_int_id(args.get("anchor_edge_id") or args.get("edge_id"))
        if (t_start is None or t_end is None) and anchor_eid is not None:
            ed = self._repo.get_edge(anchor_eid)
            if ed and ed.get("start_us") is not None:
                ts = int(ed["start_us"])
                before_s = float(args.get("before_sec", args.get("window_sec", default_before_sec)))
                after_s = float(args.get("after_sec", args.get("window_sec", default_after_sec)))
                before_s = max(0.0, min(before_s, 7200.0))
                after_s = max(0.0, min(after_s, 7200.0))
                if t_start is None:
                    t_start = ts - int(before_s * 1_000_000)
                if t_end is None:
                    t_end = ts + int(after_s * 1_000_000)
        return t_start, t_end

    @staticmethod
    def _parse_int_id(raw: Any) -> int | None:
        if raw is None or isinstance(raw, bool):
            return None
        if isinstance(raw, int):
            return raw
        s = str(raw).strip()
        if not s:
            return None
        for prefix in ("E", "e", "P", "p", "F", "f", "FL", "fl", "S", "s", "H", "h", "#"):
            if s.startswith(prefix) and s[len(prefix) :].isdigit():
                return int(s[len(prefix) :])
        if s.isdigit():
            return int(s)
        return None

    def _format_edges_batch(
        self,
        edge_ids: list[int],
        *,
        tags_by_eid: dict[int, str] | None = None,
        extra_attrs_by_eid: dict[int, dict[str, Any]] | None = None,
    ) -> tuple[list[str], set[int], set[str]]:
        """批量渲染紧凑单行边，同时追踪合法 edge_id 与关联 physical_id。"""
        ordered_unique: list[int] = []
        seen: set[int] = set()
        for eid in edge_ids:
            ie = int(eid)
            if ie not in seen:
                seen.add(ie)
                ordered_unique.append(ie)
        if not ordered_unique:
            return [], set(), set()

        edges_map = self._repo.get_edges_batch(ordered_unique, include_evidence=True, evidence_per_edge=6)
        ent_ids: set[int] = set()
        pids_found: set[str] = set()
        for ed in edges_map.values():
            ent_ids.add(int(ed["subject_id"]))
            ent_ids.add(int(ed["object_id"]))
            for ev in ed.get("evidence") or []:
                pids_found.add(str(ev["physical_id"]))
        ent_map = self._repo.get_entities_batch(sorted(ent_ids))
        risk_map = self._repo.get_edge_risk_scores(ordered_unique, feature_version=self._fv)
        prev_map = self._repo.get_edge_prevalence_batch(ordered_unique, feature_version=self._fv)

        rules_map: dict[int, list[str]] = defaultdict(list)
        for i in range(0, len(ordered_unique), 400):
            chunk = ordered_unique[i : i + 400]
            ph = ",".join("?" for _ in chunk)
            for r in self._conn.execute(
                f"SELECT edge_id, rule_id FROM rule_hits WHERE feature_version = ? AND edge_id IN ({ph}) ORDER BY severity DESC, rule_id;",
                [self._fv, *chunk],
            ):
                e_id = int(r["edge_id"])
                if len(rules_map[e_id]) < 3:
                    rules_map[e_id].append(str(r["rule_id"]))

        lines: list[str] = []
        valid_eids: set[int] = set()
        for eid in ordered_unique:
            ed = edges_map.get(eid)
            if ed is None:
                continue
            valid_eids.add(eid)
            if extra_attrs_by_eid and eid in extra_attrs_by_eid:
                ed = dict(ed)
                merged_a = dict(ed.get("attrs") or {})
                merged_a.update(extra_attrs_by_eid[eid])
                ed["attrs"] = merged_a
            rk = risk_map.get(eid) or {}
            pv = prev_map.get(eid) or {}
            hid = ed.get("host_id")
            lines.append(
                format_edge_compact(
                    ed,
                    subject_ent=ent_map.get(int(ed["subject_id"])),
                    object_ent=ent_map.get(int(ed["object_id"])),
                    host_name=self._host_names.get(int(hid)) if hid is not None else None,
                    rule_ids=rules_map.get(eid),
                    rarity_score=rk.get("rarity_score"),
                    rank_score=rk.get("rank_score"),
                    host_spread=pv.get("host_spread"),
                    global_count=pv.get("global_count"),
                    pid_count=len(ed.get("evidence") or []),
                    tag=(tags_by_eid or {}).get(eid),
                )
            )
        return lines, valid_eids, pids_found

    def execute(self, tool_name: str, args: dict[str, Any] | None = None) -> ToolCallResult:
        """执行单次只读工具调用并记录审计轨迹；绝不抛出未捕获异常。"""
        t0 = time.perf_counter()
        p = dict(args or {})
        name = str(tool_name or "").strip()

        if name not in INVESTIGATION_TOOL_NAMES:
            res = ToolCallResult(
                tool=name,
                args=p,
                ok=False,
                summary="unknown tool",
                error=f"不支持的工具 {name!r}，可用工具: {sorted(INVESTIGATION_TOOL_NAMES)}",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
            self._record(res)
            return res

        try:
            if name == "search_events":
                res = self._tool_search_events(p)
            elif name == "get_host_timeline":
                res = self._tool_get_host_timeline(p)
            elif name == "get_cross_host_activity":
                res = self._tool_get_cross_host_activity(p)
            elif name == "get_process_tree":
                res = self._tool_get_process_tree(p)
            elif name == "get_file_history":
                res = self._tool_get_file_history(p)
            elif name == "get_flow_context":
                res = self._tool_get_flow_context(p)
            elif name == "get_session_activity":
                res = self._tool_get_session_activity(p)
            elif name == "get_raw_record":
                res = self._tool_get_raw_record(p)
            else:
                res = ToolCallResult(tool=name, args=p, ok=False, summary="unsupported", error=name)
        except Exception as exc:
            res = ToolCallResult(
                tool=name,
                args=p,
                ok=False,
                summary="tool execution error",
                error=f"{type(exc).__name__}: {exc}",
            )

        res.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        self.seen_edge_ids.update(res.edge_ids)
        self.seen_physical_ids.update(res.physical_ids)
        self._record(res)
        return res

    def _record(self, res: ToolCallResult) -> None:
        self.call_history.append(
            {
                "tool": res.tool,
                "args": res.args,
                "ok": res.ok,
                "summary": res.summary,
                "returned_edges": len(res.edge_ids),
                "elapsed_ms": res.elapsed_ms,
                "error": res.error,
            }
        )

    # ------------------------------------------------------------------
    # Tool 1: search_events
    # ------------------------------------------------------------------
    def _tool_search_events(self, p: dict[str, Any]) -> ToolCallResult:
        lim = max(1, min(int(p.get("limit", 20)), 25))
        host_raw = p.get("host") if p.get("host") is not None else p.get("host_id")
        hid = self.resolve_host_arg(host_raw)
        if host_raw is not None and str(host_raw).strip() != "" and hid is None:
            return ToolCallResult(
                tool="search_events",
                args=p,
                ok=True,
                summary=f"host {host_raw!r} not found",
                lines=[f"未找到主机 {host_raw!r}，可用主机: {', '.join(self._host_names.values())}"],
            )

        rels = p.get("relations") or p.get("relation") or p.get("event_types") or p.get("event_type")
        if isinstance(rels, str):
            rels = [r.strip().upper() for r in rels.split(",") if r.strip()]
        elif isinstance(rels, list):
            rels = [str(r).strip().upper() for r in rels if str(r).strip()]
        else:
            rels = None

        keyword = str(p.get("keyword") or p.get("query") or p.get("text") or p.get("search") or p.get("term") or "").strip()
        ip_kw = str(p.get("ip") or p.get("dst_ip") or p.get("src_ip") or "").strip()
        user_kw = str(p.get("user") or p.get("username") or "").strip().lower()
        t_start, t_end = self._resolve_time_window(p, default_before_sec=600, default_after_sec=600)
        min_rar = float(p.get("min_rarity") or 0.0)
        min_rule = float(p.get("min_rule_score") or 0.0)
        max_spread = int(p["max_host_spread"]) if p.get("max_host_spread") is not None else None
        exclude_ambient = bool(p.get("exclude_ambient", True))

        clauses: list[str] = ["1=1"]
        params: list[Any] = []
        need_feat_join = min_rar > 0.0 or min_rule > 0.0 or max_spread is not None

        if hid is not None:
            clauses.append("e.host_id = ?")
            params.append(hid)
        if rels:
            ph = ",".join("?" for _ in rels)
            clauses.append(f"e.relation IN ({ph})")
            params.extend(rels)
        if t_start is not None:
            clauses.append("e.start_us >= ?")
            params.append(t_start)
        if t_end is not None:
            clauses.append("e.start_us <= ?")
            params.append(t_end)
        if user_kw:
            u_rows = self._conn.execute(
                "SELECT entity_id FROM entities WHERE type = 'USER' AND LOWER(COALESCE(display_name, canonical_key)) LIKE ? LIMIT 40;",
                (f"%{user_kw}%",),
            ).fetchall()
            u_ids = [int(r["entity_id"]) for r in u_rows]
            if u_ids:
                ph = ",".join("?" for _ in u_ids)
                clauses.append(f"(e.user_id IN ({ph}) OR e.subject_id IN ({ph}) OR LOWER(e.attrs_json) LIKE ?)")
                params.extend(u_ids)
                params.extend(u_ids)
                params.append(f"%{user_kw}%")
            else:
                clauses.append("LOWER(e.attrs_json) LIKE ?")
                params.append(f"%{user_kw}%")
        if ip_kw:
            fl_rows = self._conn.execute(
                "SELECT flow_id FROM flows WHERE src_ip = ? OR dst_ip = ? LIMIT 400;",
                (ip_kw, ip_kw),
            ).fetchall()
            fl_ids = [int(r["flow_id"]) for r in fl_rows]
            if fl_ids:
                ph = ",".join("?" for _ in fl_ids)
                clauses.append(f"(e.flow_id IN ({ph}) OR e.attrs_json LIKE ?)")
                params.extend(fl_ids)
                params.append(f"%{ip_kw}%")
            else:
                clauses.append("e.attrs_json LIKE ?")
                params.append(f"%{ip_kw}%")
        if keyword:
            # 联合匹配实体名称（进程/文件/域/URL/命令）与 attrs_json，防止漏掉放在 entities 表里的路径或域名
            ent_rows = self._conn.execute(
                "SELECT entity_id FROM entities WHERE LOWER(COALESCE(display_name, canonical_key)) LIKE ? LIMIT 250;",
                (f"%{keyword.lower()}%",),
            ).fetchall()
            ent_hits = [int(r["entity_id"]) for r in ent_rows]
            if ent_hits:
                ph = ",".join("?" for _ in ent_hits)
                clauses.append(
                    f"(e.subject_id IN ({ph}) OR e.object_id IN ({ph}) OR LOWER(e.attrs_json) LIKE ?)"
                )
                params.extend(ent_hits)
                params.extend(ent_hits)
                params.append(f"%{keyword.lower()}%")
            else:
                clauses.append("LOWER(e.attrs_json) LIKE ?")
                params.append(f"%{keyword.lower()}%")

        if need_feat_join:
            clauses.append("f.feature_version = ?")
            params.append(self._fv)
            if min_rar > 0.0:
                clauses.append("f.rarity_score >= ?")
                params.append(min_rar)
            if min_rule > 0.0:
                clauses.append("f.rule_score >= ?")
                params.append(min_rule)
            if max_spread is not None:
                clauses.append("COALESCE(json_extract(f.feature_json, '$.sig_host_spread'), 1) <= ?")
                params.append(max_spread)

        # 为了既覆盖高危又兼顾时间序，有过滤词时按时间排序，否则按 rank_score 降序
        if need_feat_join:
            sql = (
                f"SELECT e.edge_id, e.relation, e.start_us FROM edges e "
                f"JOIN edge_features f ON f.edge_id = e.edge_id "
                f"WHERE {' AND '.join(clauses)} "
                f"ORDER BY {'e.start_us, e.edge_id' if (keyword or ip_kw or user_kw or t_start is not None) else 'f.rank_score DESC, e.edge_id'} "
                f"LIMIT ?;"
            )
        else:
            sql = (
                f"SELECT e.edge_id, e.relation, e.start_us FROM edges e "
                f"WHERE {' AND '.join(clauses)} "
                f"ORDER BY e.start_us, e.edge_id LIMIT ?;"
            )
        fetch_cap = lim * 4 + 20
        rows = self._conn.execute(sql, [*params, fetch_cap]).fetchall()

        matched_ids: list[int] = []
        for r in rows:
            rel = str(r["relation"])
            if exclude_ambient and not rels and is_ambient_relation(rel):
                continue
            matched_ids.append(int(r["edge_id"]))
            if len(matched_ids) >= lim + 1:
                break

        # 若关键字未在明文 attrs_json 命中，追加对编码 PowerShell/Base64 命令的解码命中检查
        if keyword and not matched_ids:
            kw_low = keyword.lower()
            enc_rows = self._conn.execute(
                "SELECT edge_id, attrs_json FROM edges WHERE relation IN ('SPAWN','EXEC_COMMAND_OBSERVED') "
                "AND (LOWER(attrs_json) LIKE '%-enc%' OR LOWER(attrs_json) LIKE '%encodedcommand%' OR LOWER(attrs_json) LIKE '%frombase64%' OR LOWER(attrs_json) LIKE '%base64%') "
                "LIMIT 400;"
            ).fetchall()
            for r in enc_rows:
                a = decode_json_safe(r["attrs_json"])
                cmd = a.get("command_line") or a.get("command")
                dec = decode_command_line(cmd) if isinstance(cmd, str) else None
                dec_txt = dec.decoded_text if (dec is not None and dec.decoded_text) else None
                if dec_txt and kw_low in dec_txt.lower():
                    matched_ids.append(int(r["edge_id"]))
                    if len(matched_ids) >= lim + 1:
                        break

        truncated = len(matched_ids) > lim
        picked = matched_ids[:lim]
        lines, valid_eids, pids = self._format_edges_batch(picked)
        return ToolCallResult(
            tool="search_events",
            args=p,
            ok=True,
            summary=f"{len(lines)} events" + (" (more available)" if truncated else ""),
            lines=lines,
            edge_ids=valid_eids,
            physical_ids=pids,
            truncated=truncated,
        )

    # ------------------------------------------------------------------
    # Tool 2: get_host_timeline
    # ------------------------------------------------------------------
    def _tool_get_host_timeline(self, p: dict[str, Any]) -> ToolCallResult:
        lim = max(1, min(int(p.get("limit", 25)), 35))
        host_raw = p.get("host") if p.get("host") is not None else p.get("host_id")
        hid = self.resolve_host_arg(host_raw)
        if hid is None and p.get("anchor_edge_id") is not None:
            aed = self._repo.get_edge(self._parse_int_id(p["anchor_edge_id"]) or 0)
            if aed and aed.get("host_id") is not None:
                hid = int(aed["host_id"])
        if hid is None:
            return ToolCallResult(
                tool="get_host_timeline",
                args=p,
                ok=False,
                summary="invalid host",
                error=f"需要有效 host（名称或 H<id>），可用: {', '.join(self._host_names.values())}",
            )

        t_start, t_end = self._resolve_time_window(p, default_before_sec=120, default_after_sec=300)
        rels = p.get("relations") or p.get("relation") or p.get("event_types") or p.get("event_type")
        if isinstance(rels, str):
            rels = [r.strip().upper() for r in rels.split(",") if r.strip()]
        elif isinstance(rels, list):
            rels = [str(r).strip().upper() for r in rels if str(r).strip()]
        else:
            rels = None
        exclude_ambient = bool(p.get("exclude_ambient", True))

        clauses = ["e.host_id = ?"]
        params: list[Any] = [hid]
        if rels:
            ph = ",".join("?" for _ in rels)
            clauses.append(f"e.relation IN ({ph})")
            params.extend(rels)
        if t_start is not None:
            clauses.append("e.start_us >= ?")
            params.append(t_start)
        if t_end is not None:
            clauses.append("e.start_us <= ?")
            params.append(t_end)

        rows = self._conn.execute(
            f"SELECT e.edge_id, e.relation, e.start_us, "
            f"       COALESCE(f.rank_score, 0) AS rscore, "
            f"       COALESCE(f.rarity_score, 0) AS rar, "
            f"       COALESCE(f.rule_score, 0) AS rsc, "
            f"       COALESCE(json_extract(f.feature_json, '$.global_sig_count'), 1) AS gc "
            f"FROM edges e LEFT JOIN edge_features f ON f.edge_id = e.edge_id AND f.feature_version = ? "
            f"WHERE {' AND '.join(clauses)} "
            f"ORDER BY e.start_us, e.edge_id LIMIT ?;",
            [self._fv, *params, 600],
        ).fetchall()

        filtered = [
            r
            for r in rows
            if not (
                exclude_ambient
                and not rels
                and (
                    is_ambient_relation(str(r["relation"]))
                    or (str(r["relation"]) == "READ_FILE" and float(r["rscore"]) < 25.0)
                )
            )
        ]
        truncated = len(filtered) > lim
        if truncated:
            # 当窗口内事件过多时，优先保留真实因果边（进程/命令/文件/持久化/认证/异常网络）而将高频零规则 SYSTEM_EVENT 排后，
            # 避免 snapd/systemd/cron 等例行系统日志刷满时间线、挤掉同窗口罕见命令执行。
            def _tl_priority(r: sqlite3.Row) -> tuple[int, float, float, int]:
                rel = str(r["relation"])
                rsc = float(r["rsc"] or 0.0)
                gc_v = int(r["gc"] or 1)
                low_val_sys = rel == "SYSTEM_EVENT" and rsc == 0.0 and gc_v >= 10
                tier = 2 if low_val_sys else (0 if (rsc > 0.0 or rel in ("SPAWN", "EXEC_COMMAND_OBSERVED", "CREATE_FILE", "WRITE_FILE", "LOAD_MODULE", "MODIFY_REGISTRY", "CREATE_SERVICE", "MODIFY_SERVICE", "SCHEDULED_TASK", "WMI_EVENT", "LOG_CLEARED", "DEFENSE_IMPAIRMENT", "REMOTE_THREAD_CREATE", "ALERT_EVENT", "TLS_HANDSHAKE", "CERT_OBSERVED", "HTTP_REQUEST_OBSERVED", "SMTP_MESSAGE", "SHARE_ACCESS", "PIPE_EVENT", "EXPLICIT_CREDENTIAL_USE", "ACCOUNT_CHANGE")) else 1)
                return (tier, -float(r["rscore"]), -float(r["rar"]), int(r["edge_id"]))

            top_by_risk = sorted(filtered, key=_tl_priority)[:lim]
            top_by_risk.sort(key=lambda r: (r["start_us"] if r["start_us"] is not None else -1, int(r["edge_id"])))
            picked_ids = [int(r["edge_id"]) for r in top_by_risk]
        else:
            picked_ids = [int(r["edge_id"]) for r in filtered]

        lines, valid_eids, pids = self._format_edges_batch(picked_ids)
        hdisp = self._host_names.get(hid, f"H{hid}")
        return ToolCallResult(
            tool="get_host_timeline",
            args=p,
            ok=True,
            summary=f"{hdisp} [{format_us_iso(t_start)}..{format_us_iso(t_end)}]: {len(lines)}/{len(filtered)} events",
            lines=lines,
            edge_ids=valid_eids,
            physical_ids=pids,
            truncated=truncated,
        )

    # ------------------------------------------------------------------
    # Tool 3: get_cross_host_activity
    # ------------------------------------------------------------------
    def _tool_get_cross_host_activity(self, p: dict[str, Any]) -> ToolCallResult:
        lim = max(1, min(int(p.get("limit", 24)), 30))
        target_raw = p.get("host_or_ip") or p.get("host") or p.get("ip")
        hid = self.resolve_host_arg(target_raw)
        direct_ip = str(target_raw).strip() if (target_raw and hid is None) else None
        if hid is None and direct_ip is None and p.get("anchor_edge_id") is not None:
            aed = self._repo.get_edge(self._parse_int_id(p["anchor_edge_id"]) or 0)
            if aed and aed.get("host_id") is not None:
                hid = int(aed["host_id"])
        if hid is None and not direct_ip:
            return ToolCallResult(
                tool="get_cross_host_activity",
                args=p,
                ok=False,
                summary="missing host_or_ip",
                error="需要 host_or_ip（主机名、H<id> 或 IP 地址）",
            )

        direction = str(p.get("direction", "both")).lower()
        t_start, t_end = self._resolve_time_window(p, default_before_sec=180, default_after_sec=360)
        host_ips: set[str] = set(self._host_to_ips.get(hid, set())) if hid is not None else set()
        # 若该主机因 DHCP 共享池没有静态唯一 IP，则在给定时间窗内按租约有效期精准反查其当时的 IP（绝不拉入全网共享池）
        if hid is not None and not host_ips and t_start is not None and t_end is not None:
            for r in self._conn.execute(
                "SELECT DISTINCT ip FROM ip_leases WHERE host_id = ? "
                "AND (valid_from_us IS NULL OR valid_from_us <= ?) "
                "AND (valid_to_us IS NULL OR valid_to_us >= ?) LIMIT 3;",
                (hid, t_end, t_start),
            ):
                host_ips.add(str(r["ip"]).strip())
        if direct_ip:
            host_ips.add(direct_ip)

        tags: dict[int, str] = {}
        eids: list[int] = []
        seen: set[int] = set()

        def _add(eid: int, tag: str) -> None:
            if eid not in seen:
                seen.add(eid)
                eids.append(eid)
                tags[eid] = tag

        time_clause = ""
        time_params: list[Any] = []
        if t_start is not None:
            time_clause += " AND e.start_us >= ?"
            time_params.append(t_start)
        if t_end is not None:
            time_clause += " AND e.start_us <= ?"
            time_params.append(t_end)

        # A) 出站跨主机：本主机发起的横向凭据/外联 + 目标主机落点 LOGIN/SHARE_ACCESS/CREATE_SERVICE
        if direction in ("out", "both"):
            if hid is not None:
                for r in self._conn.execute(
                    f"SELECT e.edge_id, e.relation, e.attrs_json FROM edges e "
                    f"WHERE e.host_id = ? AND e.relation IN ('EXPLICIT_CREDENTIAL_USE','SERVICE_TICKET','CONNECT_ATTEMPT','CONNECT','NETWORK_CONNECT','PIPE_EVENT') "
                    f"{time_clause} ORDER BY e.start_us LIMIT 200;",
                    [hid, *time_params],
                ):
                    a = decode_json_safe(r["attrs_json"])
                    flow_d = a.get("flow") if isinstance(a.get("flow"), dict) else {}
                    dip = str(a.get("dst_ip") or flow_d.get("dst_ip") or "").strip()
                    dp = a.get("dst_port") or flow_d.get("dst_port")
                    rel = str(r["relation"])
                    if rel in ("EXPLICIT_CREDENTIAL_USE", "SERVICE_TICKET", "PIPE_EVENT"):
                        _add(int(r["edge_id"]), "OUT_AUTH")
                    elif dip and dip not in host_ips and (dip in self._ip_to_hosts or dp in (22, 135, 139, 445, 3389, 5985, 5986)):
                        _add(int(r["edge_id"]), f"OUT_NET:{dp or '?'}")
            # 目标主机上 src_ip 属于本主机的 LOGIN / SHARE_ACCESS / AUTH_FAILURE
            for hip in sorted(host_ips)[:4]:
                for r in self._conn.execute(
                    f"SELECT e.edge_id, e.host_id, e.relation FROM edges e "
                    f"WHERE e.relation IN ('LOGIN','LOGIN_FAILED','SHARE_ACCESS','AUTH_FAILURE','HTTP_REQUEST_OBSERVED') "
                    f"  AND (json_extract(e.attrs_json, '$.src_ip') = ? "
                    f"       OR json_extract(e.attrs_json, '$.ip_address') = ? "
                    f"       OR json_extract(e.attrs_json, '$.client_ip') = ?) "
                    f"{time_clause} ORDER BY e.start_us LIMIT 40;",
                    [hip, hip, hip, *time_params],
                ):
                    if hid is not None and r["host_id"] == hid:
                        continue
                    _add(int(r["edge_id"]), "TARGET_LANDING")

        # B) 入站跨主机：指向本主机的远程 LOGIN / SHARE_ACCESS / 远端主机发出的连接
        if direction in ("in", "both"):
            if hid is not None:
                for r in self._conn.execute(
                    f"SELECT e.edge_id, e.relation, e.attrs_json FROM edges e "
                    f"WHERE e.host_id = ? AND e.relation IN ('LOGIN','LOGIN_FAILED','SHARE_ACCESS','AUTH_FAILURE','HTTP_REQUEST_OBSERVED','CREATE_SERVICE','SCHEDULED_TASK') "
                    f"{time_clause} ORDER BY e.start_us LIMIT 120;",
                    [hid, *time_params],
                ):
                    a = decode_json_safe(r["attrs_json"])
                    sip = str(a.get("src_ip") or a.get("ip_address") or a.get("client_ip") or "").strip()
                    if sip and sip not in ("-", "127.0.0.1", "::1", "0.0.0.0", "None") and sip not in host_ips:
                        _add(int(r["edge_id"]), "IN_LANDING")
                    elif str(r["relation"]) in ("CREATE_SERVICE", "SCHEDULED_TASK"):
                        _add(int(r["edge_id"]), "IN_PERSIST")
            for hip in sorted(host_ips)[:4]:
                for r in self._conn.execute(
                    f"SELECT e.edge_id, e.host_id FROM edges e "
                    f"WHERE e.relation IN ('CONNECT_ATTEMPT','CONNECT','NETWORK_CONNECT') "
                    f"  AND (json_extract(e.attrs_json, '$.dst_ip') = ? OR json_extract(e.attrs_json, '$.flow.dst_ip') = ?) "
                    f"{time_clause} ORDER BY e.start_us LIMIT 40;",
                    [hip, hip, *time_params],
                ):
                    if hid is not None and r["host_id"] == hid:
                        continue
                    _add(int(r["edge_id"]), "SRC_CONNECT")

        truncated = len(eids) > lim
        lines, valid_eids, pids = self._format_edges_batch(eids[:lim], tags_by_eid=tags)
        label = self._host_names.get(hid, str(target_raw)) if hid is not None else str(target_raw)
        return ToolCallResult(
            tool="get_cross_host_activity",
            args=p,
            ok=True,
            summary=f"{label} (ips={','.join(sorted(host_ips)) or '-'}): {len(lines)} cross-host edges",
            lines=lines,
            edge_ids=valid_eids,
            physical_ids=pids,
            truncated=truncated,
        )

    # ------------------------------------------------------------------
    # Tool 4: get_process_tree
    # ------------------------------------------------------------------
    def _tool_get_process_tree(self, p: dict[str, Any]) -> ToolCallResult:
        lim = max(1, min(int(p.get("limit", 25)), 35))
        depth = max(1, min(int(p.get("depth", 3)), 4))
        direction = str(p.get("direction", "both")).lower()
        if direction not in ("backward", "forward", "both"):
            direction = "both"

        pid_ent = self._parse_int_id(p.get("process_id"))
        anchor_edge = None
        anchor_eid = self._parse_int_id(p.get("edge_id") or p.get("anchor_edge_id"))
        if anchor_eid is not None:
            anchor_edge = self._repo.get_edge(anchor_eid)
            if pid_ent is None and anchor_edge is not None:
                # SPAWN 优先取子进程 (object_id)，其余取主体进程 (subject_id)
                if anchor_edge["relation"] == "SPAWN":
                    pid_ent = int(anchor_edge["object_id"])
                else:
                    subj = self._repo.get_entity(int(anchor_edge["subject_id"]))
                    if subj and subj.get("type") == "PROCESS":
                        pid_ent = int(anchor_edge["subject_id"])
                    else:
                        obj = self._repo.get_entity(int(anchor_edge["object_id"]))
                        if obj and obj.get("type") == "PROCESS":
                            pid_ent = int(anchor_edge["object_id"])

        if pid_ent is None:
            return ToolCallResult(
                tool="get_process_tree",
                args=p,
                ok=False,
                summary="no process_id",
                error="需要 process_id (如 P104) 或含进程实体的 edge_id (如 E14201)",
            )

        resp = self._retriever.get_process_tree(
            pid_ent,
            depth=depth,
            direction=direction,  # type: ignore[arg-type]
            anchor_edge=anchor_edge,
            limit=lim,
        )
        eids = [int(it.edge_id) for it in resp.items]
        tags = {int(it.edge_id): str(it.causal_role) for it in resp.items}
        extra_attrs = {
            int(it.edge_id): {"prior_file_write": it.attrs["prior_file_write"]}
            for it in resp.items
            if isinstance(it.attrs, dict) and it.attrs.get("prior_file_write")
        }
        if anchor_edge is not None and int(anchor_edge["edge_id"]) not in tags:
            eids.insert(0, int(anchor_edge["edge_id"]))
            tags[int(anchor_edge["edge_id"])] = "ANCHOR"

        # 通用 DFIR 增强：若锚点是交互式 Shell（bash/sh/cmd/powershell）派生的子命令且双向查询，
        # 自动附带同父 Shell 会话内的关键同胞命令（最多 8 条高稀有或邻近时间子进程），防止遗漏同会话攻击链。
        if (
            direction == "both"
            and anchor_edge is not None
            and anchor_edge.get("relation") == "SPAWN"
            and len(eids) < lim
        ):
            parent_pid = int(anchor_edge["subject_id"])
            parent_ent = self._repo.get_entity(parent_pid)
            parent_name = str((parent_ent or {}).get("display_name") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
            if parent_name in _INTERACTIVE_SHELL_BASENAMES:
                anchor_ts = anchor_edge.get("start_us")
                sib_rows = self._conn.execute(
                    "SELECT e.edge_id, e.start_us, COALESCE(f.rarity_score, 0) AS rar, COALESCE(f.rule_score, 0) AS rsc "
                    "FROM edges e LEFT JOIN edge_features f ON f.edge_id = e.edge_id AND f.feature_version = ? "
                    "WHERE e.subject_id = ? AND e.relation IN ('SPAWN','EXEC_COMMAND_OBSERVED') "
                    "ORDER BY e.start_us LIMIT 120;",
                    (self._fv, parent_pid),
                ).fetchall()
                existing_set = set(eids)
                sib_cands = []
                for sr in sib_rows:
                    seid = int(sr["edge_id"])
                    if seid in existing_set:
                        continue
                    sts = sr["start_us"]
                    near_t = (
                        anchor_ts is not None
                        and sts is not None
                        and abs(int(sts) - int(anchor_ts)) <= 3600 * 1_000_000
                    )
                    rar_v = float(sr["rar"] or 0.0)
                    rsc_v = float(sr["rsc"] or 0.0)
                    if rsc_v > 0.0 or rar_v >= 70.0 or near_t:
                        sib_cands.append((0 if (rsc_v > 0 or rar_v >= 70.0) else 1, -rar_v, abs(int(sts or 0) - int(anchor_ts or 0)), seid))
                sib_cands.sort()
                room = min(8, max(0, lim - len(eids)))
                for _, _, _, seid in sib_cands[:room]:
                    eids.append(seid)
                    tags[seid] = "SHELL_SIBLING"

        lines, valid_eids, pids = self._format_edges_batch(eids, tags_by_eid=tags, extra_attrs_by_eid=extra_attrs)
        if resp.warnings:
            lines.insert(0, f"NOTE: {'; '.join(resp.warnings[:2])}")
        return ToolCallResult(
            tool="get_process_tree",
            args=p,
            ok=True,
            summary=f"P{pid_ent} ({direction}, d={depth}): {len(valid_eids)} edges",
            lines=lines,
            edge_ids=valid_eids,
            physical_ids=pids,
            truncated=resp.truncated,
        )

    # ------------------------------------------------------------------
    # Tool 5: get_file_history
    # ------------------------------------------------------------------
    def _tool_get_file_history(self, p: dict[str, Any]) -> ToolCallResult:
        lim = max(1, min(int(p.get("limit", 25)), 35))
        direction = str(p.get("direction", "both")).lower()
        if direction not in ("backward", "forward", "both"):
            direction = "both"

        fid = self._parse_int_id(p.get("file_id"))
        if fid is None:
            raw_pid_alias = str(p.get("physical_id") or "").strip()
            if len(raw_pid_alias) >= 2 and raw_pid_alias[0] in ("F", "f") and raw_pid_alias[1:].isdigit():
                fid = int(raw_pid_alias[1:])

        anchor_edge = None
        anchor_eid = self._parse_int_id(p.get("edge_id") or p.get("anchor_edge_id"))
        path_sub = str(p.get("path_substr") or p.get("path") or p.get("file") or p.get("filename") or p.get("file_name") or "").strip()
        if anchor_eid is not None:
            anchor_edge = self._repo.get_edge(anchor_eid)
            if fid is None and anchor_edge is not None:
                obj = self._repo.get_entity(int(anchor_edge["object_id"]))
                if obj and obj.get("type") in ("FILE", "NETWORK_FILE"):
                    fid = int(anchor_edge["object_id"])
                else:
                    subj = self._repo.get_entity(int(anchor_edge["subject_id"]))
                    if subj and subj.get("type") in ("FILE", "NETWORK_FILE"):
                        fid = int(anchor_edge["subject_id"])
                    elif not path_sub:
                        # 兜底：若传入 SPAWN 边，自动提取子进程可执行路径反查 FILE 实体
                        a = anchor_edge.get("attrs") or {}
                        cand_p = str(
                            a.get("file_path")
                            or a.get("target_filename")
                            or a.get("image_path")
                            or (obj.get("display_name") if obj else "")
                            or ""
                        ).strip()
                        if cand_p:
                            path_sub = cand_p.replace("\\", "/").rsplit("/", 1)[-1]

        if fid is None and path_sub:
            hid = self.resolve_host_arg(p.get("host"))
            if hid is None and anchor_edge is not None and anchor_edge.get("host_id") is not None:
                hid = int(anchor_edge["host_id"])
            if hid is not None:
                frows = self._conn.execute(
                    "SELECT entity_id FROM entities WHERE type IN ('FILE','NETWORK_FILE') AND host_id = ? AND LOWER(COALESCE(display_name, canonical_key)) LIKE ? LIMIT 5;",
                    (hid, f"%{path_sub.lower()}%"),
                ).fetchall()
            else:
                frows = self._conn.execute(
                    "SELECT entity_id FROM entities WHERE type IN ('FILE','NETWORK_FILE') AND LOWER(COALESCE(display_name, canonical_key)) LIKE ? LIMIT 5;",
                    (f"%{path_sub.lower()}%",),
                ).fetchall()
            if frows:
                fid = int(frows[0]["entity_id"])

        if fid is None:
            return ToolCallResult(
                tool="get_file_history",
                args=p,
                ok=True,
                summary="file entity not found",
                lines=["未找到对应 FILE 实体；可改用 search_events(keyword=...) 检索命令行或文件名"],
            )

        resp = self._retriever.get_file_history(
            fid,
            anchor_edge=anchor_edge,
            direction=direction,  # type: ignore[arg-type]
            limit=lim,
        )
        eids = [int(it.edge_id) for it in resp.items]
        tags = {int(it.edge_id): str(it.causal_role) for it in resp.items}
        lines, valid_eids, pids = self._format_edges_batch(eids, tags_by_eid=tags)
        return ToolCallResult(
            tool="get_file_history",
            args=p,
            ok=True,
            summary=f"F{fid} ({direction}): {len(valid_eids)} edges",
            lines=lines,
            edge_ids=valid_eids,
            physical_ids=pids,
            truncated=resp.truncated,
        )

    # ------------------------------------------------------------------
    # Tool 6: get_flow_context
    # ------------------------------------------------------------------
    def _tool_get_flow_context(self, p: dict[str, Any]) -> ToolCallResult:
        lim = max(1, min(int(p.get("limit", 25)), 35))
        flow_id = self._parse_int_id(p.get("flow_id"))
        anchor_edge = None
        anchor_eid = self._parse_int_id(p.get("edge_id") or p.get("anchor_edge_id"))
        if anchor_eid is not None:
            anchor_edge = self._repo.get_edge(anchor_eid)
            if flow_id is None and anchor_edge is not None:
                if anchor_edge.get("flow_id") is not None:
                    flow_id = int(anchor_edge["flow_id"])
                else:
                    # 尝试通过 edge_links SAME_FLOW 找到关联 flow_id
                    for lk in self._repo.find_links(anchor_eid, link_types=["SAME_FLOW", "SAME_FILE_TRANSFER", "DNS_TO_FLOW"], limit=5)["items"]:
                        other_eid = lk["to_edge_id"] if lk["from_edge_id"] == anchor_eid else lk["from_edge_id"]
                        oed = self._repo.get_edge(other_eid)
                        if oed and oed.get("flow_id") is not None:
                            flow_id = int(oed["flow_id"])
                            break

        if flow_id is not None:
            resp = self._retriever.get_flow_context(flow_id, anchor_edge=anchor_edge, direction="both", limit=lim)
            eids = [int(it.edge_id) for it in resp.items]
            tags = {int(it.edge_id): str(it.causal_role) for it in resp.items}
            if anchor_edge is not None and int(anchor_edge["edge_id"]) not in tags:
                eids.insert(0, int(anchor_edge["edge_id"]))
                tags[int(anchor_edge["edge_id"])] = "ANCHOR"

            # 通用协议与进程上下文补强：
            # 1) 标清 Zeek TLS 握手证书交换（避免模型误读为"应用下载证书文件"）；
            # 2) 若同流关联了 CONNECT_ATTEMPT/CONNECT 发起进程，自动拉出该进程的 SPAWN 边（含完整命令行）。
            flow_edges_map = self._repo.get_edges_batch(eids, include_evidence=False)
            existing_set = set(eids)
            init_proc_ids: list[int] = []
            for feid in list(eids):
                fed = flow_edges_map.get(feid)
                if not fed:
                    continue
                fattrs = fed.get("attrs") or {}
                if fed.get("relation") == "TRANSFER_FILE":
                    mt = str(fattrs.get("mime_type") or "").lower()
                    if "pkix-cert" in mt or "x-x509" in mt:
                        tags[feid] = "TLS_HANDSHAKE_CERT"
                elif fed.get("relation") in ("CONNECT_ATTEMPT", "CONNECT"):
                    init_proc_ids.append(int(fed["subject_id"]))
            for proc_ent_id in init_proc_ids[:3]:
                if len(eids) >= lim:
                    break
                sp_row = self._conn.execute(
                    "SELECT edge_id FROM edges WHERE relation = 'SPAWN' AND object_id = ? LIMIT 1;",
                    (proc_ent_id,),
                ).fetchone()
                if sp_row is not None and int(sp_row["edge_id"]) not in existing_set:
                    seid = int(sp_row["edge_id"])
                    existing_set.add(seid)
                    eids.append(seid)
                    tags[seid] = "INITIATING_PROC_SPAWN"

            lines, valid_eids, pids = self._format_edges_batch(eids, tags_by_eid=tags)
            return ToolCallResult(
                tool="get_flow_context",
                args=p,
                ok=True,
                summary=f"FL{flow_id}: {len(valid_eids)} cross-layer flow edges",
                lines=lines,
                edge_ids=valid_eids,
                physical_ids=pids,
                truncated=resp.truncated,
            )

        # 兜底：按 IP 查询全部关联流
        ip_str = str(p.get("ip") or p.get("dst_ip") or "").strip()
        if not ip_str and anchor_edge is not None:
            a = anchor_edge.get("attrs") or {}
            flow_d = a.get("flow") if isinstance(a.get("flow"), dict) else {}
            ip_str = str(a.get("dst_ip") or flow_d.get("dst_ip") or a.get("client_ip") or "").strip()
        if not ip_str:
            return ToolCallResult(
                tool="get_flow_context",
                args=p,
                ok=False,
                summary="missing flow_id or ip",
                error="需要 flow_id (如 FL123)、网络边 edge_id 或 ip",
            )
        return self._tool_search_events({"ip": ip_str, "limit": lim, "exclude_ambient": False})

    # ------------------------------------------------------------------
    # Tool 7: get_session_activity (Windows LogonID + Linux user+host window!)
    # ------------------------------------------------------------------
    def _tool_get_session_activity(self, p: dict[str, Any]) -> ToolCallResult:
        lim = max(1, min(int(p.get("limit", 25)), 35))
        sid = self._parse_int_id(p.get("session_id"))
        anchor_edge = None
        anchor_eid = self._parse_int_id(p.get("edge_id") or p.get("anchor_edge_id"))
        if anchor_eid is not None:
            anchor_edge = self._repo.get_edge(anchor_eid)
            if sid is None and anchor_edge is not None and anchor_edge.get("session_id") is not None:
                sid = int(anchor_edge["session_id"])

        eids: list[int] = []
        tags: dict[int, str] = {}
        seen: set[int] = set()
        truncated = False

        if sid is not None:
            resp = self._retriever.get_session_activity(sid, anchor_edge=anchor_edge, direction="both", limit=lim)
            truncated = resp.truncated
            for it in resp.items:
                ie = int(it.edge_id)
                if ie not in seen:
                    seen.add(ie)
                    eids.append(ie)
                    tags[ie] = str(it.causal_role)

        # 同时补齐 Linux/bash_history/syslog 按 (host_id, user, 时间窗) 的同用户会话关联！
        user_kw = str(p.get("user") or "").strip().lower()
        hid = self.resolve_host_arg(p.get("host"))
        if anchor_edge is not None:
            if hid is None and anchor_edge.get("host_id") is not None:
                hid = int(anchor_edge["host_id"])
            if not user_kw and anchor_edge.get("user_id") is not None:
                uent = self._repo.get_entity(int(anchor_edge["user_id"]))
                if uent:
                    user_kw = str(uent.get("display_name") or "").strip().lower()
            if not user_kw:
                a = anchor_edge.get("attrs") or {}
                user_kw = str(a.get("username") or a.get("history_owner") or "").strip().lower()

        if user_kw and (sid is None or len(eids) < lim):
            t_start, t_end = self._resolve_time_window(p, default_before_sec=180, default_after_sec=900)
            u_rows = self._conn.execute(
                "SELECT entity_id FROM entities WHERE type = 'USER' AND LOWER(COALESCE(display_name, canonical_key)) LIKE ? LIMIT 20;",
                (f"%{user_kw}%",),
            ).fetchall()
            u_ids = [int(r["entity_id"]) for r in u_rows]
            clauses: list[str] = []
            params: list[Any] = []
            if hid is not None:
                clauses.append("e.host_id = ?")
                params.append(hid)
            if u_ids:
                ph = ",".join("?" for _ in u_ids)
                clauses.append(f"(e.user_id IN ({ph}) OR e.subject_id IN ({ph}))")
                params.extend(u_ids)
                params.extend(u_ids)
            else:
                clauses.append("LOWER(e.attrs_json) LIKE ?")
                params.append(f"%{user_kw}%")
            if t_start is not None:
                clauses.append("e.start_us >= ?")
                params.append(t_start)
            if t_end is not None:
                clauses.append("e.start_us <= ?")
                params.append(t_end)
            clauses.append("e.relation IN ('LOGIN','LOGOUT','EXEC_COMMAND_OBSERVED','SPAWN','EXPLICIT_CREDENTIAL_USE','ACCOUNT_CHANGE','CREATE_FILE','WRITE_FILE')")
            rows = self._conn.execute(
                f"SELECT e.edge_id, e.relation FROM edges e WHERE {' AND '.join(clauses)} ORDER BY e.start_us, e.edge_id LIMIT ?;",
                [*params, lim],
            ).fetchall()
            for r in rows:
                ie = int(r["edge_id"])
                if ie not in seen:
                    seen.add(ie)
                    eids.append(ie)
                    tags[ie] = f"USER_SESS:{r['relation']}"
                    if len(eids) >= lim:
                        truncated = True
                        break

        if not eids and hid is not None:
            # 容错兜底：若模型将 session_id 传为非数字 Shell 名称（如 "bash"/"powershell"）或仅传 host，
            # 自动检索该主机时间窗内交互式 Shell 会话及其高稀有子进程，避免返回空结果。
            raw_sid_str = str(p.get("session_id") or "").strip().lower()
            t_start, t_end = self._resolve_time_window(p, default_before_sec=1800, default_after_sec=1800)
            fb_clauses = ["e.host_id = ?"]
            fb_params: list[Any] = [hid]
            if t_start is not None:
                fb_clauses.append("e.start_us >= ?")
                fb_params.append(t_start)
            if t_end is not None:
                fb_clauses.append("e.start_us <= ?")
                fb_params.append(t_end)
            if raw_sid_str and not raw_sid_str.isdigit():
                shell_ents = self._conn.execute(
                    "SELECT entity_id FROM entities WHERE type = 'PROCESS' AND host_id = ? AND LOWER(COALESCE(display_name, canonical_key)) LIKE ? LIMIT 80;",
                    (hid, f"%{raw_sid_str}%"),
                ).fetchall()
                sh_ids = [int(r["entity_id"]) for r in shell_ents]
                if sh_ids:
                    ph = ",".join("?" for _ in sh_ids)
                    fb_clauses.append(f"(e.subject_id IN ({ph}) OR e.object_id IN ({ph}))")
                    fb_params.extend(sh_ids)
                    fb_params.extend(sh_ids)
            fb_clauses.append("e.relation IN ('LOGIN','SPAWN','EXEC_COMMAND_OBSERVED')")
            fb_rows = self._conn.execute(
                f"SELECT e.edge_id, e.relation, COALESCE(f.rarity_score, 0) AS rar, COALESCE(f.rule_score, 0) AS rsc "
                f"FROM edges e LEFT JOIN edge_features f ON f.edge_id = e.edge_id AND f.feature_version = ? "
                f"WHERE {' AND '.join(fb_clauses)} "
                f"ORDER BY (CASE WHEN COALESCE(f.rule_score, 0) > 0 THEN 0 WHEN COALESCE(f.rarity_score, 0) >= 70 THEN 1 ELSE 2 END), "
                f"         COALESCE(f.rarity_score, 0) DESC, e.start_us LIMIT ?;",
                [self._fv, *fb_params, lim],
            ).fetchall()
            for r in fb_rows:
                ie = int(r["edge_id"])
                if ie not in seen:
                    seen.add(ie)
                    eids.append(ie)
                    tags[ie] = f"HOST_SHELL:{r['relation']}"

        if not eids:
            return ToolCallResult(
                tool="get_session_activity",
                args=p,
                ok=True,
                summary="no session activity found",
                lines=["未查到会话活动；可改用 get_host_timeline 或 search_events(user=...)"],
            )

        lines, valid_eids, pids = self._format_edges_batch(eids[:lim], tags_by_eid=tags)
        return ToolCallResult(
            tool="get_session_activity",
            args=p,
            ok=True,
            summary=f"session={sid or '-'} user={user_kw or '-'}: {len(valid_eids)} edges",
            lines=lines,
            edge_ids=valid_eids,
            physical_ids=pids,
            truncated=truncated,
        )

    # ------------------------------------------------------------------
    # Tool 8: get_raw_record
    # ------------------------------------------------------------------
    def _tool_get_raw_record(self, p: dict[str, Any]) -> ToolCallResult:
        max_chars = max(200, min(int(p.get("max_chars", 1000)), 2400))
        pids_to_read: list[str] = []
        edge_ids: set[int] = set()

        raw_pid = p.get("physical_id")
        if isinstance(raw_pid, str) and raw_pid.strip():
            pids_to_read.append(raw_pid.strip())

        eid = self._parse_int_id(p.get("edge_id"))
        if eid is not None and not pids_to_read:
            ev = self._repo.get_evidence(eid, limit=3)
            for item in ev["items"]:
                pids_to_read.append(str(item["physical_id"]))
            if ev["items"]:
                edge_ids.add(eid)

        if not pids_to_read:
            return ToolCallResult(
                tool="get_raw_record",
                args=p,
                ok=False,
                summary="missing edge_id or physical_id",
                error="需要提供 edge_id (如 E14201) 或 physical_id",
            )

        lines: list[str] = []
        valid_pids: set[str] = set()
        any_trunc = False
        for pid in pids_to_read[:2]:
            rec = self._repo.get_raw_record(pid, max_bytes=max_chars)
            if rec is None:
                lines.append(f"physical_id={pid} 不存在")
                continue
            valid_pids.add(pid)
            any_trunc = any_trunc or bool(rec.get("truncated"))
            txt = str(rec.get("raw_text") or "").replace("\r", " ").strip()
            if len(txt) > max_chars:
                txt = txt[:max_chars] + "...[truncated]"
                any_trunc = True
            lines.append(
                f"PID={pid} | {rec['filepath']}:{rec['record_index']} | src={rec['source']} | {format_us_iso(rec.get('observed_us'))}\n    RAW: {txt}"
            )
        return ToolCallResult(
            tool="get_raw_record",
            args=p,
            ok=True,
            summary=f"{len(valid_pids)} raw record(s)",
            lines=lines,
            edge_ids=edge_ids,
            physical_ids=valid_pids,
            truncated=any_trunc,
        )
