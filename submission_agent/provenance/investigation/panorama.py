"""Stage 2A：全场景确定性全景情报简报（Panorama Briefing，纯 SQL 聚合，<0.5s，零 LLM 成本）。

彻底替代静态 Top-32 针孔截断：向调查官与独立审计官一次呈现全场景主机资产、跨主机矩阵、
外联/Web/邮件/DNS/告警摘要，以及每台主机分维度去重后的高信号与零规则高聚集异常。
"""

from __future__ import annotations

import ipaddress
import sqlite3
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.provenance.detection.features import infer_host_role
from submission_agent.provenance.investigation.formatting import (
    decode_json_safe,
    format_edge_compact,
    format_us_iso,
)
from submission_agent.provenance.storage.db import open_readonly_connection

_EXEC_RELATIONS = frozenset({"SPAWN", "EXEC_COMMAND_OBSERVED"})
_FILE_PERSIST_RELATIONS = frozenset(
    {
        "LOAD_MODULE",
        "CREATE_FILE",
        "WRITE_FILE",
        "DELETE_FILE",
        "MODIFY_REGISTRY",
        "CREATE_SERVICE",
        "MODIFY_SERVICE",
        "SCHEDULED_TASK",
        "WMI_EVENT",
        "MODIFY_ACL",
        "LOG_CLEARED",
        "DEFENSE_IMPAIRMENT",
        "OPEN_PROCESS",
        "REMOTE_THREAD_CREATE",
    }
)
_AUTH_LATERAL_RELATIONS = frozenset(
    {
        "LOGIN",
        "LOGIN_FAILED",
        "AUTH_FAILURE",
        "EXPLICIT_CREDENTIAL_USE",
        "SERVICE_TICKET",
        "KERBEROS_TGT",
        "ACCOUNT_CHANGE",
        "ACCOUNT_ENUM",
        "SHARE_ACCESS",
        "PIPE_EVENT",
    }
)
_LATERAL_PORTS = frozenset({22, 88, 135, 139, 445, 3389, 5985, 5986})
_HIGH_SIGNAL_PERSIST_DEFENSE = frozenset(
    {
        "CREATE_SERVICE",
        "MODIFY_SERVICE",
        "SCHEDULED_TASK",
        "WMI_EVENT",
        "LOG_CLEARED",
        "DEFENSE_IMPAIRMENT",
        "REMOTE_THREAD_CREATE",
        "ALERT_EVENT",
        "ACCOUNT_CHANGE",
        "PIPE_EVENT",
        "SHARE_ACCESS",
    }
)


@dataclass
class PanoramaBriefing:
    scenario_id: str
    text: str
    referenced_edge_ids: set[int] = field(default_factory=set)
    host_count: int = 0
    total_edges: int = 0
    high_rule_edges: int = 0
    distinct_high_signal_hosts: int = 0
    targeted_high_rule_hosts: int = 0
    has_cross_host_signals: bool = False
    elapsed_seconds: float = 0.0

    @property
    def is_complex_scenario(self) -> bool:
        # 仅在 >=4 台主机出现定向低蔓延高危规则（非全网背景 Sigma 规则）且存在跨主机信号时标记高复杂
        # （用于延长调查轮次上限；模型路由默认保持 deepseek-v4.1-flash (low) 护航 21 场景总预算）
        return self.targeted_high_rule_hosts >= 4 and self.has_cross_host_signals


_INTERNAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _is_private_ip(ip_str: str | None) -> bool:
    """仅识别 RFC1918/回环/链路本地内网地址，绝不误把 RFC5737 文档外网 IP（如 198.51.100.x/203.0.113.x）当内网。"""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return any(addr in net for net in _INTERNAL_NETS)
    except ValueError:
        return False


def _short_host(name: str | None) -> str:
    if not name:
        return "NET"
    return name.split(".", 1)[0]


def _hydrate_compact_edges(
    conn: sqlite3.Connection,
    edge_ids: list[int],
    *,
    feature_version: str,
    host_names: dict[int, str],
) -> dict[int, str]:
    """批量加载边、主体/客体实体、规则命中、稀有度/蔓延度与证据计数，返回紧凑单行文本映射。"""
    unique_ids = sorted({int(e) for e in edge_ids if e is not None})
    if not unique_ids:
        return {}

    edges_map: dict[int, dict[str, Any]] = {}
    ent_ids: set[int] = set()
    feat_map: dict[int, dict[str, Any]] = {}
    rules_map: dict[int, list[str]] = defaultdict(list)
    pid_cnt_map: dict[int, int] = {}

    for i in range(0, len(unique_ids), 400):
        chunk = unique_ids[i : i + 400]
        ph = ",".join("?" for _ in chunk)
        for r in conn.execute(f"SELECT * FROM edges WHERE edge_id IN ({ph});", chunk):
            ed = {
                "edge_id": int(r["edge_id"]),
                "relation": r["relation"],
                "subject_id": int(r["subject_id"]),
                "object_id": int(r["object_id"]),
                "start_us": r["start_us"],
                "host_id": r["host_id"],
                "user_id": r["user_id"],
                "session_id": r["session_id"],
                "flow_id": r["flow_id"],
                "outcome": r["outcome"],
                "attrs": decode_json_safe(r["attrs_json"]),
            }
            edges_map[ed["edge_id"]] = ed
            ent_ids.add(ed["subject_id"])
            ent_ids.add(ed["object_id"])

        for r in conn.execute(
            f"SELECT edge_id, rule_score, rarity_score, rank_score, "
            f"       json_extract(feature_json, '$.sig_host_spread') AS hs, "
            f"       json_extract(feature_json, '$.global_sig_count') AS gc, "
            f"       json_extract(feature_json, '$.sig_count') AS sc "
            f"FROM edge_features WHERE feature_version = ? AND edge_id IN ({ph});",
            [feature_version, *chunk],
        ):
            feat_map[int(r["edge_id"])] = {
                "rule_score": float(r["rule_score"]),
                "rarity_score": float(r["rarity_score"]),
                "rank_score": float(r["rank_score"]),
                "host_spread": int(r["hs"]) if r["hs"] is not None else 1,
                "global_count": int(r["gc"]) if r["gc"] is not None else (int(r["sc"]) if r["sc"] is not None else 1),
            }

        for r in conn.execute(
            f"SELECT edge_id, rule_id FROM rule_hits "
            f"WHERE feature_version = ? AND edge_id IN ({ph}) "
            f"ORDER BY severity DESC, rule_id;",
            [feature_version, *chunk],
        ):
            eid = int(r["edge_id"])
            if len(rules_map[eid]) < 3:
                rules_map[eid].append(str(r["rule_id"]))

        for r in conn.execute(
            f"SELECT edge_id, COUNT(*) AS cnt FROM edge_evidence WHERE edge_id IN ({ph}) GROUP BY edge_id;",
            chunk,
        ):
            pid_cnt_map[int(r["edge_id"])] = int(r["cnt"])

    ent_map: dict[int, dict[str, Any]] = {}
    ent_list = sorted(ent_ids)
    for i in range(0, len(ent_list), 400):
        chunk = ent_list[i : i + 400]
        ph = ",".join("?" for _ in chunk)
        for r in conn.execute(
            f"SELECT entity_id, type, canonical_key, display_name, attrs_json "
            f"FROM entities WHERE entity_id IN ({ph});",
            chunk,
        ):
            ent_map[int(r["entity_id"])] = {
                "entity_id": int(r["entity_id"]),
                "type": r["type"],
                "canonical_key": r["canonical_key"],
                "display_name": r["display_name"],
                "attrs": decode_json_safe(r["attrs_json"]),
            }

    formatted: dict[int, str] = {}
    for eid, ed in edges_map.items():
        ft = feat_map.get(eid) or {}
        hid = ed.get("host_id")
        formatted[eid] = format_edge_compact(
            ed,
            subject_ent=ent_map.get(ed["subject_id"]),
            object_ent=ent_map.get(ed["object_id"]),
            host_name=host_names.get(int(hid)) if hid is not None else None,
            rule_ids=rules_map.get(eid),
            rarity_score=ft.get("rarity_score"),
            rank_score=ft.get("rank_score"),
            host_spread=ft.get("host_spread"),
            global_count=ft.get("global_count"),
            pid_count=pid_cnt_map.get(eid),
        )
    return formatted


def build_scenario_panorama(
    db_path: Path,
    *,
    feature_version: str = "v3",
    busy_timeout_ms: int = 5000,
    max_chars: int = 26000,
) -> PanoramaBriefing:
    """构建全场景确定性全景情报简报（~3.5–5K tokens），作为自主调查官与独立审计官的全局视野。"""
    t0 = time.monotonic()
    conn = open_readonly_connection(db_path, busy_timeout_ms=busy_timeout_ms)
    try:
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta;").fetchall()}
        scenario_id = meta.get("scenario_id") or db_path.parent.name

        # 1. 基础规模与时间跨度
        span = conn.execute(
            "SELECT COUNT(*) AS cnt, MIN(start_us) AS tmin, MAX(start_us) AS tmax FROM edges;"
        ).fetchone()
        total_edges = int(span["cnt"] or 0)
        t_min = span["tmin"]
        t_max = span["tmax"]
        raw_total = int(conn.execute("SELECT COUNT(*) FROM raw_evidence;").fetchone()[0] or 0)

        # 2. 主机清单 + IP 租约 + 日志源分布
        host_names: dict[int, str] = {}
        for r in conn.execute("SELECT entity_id, canonical_key, display_name FROM entities WHERE type = 'HOST';"):
            host_names[int(r["entity_id"])] = str(r["display_name"] or r["canonical_key"])

        ips_by_host: dict[int, list[str]] = defaultdict(list)
        host_by_ip: dict[str, int] = {}
        ip_host_counts: dict[str, dict[int, int]] = defaultdict(lambda: defaultdict(int))
        for r in conn.execute(
            "SELECT ip, host_id, COUNT(*) AS cnt FROM ip_leases WHERE host_id IS NOT NULL GROUP BY ip, host_id;"
        ):
            ip_host_counts[str(r["ip"]).strip()][int(r["host_id"])] += int(r["cnt"])
        for ip_s, hmap in sorted(ip_host_counts.items()):
            # 仅绑定唯一归属 IP（或单主机占比 >= 80% 的主导 IP），彻底避免 DHCP 共享池把全网 IP 挂到每台主机上
            total_c = sum(hmap.values())
            top_hid, top_c = max(hmap.items(), key=lambda kv: (kv[1], -kv[0]))
            if len(hmap) == 1 or (total_c > 0 and top_c / total_c >= 0.8):
                host_by_ip[ip_s] = top_hid
                if len(ips_by_host[top_hid]) < 3:
                    ips_by_host[top_hid].append(ip_s)

        edge_cnt_by_host: dict[int | None, int] = {}
        for r in conn.execute("SELECT host_id, COUNT(*) AS cnt FROM edges GROUP BY host_id;"):
            edge_cnt_by_host[int(r["host_id"]) if r["host_id"] is not None else None] = int(r["cnt"])

        sources_by_host_name: dict[str, set[str]] = defaultdict(set)
        all_sources: dict[str, int] = {}
        for r in conn.execute("SELECT source, host, COUNT(*) AS cnt FROM raw_evidence GROUP BY source, host;"):
            src = str(r["source"] or "UNKNOWN")
            all_sources[src] = all_sources.get(src, 0) + int(r["cnt"])
            h = str(r["host"] or "").strip().lower()
            if h:
                sources_by_host_name[h].add(src)
                sources_by_host_name[h.split(".", 1)[0]].add(src)

        # 规则高危边统计（每主机 + 定向低蔓延高危主机统计）
        high_rule_by_host: dict[int | None, int] = defaultdict(int)
        targeted_high_rule_hosts_set: set[int] = set()
        total_high_rule = 0
        for r in conn.execute(
            "SELECT e.host_id, COUNT(DISTINCT rh.edge_id) AS cnt "
            "FROM rule_hits rh JOIN edges e ON e.edge_id = rh.edge_id "
            "WHERE rh.feature_version = ? AND rh.severity >= 70 GROUP BY e.host_id;",
            (feature_version,),
        ):
            hid = int(r["host_id"]) if r["host_id"] is not None else None
            c = int(r["cnt"])
            high_rule_by_host[hid] = c
            total_high_rule += c
        for r in conn.execute(
            "SELECT DISTINCT e.host_id "
            "FROM edge_features f JOIN edges e ON e.edge_id = f.edge_id "
            "WHERE f.feature_version = ? AND f.rule_score >= 70.0 "
            "  AND COALESCE(json_extract(f.feature_json, '$.sig_host_spread'), 1) <= 2 "
            "  AND e.host_id IS NOT NULL;",
            (feature_version,),
        ):
            targeted_high_rule_hosts_set.add(int(r["host_id"]))

        # 3. 拆分为「关键持久化/邮件/告警/TLS 专用通道」+「规则驱动」+「零规则高稀有高聚集隐蔽簇」三通道查询，
        #    既防高频 Sigma 淹没零规则隐蔽载荷，又防大场景下 LIMIT 12000 饿死 WMI_EVENT/SCHEDULED_TASK/SMTP_MESSAGE！
        feat_rows_critical = conn.execute(
            "SELECT f.edge_id, f.rule_score, f.rarity_score, f.context_score, f.rank_score, "
            "       json_extract(f.feature_json, '$.signature') AS sig, "
            "       json_extract(f.feature_json, '$.cluster_score') AS clus, "
            "       json_extract(f.feature_json, '$.sig_host_spread') AS hs, "
            "       json_extract(f.feature_json, '$.global_sig_count') AS gc, "
            "       e.relation, e.host_id, e.start_us, e.outcome "
            "FROM edge_features f JOIN edges e ON e.edge_id = f.edge_id "
            "WHERE f.feature_version = ? "
            "  AND e.relation IN ('CREATE_SERVICE','MODIFY_SERVICE','SCHEDULED_TASK','WMI_EVENT',"
            "                     'LOG_CLEARED','DEFENSE_IMPAIRMENT','ALERT_EVENT','ACCOUNT_CHANGE',"
            "                     'SMTP_MESSAGE','PE_OBSERVED') "
            "ORDER BY f.rule_score DESC, f.rank_score DESC, f.edge_id LIMIT 1500;",
            (feature_version,),
        ).fetchall()

        feat_rows_rule = conn.execute(
            "SELECT f.edge_id, f.rule_score, f.rarity_score, f.context_score, f.rank_score, "
            "       json_extract(f.feature_json, '$.signature') AS sig, "
            "       json_extract(f.feature_json, '$.cluster_score') AS clus, "
            "       json_extract(f.feature_json, '$.sig_host_spread') AS hs, "
            "       json_extract(f.feature_json, '$.global_sig_count') AS gc, "
            "       e.relation, e.host_id, e.start_us, e.outcome "
            "FROM edge_features f JOIN edges e ON e.edge_id = f.edge_id "
            "WHERE f.feature_version = ? "
            "  AND (f.rule_score >= 30.0 "
            "       OR e.relation IN ('REMOTE_THREAD_CREATE','SHARE_ACCESS','PIPE_EVENT',"
            "                         'TLS_HANDSHAKE','CERT_OBSERVED',"
            "                         'HTTP_REQUEST_OBSERVED','EXEC_COMMAND_OBSERVED','EXPLICIT_CREDENTIAL_USE')) "
            "ORDER BY f.rank_score DESC, f.edge_id LIMIT 12000;",
            (feature_version,),
        ).fetchall()

        feat_rows_gems = conn.execute(
            "SELECT f.edge_id, f.rule_score, f.rarity_score, f.context_score, f.rank_score, "
            "       json_extract(f.feature_json, '$.signature') AS sig, "
            "       json_extract(f.feature_json, '$.cluster_score') AS clus, "
            "       json_extract(f.feature_json, '$.sig_host_spread') AS hs, "
            "       json_extract(f.feature_json, '$.global_sig_count') AS gc, "
            "       e.relation, e.host_id, e.start_us, e.outcome "
            "FROM edge_features f JOIN edges e ON e.edge_id = f.edge_id "
            "WHERE f.feature_version = ? "
            "  AND f.rarity_score >= 90.0 "
            "  AND COALESCE(json_extract(f.feature_json, '$.cluster_score'), 0) >= 40.0 "
            "  AND COALESCE(json_extract(f.feature_json, '$.sig_host_spread'), 1) <= 2 "
            "  AND e.relation IN ('SPAWN','EXEC_COMMAND_OBSERVED','CREATE_FILE','WRITE_FILE','LOAD_MODULE','MODIFY_REGISTRY','CONNECT_ATTEMPT','TLS_HANDSHAKE','HTTP_REQUEST_OBSERVED') "
            "ORDER BY COALESCE(json_extract(f.feature_json, '$.cluster_score'), 0) DESC, f.rarity_score DESC, f.edge_id LIMIT 3000;",
            (feature_version,),
        ).fetchall()

        feat_rows: list[sqlite3.Row] = []
        seen_feat_eids: set[int] = set()
        for r in (*feat_rows_critical, *feat_rows_rule, *feat_rows_gems):
            eid_i = int(r["edge_id"])
            if eid_i not in seen_feat_eids:
                seen_feat_eids.add(eid_i)
                feat_rows.append(r)

        # 按 (host_id, bucket) 收集去重代表边
        per_host_exec: dict[int, list[sqlite3.Row]] = defaultdict(list)
        per_host_file_persist: dict[int, list[sqlite3.Row]] = defaultdict(list)
        per_host_auth: dict[int, list[sqlite3.Row]] = defaultdict(list)
        per_host_zero_gems: dict[int, list[sqlite3.Row]] = defaultdict(list)
        net_web_alert_rows: list[sqlite3.Row] = []

        seen_host_sig: set[tuple[int | None, str, str]] = set()
        for r in feat_rows:
            rel = str(r["relation"])
            hid = int(r["host_id"]) if r["host_id"] is not None else None
            sig = str(r["sig"] or f"eid:{r['edge_id']}")
            r_score = float(r["rule_score"])
            rar = float(r["rarity_score"])
            clus = float(r["clus"] or 0.0)
            hs = int(r["hs"]) if r["hs"] is not None else 1

            # 跳过纯背景关系（READ_FILE 仅保留高规则命中或极罕见）
            if rel in ("READ_FILE", "DNS_RESOLVE", "IP_LEASE", "CERT_STATUS", "FLOW_ALLOWED", "TERMINATE", "LOGOUT", "CREDENTIAL_VALIDATION", "PRIVILEGE_ASSIGNED"):
                continue

            sig_key = (hid, rel, sig)
            if sig_key in seen_host_sig:
                continue
            seen_host_sig.add(sig_key)

            # 跨网络/Web/Mail/Alert 独立汇入网络与入口面板（过滤零规则高频常规 Web 探活轮询）
            gc_val = int(r["gc"]) if r["gc"] is not None else 1
            if rel in ("TLS_HANDSHAKE", "CERT_OBSERVED", "SMTP_MESSAGE", "PE_OBSERVED", "ALERT_EVENT", "HTTP_REQUEST_OBSERVED", "HTTP_REQUEST", "TRANSFER_FILE", "DNS_QUERY", "NETWORK_CONNECT", "CONNECT_ATTEMPT"):
                if (
                    r_score >= 35.0
                    or rel in ("ALERT_EVENT", "SMTP_MESSAGE", "PE_OBSERVED")
                    or (rel in ("TLS_HANDSHAKE", "CERT_OBSERVED") and (r_score > 0 or (rar >= 92.0 and hs <= 2)))
                    or (rel == "HTTP_REQUEST_OBSERVED" and (r_score > 0 or (rar >= 92.0 and gc_val <= 10)))
                    or (rel in ("DNS_QUERY", "TRANSFER_FILE", "HTTP_REQUEST") and r_score >= 45.0)
                ):
                    net_web_alert_rows.append(r)

            if hid is None:
                continue

            if r_score == 0.0 and rar >= 90.0 and clus >= 40.0 and hs <= 2:
                per_host_zero_gems[hid].append(r)

            if rel in _EXEC_RELATIONS:
                if r_score >= 30.0 or (rar >= 90.0 and hs <= 2) or (clus >= 40.0 and hs <= 2):
                    per_host_exec[hid].append(r)
            elif rel in _FILE_PERSIST_RELATIONS:
                if rel in _HIGH_SIGNAL_PERSIST_DEFENSE or r_score >= 35.0 or (rar >= 92.0 and clus >= 40.0 and hs <= 2):
                    per_host_file_persist[hid].append(r)
            elif rel in _AUTH_LATERAL_RELATIONS:
                if rel in ("SHARE_ACCESS", "PIPE_EVENT", "ACCOUNT_CHANGE", "EXPLICIT_CREDENTIAL_USE") or r_score >= 35.0 or (rel in ("LOGIN_FAILED", "AUTH_FAILURE") and rar >= 88.0):
                    per_host_auth[hid].append(r)

        # 4. 跨主机连接与认证矩阵（从 flows 与 LOGIN/SHARE_ACCESS 直接聚合，不受 Top-12000 截断影响！）
        cross_host_summary: list[tuple[int, str]] = []  # (sample_edge_id, formatted_line)
        cross_host_pairs: dict[tuple[str, str, str], dict[str, Any]] = {}

        # 4a) 跨主机 LOGIN / SHARE_ACCESS（带非回环 src_ip）
        for r in conn.execute(
            "SELECT e.edge_id, e.relation, e.host_id, e.start_us, e.outcome, "
            "       json_extract(e.attrs_json, '$.src_ip') AS sip, "
            "       json_extract(e.attrs_json, '$.ip_address') AS ip2, "
            "       json_extract(e.attrs_json, '$.logon_type') AS lt, "
            "       json_extract(e.attrs_json, '$.username') AS uname, "
            "       s.display_name AS subj_name "
            "FROM edges e JOIN entities s ON s.entity_id = e.subject_id "
            "WHERE e.relation IN ('LOGIN','LOGIN_FAILED','SHARE_ACCESS') AND e.host_id IS NOT NULL "
            "ORDER BY e.start_us LIMIT 4000;"
        ):
            sip = str(r["sip"] or r["ip2"] or "").strip()
            if not sip or sip in ("-", "127.0.0.1", "::1", "0.0.0.0", "None"):
                continue
            dst_hid = int(r["host_id"])
            src_hid = host_by_ip.get(sip)
            if src_hid is not None and src_hid == dst_hid:
                continue
            user = str(r["uname"] or r["subj_name"] or "").strip()
            # 过滤纯粹高噪声域机器账户心跳（*$) 的常规成功登录，仍保留失败或 SHARE_ACCESS
            if user.endswith("$") and r["relation"] == "LOGIN" and r["outcome"] != "failure":
                continue
            src_label = f"{_short_host(host_names[src_hid])}({sip})" if src_hid in host_names else sip
            dst_label = _short_host(host_names.get(dst_hid))
            lt = f":t{r['lt']}" if r["lt"] is not None else ""
            rel_key = f"{r['relation']}{lt}" + ("(fail)" if r["outcome"] == "failure" else "")
            pkey = (src_label, dst_label, rel_key)
            rec = cross_host_pairs.get(pkey)
            if rec is None:
                cross_host_pairs[pkey] = {
                    "cnt": 1,
                    "sample_eid": int(r["edge_id"]),
                    "users": {user} if user else set(),
                    "first_ts": r["start_us"],
                }
            else:
                rec["cnt"] += 1
                if user and len(rec["users"]) < 3:
                    rec["users"].add(user)

        # 4b) 内网横向端口流（SSH/SMB/RDP/WinRM/RPC/Kerberos）聚合
        for r in conn.execute(
            "SELECT f.flow_id, f.src_ip, f.dst_ip, f.dst_port, f.start_us, "
            "       (SELECT e.edge_id FROM edges e WHERE e.flow_id = f.flow_id LIMIT 1) AS eid "
            "FROM flows f "
            "WHERE f.dst_port IN (22, 135, 139, 445, 3389, 5985, 5986) "
            "  AND f.src_ip IS NOT NULL AND f.dst_ip IS NOT NULL "
            "ORDER BY f.start_us LIMIT 5000;"
        ):
            sip = str(r["src_ip"])
            dip = str(r["dst_ip"])
            eid = r["eid"]
            if eid is None or sip == dip:
                continue
            src_hid = host_by_ip.get(sip)
            dst_hid = host_by_ip.get(dip)
            src_label = _short_host(host_names[src_hid]) if src_hid in host_names else sip
            dst_label = _short_host(host_names[dst_hid]) if dst_hid in host_names else dip
            rel_key = f"FLOW:{r['dst_port']}"
            pkey = (src_label, dst_label, rel_key)
            rec = cross_host_pairs.get(pkey)
            if rec is None:
                cross_host_pairs[pkey] = {
                    "cnt": 1,
                    "sample_eid": int(eid),
                    "users": set(),
                    "first_ts": r["start_us"],
                }
            else:
                rec["cnt"] += 1

        # 优先呈现稀缺/低频的跨主机跳（高频通常是域控常规同步）
        sorted_xh = sorted(
            cross_host_pairs.items(),
            key=lambda kv: (0 if kv[1]["cnt"] <= 15 else 1, kv[1]["cnt"], kv[0]),
        )[:18]
        for (src_l, dst_l, rel_k), info in sorted_xh:
            u_str = f" users={','.join(sorted(info['users']))}" if info["users"] else ""
            cross_host_summary.append(
                (
                    int(info["sample_eid"]),
                    f"  - {src_l} -> {dst_l} | {rel_k} | cnt={info['cnt']}{u_str} | sample=E{info['sample_eid']} ({format_us_iso(info['first_ts'])})",
                )
            )

        # 5. 大上行外传候选（仅看定向外部公网大上行：剔除内网流量 + 剔除全网 >=3 个不同源 IP 共连的通用云服务/CDN，按 src->dst:port 去重）
        ext_dst_src_spread: dict[tuple[str, int | None], int] = {}
        for r in conn.execute(
            "SELECT dst_ip, dst_port, COUNT(DISTINCT src_ip) AS src_cnt "
            "FROM flows WHERE dst_ip IS NOT NULL AND src_ip IS NOT NULL "
            "GROUP BY dst_ip, dst_port;"
        ):
            ext_dst_src_spread[(str(r["dst_ip"]), int(r["dst_port"]) if r["dst_port"] is not None else None)] = int(r["src_cnt"])

        exfil_cands: list[int] = []
        seen_exfil_pairs: set[tuple[str, str, int | None]] = set()
        for r in conn.execute(
            "SELECT e.edge_id, "
            "       CAST(COALESCE(json_extract(e.attrs_json, '$.orig_bytes'), 0) AS INTEGER) AS ob, "
            "       CAST(COALESCE(json_extract(e.attrs_json, '$.resp_bytes'), 0) AS INTEGER) AS rb, "
            "       COALESCE(json_extract(e.attrs_json, '$.flow.src_ip'), json_extract(e.attrs_json, '$.src_ip')) AS sip, "
            "       COALESCE(json_extract(e.attrs_json, '$.flow.dst_ip'), json_extract(e.attrs_json, '$.dst_ip')) AS dip, "
            "       COALESCE(json_extract(e.attrs_json, '$.flow.dst_port'), json_extract(e.attrs_json, '$.dst_port')) AS dport, "
            "       COALESCE(json_extract(f.feature_json, '$.sig_host_spread'), 1) AS hs "
            "FROM edges e LEFT JOIN edge_features f ON f.edge_id = e.edge_id AND f.feature_version = ? "
            "WHERE e.relation = 'NETWORK_CONNECT' "
            "  AND CAST(COALESCE(json_extract(e.attrs_json, '$.orig_bytes'), 0) AS INTEGER) >= 50000 "
            "ORDER BY ob DESC LIMIT 120;",
            (feature_version,),
        ):
            ob = int(r["ob"] or 0)
            rb = int(r["rb"] or 0)
            sip = str(r["sip"] or "")
            dip = str(r["dip"] or "")
            dport = int(r["dport"]) if r["dport"] is not None else None
            hs = int(r["hs"] or 1)
            if ob <= max(rb * 2, 50000) or not dip or _is_private_ip(dip):
                continue
            if ext_dst_src_spread.get((dip, dport), 1) >= 3 or hs >= 3:
                continue
            pair_key = (sip, dip, dport)
            if pair_key in seen_exfil_pairs:
                continue
            seen_exfil_pairs.add(pair_key)
            exfil_cands.append(int(r["edge_id"]))
            if len(exfil_cands) >= 6:
                break

        # 6. 为每台主机精选均衡配额，保证所有主机（含零规则隐蔽主机与多重持久化主机）均完整曝光且不被截断
        n_hosts = max(1, len(host_names))
        per_host_exec_cap = 4 if n_hosts <= 6 else (3 if n_hosts <= 10 else 2)
        per_host_fp_cap = 4 if n_hosts <= 12 else 3
        per_host_auth_cap = 2
        per_host_gem_cap = 3 if n_hosts <= 10 else 2

        selected_eids: set[int] = set(exfil_cands)
        for sample_eid, _ in cross_host_summary:
            selected_eids.add(sample_eid)

        def _pick_rows(rows: list[sqlite3.Row], cap: int, *, prefer_singleton_rarity: bool = False) -> list[int]:
            # 严格区分单主机独有 (hs == 1) > 双主机 (hs == 2) > 多主机 (hs >= 3)；
            # 在规则/持久化通道中，高危规则 (rule >= 60) 与关键持久化/防御削弱/告警/邮件关系严格优于零规则 clus 噪声
            # （避免零规则 clus=92 挤掉 rule=82 的 WMI_EVENT/SCHEDULED_TASK！零规则隐蔽载荷由专属 gems 通道保底）。
            def _key(r: sqlite3.Row) -> tuple[int, int, int, float, int]:
                hs_v = int(r["hs"]) if r["hs"] is not None else 1
                gc_v = int(r["gc"]) if r["gc"] is not None else 1
                rel_v = str(r["relation"])
                rsc_v = float(r["rule_score"])
                hs_tier = 0 if hs_v <= 1 else (1 if hs_v == 2 else 2)
                if prefer_singleton_rarity:
                    low_gc_tier = 0 if gc_v <= 3 else 1
                    score_v = float(r["rarity_score"]) + 0.25 * float(r["clus"] or 0.0)
                    return (hs_tier, low_gc_tier, 0, -score_v, int(r["edge_id"]))
                is_crit = rel_v in (
                    "CREATE_SERVICE",
                    "MODIFY_SERVICE",
                    "SCHEDULED_TASK",
                    "WMI_EVENT",
                    "LOG_CLEARED",
                    "DEFENSE_IMPAIRMENT",
                    "ALERT_EVENT",
                    "ACCOUNT_CHANGE",
                    "SMTP_MESSAGE",
                    "PE_OBSERVED",
                )
                sig_tier = 0 if (is_crit or rsc_v >= 60.0) else (1 if rsc_v >= 30.0 else 2)
                score_v = max(float(r["rank_score"]), rsc_v, float(r["rarity_score"]) * 0.5)
                return (hs_tier, sig_tier, 0 if gc_v <= 4 else 1, -score_v, int(r["edge_id"]))

            ordered = sorted(rows, key=_key)
            eids = [int(r["edge_id"]) for r in ordered[:cap]]
            selected_eids.update(eids)
            return eids

        # Section 3 按协议分桶配额，防止 18 条高频 HTTP/TLS 边把 SMTP 钓鱼邮件或 IDS 告警挤出全景
        net_alert_pe = [r for r in net_web_alert_rows if str(r["relation"]) in ("ALERT_EVENT", "PE_OBSERVED")]
        net_mail = [r for r in net_web_alert_rows if str(r["relation"]) == "SMTP_MESSAGE"]
        net_tls = [r for r in net_web_alert_rows if str(r["relation"]) in ("TLS_HANDSHAKE", "CERT_OBSERVED")]
        net_other = [
            r
            for r in net_web_alert_rows
            if str(r["relation"]) not in ("ALERT_EVENT", "PE_OBSERVED", "SMTP_MESSAGE", "TLS_HANDSHAKE", "CERT_OBSERVED")
        ]
        net_web_eids: list[int] = []
        seen_nw: set[int] = set()
        for bucket, bcap in ((net_alert_pe, 4), (net_mail, 4), (net_tls, 6), (net_other, 6)):
            for eid in _pick_rows(bucket, bcap):
                if eid not in seen_nw:
                    seen_nw.add(eid)
                    net_web_eids.append(eid)
        if len(net_web_eids) < 18:
            for eid in _pick_rows(net_web_alert_rows, 18):
                if eid not in seen_nw:
                    seen_nw.add(eid)
                    net_web_eids.append(eid)
                    if len(net_web_eids) >= 18:
                        break
        host_sections_eids: dict[int, list[int]] = {}
        distinct_high_signal_hosts = 0

        # 按异常活跃度排序主机
        ordered_hosts = sorted(
            host_names.keys(),
            key=lambda hid: (
                -(high_rule_by_host.get(hid, 0)),
                -(len(per_host_exec[hid]) + len(per_host_file_persist[hid]) + len(per_host_auth[hid])),
                host_names[hid],
            ),
        )
        for hid in ordered_hosts:
            picked: list[int] = []
            seen_local: set[int] = set()
            for bucket, cap, pref_rar in (
                (per_host_exec[hid], per_host_exec_cap, False),
                (per_host_file_persist[hid], per_host_fp_cap, False),
                (per_host_auth[hid], per_host_auth_cap, False),
                (per_host_zero_gems[hid], per_host_gem_cap, True),
            ):
                for eid in _pick_rows(bucket, cap, prefer_singleton_rarity=pref_rar):
                    if eid not in seen_local:
                        seen_local.add(eid)
                        picked.append(eid)
            host_sections_eids[hid] = picked
            if picked and (high_rule_by_host.get(hid, 0) > 0 or len(per_host_zero_gems[hid]) > 0):
                distinct_high_signal_hosts += 1

        # 一次性批量渲染紧凑行
        compact_map = _hydrate_compact_edges(
            conn,
            sorted(selected_eids),
            feature_version=feature_version,
            host_names=host_names,
        )
    finally:
        conn.close()

    # 7. 组装极简可读 Panorama 文本
    lines: list[str] = [
        f"=== SCENARIO PANORAMA: {scenario_id} ===",
        f"Window: {format_us_iso(t_min)} .. {format_us_iso(t_max)} | RawRecords={raw_total} | AtomicEdges={total_edges} | Hosts={len(host_names)} | HighRuleEdges={total_high_rule}",
        "Sources: " + ", ".join(f"{k}({v})" for k, v in sorted(all_sources.items(), key=lambda x: -x[1])[:14]),
        "",
        "## 1. ASSET INVENTORY",
    ]
    for hid in ordered_hosts:
        hname = host_names[hid]
        role = infer_host_role(hname)
        ips = ",".join(ips_by_host.get(hid, [])) or "-"
        srcs = sorted(sources_by_host_name.get(hname.lower(), set()) | sources_by_host_name.get(_short_host(hname).lower(), set()))
        src_s = ",".join(srcs[:6]) if srcs else "-"
        lines.append(
            f"  H{hid} {_short_host(hname)} ({hname}) | role={role} | ip={ips} | edges={edge_cnt_by_host.get(hid, 0)} | hi_rule={high_rule_by_host.get(hid, 0)} | srcs=[{src_s}]"
        )
    if edge_cnt_by_host.get(None, 0) > 0:
        lines.append(f"  NET (unattributed Zeek/net) | edges={edge_cnt_by_host[None]} | hi_rule={high_rule_by_host.get(None, 0)}")

    lines.append("")
    lines.append("## 2. CROSS-HOST ACTIVITY MATRIX (Auth / Share / Lateral Ports)")
    if cross_host_summary:
        for _, line in cross_host_summary:
            lines.append(line)
    else:
        lines.append("  (none observed)")

    lines.append("")
    lines.append("## 3. EXTERNAL NETWORK, WEB, MAIL, DNS, EXFIL & ALERT DIGEST")
    net_printed = 0
    for eid in exfil_cands:
        if eid in compact_map:
            lines.append(f"  [EXFIL_CAND] {compact_map[eid]}")
            net_printed += 1
    seen_net = set(exfil_cands)
    for eid in net_web_eids:
        if eid not in seen_net and eid in compact_map:
            lines.append(f"  {compact_map[eid]}")
            seen_net.add(eid)
            net_printed += 1
    if net_printed == 0:
        lines.append("  (no high-signal external/web/mail/alert anomalies)")

    lines.append("")
    lines.append("## 4. PER-HOST HIGH-SIGNAL & RARE-CLUSTER DIGEST (deduped by signature; spr=host_spread)")

    def _render_host_blocks(per_host_limit: int | None) -> list[str]:
        out: list[str] = []
        for hid in ordered_hosts:
            eids = host_sections_eids.get(hid) or []
            if per_host_limit is not None:
                eids = eids[:per_host_limit]
            hname = _short_host(host_names[hid])
            if not eids:
                out.append(f"### H{hid} {hname}: (no high-signal or rare-cluster anomalies)")
                continue
            out.append(f"### H{hid} {hname} (hi_rule={high_rule_by_host.get(hid, 0)}, shown={len(eids)})")
            for eid in eids:
                if eid in compact_map:
                    out.append(f"  {compact_map[eid]}")
        return out

    prefix_text = "\n".join(lines)
    text = prefix_text + "\n" + "\n".join(_render_host_blocks(None))
    # 若超出 max_chars，先均匀压缩每台主机的展示行数，确保底部主机绝不被截断消失
    if len(text) > max_chars:
        for cap_try in (6, 5, 4, 3, 2):
            candidate = prefix_text + "\n" + "\n".join(_render_host_blocks(cap_try))
            if len(candidate) <= max_chars:
                text = candidate
                break
        else:
            text = prefix_text + "\n" + "\n".join(_render_host_blocks(2))
            if len(text) > max_chars:
                text = text[: max_chars - 60] + "\n... [panorama truncated; use search_events/get_host_timeline]"

    return PanoramaBriefing(
        scenario_id=scenario_id,
        text=text,
        referenced_edge_ids=selected_eids,
        host_count=len(host_names),
        total_edges=total_edges,
        high_rule_edges=total_high_rule,
        distinct_high_signal_hosts=distinct_high_signal_hosts,
        targeted_high_rule_hosts=len(targeted_high_rule_hosts_set),
        has_cross_host_signals=bool(cross_host_summary),
        elapsed_seconds=round(time.monotonic() - t0, 3),
    )
