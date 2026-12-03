"""阶段 2.1：局部行为序列匹配器（严格基于 SQLite 索引，不做全表笛卡尔积）。"""

from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from submission_agent.provenance.detection.models import RuleDefinition
from submission_agent.provenance.normalization.fields import (
    decode_command_line,
    is_benign_readonly_ps_command,
)

SHELL_BASENAMES = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "sh",
        "bash",
        "dash",
        "zsh",
        "python",
        "python3",
        "python.exe",
    }
)

EXECUTABLE_SUFFIXES = (
    ".exe",
    ".dll",
    ".sys",
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
    ".js",
    ".hta",
    ".scr",
    ".jar",
    ".sh",
    ".so",
    ".elf",
    ".php",
    ".jsp",
    ".aspx",
)


@dataclass
class SequenceMatch:
    """单条局部序列匹配结果。"""

    anchor_edge_id: int
    support_edge_ids: list[int]
    matched_fields: dict[str, Any] = field(default_factory=dict)
    time_delta_seconds: float | None = None
    missing_fields: list[str] = field(default_factory=list)


SequenceMatcherFn = Callable[[sqlite3.Connection, RuleDefinition], list[SequenceMatch]]

_MATCHER_REGISTRY: dict[str, SequenceMatcherFn] = {}


def register_matcher(name: str) -> Callable[[SequenceMatcherFn], SequenceMatcherFn]:
    def _decorator(fn: SequenceMatcherFn) -> SequenceMatcherFn:
        _MATCHER_REGISTRY[name] = fn
        return fn

    return _decorator


def get_matcher(name: str) -> SequenceMatcherFn:
    if name not in _MATCHER_REGISTRY:
        raise KeyError(f"未注册的局部序列 matcher: {name!r}，可用: {sorted(_MATCHER_REGISTRY)}")
    return _MATCHER_REGISTRY[name]


def list_matchers() -> list[str]:
    return sorted(_MATCHER_REGISTRY)


def _basename(path: str | None) -> str:
    if not path:
        return ""
    norm = path.replace("\\", "/").rstrip("/")
    return norm.rsplit("/", 1)[-1].lower()


def _load_json(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


@register_matcher("file_version_then_load")
def match_file_version_then_load(
    conn: sqlite3.Connection,
    rule: RuleDefinition,
) -> list[SequenceMatch]:
    """文件创建/写入后在 max_seconds 内被同一主机进程 LOAD_MODULE（遵守文件版本边界）。"""
    max_seconds = float(rule.parameters.get("max_seconds", 600))
    max_us = int(max_seconds * 1_000_000)

    # 先按 edge_by_relation 索引获取全部 LOAD_MODULE 涉及的文件对象集合，避免扫描无关文件
    loaded_files = {
        r["object_id"]
        for r in conn.execute("SELECT DISTINCT object_id FROM edges WHERE relation = 'LOAD_MODULE';")
    }
    if not loaded_files:
        return []

    matches: list[SequenceMatch] = []
    # 按每个被加载的文件，通过 edge_by_object 索引读取其版本事件与加载事件
    for file_id in sorted(loaded_files):
        rows = conn.execute(
            "SELECT e.edge_id, e.relation, e.subject_id, e.object_id, e.start_us, e.host_id, "
            "       f.display_name AS file_name, s.display_name AS proc_name "
            "FROM edges e "
            "JOIN entities f ON f.entity_id = e.object_id "
            "JOIN entities s ON s.entity_id = e.subject_id "
            "WHERE e.object_id = ? AND e.relation IN ('CREATE_FILE','WRITE_FILE','DELETE_FILE','LOAD_MODULE') "
            "  AND e.start_us IS NOT NULL "
            "ORDER BY e.start_us, e.edge_id;",
            (file_id,),
        ).fetchall()
        if not rows:
            continue

        # 维护当前活跃版本（遇到 DELETE_FILE 截断版本边界）
        latest_write: sqlite3.Row | None = None
        seen_writes: set[int] = set()
        for r in rows:
            rel = r["relation"]
            if rel == "DELETE_FILE":
                latest_write = None
            elif rel in ("CREATE_FILE", "WRITE_FILE"):
                latest_write = r
            elif rel == "LOAD_MODULE" and latest_write is not None:
                if latest_write["host_id"] is not None and r["host_id"] != latest_write["host_id"]:
                    continue
                delta_us = r["start_us"] - latest_write["start_us"]
                if 0 <= delta_us <= max_us and latest_write["edge_id"] not in seen_writes:
                    seen_writes.add(latest_write["edge_id"])
                    matches.append(
                        SequenceMatch(
                            anchor_edge_id=latest_write["edge_id"],
                            support_edge_ids=[r["edge_id"]],
                            matched_fields={
                                "file_name": r["file_name"],
                                "writer_process": latest_write["proc_name"],
                                "loader_process": r["proc_name"],
                                "write_relation": latest_write["relation"],
                            },
                            time_delta_seconds=round(delta_us / 1_000_000.0, 3),
                        )
                    )
    return matches


@register_matcher("file_write_then_spawn")
def match_file_write_then_spawn(
    conn: sqlite3.Connection,
    rule: RuleDefinition,
) -> list[SequenceMatch]:
    """文件创建/写入后在 max_seconds 内在同一主机被作为子进程镜像执行（SPAWN）。"""
    max_seconds = float(rule.parameters.get("max_seconds", 600))
    max_us = int(max_seconds * 1_000_000)

    # 先收集所有 SPAWN 子进程的 (host_id, image_key) -> [(edge_id, start_us, display_name)]
    spawn_by_host_image: dict[tuple[int | None, str], list[tuple[int, int, str]]] = {}
    for r in conn.execute(
        "SELECT e.edge_id, e.host_id, e.start_us, pi.image_key, o.display_name "
        "FROM edges e "
        "JOIN process_instances pi ON pi.entity_id = e.object_id "
        "JOIN entities o ON o.entity_id = e.object_id "
        "WHERE e.relation = 'SPAWN' AND e.start_us IS NOT NULL AND pi.image_key IS NOT NULL "
        "ORDER BY e.start_us, e.edge_id;"
    ):
        key = (r["host_id"], str(r["image_key"]).lower())
        spawn_by_host_image.setdefault(key, []).append(
            (r["edge_id"], r["start_us"], r["display_name"] or r["image_key"])
        )

    if not spawn_by_host_image:
        return []

    matches: list[SequenceMatch] = []
    # 检查 CREATE_FILE / WRITE_FILE 是否匹配某 SPAWN 子进程镜像
    for r in conn.execute(
        "SELECT e.edge_id, e.relation, e.host_id, e.start_us, e.object_id, "
        "       f.display_name AS file_name, f.attrs_json AS file_attrs, "
        "       s.display_name AS writer_name "
        "FROM edges e "
        "JOIN entities f ON f.entity_id = e.object_id "
        "JOIN entities s ON s.entity_id = e.subject_id "
        "WHERE e.relation IN ('CREATE_FILE','WRITE_FILE') AND e.start_us IS NOT NULL "
        "ORDER BY e.start_us, e.edge_id;"
    ):
        fattrs = _load_json(r["file_attrs"])
        path_key = str(fattrs.get("path_key") or r["file_name"] or "").lower()
        if not path_key:
            continue
        spawns = spawn_by_host_image.get((r["host_id"], path_key))
        if not spawns:
            continue
        # 找时间上最相容的首次后续执行
        for spawn_eid, spawn_us, child_name in spawns:
            delta_us = spawn_us - r["start_us"]
            if 0 <= delta_us <= max_us:
                matches.append(
                    SequenceMatch(
                        anchor_edge_id=r["edge_id"],
                        support_edge_ids=[spawn_eid],
                        matched_fields={
                            "file_path": r["file_name"],
                            "writer_process": r["writer_name"],
                            "spawned_image": child_name,
                        },
                        time_delta_seconds=round(delta_us / 1_000_000.0, 3),
                    )
                )
                break
    return matches


@register_matcher("auth_fail_then_success")
def match_auth_fail_then_success(
    conn: sqlite3.Connection,
    rule: RuleDefinition,
) -> list[SequenceMatch]:
    """同一主机且同一用户或来源 IP 在短时间内多次登录失败后成功登录。"""
    max_seconds = float(rule.parameters.get("max_seconds", 300))
    min_failures = int(rule.parameters.get("min_failures", 2))
    max_us = int(max_seconds * 1_000_000)

    # 先按索引收集全部 LOGIN_FAILED / AUTH_FAILURE
    failures_by_host_user: dict[tuple[int | None, int], list[tuple[int, int, str | None]]] = {}
    failures_by_host_ip: dict[tuple[int | None, str], list[tuple[int, int, str | None]]] = {}
    for r in conn.execute(
        "SELECT e.edge_id, e.host_id, e.subject_id, e.start_us, e.attrs_json, o.attrs_json AS oattrs "
        "FROM edges e "
        "JOIN entities o ON o.entity_id = e.object_id "
        "WHERE e.relation IN ('LOGIN_FAILED','AUTH_FAILURE') AND e.start_us IS NOT NULL "
        "ORDER BY e.start_us, e.edge_id;"
    ):
        eattrs = _load_json(r["attrs_json"])
        oattrs = _load_json(r["oattrs"])
        src_ip = eattrs.get("src_ip") or oattrs.get("src_ip")
        failures_by_host_user.setdefault((r["host_id"], r["subject_id"]), []).append(
            (r["edge_id"], r["start_us"], src_ip)
        )
        if isinstance(src_ip, str) and src_ip:
            failures_by_host_ip.setdefault((r["host_id"], src_ip), []).append(
                (r["edge_id"], r["start_us"], src_ip)
            )

    if not failures_by_host_user and not failures_by_host_ip:
        return []

    matches: list[SequenceMatch] = []
    for r in conn.execute(
        "SELECT e.edge_id, e.host_id, e.subject_id, e.start_us, e.attrs_json, "
        "       u.display_name AS user_name, u.attrs_json AS uattrs "
        "FROM edges e "
        "JOIN entities u ON u.entity_id = e.subject_id "
        "WHERE e.relation = 'LOGIN' AND e.outcome = 'success' AND e.start_us IS NOT NULL "
        "ORDER BY e.start_us, e.edge_id;"
    ):
        uattrs = _load_json(r["uattrs"])
        if uattrs.get("high_freq_system"):
            continue
        eattrs = _load_json(r["attrs_json"])
        src_ip = eattrs.get("src_ip")
        t_ok = r["start_us"]

        recent_fails: list[tuple[int, int]] = []
        basis = ""
        user_fails = failures_by_host_user.get((r["host_id"], r["subject_id"]), [])
        for fid, fus, _ in user_fails:
            if 0 <= (t_ok - fus) <= max_us:
                recent_fails.append((fid, fus))
        if len(recent_fails) >= min_failures:
            basis = "same_host_user"
        elif isinstance(src_ip, str) and src_ip:
            ip_fails = failures_by_host_ip.get((r["host_id"], src_ip), [])
            recent_fails = [(fid, fus) for fid, fus, _ in ip_fails if 0 <= (t_ok - fus) <= max_us]
            if len(recent_fails) >= min_failures:
                basis = "same_host_src_ip"

        if basis:
            support = [fid for fid, _ in recent_fails[-5:]]
            last_fail_us = recent_fails[-1][1]
            matches.append(
                SequenceMatch(
                    anchor_edge_id=r["edge_id"],
                    support_edge_ids=support,
                    matched_fields={
                        "user_name": r["user_name"],
                        "src_ip": src_ip,
                        "prior_failure_count": len(recent_fails),
                        "match_basis": basis,
                    },
                    time_delta_seconds=round((t_ok - last_fail_us) / 1_000_000.0, 3),
                )
            )
    return matches


_INTERACTIVE_LOGIN_PARENTS = frozenset({"sshd", "sshd-session", "login", "systemd", "su"})
_PLAIN_INTERACTIVE_SHELL_CMDS = frozenset(
    {
        "-bash",
        "bash",
        "/bin/bash",
        "-sh",
        "sh",
        "/bin/sh",
        "-zsh",
        "zsh",
        "/bin/zsh",
        "-dash",
        "dash",
        "/bin/dash",
    }
)
_BARE_CMD_INTERACTIVE_RE = re.compile(
    r"""^\s*(?:["']?[^"'\s]*cmd(?:\.exe)?["']?)?(?:\s+/[dqk])*\s*$""",
    re.IGNORECASE,
)
_WRITABLE_CHILD_DIR_MARKERS = (
    "\\downloads\\",
    "\\desktop\\",
    "\\users\\public\\",
    "\\windows\\temp\\",
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
    "/run/shm/",
)
_CERT_CN_RE = re.compile(r"(?:^|,)\s*CN=([^,]+)", re.IGNORECASE)


def _is_bare_ip(text: str | None) -> bool:
    if not text:
        return False
    try:
        ipaddress.ip_address(text.strip())
        return True
    except ValueError:
        return False


def _is_benign_login_shell_spawn(parent_name: str | None, child_name: str | None, cmd: str | None) -> bool:
    """过滤交互登录默认拉起的常规无害 Shell（如 sshd -> -bash、explorer -> 空白 cmd / 纯只读查询）。"""
    p_base = _basename(parent_name)
    c_base = _basename(child_name)
    cmd_s = (cmd or "").strip()

    # 1. Linux 常规 SSH / login 登录后拉起的交互登录 Shell（无 -c 或附加参数）
    if p_base in _INTERACTIVE_LOGIN_PARENTS and c_base in {"bash", "sh", "zsh", "dash"}:
        if not cmd_s or cmd_s.lower() in _PLAIN_INTERACTIVE_SHELL_CMDS:
            return True

    # 2. Windows 桌面 explorer.exe 启动无命令参数的交互 cmd 或纯只读运维诊断 PowerShell
    if p_base == "explorer.exe":
        if c_base == "cmd.exe" and (not cmd_s or _BARE_CMD_INTERACTIVE_RE.match(cmd_s)):
            return True
        if c_base in {"powershell.exe", "pwsh.exe"} and cmd_s:
            dec = decode_command_line(cmd_s)
            if dec.has_encoded and dec.is_benign_readonly:
                return True
            # 提取 -Command / -c 后面的脚本并做严格只读白名单校验
            m_cmd = re.search(r"""(?:^|\s)-(?:command|c)\s+(.+)$""", cmd_s, re.IGNORECASE)
            if m_cmd:
                inner = m_cmd.group(1).strip().strip("'\"")
                if is_benign_readonly_ps_command(inner):
                    return True
    return False


@register_matcher("login_then_suspicious_spawn")
def match_login_then_suspicious_spawn(
    conn: sqlite3.Connection,
    rule: RuleDefinition,
) -> list[SequenceMatch]:
    """非系统账户成功登录后在 max_seconds 内在同一会话启动异常 Shell/脚本或非常规目录程序。"""
    max_seconds = float(rule.parameters.get("max_seconds", 300))
    max_us = int(max_seconds * 1_000_000)

    # 先按 session_id 找出包含非系统账户成功 LOGIN 的会话
    login_by_session: dict[int, tuple[int, int, str]] = {}
    for r in conn.execute(
        "SELECT e.edge_id, e.object_id AS session_id, e.start_us, "
        "       u.display_name AS user_name, u.attrs_json AS uattrs "
        "FROM edges e "
        "JOIN entities u ON u.entity_id = e.subject_id "
        "WHERE e.relation = 'LOGIN' AND e.outcome = 'success' AND e.start_us IS NOT NULL "
        "ORDER BY e.start_us, e.edge_id;"
    ):
        uattrs = _load_json(r["uattrs"])
        if uattrs.get("high_freq_system"):
            continue
        sid = r["session_id"]
        if sid not in login_by_session:
            login_by_session[sid] = (r["edge_id"], r["start_us"], r["user_name"] or "")

    if not login_by_session:
        return []

    matches: list[SequenceMatch] = []
    # 利用 edge_by_session 索引查找同会话的 SPAWN（过滤默认交互登录 Shell 噪声）
    for sid, (login_eid, login_us, user_name) in login_by_session.items():
        rows = conn.execute(
            "SELECT e.edge_id, e.start_us, e.attrs_json, "
            "       s.display_name AS parent_name, o.display_name AS child_name "
            "FROM edges e "
            "JOIN entities s ON s.entity_id = e.subject_id "
            "JOIN entities o ON o.entity_id = e.object_id "
            "WHERE e.session_id = ? AND e.relation = 'SPAWN' "
            "  AND e.start_us BETWEEN ? AND ? "
            "ORDER BY e.start_us, e.edge_id LIMIT 20;",
            (sid, login_us, login_us + max_us),
        ).fetchall()
        for r in rows:
            child_name = r["child_name"] or ""
            parent_name = r["parent_name"] or ""
            child_low = child_name.lower()
            is_shell = _basename(child_name) in SHELL_BASENAMES
            is_writable_child = any(m in child_low for m in _WRITABLE_CHILD_DIR_MARKERS)
            if not is_shell and not is_writable_child:
                continue
            eattrs = _load_json(r["attrs_json"])
            cmd = eattrs.get("command_line")
            if is_shell and not is_writable_child and _is_benign_login_shell_spawn(parent_name, child_name, cmd):
                continue
            matches.append(
                SequenceMatch(
                    anchor_edge_id=r["edge_id"],
                    support_edge_ids=[login_eid],
                    matched_fields={
                        "user_name": user_name,
                        "parent_process": parent_name,
                        "child_process": child_name,
                        "command_line": cmd,
                    },
                    time_delta_seconds=round((r["start_us"] - login_us) / 1_000_000.0, 3),
                )
            )
            break
    return matches


@register_matcher("network_to_file_write")
def match_network_to_file_write(
    conn: sqlite3.Connection,
    rule: RuleDefinition,
) -> list[SequenceMatch]:
    """同一进程在发起网络外联后 max_seconds 内创建或写入可执行/脚本文件。"""
    max_seconds = float(rule.parameters.get("max_seconds", 120))
    max_us = int(max_seconds * 1_000_000)

    # 先找有可执行/脚本文件写入的进程集合
    writes_by_proc: dict[int, list[sqlite3.Row]] = {}
    for r in conn.execute(
        "SELECT e.edge_id, e.subject_id, e.start_us, e.relation, "
        "       f.display_name AS file_name, s.display_name AS proc_name "
        "FROM edges e "
        "JOIN entities f ON f.entity_id = e.object_id "
        "JOIN entities s ON s.entity_id = e.subject_id "
        "WHERE e.relation IN ('CREATE_FILE','WRITE_FILE') AND e.start_us IS NOT NULL "
        "  AND s.type = 'PROCESS' "
        "ORDER BY e.start_us, e.edge_id;"
    ):
        fname = (r["file_name"] or "").lower()
        if fname.endswith(EXECUTABLE_SUFFIXES):
            writes_by_proc.setdefault(r["subject_id"], []).append(r)

    if not writes_by_proc:
        return []

    matches: list[SequenceMatch] = []
    # 利用 edge_by_subject 索引查该进程在写入前的网络连接（含 CONNECT / CONNECT_ATTEMPT / NETWORK_CONNECT）
    for proc_id, write_rows in writes_by_proc.items():
        min_t = write_rows[0]["start_us"] - max_us
        max_t = write_rows[-1]["start_us"]
        conns = conn.execute(
            "SELECT edge_id, start_us, attrs_json FROM edges "
            "WHERE subject_id = ? AND relation IN ('CONNECT','CONNECT_ATTEMPT','NETWORK_CONNECT') "
            "  AND start_us BETWEEN ? AND ? "
            "ORDER BY start_us, edge_id LIMIT 50;",
            (proc_id, min_t, max_t),
        ).fetchall()
        if not conns:
            continue

        for w in write_rows:
            best_conn: sqlite3.Row | None = None
            for c in conns:
                delta = w["start_us"] - c["start_us"]
                if 0 <= delta <= max_us:
                    best_conn = c
            if best_conn is not None:
                cattrs = _load_json(best_conn["attrs_json"])
                matches.append(
                    SequenceMatch(
                        anchor_edge_id=w["edge_id"],
                        support_edge_ids=[best_conn["edge_id"]],
                        matched_fields={
                            "process_name": w["proc_name"],
                            "file_name": w["file_name"],
                            "dst_ip": cattrs.get("dst_ip"),
                            "dst_port": cattrs.get("dst_port"),
                        },
                        time_delta_seconds=round(
                            (w["start_us"] - best_conn["start_us"]) / 1_000_000.0, 3
                        ),
                    )
                )
    return matches


def _classify_anomalous_cert(cert_attrs: dict[str, Any]) -> list[str]:
    """通用判断 TLS 证书是否具备自签名叶证书、裸 IP CN 或异常验证特征。"""
    reasons: list[str] = []
    subj = str(cert_attrs.get("subject") or "").strip()
    issuer = str(cert_attrs.get("issuer") or "").strip()
    val_status = str(cert_attrs.get("validation_status") or "").strip().lower()
    is_ca = cert_attrs.get("basic_constraints_ca") is True

    cn: str | None = None
    m_cn = _CERT_CN_RE.search(subj)
    if m_cn:
        cn = m_cn.group(1).strip()

    if cn and _is_bare_ip(cn):
        reasons.append("bare_ip_cn")
    elif cn and cn.lower() in {"localhost", "example.com", "test", "default", "unnamed"}:
        reasons.append("suspicious_default_cn")

    # 自签名证书判定（排除明确的根/中间 CA 证书，保留非 CA 自签名叶证书或裸 IP 自签名证书）
    if subj and issuer and subj.lower() == issuer.lower():
        looks_like_root_ca = is_ca or bool(re.search(r"\broot\s+ca\b|\bissuing\s+ca\b|\bcertificate\s+authority\b", subj, re.I))
        if not looks_like_root_ca or "bare_ip_cn" in reasons:
            reasons.append("self_signed_leaf")

    if val_status and any(k in val_status for k in ("self signed", "unable to get local issuer", "expired", "revoked")):
        reasons.append("cert_validation_failed")

    return reasons


@register_matcher("tls_no_sni_anomalous_cert")
def match_tls_no_sni_anomalous_cert(
    conn: sqlite3.Connection,
    rule: RuleDefinition,
) -> list[SequenceMatch]:
    """无 SNI（或裸 IP SNI / 旧版协议）TLS 握手与同流/同证书链异常证书组合匹配（C2 隐蔽通道通用检测）。"""
    _ = rule
    # 1. 收集全部候选异常 TLS_HANDSHAKE（缺失 SNI、裸 IP SNI 或淘汰旧版协议）
    tls_rows = conn.execute(
        "SELECT edge_id, flow_id, start_us, attrs_json FROM edges "
        "WHERE relation = 'TLS_HANDSHAKE' ORDER BY start_us, edge_id;"
    ).fetchall()
    if not tls_rows:
        return []

    cand_tls: dict[int, tuple[sqlite3.Row, dict[str, Any], list[str]]] = {}
    fuid_to_tls: dict[str, list[int]] = {}
    flow_to_tls: dict[int, list[int]] = {}

    for r in tls_rows:
        attrs = _load_json(r["attrs_json"])
        sni = str(attrs.get("server_name") or "").strip()
        ver = str(attrs.get("version") or "").strip().lower()
        tls_reasons: list[str] = []
        if not sni:
            tls_reasons.append("missing_sni")
        elif _is_bare_ip(sni):
            tls_reasons.append("bare_ip_sni")
        if ver in {"sslv2", "sslv3", "tlsv10", "tlsv11"}:
            tls_reasons.append(f"legacy_tls:{ver}")
        if not tls_reasons:
            continue
        eid = int(r["edge_id"])
        cand_tls[eid] = (r, attrs, tls_reasons)
        fuids = attrs.get("cert_chain_fuids")
        if isinstance(fuids, list):
            for fuid in fuids:
                fs = str(fuid).strip()
                if fs:
                    fuid_to_tls.setdefault(fs, []).append(eid)
        if r["flow_id"] is not None:
            flow_to_tls.setdefault(int(r["flow_id"]), []).append(eid)

    if not cand_tls:
        return []

    # 2. 加载 CERT_OBSERVED 并筛选异常证书（裸 IP CN / 自签名叶证书 / 验证失败）
    cert_by_eid: dict[int, tuple[sqlite3.Row, dict[str, Any], list[str]]] = {}
    cert_by_fuid: dict[str, list[int]] = {}
    cert_by_flow: dict[int, list[int]] = {}
    for r in conn.execute(
        "SELECT edge_id, flow_id, start_us, attrs_json FROM edges "
        "WHERE relation = 'CERT_OBSERVED' ORDER BY start_us, edge_id;"
    ):
        cattrs = _load_json(r["attrs_json"])
        creasons = _classify_anomalous_cert(cattrs)
        if not creasons:
            continue
        ceid = int(r["edge_id"])
        cert_by_eid[ceid] = (r, cattrs, creasons)
        cid = str(cattrs.get("id") or "").strip()
        if cid:
            cert_by_fuid.setdefault(cid, []).append(ceid)
        if r["flow_id"] is not None:
            cert_by_flow.setdefault(int(r["flow_id"]), []).append(ceid)

    if not cert_by_eid:
        return []

    # 3. 通过 cert_chain_fuids、flow_id 以及 edge_links(SAME_FLOW/SAME_FILE_TRANSFER) 关联 TLS 与异常证书
    tls_to_certs: dict[int, list[int]] = {}
    for fuid, tls_eids in fuid_to_tls.items():
        ceids = cert_by_fuid.get(fuid)
        if ceids:
            for teid in tls_eids:
                tls_to_certs.setdefault(teid, []).extend(ceids)

    for fid, tls_eids in flow_to_tls.items():
        ceids = cert_by_flow.get(fid)
        if ceids:
            for teid in tls_eids:
                tls_to_certs.setdefault(teid, []).extend(ceids)

    # 补充检查 edge_links 显式桥接（SAME_FLOW / SAME_FILE_TRANSFER，支持 TLS -> TRANSFER_FILE -> CERT 或直连）
    tls_ids_sorted = sorted(cand_tls)
    chunk_size = 400
    for i in range(0, len(tls_ids_sorted), chunk_size):
        chunk = tls_ids_sorted[i : i + chunk_size]
        ph = ",".join("?" for _ in chunk)
        link_rows = conn.execute(
            f"SELECT from_edge_id, to_edge_id FROM edge_links "
            f"WHERE from_edge_id IN ({ph}) AND link_type IN ('SAME_FLOW','SAME_FILE_TRANSFER') "
            f"UNION ALL "
            f"SELECT from_edge_id, to_edge_id FROM edge_links "
            f"WHERE to_edge_id IN ({ph}) AND link_type IN ('SAME_FLOW','SAME_FILE_TRANSFER');",
            chunk + chunk,
        ).fetchall()
        for lr in link_rows:
            s_id, d_id = int(lr["from_edge_id"]), int(lr["to_edge_id"])
            if s_id in cand_tls and d_id in cert_by_eid:
                tls_to_certs.setdefault(s_id, []).append(d_id)
            elif d_id in cand_tls and s_id in cert_by_eid:
                tls_to_certs.setdefault(d_id, []).append(s_id)

    matches: list[SequenceMatch] = []
    for teid in sorted(tls_to_certs):
        trow, tattrs, treasons = cand_tls[teid]
        uniq_ceids = sorted(set(tls_to_certs[teid]))
        best_ceid = uniq_ceids[0]
        crow, cattrs, creasons = cert_by_eid[best_ceid]
        delta_sec: float | None = None
        if trow["start_us"] is not None and crow["start_us"] is not None:
            delta_sec = round(abs(crow["start_us"] - trow["start_us"]) / 1_000_000.0, 3)
        matches.append(
            SequenceMatch(
                anchor_edge_id=teid,
                support_edge_ids=uniq_ceids[:4],
                matched_fields={
                    "tls_reasons": treasons,
                    "cert_reasons": creasons,
                    "tls_version": tattrs.get("version"),
                    "server_name": tattrs.get("server_name"),
                    "cert_subject": cattrs.get("subject"),
                    "cert_issuer": cattrs.get("issuer"),
                    "cert_fingerprint": cattrs.get("fingerprint"),
                },
                time_delta_seconds=delta_sec,
            )
        )
    return matches
