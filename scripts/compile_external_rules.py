#!/usr/bin/env python3
"""将 docs/rules.zip 中的开源通用检测规则与威胁知识库适配、清洗并预编译为轻量结构化规则包。

用法：
    .venv/bin/python scripts/compile_external_rules.py \
        --input docs/rules.zip \
        --output submission_agent/provenance/configs/external_rules_v2.json.gz

设计原则：
1. 严格泛化：仅保留通用行为规则与权威开源威胁知识库，绝不引入任何训练集特定 IOC/主机名/路径。
2. 字段可映射：静态校验每条 Sigma 规则正向分支仅依赖阶段 1 规范化模型实际存在的字段，缺失字段的通道规则在编译期剥离。
3. 声音剪枝索引（Sound Indexing）：对每条 Sigma 规则按 AST 计算必要正向 image_base / event_id / token 提示，保证零漏报前提下秒级匹配。
4. 防误报清洗：过滤通用系统/开发工具名（如 dwm.exe/tar.exe/code.exe）、与 Top-100K 良性域名冲突的条目及无选择性泛匹配规则。
"""

from __future__ import annotations

import argparse
import gzip
import ipaddress
import json
import re
import time
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

# Sigma bucket -> (canonical relations, RuleFamily)
BUCKET_MAP: dict[str, tuple[list[str], str]] = {
    "proc_create": (["SPAWN", "EXEC_COMMAND_OBSERVED"], "EXECUTION"),
    "module": (["LOAD_MODULE"], "FILE_CONFIG"),
    "file": (["CREATE_FILE", "WRITE_FILE", "DELETE_FILE"], "FILE_CONFIG"),
    "registry": (["MODIFY_REGISTRY"], "FILE_CONFIG"),
    "proc_open": (["OPEN_PROCESS"], "PROCESS_ACCESS"),
    "remote_thread": (["REMOTE_THREAD_CREATE"], "PROCESS_ACCESS"),
    "flow": (["CONNECT", "CONNECT_ATTEMPT", "NETWORK_CONNECT"], "NETWORK"),
    "dns": (["DNS_QUERY"], "NETWORK"),
    "web": (["HTTP_REQUEST", "HTTP_REQUEST_OBSERVED"], "WEB_MAIL"),
    "auth": (
        [
            "LOGIN",
            "LOGIN_FAILED",
            "AUTH_FAILURE",
            "EXPLICIT_CREDENTIAL_USE",
            "SERVICE_TICKET",
            "KERBEROS_TGT",
        ],
        "AUTH",
    ),
}

# 各 bucket 在阶段 1 规范化模型中真实可用的 Sigma 字段集合
SUPPORTED_FIELDS_BY_BUCKET: dict[str, frozenset[str]] = {
    "proc_create": frozenset(
        {
            "col:image_norm",
            "col:cmdline",
            "col:parent_image",
            "ex:ParentCommandLine",
            "ex:OriginalFileName",
            "col:file_hash",
            "ex:IntegrityLevel",
            "ex:CurrentDirectory",
            "col:user_norm",
            "ex:Product",
            "ex:Description",
            "ex:Company",
            "col:all_text",
        }
    ),
    "module": frozenset(
        {
            "col:image_norm",
            "col:file_path_norm",
            "ex:Signed",
            "ex:SignatureStatus",
            "ex:Signature",
            "col:file_hash",
            "ex:OriginalFileName",
            "ex:Product",
            "ex:Description",
            "ex:Company",
            "col:cmdline",
        }
    ),
    "file": frozenset(
        {
            "col:file_path_norm",
            "col:image_norm",
            "col:cmdline",
            "col:user_norm",
            "col:parent_image",
        }
    ),
    "registry": frozenset(
        {
            "col:reg_key_norm",
            "ex:Details",
            "col:image_norm",
            "ex:EventType",
            "col:user_norm",
            "col:event_id",
        }
    ),
    "proc_open": frozenset(
        {
            "col:image_norm",
            "col:target_image",
            "ex:GrantedAccess",
            "ex:CallTrace",
        }
    ),
    "remote_thread": frozenset(
        {
            "col:image_norm",
            "col:target_image",
            "ex:StartFunction",
            "ex:StartModule",
        }
    ),
    "flow": frozenset(
        {
            "col:image_norm",
            "ex:Initiated",
            "col:domain",
            "col:dst_ip",
            "col:dst_port",
            "col:src_ip",
            "col:src_port",
            "col:proto",
            "col:cmdline",
        }
    ),
    "dns": frozenset(
        {
            "col:image_norm",
            "col:domain",
        }
    ),
    "web": frozenset(
        {
            "col:url_full",
            "col:url_path",
            "col:url_query",
            "ex:method",
            "ex:user_agent",
            "ex:status",
            "col:domain",
            "ex:referer",
            "col:all_text",
        }
    ),
    "auth": frozenset(
        {
            "col:event_id",
            "col:src_ip",
            "ex:LogonType",
            "col:target_user",
            "col:image_norm",
            "col:user_norm",
            "ex:TicketEncryptionType",
            "ex:ServiceName",
        }
    ),
}

# 映射到严重度分数（为手工高精规则与局部序列规则保留区分度）
LEVEL_TO_SEVERITY: dict[str, int] = {
    "critical": 84,
    "high": 74,
    "medium": 62,
}

# 过滤掉与常见系统二进制或极泛化通用文件名冲突的 LOLRMM 名称，避免日常办公/系统进程误报
LOLRMM_EXCLUDED_EXES: frozenset[str] = frozenset(
    {
        "dwm.exe",
        "tar.exe",
        "ssh.exe",
        "scp.exe",
        "sftp.exe",
        "mstsc.exe",
        "winrm.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "svchost.exe",
        "explorer.exe",
        "conhost.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "msiexec.exe",
        "services.exe",
        "taskhostw.exe",
        "dllhost.exe",
        "code.exe",
        "code-insiders.exe",
        "agent.exe",
        "client.exe",
        "server.exe",
        "service.exe",
        "setup.exe",
        "install.exe",
        "installer.exe",
        "updater.exe",
        "update.exe",
        "helper.exe",
        "host.exe",
        "viewer.exe",
        "monitor.exe",
        "remote.exe",
        "upload.exe",
        "level.exe",
        "launcher.exe",
        "manager.exe",
        "console.exe",
        "support.exe",
        "portal.exe",
        "connect.exe",
        "gateway.exe",
        "proxy.exe",
        "tunnel.exe",
        "sync.exe",
        "backup.exe",
        "worker.exe",
        "runner.exe",
        "daemon.exe",
        "watchdog.exe",
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "java.exe",
        "python.exe",
        "python3.exe",
        "node.exe",
    }
)

# 静态剔除已知在常规企业环境高频误报或与核心精调规则重叠的通用过宽 Sigma 规则（基于规则语义而非训练集 IOC）
NOISY_SIGMA_TITLE_PATTERNS = (
    re.compile(r"^potential\s+.*reconnaissance\s+via\s+(?:whoami|ipconfig|hostname|net)$", re.I),
    re.compile(r"^windows\s+shell\s+spawned\s+by\s+explorer$", re.I),
    re.compile(r"^suspicious\s+encoded\s+powershell\s+command\s+line$", re.I),
    re.compile(r"^powershell\s+encoded\s+command", re.I),
    re.compile(r"^new\s+remote\s+desktop\s+connection\s+initiated\s+via\s+mstsc\.exe$", re.I),
    re.compile(r"^currentversion\s+(?:nt\s+)?autorun\s+keys\s+modification$", re.I),
    re.compile(r"^windows\s+defender\s+exclusions\s+added\s*-\s*registry$", re.I),
    re.compile(r"^registry\s+modification\s+to\s+hidden\s+file\s+extension$", re.I),
    re.compile(r"^displaying\s+hidden\s+files\s+feature\s+disabled$", re.I),
    re.compile(r"^usage\s+of\s+web\s+request\s+commands\s+and\s+cmdlets$", re.I),
    re.compile(r"^potentially\s+suspicious\s+eventlog\s+recon\s+activity\s+using\s+log\s+query\s+utilities$", re.I),
)


def _validate_regex_safe(pattern: str) -> bool:
    """检查正则可编译且不存在明显病态回溯。"""
    if not pattern or len(pattern) > 512:
        return False
    # 拒绝嵌套量词等高风险 ReDoS 形态
    if re.search(r"\([^)]*[+*][^)]*\)[+*]", pattern):
        return False
    try:
        re.compile(pattern, re.IGNORECASE)
    except re.error:
        return False
    return True


def _validate_selection_node(
    node: dict[str, Any],
    supported_fields: frozenset[str],
) -> tuple[bool, bool]:
    """校验 selection 节点。

    返回 (is_valid_syntax, can_match_with_supported_fields)。
    """
    if "items" in node:
        t = node.get("t", "and")
        items = node.get("items") or []
        if not items:
            return False, False
        results = [_validate_selection_node(it, supported_fields) for it in items]
        if any(not valid for valid, _ in results):
            return False, False
        if t == "and":
            return True, all(matchable for _, matchable in results)
        return True, any(matchable for _, matchable in results)

    field = node.get("f")
    op = node.get("op")
    vals = node.get("v")
    if not isinstance(field, str) or not isinstance(op, str) or not isinstance(vals, list) or not vals:
        return False, False
    if op == "re":
        for pat in vals:
            if not isinstance(pat, str) or not _validate_regex_safe(pat):
                return False, False
    elif op == "cidr":
        for cidr in vals:
            try:
                ipaddress.ip_network(str(cidr), strict=False)
            except ValueError:
                return False, False
    elif op not in {"eq", "contains", "startswith", "endswith"}:
        return False, False

    return True, (field in supported_fields)


def _extract_sel_positive_hints(node: dict[str, Any]) -> dict[str, Any]:
    """为单个 selection 提取声音（零漏报）索引提示。

    返回:
        {
          "imgs": set[str] | None,   # 若非 None，表示匹配该节点时 image_base 必属于该集合
          "eids": set[int] | None,   # 若非 None，表示匹配该节点时 event_id 必属于该集合
          "toks": list[list[str]],   # CNF 风格：每个子列表是“至少命中其一”的必要小写字面子串组
        }
    """
    if "items" in node:
        t = node.get("t", "and")
        child_hints = [_extract_sel_positive_hints(it) for it in node.get("items") or []]
        if not child_hints:
            return {"imgs": None, "eids": None, "toks": []}
        if t == "and":
            imgs: set[str] | None = None
            eids: set[int] | None = None
            toks: list[list[str]] = []
            for ch in child_hints:
                if ch["imgs"] is not None:
                    imgs = ch["imgs"] if imgs is None else (imgs & ch["imgs"])
                if ch["eids"] is not None:
                    eids = ch["eids"] if eids is None else (eids & ch["eids"])
                toks.extend(ch["toks"])
            return {"imgs": imgs, "eids": eids, "toks": toks}
        # OR 合并：仅当全部子分支均有约束时取并集，保持严格零漏报
        imgs_or: set[str] | None = set()
        for ch in child_hints:
            if ch["imgs"] is None:
                imgs_or = None
                break
            imgs_or |= ch["imgs"]
        eids_or: set[int] | None = set()
        for ch in child_hints:
            if ch["eids"] is None:
                eids_or = None
                break
            eids_or |= ch["eids"]
        # 若所有分支均至少有一组 token，取各分支最短组的并集作为宽松 OR 组
        toks_or: list[list[str]] = []
        if all(ch["toks"] for ch in child_hints):
            merged_group: list[str] = []
            for ch in child_hints:
                best = min(ch["toks"], key=len)
                merged_group.extend(best)
            dedup_group = sorted(set(merged_group))
            if 1 <= len(dedup_group) <= 24:
                toks_or.append(dedup_group)
        return {"imgs": imgs_or, "eids": eids_or, "toks": toks_or}

    field = str(node.get("f") or "")
    op = str(node.get("op") or "")
    vals = node.get("v") or []
    req_all = bool(node.get("all", False))

    imgs_leaf: set[str] | None = None
    eids_leaf: set[int] | None = None
    toks_leaf: list[list[str]] = []

    if field == "col:image_norm" and op in {"endswith", "eq"} and not req_all:
        bases: set[str] = set()
        ok_all = True
        for v in vals:
            s = str(v).strip().lower().replace("\\", "/")
            if not s or "*" in s or "?" in s:
                ok_all = False
                break
            if "/" in s:
                base = s.rsplit("/", 1)[-1]
                if base and "." in base or len(base) >= 2:
                    bases.add(base)
                else:
                    ok_all = False
                    break
            elif op == "eq":
                bases.add(s)
            else:
                # 例如 endswith '.exe' 不足以限定精确 image_base
                ok_all = False
                break
        if ok_all and bases:
            imgs_leaf = bases

    if field == "col:event_id" and op == "eq" and not req_all:
        eids_set: set[int] = set()
        for v in vals:
            try:
                eids_set.add(int(v))
            except (TypeError, ValueError):
                pass
        if eids_set and len(eids_set) == len(vals):
            eids_leaf = eids_set

    if op in {"contains", "endswith", "startswith", "eq"} and field not in {
        "col:event_id",
        "ex:Initiated",
        "ex:Signed",
        "ex:LogonType",
        "col:dst_port",
        "col:src_port",
        "ex:status",
    }:
        str_vals = [str(v).strip().lower() for v in vals if isinstance(v, str) and len(str(v).strip()) >= 3]
        # 路径统一成正斜杠以适配统一倒排检索引擎
        norm_vals = [sv.replace("\\", "/") for sv in str_vals if "*" not in sv and "?" not in sv]
        if norm_vals and len(norm_vals) == len(vals):
            if req_all:
                for nv in norm_vals:
                    toks_leaf.append([nv])
            elif len(norm_vals) <= 24:
                toks_leaf.append(sorted(set(norm_vals)))

    return {"imgs": imgs_leaf, "eids": eids_leaf, "toks": toks_leaf}


def _analyze_cond_ast(
    cond: Any,
    sel_valid: dict[str, bool],
    sel_hints: dict[str, dict[str, Any]],
) -> tuple[bool, bool, dict[str, Any]]:
    """分析 Sigma cond AST。

    返回 (can_ever_be_true, has_positive_constraint, positive_hints)。
    """
    empty_hints: dict[str, Any] = {"imgs": None, "eids": None, "toks": []}
    if not isinstance(cond, list) or not cond:
        return False, False, empty_hints

    tag = cond[0]
    if tag == "ref" and len(cond) == 2:
        sname = cond[1]
        ok = bool(sel_valid.get(sname, False))
        return ok, ok, sel_hints.get(sname, empty_hints) if ok else empty_hints

    if tag == "not" and len(cond) == 2:
        # 负分支永远不提供正向约束；即使负分支字段缺失，not(False)=True 仍可能成立
        return True, False, empty_hints

    if tag == "and":
        subs = [_analyze_cond_ast(ch, sel_valid, sel_hints) for ch in cond[1:]]
        if any(not can_t for can_t, _, _ in subs):
            return False, False, empty_hints
        has_pos = any(pos for _, pos, _ in subs)
        imgs: set[str] | None = None
        eids: set[int] | None = None
        toks: list[list[str]] = []
        for _, pos, h in subs:
            if not pos:
                continue
            if h["imgs"] is not None:
                imgs = h["imgs"] if imgs is None else (imgs & h["imgs"])
            if h["eids"] is not None:
                eids = h["eids"] if eids is None else (eids & h["eids"])
            toks.extend(h["toks"])
        return True, has_pos, {"imgs": imgs, "eids": eids, "toks": toks}

    if tag == "or":
        subs = [_analyze_cond_ast(ch, sel_valid, sel_hints) for ch in cond[1:]]
        viable = [(pos, h) for can_t, pos, h in subs if can_t]
        if not viable:
            return False, False, empty_hints
        has_pos = all(pos for pos, _ in viable)
        if not has_pos:
            return True, False, empty_hints
        imgs_or: set[str] | None = set()
        for _, h in viable:
            if h["imgs"] is None:
                imgs_or = None
                break
            imgs_or |= h["imgs"]
        eids_or: set[int] | None = set()
        for _, h in viable:
            if h["eids"] is None:
                eids_or = None
                break
            eids_or |= h["eids"]
        toks_or: list[list[str]] = []
        if all(h["toks"] for _, h in viable):
            merged: list[str] = []
            for _, h in viable:
                merged.extend(min(h["toks"], key=len))
            dedup = sorted(set(merged))
            if 1 <= len(dedup) <= 24:
                toks_or.append(dedup)
        return True, True, {"imgs": imgs_or, "eids": eids_or, "toks": toks_or}

    return False, False, empty_hints


def _select_best_tok_group(tok_groups: list[list[str]]) -> list[str]:
    """从 CNF 必要 token 组中选出区分度最高的一组（优先单值且最长字面量）。"""
    if not tok_groups:
        return []
    # 选择 (组大小最小, 组内最短token最长) 的组作为预过滤门闩
    best = min(tok_groups, key=lambda g: (len(g), -min((len(x) for x in g), default=0)))
    return best


def _is_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def compile_external_rules(input_zip: Path, output_gz: Path) -> dict[str, Any]:
    t0 = time.monotonic()
    with zipfile.ZipFile(input_zip, "r") as zf:
        raw_bytes = gzip.decompress(zf.read("rules/compiled_rules.json.gz"))
    src_data = json.loads(raw_bytes.decode("utf-8"))

    benign_domains_list = sorted(
        {str(d).strip().lower().rstrip(".") for d in (src_data.get("benign_domains") or []) if str(d).strip()}
    )
    benign_domains_set = set(benign_domains_list)

    # 1. 筛选并结构化可映射的 Sigma 规则
    compiled_sigma: list[dict[str, Any]] = []
    drop_reasons: Counter[str] = Counter()
    kept_by_bucket: Counter[str] = Counter()
    kept_by_level: Counter[str] = Counter()
    seen_rule_ids: set[str] = set()

    for r in src_data.get("sigma_rules") or []:
        bucket = str(r.get("bucket") or "")
        if bucket not in BUCKET_MAP:
            drop_reasons[f"unmapped_bucket:{bucket}"] += 1
            continue

        level = str(r.get("level") or "").lower()
        status = str(r.get("status") or "").lower()
        if level not in LEVEL_TO_SEVERITY:
            drop_reasons[f"low_level:{level}"] += 1
            continue
        if status in {"deprecated", "unsupported"}:
            drop_reasons[f"status:{status}"] += 1
            continue
        if status == "experimental" and level == "medium":
            drop_reasons["experimental_medium"] += 1
            continue

        title = str(r.get("title") or "").strip()
        if any(pat.search(title) for pat in NOISY_SIGMA_TITLE_PATTERNS):
            drop_reasons["noisy_title_filter"] += 1
            continue

        supported_fields = SUPPORTED_FIELDS_BY_BUCKET[bucket]
        sels = r.get("sels") or {}
        if not isinstance(sels, dict) or not sels:
            drop_reasons["empty_sels"] += 1
            continue

        syntax_ok = True
        sel_matchable: dict[str, bool] = {}
        sel_hints: dict[str, dict[str, Any]] = {}
        for sname, sdef in sels.items():
            ok_syn, ok_match = _validate_selection_node(sdef, supported_fields)
            if not ok_syn:
                syntax_ok = False
                break
            sel_matchable[sname] = ok_match
            sel_hints[sname] = _extract_sel_positive_hints(sdef) if ok_match else {"imgs": None, "eids": None, "toks": []}
        if not syntax_ok:
            drop_reasons["invalid_syntax_or_regex"] += 1
            continue

        cond = r.get("cond")
        can_true, has_pos, hints = _analyze_cond_ast(cond, sel_matchable, sel_hints)
        if not can_true or not has_pos:
            drop_reasons["unmappable_or_no_positive_cond"] += 1
            continue

        # 过滤没有任何正向索引提示且位于高体量事件桶（file/flow/registry/module）的泛匹配规则，防性能退化与噪声
        img_hints = sorted(hints["imgs"]) if hints["imgs"] else []
        eid_hints = sorted(hints["eids"]) if hints["eids"] else []
        tok_group = _select_best_tok_group(hints["toks"])
        if not img_hints and not eid_hints and not tok_group and bucket in {"file", "flow", "registry", "module"}:
            drop_reasons["unindexed_high_volume_bucket"] += 1
            continue

        raw_id = str(r.get("id") or "")
        short_id = re.sub(r"[^a-zA-Z0-9_-]", "", raw_id)[:12] or f"r{len(compiled_sigma)}"
        rule_id = f"ext_sigma_{short_id}"
        if rule_id in seen_rule_ids:
            rule_id = f"ext_sigma_{short_id}_{len(compiled_sigma)}"
        seen_rule_ids.add(rule_id)

        relations, family = BUCKET_MAP[bucket]
        # flow 规则若要求进程 image_norm，则仅绑定主机侧 CONNECT/CONNECT_ATTEMPT，避免在海量 Zeek NETWORK_CONNECT 上空转
        if bucket == "flow" and img_hints:
            relations = ["CONNECT", "CONNECT_ATTEMPT"]
        tactics = sorted({str(t).upper() for t in (r.get("tactics") or []) if str(t).strip()})
        techs = sorted({str(t).upper() for t in (r.get("techs") or []) if str(t).strip()})

        compiled_sigma.append(
            {
                "rule_id": rule_id,
                "orig_id": raw_id,
                "src": str(r.get("src") or "sigma"),
                "title": title,
                "level": level,
                "status": status,
                "bucket": bucket,
                "product": str(r.get("product") or ""),
                "family": family,
                "relations": relations,
                "severity": LEVEL_TO_SEVERITY[level],
                "tactics": tactics,
                "techs": techs,
                "sels": sels,
                "cond": cond,
                "img_hints": img_hints,
                "eid_hints": eid_hints,
                "tok_gate": tok_group,
            }
        )
        kept_by_bucket[bucket] += 1
        kept_by_level[level] += 1

    # 2. 结构化 HijackLibs（DLL 侧加载/劫持知识库）
    hijacklibs_clean: dict[str, dict[str, Any]] = {}
    for dll_name, info in (src_data.get("hijacklibs") or {}).items():
        dll_low = str(dll_name).strip().lower()
        if not dll_low.endswith(".dll"):
            continue
        expected = sorted(
            {
                str(p).strip().lower().replace("\\", "/").rstrip("/")
                for p in (info.get("expected") or [])
                if str(p).strip()
            }
        )
        vuln_exes = sorted(
            {
                str(e).strip().lower().replace("\\", "/").rsplit("/", 1)[-1]
                for e in (info.get("vuln_exes") or [])
                if str(e).strip()
            }
        )
        if expected:
            hijacklibs_clean[dll_low] = {"expected": expected, "vuln_exes": vuln_exes}

    # 3. 结构化 LOLDrivers（BYOVD 恶意/易受攻击驱动哈希库）
    loldrivers_hashes: dict[str, str] = {}
    for hkey, tag in ((src_data.get("loldrivers") or {}).get("hashes") or {}).items():
        hk = str(hkey).strip().lower()
        if ":" in hk:
            algo, digest = hk.split(":", 1)
            if algo in {"sha256", "sha1", "md5"} and len(digest) >= 32:
                loldrivers_hashes[f"{algo}:{digest}"] = str(tag or "vulnerable_driver")

    # 4. 结构化 SSLBL（abuse.ch 恶意 TLS 证书 SHA1 与 JA3）
    sslbl_src = src_data.get("sslbl") or {}
    sslbl_clean = {
        "ja3": {
            str(k).strip().lower(): str(v)
            for k, v in (sslbl_src.get("ja3") or {}).items()
            if len(str(k).strip()) == 32
        },
        "cert_sha1": {
            str(k).strip().lower(): str(v)
            for k, v in (sslbl_src.get("cert_sha1") or {}).items()
            if len(str(k).strip()) == 40
        },
    }

    # 5. 结构化 LOLRMM（清洗掉与常见系统/开发进程名冲突的条目与 Top 良性域名）
    lolrmm_src = src_data.get("lolrmm") or {}
    lolrmm_exes: dict[str, str] = {}
    for exe_name, tool_name in (lolrmm_src.get("exes") or {}).items():
        ex = str(exe_name).strip().lower()
        if not ex or "*" in ex or "?" in ex or not ex.endswith(".exe"):
            continue
        if ex in LOLRMM_EXCLUDED_EXES or len(ex) <= 6:
            continue
        lolrmm_exes[ex] = str(tool_name)

    lolrmm_domains: dict[str, str] = {}
    for dom, tool_name in (lolrmm_src.get("domains") or {}).items():
        d = str(dom).strip().lower().lstrip("*.").rstrip(".")
        if not d or "." not in d or d in benign_domains_set:
            continue
        # 排除泛化大型云/通用托管主域
        if d in {"amazonaws.com", "azurewebsites.net", "cloudfront.net", "github.com", "googleapis.com"}:
            continue
        lolrmm_domains[d] = str(tool_name)

    # 6. 结构化 OWASP CRS 高精 Web 攻击特征（剔除易在普通 URI 误报的过短项）
    owasp_src = src_data.get("owasp_crs") or {}
    owasp_clean = {
        "lfi_files": sorted(
            {
                str(x).strip().lower()
                for x in (owasp_src.get("lfi_files") or [])
                if len(str(x).strip()) >= 5 and "/" in str(x)
            }
        ),
        "restricted_files": sorted(
            {
                str(x).strip().lower()
                for x in (owasp_src.get("restricted_files") or [])
                if str(x).strip().lower()
                in {
                    ".htaccess",
                    ".htpasswd",
                    ".htdigest",
                    ".git/config",
                    ".git/head",
                    ".svn/entries",
                    ".env",
                    ".bash_history",
                    ".ssh/id_rsa",
                    ".ssh/authorized_keys",
                    ".aws/credentials",
                    "wp-config.php",
                    "web.config",
                    "shadow",
                    "passwd",
                }
                or (len(str(x).strip()) >= 8 and str(x).strip().startswith("."))
            }
        ),
        "java_classes": sorted(
            {str(x).strip().lower() for x in (owasp_src.get("java_classes") or []) if len(str(x).strip()) >= 8}
        ),
        "ssrf_targets": sorted(
            {str(x).strip().lower() for x in (owasp_src.get("ssrf_targets") or []) if len(str(x).strip()) >= 8}
        ),
    }

    # 7. 结构化 Signature-Base（高精哈希 / C2 域名 / 公网 C2 IP；剔除噪声与良性域）
    sig_src = src_data.get("signature_base") or {}
    sig_hashes: dict[str, str] = {}
    for hk, desc in (sig_src.get("hashes") or {}).items():
        hkl = str(hk).strip().lower()
        if ":" in hkl:
            algo, digest = hkl.split(":", 1)
            if algo in {"sha256", "sha1", "md5"} and len(digest) >= 32:
                sig_hashes[f"{algo}:{digest}"] = str(desc)

    sig_c2_domains = sorted(
        {
            str(d).strip().lower().rstrip(".")
            for d in (sig_src.get("c2_domains") or [])
            if str(d).strip() and "." in str(d) and str(d).strip().lower().rstrip(".") not in benign_domains_set
        }
    )
    sig_c2_ips = sorted(
        {str(ip).strip() for ip in (sig_src.get("c2_ips") or []) if _is_public_ip(str(ip))}
    )
    sig_filename_regexes: list[list[Any]] = []
    for entry in sig_src.get("filename_regexes") or []:
        if not isinstance(entry, list) or len(entry) < 2:
            continue
        pat, score = str(entry[0]), int(entry[1])
        if score < 75 or len(pat) < 10:
            continue
        if _validate_regex_safe(pat):
            sig_filename_regexes.append([pat, score])

    # 8. 结构化 LOLBAS & GTFOBins 离地工具索引（仅配合高危参数/上下文触发，绝不单凭程序名触发）
    lolbas_clean = {
        str(k).strip().lower(): {
            "techs": sorted({str(t).upper() for t in (v.get("techs") or []) if str(t).strip()}),
            "cats": sorted({str(c).lower() for c in (v.get("cats") or []) if str(c).strip()}),
        }
        for k, v in (src_data.get("lolbas") or {}).items()
        if str(k).strip()
    }
    gtfobins_clean = {
        str(k).strip().lower(): sorted({str(c).lower() for c in (v or []) if str(c).strip()})
        for k, v in (src_data.get("gtfobins") or {}).items()
        if str(k).strip()
    }

    summary = {
        "pack_version": "external_rules_v2",
        "source_bundle": input_zip.name,
        "sigma_kept": len(compiled_sigma),
        "sigma_by_bucket": dict(sorted(kept_by_bucket.items())),
        "sigma_by_level": dict(sorted(kept_by_level.items())),
        "sigma_dropped": dict(sorted(drop_reasons.items())),
        "hijacklibs_dlls": len(hijacklibs_clean),
        "loldrivers_hashes": len(loldrivers_hashes),
        "sslbl_ja3": len(sslbl_clean["ja3"]),
        "sslbl_cert_sha1": len(sslbl_clean["cert_sha1"]),
        "lolrmm_exes": len(lolrmm_exes),
        "lolrmm_domains": len(lolrmm_domains),
        "owasp_crs_counts": {k: len(v) for k, v in owasp_clean.items()},
        "sigbase_hashes": len(sig_hashes),
        "sigbase_c2_domains": len(sig_c2_domains),
        "sigbase_c2_ips": len(sig_c2_ips),
        "sigbase_filename_regexes": len(sig_filename_regexes),
        "lolbas_bins": len(lolbas_clean),
        "gtfobins_bins": len(gtfobins_clean),
        "benign_domains": len(benign_domains_list),
        "compile_seconds": round(time.monotonic() - t0, 3),
    }

    out_doc = {
        "schema_version": 2,
        "pack_version": "external_rules_v2",
        "summary": summary,
        "sigma_rules": compiled_sigma,
        "hijacklibs": hijacklibs_clean,
        "loldrivers": {"hashes": loldrivers_hashes},
        "sslbl": sslbl_clean,
        "lolrmm": {"exes": lolrmm_exes, "domains": lolrmm_domains},
        "owasp_crs": owasp_clean,
        "signature_base": {
            "hashes": sig_hashes,
            "c2_domains": sig_c2_domains,
            "c2_ips": sig_c2_ips,
            "filename_regexes": sig_filename_regexes,
        },
        "lolbas": lolbas_clean,
        "gtfobins": gtfobins_clean,
        "benign_domains": benign_domains_list,
    }

    output_gz.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(out_doc, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    tmp = output_gz.with_suffix(output_gz.suffix + ".tmp")
    with tmp.open("wb") as raw_f:
        with gzip.GzipFile(filename="external_rules_v2.json", mode="wb", fileobj=raw_f, compresslevel=6, mtime=0) as gz:
            gz.write(payload)
    tmp.replace(output_gz)
    summary["output_bytes"] = output_gz.stat().st_size
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="将 docs/rules.zip 结构化预编译为轻量离线规则包")
    parser.add_argument("--input", type=Path, default=Path("docs/rules.zip"))
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("submission_agent/provenance/configs/external_rules_v2.json.gz"),
    )
    args = parser.parse_args()
    summary = compile_external_rules(args.input, args.output)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
