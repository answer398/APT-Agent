"""C3-1：外部开源通用规则（Sigma）与威胁情报知识库（HijackLibs/LOLBAS/GTFOBins/LOLDrivers/LOLRMM/SSLBL/OWASP CRS/Signature-Base）高速倒排匹配器。

设计原则：
1. 离线运行、零 eval：仅读取编译好的 external_rules_v2.json.gz 声明式结构化包。
2. 高性能倒排分派：按 relation -> (image_base / event_id / token_gate / generic) 剪枝，单场景数十万边秒级完成。
3. 严控泛化与误报：自动复用静态解码命令（排除纯只读运维 PowerShell）、规范化 Windows Device 路径与注册表前缀、利用 Tranco Top-100K 良性域抑制误报。
"""

from __future__ import annotations

import fnmatch
import gzip
import ipaddress
import json
import re
import urllib.parse
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from submission_agent.provenance.detection.models import RuleHit

DEFAULT_EXTERNAL_RULES_PATH = Path(__file__).resolve().parent.parent / "configs" / "external_rules_v2.json.gz"

_WIN_DEVICE_PREFIX_RE = re.compile(r"^/device/harddiskvolume\d+/", re.IGNORECASE)
_HASH_PAIR_RE = re.compile(r"\b(md5|sha1|sha256)=([0-9a-f]{32,64})\b", re.IGNORECASE)
_HEX_HASH_RE = re.compile(r"^[0-9a-f]{32,64}$", re.IGNORECASE)

_WRITABLE_PATH_MARKERS = (
    "/downloads/",
    "/desktop/",
    "/users/public/",
    "/windows/temp/",
    "/appdata/local/temp/",
    "/appdata/roaming/",
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
    "/run/shm/",
)

# LOLBAS 高危滥用参数模式（仅在命中 LOLBAS 二进制时校验，避免单凭程序名误报）
_LOLBAS_ABUSE_RE = re.compile(
    r"""(?:-urlcache|-decode|-encode|/transfer|/addfile|javascript:|vbscript:|script:|http://|https://|\\\\[^\\\s]+\\[^\\\s]+|comsvcs\.dll|minidump|/sc\s+|/tn\s+|/tr\s+|-f\s+.*https?://|installutil.*\/u|regsvcs|regasm|msxsl|odbcconf.*regsvr|forfiles.*\/c|pcalua.*-a|mavinject.*injectrunning|cmstp.*\/s|hh\.exe\s+https?://|expand\s+.*\\\\|makecab|extrac32|esentutl.*\/y|vssadmin.*shadow|wbadmin.*delete|diskshadow.*\/s|wmic.*process\s+call\s+create|wmic.*\/node:|mshta\s+https?://|rundll32.*(?:shell32|url\.dll|advpack|ieadvpack|pcwutl|syssetup|setupapi|javascript:)|regsvr32.*\/i:https?://)""",
    re.IGNORECASE,
)

# GTFOBins 高危滥用模式（Shell 逃逸、反弹 Shell、提权、内存/网络加载，绝不单凭 unix 工具名误报）
_GTFOBINS_ABUSE_RE = re.compile(
    r"""(?:(?:/bin/(?:ba|da|z)?sh|sh\s+-i|/dev/tcp/|pty\.spawn|os\.system|subprocess\.|socket\.socket|fsockopen|net::telnet|io::socket|-e\s+/bin/(?:ba)?sh|-c\s+['"].*(?:socket|pty|/bin/sh|curl|wget)|--checkpoint-action=exec=|-exec\s+/bin/(?:ba)?sh|!/(?:bin|usr/bin)/(?:ba)?sh|system\s*\(\s*['"]/bin/(?:ba)?sh|awk\s+.*system\(|perl\s+-e\s+.*(?:exec|socket)|ruby\s+-e\s+.*(?:exec|socket)|php\s+-r\s+.*(?:system|exec|passthru|fsockopen)|lua\s+-e\s+.*os\.execute|openssl\s+s_client.*\|.*sh|curl\s+.*\|\s*(?:ba|da|z)?sh|wget\s+.*\|\s*(?:ba|da|z)?sh|base64\s+(?:-d|--decode)\s*\|))""",
    re.IGNORECASE,
)

# 常见的无害 LOLBAS/GTFOBins 宿主（已由 rules_v2 或 Sigma 专门精确处理，不参与通用 LOLBAS 兜底以免噪声）
_SKIP_GENERIC_LOLBIN_NAMES = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "explorer.exe",
        "svchost.exe",
        "msedge.exe",
        "chrome.exe",
        "firefox.exe",
        "iexplore.exe",
        "opera.exe",
        "brave.exe",
        "bash",
        "sh",
        "dash",
        "zsh",
        "sudo",
        "su",
        "ssh",
        "scp",
        "ls",
        "cat",
        "grep",
        "head",
        "tail",
        "sort",
        "uniq",
        "wc",
        "cut",
        "tr",
        "sed",
        "tee",
        "cp",
        "mv",
        "rm",
        "date",
        "env",
        "id",
        "ps",
        "df",
        "du",
        "mount",
        "git",
        "apt",
        "apt-get",
        "dpkg",
        "rpm",
        "yum",
        "pip",
        "pip3",
        "systemctl",
        "service",
        "journalctl",
        "cron",
        "crontab",
    }
)


def _norm_slash_path(val: Any) -> str:
    """将 Windows/Linux 路径统一为小写正斜杠，并将 \\Device\\HarddiskVolumeN\\ 折叠为 c:/。"""
    if not val:
        return ""
    s = str(val).strip().lower().replace("\\", "/")
    if s.startswith("/device/harddiskvolume"):
        s = _WIN_DEVICE_PREFIX_RE.sub("c:/", s, count=1)
    return s


def _norm_reg_key(val: Any) -> str:
    """将注册表键统一为小写反斜杠并折叠内核 \\Registry\\Machine 前缀。"""
    if not val:
        return ""
    s = str(val).strip().lower().replace("/", "\\")
    if s.startswith("\\registry\\machine\\"):
        s = "hklm\\" + s[len("\\registry\\machine\\") :]
    elif s.startswith("\\registry\\user\\"):
        s = "hku\\" + s[len("\\registry\\user\\") :]
    return s


def _extract_hashes(attrs: dict[str, Any]) -> list[str]:
    """从 Sysmon Hashes 字段或独立 sha256/sha1/md5 属性提取规范化 algo:hex 哈希列表。"""
    out: list[str] = []
    seen: set[str] = set()

    def _add(algo: str, digest: str) -> None:
        key = f"{algo.lower()}:{digest.lower()}"
        if key not in seen:
            seen.add(key)
            out.append(key)

    hashes_str = attrs.get("hashes")
    if isinstance(hashes_str, str) and hashes_str:
        for algo, digest in _HASH_PAIR_RE.findall(hashes_str):
            _add(algo, digest)

    for algo in ("sha256", "sha1", "md5"):
        v = attrs.get(algo)
        if isinstance(v, str):
            vs = v.strip().lower()
            if _HEX_HASH_RE.match(vs):
                _add(algo, vs)

    fh = attrs.get("file_hash")
    if isinstance(fh, str):
        fhs = fh.strip().lower()
        if ":" in fhs:
            a, d = fhs.split(":", 1)
            if a in {"md5", "sha1", "sha256"} and _HEX_HASH_RE.match(d):
                _add(a, d)
        elif _HEX_HASH_RE.match(fhs):
            if len(fhs) == 64:
                _add("sha256", fhs)
            elif len(fhs) == 40:
                _add("sha1", fhs)
            elif len(fhs) == 32:
                _add("md5", fhs)
    return out


def _domain_suffix_lookup(domain: str | None, table: dict[str, str] | set[str] | frozenset[str]) -> str | None:
    """精确或父域后缀查找（如 sub.evil.example -> evil.example），O(标签深度)。"""
    if not domain:
        return None
    d = domain.strip().lower().rstrip(".")
    if not d or "." not in d:
        return None
    parts = d.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        if cand in table:
            return cand
    return None


@dataclass(slots=True)
class _CompiledSigmaRule:
    rule_id: str
    src: str
    title: str
    level: str
    bucket: str
    family: str
    relations: tuple[str, ...]
    severity: int
    tactics: tuple[str, ...]
    techs: tuple[str, ...]
    sels: dict[str, Any]
    cond: Any
    img_hints: tuple[str, ...]
    eid_hints: tuple[int, ...]
    tok_gate: tuple[str, ...]


class ExternalRuleEngine:
    """加载 external_rules_v2.json.gz 并执行高速索引化 Sigma + 8 大威胁知识库匹配。"""

    def __init__(self, doc: dict[str, Any], *, max_sigma_hits_per_edge: int = 3) -> None:
        self.pack_version: str = str(doc.get("pack_version") or "external_rules_v2")
        self.summary: dict[str, Any] = dict(doc.get("summary") or {})
        self._max_sigma_hits_per_edge = max_sigma_hits_per_edge

        # 预编译全部正则与 CIDR
        self._regex_cache: dict[tuple[str, bool], re.Pattern[str]] = {}
        self._cidr_cache: dict[str, ipaddress.IPv4Network | ipaddress.IPv6Network] = {}

        # 按 relation 构造四级倒排分派表 + 3-gram 集合交集快速剪枝（零依赖、100% 声音无漏报）
        self._sigma_by_rel_img: dict[str, dict[str, list[_CompiledSigmaRule]]] = {}
        self._sigma_by_rel_eid: dict[str, dict[int, list[_CompiledSigmaRule]]] = {}
        self._sigma_by_rel_tok: dict[str, list[_CompiledSigmaRule]] = {}
        self._sigma_by_rel_tok_map: dict[str, dict[str, list[_CompiledSigmaRule]]] = {}
        self._sigma_tok_trigram_keys: dict[str, frozenset[str]] = {}
        self._sigma_tok_trigram_map: dict[str, dict[str, tuple[tuple[str, tuple[_CompiledSigmaRule, ...]], ...]]] = {}
        self._sigma_tok_short_rules: dict[str, tuple[tuple[str, tuple[_CompiledSigmaRule, ...]], ...]] = {}
        self._sigma_by_rel_gen: dict[str, list[_CompiledSigmaRule]] = {}
        self._sigma_count = 0

        for raw in doc.get("sigma_rules") or []:
            self._precompile_sels(raw.get("sels") or {})
            raw_title = str(raw.get("title") or raw["rule_id"])
            raw_bucket = str(raw.get("bucket") or "")
            raw_rels = tuple(raw.get("relations") or ())
            # Sigma file_delete 规则仅应用于 DELETE_FILE，避免误匹配 CREATE_FILE/WRITE_FILE
            if raw_bucket == "file" and "DELETE_FILE" in raw_rels:
                t_low = raw_title.lower()
                if ("deletion" in t_low or "delete" in t_low) and not any(
                    k in t_low for k in ("creation", "create", "modification", "modify", "write")
                ):
                    raw_rels = ("DELETE_FILE",)
            rule = _CompiledSigmaRule(
                rule_id=str(raw["rule_id"]),
                src=str(raw.get("src") or "sigma"),
                title=raw_title,
                level=str(raw.get("level") or "medium"),
                bucket=raw_bucket,
                family=str(raw.get("family") or "EXECUTION"),
                relations=raw_rels,
                severity=int(raw.get("severity") or 65),
                tactics=tuple(raw.get("tactics") or ()),
                techs=tuple(raw.get("techs") or ()),
                sels=raw.get("sels") or {},
                cond=raw.get("cond"),
                img_hints=tuple(raw.get("img_hints") or ()),
                eid_hints=tuple(int(x) for x in (raw.get("eid_hints") or ())),
                tok_gate=tuple(raw.get("tok_gate") or ()),
            )
            self._sigma_count += 1
            for rel in rule.relations:
                if rule.img_hints:
                    bucket_map = self._sigma_by_rel_img.setdefault(rel, {})
                    for img in rule.img_hints:
                        bucket_map.setdefault(img, []).append(rule)
                elif rule.eid_hints:
                    eid_map = self._sigma_by_rel_eid.setdefault(rel, {})
                    for eid in rule.eid_hints:
                        eid_map.setdefault(eid, []).append(rule)
                elif rule.tok_gate:
                    self._sigma_by_rel_tok.setdefault(rel, []).append(rule)
                    tok_map = self._sigma_by_rel_tok_map.setdefault(rel, {})
                    for tok in rule.tok_gate:
                        tok_map.setdefault(tok, []).append(rule)
                else:
                    self._sigma_by_rel_gen.setdefault(rel, []).append(rule)

        # 为每个有 token 门闩的 relation 构造 3-gram 索引表（C 级 set 交集跳过 99%+ 无关 token，100% 声音覆盖重叠）
        for rel, tok_map in self._sigma_by_rel_tok_map.items():
            tri_buckets: dict[str, list[tuple[str, tuple[_CompiledSigmaRule, ...]]]] = {}
            short_list: list[tuple[str, tuple[_CompiledSigmaRule, ...]]] = []
            for tok, rules_list in tok_map.items():
                rtup = tuple(rules_list)
                if len(tok) >= 3:
                    # 优先选取 token 中最具区分度的 3-gram（取中后段避开常见前缀 '/' 或 'c:/'）
                    anchor = tok[-3:] if tok.startswith(("/", "c:/", "-")) else tok[:3]
                    tri_buckets.setdefault(anchor, []).append((tok, rtup))
                else:
                    short_list.append((tok, rtup))
            if tri_buckets:
                self._sigma_tok_trigram_keys[rel] = frozenset(tri_buckets.keys())
                self._sigma_tok_trigram_map[rel] = {k: tuple(v) for k, v in tri_buckets.items()}
            if short_list:
                self._sigma_tok_short_rules[rel] = tuple(short_list)

        # 8 大威胁情报知识库（O(1) 哈希表与集合）
        self.hijacklibs: dict[str, dict[str, Any]] = dict(doc.get("hijacklibs") or {})
        self.loldrivers_hashes: dict[str, str] = dict((doc.get("loldrivers") or {}).get("hashes") or {})
        sslbl = doc.get("sslbl") or {}
        self.sslbl_ja3: dict[str, str] = dict(sslbl.get("ja3") or {})
        self.sslbl_cert_sha1: dict[str, str] = dict(sslbl.get("cert_sha1") or {})
        lolrmm = doc.get("lolrmm") or {}
        self.lolrmm_exes: dict[str, str] = dict(lolrmm.get("exes") or {})
        self.lolrmm_domains: dict[str, str] = dict(lolrmm.get("domains") or {})
        owasp = doc.get("owasp_crs") or {}
        self.owasp_lfi: tuple[str, ...] = tuple(owasp.get("lfi_files") or ())
        self.owasp_restricted: tuple[str, ...] = tuple(owasp.get("restricted_files") or ())
        self.owasp_java: tuple[str, ...] = tuple(owasp.get("java_classes") or ())
        self.owasp_ssrf: tuple[str, ...] = tuple(owasp.get("ssrf_targets") or ())
        sigbase = doc.get("signature_base") or {}
        self.sigbase_hashes: dict[str, str] = dict(sigbase.get("hashes") or {})
        self.sigbase_c2_domains: frozenset[str] = frozenset(sigbase.get("c2_domains") or ())
        self.sigbase_c2_ips: frozenset[str] = frozenset(sigbase.get("c2_ips") or ())
        self.lolbas: dict[str, dict[str, Any]] = dict(doc.get("lolbas") or {})
        self.gtfobins: dict[str, list[str]] = dict(doc.get("gtfobins") or {})
        self.benign_domains: frozenset[str] = frozenset(doc.get("benign_domains") or ())

    @property
    def sigma_rule_count(self) -> int:
        return self._sigma_count

    @property
    def supported_relations(self) -> set[str]:
        rels = (
            set(self._sigma_by_rel_img)
            | set(self._sigma_by_rel_eid)
            | set(self._sigma_by_rel_tok)
            | set(self._sigma_by_rel_gen)
            | {
                "SPAWN",
                "EXEC_COMMAND_OBSERVED",
                "LOAD_MODULE",
                "CREATE_FILE",
                "WRITE_FILE",
                "CONNECT",
                "CONNECT_ATTEMPT",
                "NETWORK_CONNECT",
                "DNS_QUERY",
                "TLS_HANDSHAKE",
                "CERT_OBSERVED",
                "HTTP_REQUEST",
                "HTTP_REQUEST_OBSERVED",
            }
        )
        return rels

    def _precompile_sels(self, sels: dict[str, Any]) -> None:
        def _walk(node: Any) -> None:
            if not isinstance(node, dict):
                return
            if "items" in node:
                for it in node["items"]:
                    _walk(it)
                return
            op = node.get("op")
            cs = bool(node.get("cs", False))
            if op == "re":
                for pat in node.get("v") or ():
                    key = (str(pat), cs)
                    if key not in self._regex_cache:
                        flags = 0 if cs else re.IGNORECASE
                        self._regex_cache[key] = re.compile(str(pat), flags)
            elif op == "cidr":
                for cidr in node.get("v") or ():
                    cs_str = str(cidr)
                    if cs_str not in self._cidr_cache:
                        self._cidr_cache[cs_str] = ipaddress.ip_network(cs_str, strict=False)

        for sdef in sels.values():
            _walk(sdef)

    def is_benign_domain(self, domain: str | None) -> bool:
        return _domain_suffix_lookup(domain, self.benign_domains) is not None

    def _build_sigma_view(self, record: dict[str, Any]) -> tuple[dict[str, Any], str, str, int | None]:
        """将阶段 1 边上下文映射为 Sigma 统一字段视图，并返回 (fields, image_base, searchable_text, event_id)。"""
        edge = record["edge"]
        attrs = record["attrs"]
        subj = record["subject"]
        obj = record["object"]
        rel = str(edge.get("relation") or "")

        f: dict[str, Any] = {}
        # 1. image_norm / parent_image / target_image / file_path_norm / reg_key_norm
        if rel == "SPAWN":
            img_norm = _norm_slash_path(obj.get("display_name"))
            img_base = str(obj.get("basename") or "")
            p_norm = _norm_slash_path(subj.get("display_name"))
            if img_norm:
                f["col:image_norm"] = img_norm
            if p_norm:
                f["col:parent_image"] = p_norm
        elif rel == "EXEC_COMMAND_OBSERVED":
            img_norm = _norm_slash_path(subj.get("display_name"))
            img_base = str(subj.get("basename") or "")
            if img_norm:
                f["col:image_norm"] = img_norm
        elif rel in ("OPEN_PROCESS", "REMOTE_THREAD_CREATE"):
            img_norm = _norm_slash_path(subj.get("display_name"))
            img_base = str(subj.get("basename") or "")
            tgt_norm = _norm_slash_path(obj.get("display_name"))
            if img_norm:
                f["col:image_norm"] = img_norm
            if tgt_norm:
                f["col:target_image"] = tgt_norm
        elif rel in ("CREATE_FILE", "WRITE_FILE", "DELETE_FILE", "LOAD_MODULE"):
            img_norm = _norm_slash_path(subj.get("display_name"))
            img_base = str(subj.get("basename") or "")
            fp_norm = _norm_slash_path(obj.get("display_name"))
            if img_norm:
                f["col:image_norm"] = img_norm
            if fp_norm:
                f["col:file_path_norm"] = fp_norm
        elif rel == "MODIFY_REGISTRY":
            img_norm = _norm_slash_path(subj.get("display_name"))
            img_base = str(subj.get("basename") or "")
            rk_norm = _norm_reg_key(obj.get("display_name"))
            if img_norm:
                f["col:image_norm"] = img_norm
            if rk_norm:
                f["col:reg_key_norm"] = rk_norm
        else:
            img_norm = _norm_slash_path(subj.get("display_name")) if subj.get("type") == "PROCESS" else ""
            img_base = str(subj.get("basename") or "") if subj.get("type") == "PROCESS" else ""
            if img_norm:
                f["col:image_norm"] = img_norm

        # 2. 命令行（复用静态解码，对纯只读运维 -EncodedCommand 仅暴露解码正文，防止 Sigma 编码规则误报）
        raw_cmd = attrs.get("command_line")
        if isinstance(raw_cmd, str) and raw_cmd:
            if attrs.get("decoded_is_benign_readonly") is True and attrs.get("decoded_command_line"):
                f["col:cmdline"] = str(attrs["decoded_command_line"])
            else:
                f["col:cmdline"] = str(attrs.get("effective_command_line") or raw_cmd)

        pcmd = attrs.get("parent_command_line") or (subj.get("attrs") or {}).get("command_line")
        if isinstance(pcmd, str) and pcmd:
            f["ex:ParentCommandLine"] = pcmd

        ofn = attrs.get("original_file_name") or (obj.get("attrs") or {}).get("original_file_name")
        if isinstance(ofn, str) and ofn:
            f["ex:OriginalFileName"] = ofn

        for src_k, dst_k in (
            ("details", "ex:Details"),
            ("granted_access", "ex:GrantedAccess"),
            ("call_trace", "ex:CallTrace"),
            ("start_module", "ex:StartModule"),
            ("start_function", "ex:StartFunction"),
            ("signature_status", "ex:SignatureStatus"),
            ("signature", "ex:Signature"),
            ("event_type", "ex:EventType"),
            ("integrity_level", "ex:IntegrityLevel"),
            ("current_directory", "ex:CurrentDirectory"),
            ("product", "ex:Product"),
            ("description", "ex:Description"),
            ("company", "ex:Company"),
            ("method", "ex:method"),
            ("user_agent", "ex:user_agent"),
            ("referrer", "ex:referer"),
            ("ticket_encryption_type", "ex:TicketEncryptionType"),
            ("target_server_name", "ex:ServiceName"),
            ("dst_ip", "col:dst_ip"),
            ("src_ip", "col:src_ip"),
            ("proto", "col:proto"),
        ):
            val = attrs.get(src_k)
            if val is not None and val != "":
                f[dst_k] = str(val)

        if "signed" in attrs and attrs["signed"] is not None:
            s_val = attrs["signed"]
            f["ex:Signed"] = "true" if (s_val is True or str(s_val).lower() == "true") else "false"

        if "initiated" in attrs and attrs["initiated"] is not None:
            i_val = attrs["initiated"]
            f["ex:Initiated"] = "true" if (i_val is True or str(i_val).lower() == "true") else "false"
        elif attrs.get("direction") in ("outbound", "inbound"):
            f["ex:Initiated"] = "true" if attrs.get("direction") == "outbound" else "false"

        if attrs.get("dst_port") is not None:
            f["col:dst_port"] = str(attrs["dst_port"])
        if attrs.get("src_port") is not None:
            f["col:src_port"] = str(attrs["src_port"])
        if attrs.get("status_code") is not None:
            f["ex:status"] = str(attrs["status_code"])
        if attrs.get("logon_type") is not None:
            f["ex:LogonType"] = str(attrs["logon_type"])

        # 3. 域名与 HTTP URL
        if rel == "DNS_QUERY":
            dom = obj.get("display_name") or attrs.get("query") or attrs.get("query_name")
            if dom:
                f["col:domain"] = str(dom).lower().rstrip(".")
        elif rel in ("HTTP_REQUEST", "HTTP_REQUEST_OBSERVED"):
            uri = str(attrs.get("uri") or "")
            host_hdr = str(attrs.get("host") or "").lower().rstrip(".")
            if host_hdr:
                f["col:domain"] = host_hdr
            if uri:
                unq_uri = urllib.parse.unquote(uri)
                f["col:url_full"] = unq_uri
                if "?" in unq_uri:
                    upath, uquery = unq_uri.split("?", 1)
                    f["col:url_path"] = upath
                    f["col:url_query"] = uquery
                else:
                    f["col:url_path"] = unq_uri
                    f["col:url_query"] = unq_uri
        elif rel in ("CONNECT", "CONNECT_ATTEMPT", "NETWORK_CONNECT"):
            dhost = attrs.get("destination_hostname")
            if dhost:
                f["col:domain"] = str(dhost).lower().rstrip(".")
        elif rel == "TLS_HANDSHAKE":
            sni = attrs.get("server_name")
            if sni:
                f["col:domain"] = str(sni).lower().rstrip(".")

        # 4. 哈希与用户
        if attrs.get("hashes"):
            f["col:file_hash"] = str(attrs["hashes"]).lower()
        elif attrs.get("sha256"):
            f["col:file_hash"] = f"sha256={str(attrs['sha256']).lower()}"

        if subj.get("type") == "USER" and subj.get("display_name"):
            f["col:user_norm"] = str(subj["display_name"]).lower()
            f["col:target_user"] = str(subj["display_name"]).lower()
        elif obj.get("type") == "USER" and obj.get("display_name"):
            f["col:target_user"] = str(obj["display_name"]).lower()

        # 5. Event ID
        eid_int: int | None = None
        raw_eid = attrs.get("event_id")
        if raw_eid is not None and not isinstance(raw_eid, bool):
            try:
                eid_int = int(raw_eid)
                f["col:event_id"] = eid_int
            except (TypeError, ValueError):
                eid_int = None

        # 6. 构造统一小写可检索文本（正斜杠归一化，用于声音 token 门闩预过滤）
        text_parts = [str(v) for k, v in f.items() if k != "col:event_id" and v]
        searchable = "\n".join(text_parts).lower().replace("\\", "/")
        f["col:all_text"] = searchable
        return f, img_base, searchable, eid_int

    def _eval_sigma_leaf(self, fields: dict[str, Any], leaf: dict[str, Any]) -> bool:
        fname = leaf["f"]
        actual = fields.get(fname)
        if actual is None or actual == "":
            return False
        op = leaf["op"]
        vals = leaf["v"]
        req_all = bool(leaf.get("all", False))
        cs = bool(leaf.get("cs", False))

        if op == "eq" and fname == "col:event_id":
            try:
                ai = int(actual)
            except (TypeError, ValueError):
                return False
            if req_all:
                return all(ai == int(v) for v in vals)
            return any(ai == int(v) for v in vals)

        s = str(actual) if cs else str(actual).lower()
        # 对路径字段统一正斜杠（注册表保持反斜杠）
        if fname in {"col:image_norm", "col:parent_image", "col:target_image", "col:file_path_norm"}:
            s = s.replace("\\", "/")

        if op == "contains":
            if req_all:
                return all((str(v) if cs else str(v).lower()) in s for v in vals)
            return any((str(v) if cs else str(v).lower()) in s for v in vals)
        if op == "endswith":
            if req_all:
                return all(s.endswith(str(v) if cs else str(v).lower()) for v in vals)
            return any(s.endswith(str(v) if cs else str(v).lower()) for v in vals)
        if op == "startswith":
            if req_all:
                return all(s.startswith(str(v) if cs else str(v).lower()) for v in vals)
            return any(s.startswith(str(v) if cs else str(v).lower()) for v in vals)
        if op == "eq":
            if req_all:
                return all(s == (str(v) if cs else str(v).lower()) for v in vals)
            return any(s == (str(v) if cs else str(v).lower()) for v in vals)
        if op == "re":
            raw_s = str(actual)
            if req_all:
                return all(self._regex_cache[(str(v), cs)].search(raw_s) is not None for v in vals)
            return any(self._regex_cache[(str(v), cs)].search(raw_s) is not None for v in vals)
        if op == "cidr":
            try:
                ip_obj = ipaddress.ip_address(str(actual).strip())
            except ValueError:
                return False
            if req_all:
                return all(ip_obj in self._cidr_cache[str(v)] for v in vals)
            return any(ip_obj in self._cidr_cache[str(v)] for v in vals)
        return False

    def _eval_sigma_sel(self, fields: dict[str, Any], sel: dict[str, Any]) -> bool:
        if "items" not in sel:
            return self._eval_sigma_leaf(fields, sel)
        t = sel.get("t", "and")
        items = sel["items"]
        if t == "and":
            return all(self._eval_sigma_sel(fields, it) for it in items)
        return any(self._eval_sigma_sel(fields, it) for it in items)

    def _eval_sigma_cond(
        self,
        fields: dict[str, Any],
        sels: dict[str, Any],
        cond: Any,
        cache: dict[str, bool],
    ) -> bool:
        if not isinstance(cond, list) or not cond:
            return False
        tag = cond[0]
        if tag == "ref":
            sname = cond[1]
            if sname not in cache:
                sdef = sels.get(sname)
                cache[sname] = self._eval_sigma_sel(fields, sdef) if sdef is not None else False
            return cache[sname]
        if tag == "not":
            return not self._eval_sigma_cond(fields, sels, cond[1], cache)
        if tag == "and":
            return all(self._eval_sigma_cond(fields, sels, ch, cache) for ch in cond[1:])
        if tag == "or":
            return any(self._eval_sigma_cond(fields, sels, ch, cache) for ch in cond[1:])
        return False

    def _match_hijacklibs(self, record: dict[str, Any], feature_version: str) -> RuleHit | None:
        if record["edge"]["relation"] != "LOAD_MODULE":
            return None
        dll_base = str(record["object"].get("basename") or "").lower()
        entry = self.hijacklibs.get(dll_base)
        if not entry:
            return None

        dll_path = _norm_slash_path(record["object"].get("display_name"))
        if not dll_path or "/" not in dll_path:
            return None
        dll_dir = dll_path.rsplit("/", 1)[0]

        expected_dirs: list[str] = entry.get("expected") or []
        # 检查是否位于 HijackLibs 声明的合法预期路径（含 System32/SysWOW64/WinSxS 兼容）
        for exp in expected_dirs:
            if "*" in exp or "?" in exp:
                if fnmatch.fnmatch(dll_dir, exp) or fnmatch.fnmatch(dll_path, exp):
                    return None
            else:
                if dll_dir == exp or dll_dir.startswith(exp + "/"):
                    return None
            if exp.endswith("/windows/system32") and (
                dll_dir == "c:/windows/syswow64"
                or dll_dir.startswith("c:/windows/winsxs/")
                or "/windows/system32" in dll_dir
                or "/windows/syswow64" in dll_dir
            ):
                return None

        # 排除系统核心目录自身变体（WinSxS / Microsoft.NET）
        if any(
            sys_dir in dll_dir
            for sys_dir in ("/windows/winsxs", "/windows/system32", "/windows/syswow64", "/windows/microsoft.net")
        ):
            return None

        loader_base = str(record["subject"].get("basename") or "").lower()
        vuln_exes: list[str] = entry.get("vuln_exes") or []
        is_vuln_exe = loader_base in vuln_exes
        in_writable = any(m in dll_path for m in _WRITABLE_PATH_MARKERS)
        severity = 86 if (is_vuln_exe or in_writable) else 78

        return RuleHit(
            feature_version=feature_version,
            rule_id="kb_hijacklibs_dll_sideload",
            rule_version=2,
            family="FILE_CONFIG",
            anchor_edge_id=int(record["edge"]["edge_id"]),
            severity=severity,
            rationale=f"HijackLibs 已知可劫持 DLL ({dll_base}) 从非预期路径加载，高度疑似 DLL 侧加载 (T1574.002)",
            matched_fields={
                "kb_source": "hijacklibs",
                "tactics": ["TA0003", "TA0004", "TA0005"],
                "techs": ["T1574.002"],
                "dll_name": dll_base,
                "loaded_path": record["object"].get("display_name"),
                "loader_process": record["subject"].get("display_name"),
                "known_vulnerable_loader": is_vuln_exe,
                "expected_paths_sample": expected_dirs[:3],
            },
        )

    def _match_kb_indicators(self, record: dict[str, Any], feature_version: str) -> list[RuleHit]:
        hits: list[RuleHit] = []
        rel = str(record["edge"]["relation"])
        eid = int(record["edge"]["edge_id"])
        attrs = record["attrs"]
        subj = record["subject"]
        obj = record["object"]

        # 1. HijackLibs DLL 侧加载
        if rel == "LOAD_MODULE":
            hj_hit = self._match_hijacklibs(record, feature_version)
            if hj_hit is not None:
                hits.append(hj_hit)

        # 2. LOLDrivers BYOVD 与 Signature-Base 恶意哈希
        if rel in ("LOAD_MODULE", "CREATE_FILE", "WRITE_FILE", "SPAWN"):
            for hk in _extract_hashes(attrs):
                if hk in self.loldrivers_hashes:
                    hits.append(
                        RuleHit(
                            feature_version=feature_version,
                            rule_id="kb_loldrivers_byovd_hash",
                            rule_version=2,
                            family="FILE_CONFIG",
                            anchor_edge_id=eid,
                            severity=90,
                            rationale=f"文件/模块哈希命中 LOLDrivers BYOVD 恶意或易受攻击内核驱动库 ({self.loldrivers_hashes[hk]})",
                            matched_fields={
                                "kb_source": "loldrivers",
                                "tactics": ["TA0004", "TA0005"],
                                "techs": ["T1068"],
                                "matched_hash": hk,
                                "driver_tag": self.loldrivers_hashes[hk],
                                "object_name": obj.get("display_name"),
                            },
                        )
                    )
                    break
                if hk in self.sigbase_hashes:
                    hits.append(
                        RuleHit(
                            feature_version=feature_version,
                            rule_id="kb_sigbase_malicious_hash",
                            rule_version=2,
                            family="FILE_CONFIG",
                            anchor_edge_id=eid,
                            severity=90,
                            rationale=f"文件/进程哈希命中 Signature-Base 已知恶意样本情报 ({self.sigbase_hashes[hk]})",
                            matched_fields={
                                "kb_source": "signature_base",
                                "matched_hash": hk,
                                "signature_desc": self.sigbase_hashes[hk],
                                "object_name": obj.get("display_name"),
                            },
                        )
                    )
                    break

        # 3. abuse.ch SSLBL 恶意证书 SHA1 与 JA3 指纹
        if rel == "CERT_OBSERVED":
            fp = str(attrs.get("fingerprint") or "").strip().lower()
            if fp and fp in self.sslbl_cert_sha1:
                hits.append(
                    RuleHit(
                        feature_version=feature_version,
                        rule_id="kb_sslbl_malicious_cert",
                        rule_version=2,
                        family="NETWORK",
                        anchor_edge_id=eid,
                        severity=92,
                        rationale=f"TLS 证书 SHA1 指纹命中 abuse.ch SSLBL 恶意 C2 黑名单 ({self.sslbl_cert_sha1[fp]})",
                        matched_fields={
                            "kb_source": "sslbl",
                            "tactics": ["TA0011"],
                            "techs": ["T1573.002"],
                            "cert_sha1": fp,
                            "malware_family": self.sslbl_cert_sha1[fp],
                        },
                    )
                )
        elif rel == "TLS_HANDSHAKE":
            ja3 = str(attrs.get("ja3") or "").strip().lower()
            if ja3 and ja3 in self.sslbl_ja3:
                hits.append(
                    RuleHit(
                        feature_version=feature_version,
                        rule_id="kb_sslbl_malicious_ja3",
                        rule_version=2,
                        family="NETWORK",
                        anchor_edge_id=eid,
                        severity=90,
                        rationale=f"TLS 客户端 JA3 指纹命中 abuse.ch SSLBL 恶意指纹库 ({self.sslbl_ja3[ja3]})",
                        matched_fields={
                            "kb_source": "sslbl",
                            "tactics": ["TA0011"],
                            "techs": ["T1071.001"],
                            "ja3": ja3,
                            "malware_family": self.sslbl_ja3[ja3],
                        },
                    )
                )

        # 4. LOLRMM 远程管理工具进程与域名
        if rel == "SPAWN":
            cbase = str(obj.get("basename") or "").lower()
            if cbase and cbase in self.lolrmm_exes:
                hits.append(
                    RuleHit(
                        feature_version=feature_version,
                        rule_id="kb_lolrmm_tool_execution",
                        rule_version=2,
                        family="EXECUTION",
                        anchor_edge_id=eid,
                        severity=76,
                        rationale=f"启动 LOLRMM 远程管理/隧道工具 ({self.lolrmm_exes[cbase]})，需核实是否为未授权远程控制 (T1219)",
                        matched_fields={
                            "kb_source": "lolrmm",
                            "tactics": ["TA0011"],
                            "techs": ["T1219"],
                            "exe": cbase,
                            "rmm_tool": self.lolrmm_exes[cbase],
                            "image_path": obj.get("display_name"),
                        },
                    )
                )

        # 5. 网络域名 / 公网 IP 情报（LOLRMM 域名 + Signature-Base C2 域名/IP）
        if rel in ("DNS_QUERY", "TLS_HANDSHAKE", "HTTP_REQUEST", "CONNECT", "CONNECT_ATTEMPT", "NETWORK_CONNECT"):
            dom = (
                obj.get("display_name")
                if rel == "DNS_QUERY"
                else attrs.get("server_name")
                or attrs.get("host")
                or attrs.get("destination_hostname")
            )
            if isinstance(dom, str) and dom:
                dom_rmm = _domain_suffix_lookup(dom, self.lolrmm_domains)
                if dom_rmm:
                    hits.append(
                        RuleHit(
                            feature_version=feature_version,
                            rule_id="kb_lolrmm_domain_activity",
                            rule_version=2,
                            family="NETWORK",
                            anchor_edge_id=eid,
                            severity=74,
                            rationale=f"网络活动涉及 LOLRMM 远程控制服务域名 ({self.lolrmm_domains[dom_rmm]})",
                            matched_fields={
                                "kb_source": "lolrmm",
                                "tactics": ["TA0011"],
                                "techs": ["T1219"],
                                "domain": dom,
                                "matched_rmm_domain": dom_rmm,
                                "rmm_tool": self.lolrmm_domains[dom_rmm],
                            },
                        )
                    )
                dom_c2 = _domain_suffix_lookup(dom, self.sigbase_c2_domains)
                if dom_c2:
                    hits.append(
                        RuleHit(
                            feature_version=feature_version,
                            rule_id="kb_sigbase_c2_domain",
                            rule_version=2,
                            family="NETWORK",
                            anchor_edge_id=eid,
                            severity=88,
                            rationale=f"网络活动命中 Signature-Base 已知恶意 C2 域名 ({dom_c2})",
                            matched_fields={
                                "kb_source": "signature_base",
                                "tactics": ["TA0011"],
                                "domain": dom,
                                "matched_c2_domain": dom_c2,
                            },
                        )
                    )
            dst_ip = str(attrs.get("dst_ip") or "").strip()
            if dst_ip and dst_ip in self.sigbase_c2_ips:
                hits.append(
                    RuleHit(
                        feature_version=feature_version,
                        rule_id="kb_sigbase_c2_ip",
                        rule_version=2,
                        family="NETWORK",
                        anchor_edge_id=eid,
                        severity=88,
                        rationale=f"网络外联命中 Signature-Base 已知恶意公网 C2 IP ({dst_ip})",
                        matched_fields={
                            "kb_source": "signature_base",
                            "tactics": ["TA0011"],
                            "dst_ip": dst_ip,
                            "dst_port": attrs.get("dst_port"),
                        },
                    )
                )

        # 6. OWASP CRS 高精 Web 漏洞利用特征（LFI / Java 反序列化 / SSRF / 敏感配置文件读取）
        if rel in ("HTTP_REQUEST", "HTTP_REQUEST_OBSERVED"):
            uri_raw = str(attrs.get("uri") or "")
            if uri_raw:
                uri_low = urllib.parse.unquote(uri_raw).lower()
                owasp_hit_kind: str | None = None
                owasp_tok: str | None = None
                for tok in self.owasp_ssrf:
                    if tok in uri_low:
                        owasp_hit_kind, owasp_tok = "ssrf", tok
                        break
                if owasp_hit_kind is None:
                    for tok in self.owasp_java:
                        if tok in uri_low:
                            owasp_hit_kind, owasp_tok = "java_rce", tok
                            break
                if owasp_hit_kind is None:
                    for tok in self.owasp_lfi:
                        if tok in uri_low:
                            owasp_hit_kind, owasp_tok = "lfi", tok
                            break
                if owasp_hit_kind is None:
                    for tok in self.owasp_restricted:
                        if f"/{tok}" in uri_low or uri_low.endswith(tok):
                            owasp_hit_kind, owasp_tok = "restricted_file", tok
                            break
                if owasp_hit_kind and owasp_tok:
                    hits.append(
                        RuleHit(
                            feature_version=feature_version,
                            rule_id="kb_owasp_crs_web_exploit",
                            rule_version=2,
                            family="WEB_MAIL",
                            anchor_edge_id=eid,
                            severity=78,
                            rationale=f"HTTP URI 命中 OWASP CRS Web 攻击特征 ({owasp_hit_kind}: {owasp_tok})",
                            matched_fields={
                                "kb_source": "owasp_crs",
                                "tactics": ["TA0001"],
                                "techs": ["T1190"],
                                "attack_category": owasp_hit_kind,
                                "matched_indicator": owasp_tok,
                                "uri": uri_raw[:200],
                            },
                        )
                    )

        # 7. LOLBAS / GTFOBins 离地攻击上下文检测（必须伴随高危滥用参数，绝不单凭程序名触发）
        if rel in ("SPAWN", "EXEC_COMMAND_OBSERVED"):
            eff_cmd = str(attrs.get("effective_command_line") or attrs.get("command_line") or "")
            if eff_cmd and attrs.get("decoded_is_benign_readonly") is not True:
                proc_base = (
                    str(obj.get("basename") or "").lower()
                    if rel == "SPAWN"
                    else str(subj.get("basename") or "").lower()
                )
                if proc_base and proc_base not in _SKIP_GENERIC_LOLBIN_NAMES:
                    if proc_base in self.lolbas and _LOLBAS_ABUSE_RE.search(eff_cmd):
                        meta = self.lolbas[proc_base]
                        hits.append(
                            RuleHit(
                                feature_version=feature_version,
                                rule_id="kb_lolbas_command_abuse",
                                rule_version=2,
                                family="EXECUTION",
                                anchor_edge_id=eid,
                                severity=76,
                                rationale=f"Windows LOLBAS 工具 ({proc_base}) 出现高危下载/执行/代理滥用参数",
                                matched_fields={
                                    "kb_source": "lolbas",
                                    "binary": proc_base,
                                    "techs": meta.get("techs", []),
                                    "categories": meta.get("cats", []),
                                    "command_line": eff_cmd[:200],
                                },
                            )
                        )
                    elif proc_base in self.gtfobins and _GTFOBINS_ABUSE_RE.search(eff_cmd):
                        hits.append(
                            RuleHit(
                                feature_version=feature_version,
                                rule_id="kb_gtfobins_command_abuse",
                                rule_version=2,
                                family="EXECUTION",
                                anchor_edge_id=eid,
                                severity=76,
                                rationale=f"Linux/Unix GTFOBins 工具 ({proc_base}) 出现 Shell 逃逸、反弹 Shell 或管道执行滥用",
                                matched_fields={
                                    "kb_source": "gtfobins",
                                    "binary": proc_base,
                                    "capabilities": self.gtfobins[proc_base],
                                    "command_line": eff_cmd[:200],
                                },
                            )
                        )

        return hits

    def evaluate_edge(self, record: dict[str, Any], *, feature_version: str) -> list[RuleHit]:
        """对单条边执行 8 大知识库 O(1) 检测 + 倒排索引 Sigma 规则匹配。"""
        hits = self._match_kb_indicators(record, feature_version)

        rel = str(record["edge"]["relation"])
        img_map = self._sigma_by_rel_img.get(rel)
        eid_map = self._sigma_by_rel_eid.get(rel)
        tri_keys = self._sigma_tok_trigram_keys.get(rel)
        short_toks = self._sigma_tok_short_rules.get(rel)
        gen_rules = self._sigma_by_rel_gen.get(rel)
        if not img_map and not eid_map and not tri_keys and not short_toks and not gen_rules:
            return hits

        # 快速短路：若该关系仅有 img_map/eid_map 而无 token/gen 规则，提前校验 image_base/event_id 避免构造完整视图
        if not tri_keys and not short_toks and not gen_rules:
            subj = record["subject"]
            obj = record["object"]
            quick_img = (
                str(obj.get("basename") or "")
                if rel == "SPAWN"
                else (str(subj.get("basename") or "") if subj.get("type") == "PROCESS" else "")
            )
            quick_eid = record["attrs"].get("event_id")
            has_img_hit = bool(img_map and quick_img and quick_img in img_map)
            has_eid_hit = bool(eid_map and quick_eid is not None and int(quick_eid) in eid_map) if isinstance(quick_eid, int) else False
            if not has_img_hit and not has_eid_hit:
                return hits

        fields, img_base, searchable, eid_int = self._build_sigma_view(record)

        # 收集候选 Sigma 规则（通过倒排索引与 3-gram 集合交集跳过 99%+ 无关规则）
        candidates: list[_CompiledSigmaRule] = []
        if img_base and img_map:
            matched_img_rules = img_map.get(img_base)
            if matched_img_rules:
                candidates.extend(matched_img_rules)
        if eid_int is not None and eid_map:
            matched_eid_rules = eid_map.get(eid_int)
            if matched_eid_rules:
                candidates.extend(matched_eid_rules)
        if tri_keys and len(searchable) >= 3:
            tris = {searchable[i : i + 3] for i in range(len(searchable) - 2)}
            hit_tris = tris & tri_keys
            if hit_tris:
                tri_map = self._sigma_tok_trigram_map[rel]
                for tri in hit_tris:
                    for tok, rules_tup in tri_map[tri]:
                        if tok in searchable:
                            candidates.extend(rules_tup)
        if short_toks and searchable:
            for tok, rules_tup in short_toks:
                if tok in searchable:
                    candidates.extend(rules_tup)
        if gen_rules:
            candidates.extend(gen_rules)

        if not candidates:
            return hits

        edge_id = int(record["edge"]["edge_id"])
        sigma_matches: list[_CompiledSigmaRule] = []
        seen_ids: set[str] = set()
        for r in candidates:
            if r.rule_id in seen_ids:
                continue
            # 二级 token 门闩（对按 img/eid 命中的规则再做一次廉价子串剪枝）
            if r.tok_gate and not any(tok in searchable for tok in r.tok_gate):
                continue
            if self._eval_sigma_cond(fields, r.sels, r.cond, {}):
                seen_ids.add(r.rule_id)
                sigma_matches.append(r)

        if sigma_matches:
            sigma_matches.sort(key=lambda r: (-r.severity, r.rule_id))
            for r in sigma_matches[: self._max_sigma_hits_per_edge]:
                matched_preview: dict[str, Any] = {
                    "kb_source": r.src,
                    "sigma_title": r.title,
                    "sigma_level": r.level,
                    "sigma_bucket": r.bucket,
                    "tactics": list(r.tactics),
                    "techs": list(r.techs),
                }
                if "col:cmdline" in fields:
                    matched_preview["cmdline"] = str(fields["col:cmdline"])[:200]
                elif "col:file_path_norm" in fields:
                    matched_preview["file_path"] = str(fields["col:file_path_norm"])[:200]
                elif "col:reg_key_norm" in fields:
                    matched_preview["reg_key"] = str(fields["col:reg_key_norm"])[:200]
                elif "col:url_full" in fields:
                    matched_preview["url"] = str(fields["col:url_full"])[:200]
                elif "col:domain" in fields:
                    matched_preview["domain"] = str(fields["col:domain"])[:200]
                hits.append(
                    RuleHit(
                        feature_version=feature_version,
                        rule_id=r.rule_id,
                        rule_version=2,
                        family=r.family,
                        anchor_edge_id=edge_id,
                        severity=r.severity,
                        rationale=f"[Sigma/{r.level}] {r.title}",
                        matched_fields=matched_preview,
                    )
                )

        return hits


@lru_cache(maxsize=4)
def load_external_rule_engine(path: str | None = None) -> ExternalRuleEngine | None:
    """加载并缓存预编译的外部规则与威胁知识库引擎；若包文件不存在则返回 None。"""
    p = Path(path) if path else DEFAULT_EXTERNAL_RULES_PATH
    if not p.is_file():
        return None
    with gzip.open(p, "rb") as gz:
        doc = json.loads(gz.read().decode("utf-8"))
    if not isinstance(doc, dict):
        return None
    return ExternalRuleEngine(doc)
