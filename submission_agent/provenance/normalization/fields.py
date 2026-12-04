"""阶段 1.2a：统一字段规范化工具（时间、PID/端口、GUID/SID、主机、路径、IP、协议、成败）。"""

from __future__ import annotations

import base64
import ipaddress
import re
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, date, datetime
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from typing import Any, Literal

_NULL_TOKENS = frozenset({"", "-", "null", "none", "n/a", "(null)"})
_UTC_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_EPOCH_ORDINAL = date(1970, 1, 1).toordinal()

_ISO_FRAC_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$"
)
_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:[\\/]")
_UNC_RE = re.compile(r"^\\\\([^\\]+)\\([^\\]+)(?:\\(.*))?$")
_MULTI_BACKSLASH_RE = re.compile(r"\\+")
_MULTI_SLASH_RE = re.compile(r"/+")
_GUID_RE = re.compile(
    r"^\{?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\}?$"
)

_IP_PROTO_MAP: dict[str, str] = {
    "1": "icmp",
    "6": "tcp",
    "17": "udp",
    "41": "ipv6",
    "47": "gre",
    "50": "esp",
    "51": "ah",
    "58": "icmpv6",
}


def clean_str(val: Any) -> str | None:
    """清理字符串；None、空白或占位符 '-' 返回 None。"""
    if val is None:
        return None
    if not isinstance(val, str):
        val = str(val)
    stripped = val.strip()
    if not stripped or stripped.lower() in _NULL_TOKENS:
        return None
    return stripped


def parse_ecar_timestamp_ms(val: Any) -> tuple[int | None, int | None]:
    """ECAR timestamp_ms（毫秒整数）转 UTC 微秒，精度 1000us。"""
    if val is None or isinstance(val, bool):
        return None, None
    try:
        ms = int(val)
    except (TypeError, ValueError):
        return None, None
    if ms <= 0:
        return None, None
    return ms * 1000, 1000


def parse_zeek_ts(val: Any) -> tuple[int | None, int | None]:
    """Zeek 浮点秒或 ISO-8601 时间戳转 UTC 微秒，精度 1us。"""
    if val is None or isinstance(val, bool):
        return None, None
    s = str(val).strip()
    if not s:
        return None, None
    if "T" in s or ("-" in s and ":" in s):
        return parse_iso_timestamp(s)
    try:
        dec = Decimal(s)
    except (InvalidOperation, ValueError):
        return None, None
    if not dec.is_finite() or dec <= 0:
        return None, None
    us = int((dec * Decimal(1_000_000)).to_integral_value())
    return us, 1


def parse_unix_seconds(val: Any) -> tuple[int | None, int | None]:
    """Unix 秒级（含浮点毫秒/微秒，如 auditd / squid / Bash History）时间戳转 UTC 微秒。"""
    if val is None or isinstance(val, bool):
        return None, None
    s = str(val).strip()
    if not s:
        return None, None
    if "." in s:
        return parse_zeek_ts(s)
    try:
        sec = int(s)
    except (TypeError, ValueError):
        return None, None
    if sec <= 0:
        return None, None
    return sec * 1_000_000, 1_000_000


@lru_cache(maxsize=512)
def _date_part_epoch_seconds(date_part: str) -> int | None:
    try:
        d = date(int(date_part[0:4]), int(date_part[5:7]), int(date_part[8:10]))
    except ValueError:
        return None
    return (d.toordinal() - _EPOCH_ORDINAL) * 86400


def parse_iso_timestamp(val: Any, *, assume_utc: bool = True) -> tuple[int | None, int | None]:
    """解析 ISO-8601 / Windows XML 7 位小数 / Sysmon UtcTime 为 UTC 微秒并计算精度。

    无时间或格式非法返回 (None, None)，绝不填 0 或当前时间。
    """
    text = clean_str(val)
    if text is None:
        return None, None
    m = _ISO_FRAC_RE.match(text)
    if not m:
        return None, None

    date_part, time_part, frac_part, tz_part = m.groups()
    if frac_part is None:
        microseconds = 0
        precision_us = 1_000_000
    else:
        frac_len = len(frac_part)
        if frac_len >= 6:
            # 7 位小数（Windows FILETIME 100ns）截断到微秒，记录 1us 精度
            microseconds = int(frac_part[:6])
            precision_us = 1
        else:
            microseconds = int(frac_part.ljust(6, "0"))
            precision_us = 10 ** (6 - frac_len)

    if tz_part is None and not assume_utc:
        return None, None

    # 高频快速路径：直接缓存日期天偏移并纯整数算术换算 UTC 微秒
    if tz_part is None or tz_part in ("Z", "+00:00", "+0000", "-00:00", "-0000"):
        day_sec = _date_part_epoch_seconds(date_part)
        if day_sec is None:
            return None, None
        hh = int(time_part[0:2])
        mm = int(time_part[3:5])
        ss = int(time_part[6:8])
        if hh > 23 or mm > 59 or ss > 59:
            return None, None
        return (day_sec + hh * 3600 + mm * 60 + ss) * 1_000_000 + microseconds, precision_us

    if ":" not in tz_part and len(tz_part) == 5:
        tz_norm = f"{tz_part[:3]}:{tz_part[3:]}"
    else:
        tz_norm = tz_part

    iso_str = f"{date_part}T{time_part}.{microseconds:06d}{tz_norm}"
    try:
        dt = datetime.fromisoformat(iso_str).astimezone(UTC)
    except ValueError:
        return None, None

    delta = dt - _UTC_EPOCH
    total_us = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
    return total_us, precision_us


def parse_web_access_time(val: Any) -> tuple[int | None, int | None]:
    """解析 Apache/Nginx 访问日志时间（如 29/Dec/2023:15:12:53 +0000）为 UTC 微秒。"""
    text = clean_str(val)
    if text is None:
        return None, None
    try:
        dt = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)
    except ValueError:
        return None, None
    delta = dt - _UTC_EPOCH
    total_us = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
    return total_us, 1_000_000


def parse_duration_us(val: Any) -> int | None:
    """将秒级浮点 duration 转为非负微秒整数。"""
    if val is None or isinstance(val, bool):
        return None
    try:
        dec = Decimal(str(val).strip())
    except (InvalidOperation, ValueError):
        return None
    if not dec.is_finite() or dec < 0:
        return None
    return int((dec * Decimal(1_000_000)).to_integral_value())


def parse_int(val: Any) -> int | None:
    """解析十进制或 0x 十六进制整数（如 Windows PID / LogonType）。"""
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    text = clean_str(val)
    if text is None:
        return None
    try:
        if text.lower().startswith("0x"):
            return int(text, 16)
        return int(text, 10)
    except ValueError:
        return None


def parse_pid(val: Any) -> int | None:
    """解析非负 PID / PPID（支持十进制与 0x 十六进制）。"""
    num = parse_int(val)
    if num is None or num < 0:
        return None
    return num


def parse_port(val: Any) -> int | None:
    """解析 0—65535 范围内的网络端口号。"""
    num = parse_int(val)
    if num is None or not (0 <= num <= 65535):
        return None
    return num


def normalize_guid(val: Any) -> str | None:
    """去除 GUID 花括号并统一小写；非标准字符串做去括号小写处理。"""
    text = clean_str(val)
    if text is None:
        return None
    m = _GUID_RE.match(text)
    if m:
        return m.group(1).lower()
    stripped = text.strip("{}").strip().lower()
    return stripped or None


def normalize_logon_id(val: Any) -> str | None:
    """规范化 Windows LogonId 为小写 0x 十六进制字符串（如 0x3e7）。"""
    num = parse_int(val)
    if num is None or num < 0:
        return None
    return hex(num)


def normalize_sid(val: Any) -> str | None:
    """清理 Windows SID，空或无效占位返回 None。"""
    text = clean_str(val)
    if text is None:
        return None
    return text.upper() if text.upper().startswith("S-") else text


def normalize_host(val: Any) -> str | None:
    """规范化主机名：小写、去尾点。"""
    text = clean_str(val)
    if text is None:
        return None
    cleaned = text.rstrip(".").lower()
    return cleaned or None


def normalize_domain(val: Any) -> str | None:
    """规范化域名：小写、去尾点。"""
    return normalize_host(val)


@lru_cache(maxsize=8192)
def _normalize_ip_cached(text: str) -> str | None:
    # 剥离可能带有的 IPv6 方括号
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def normalize_ip(val: Any) -> str | None:
    """标准化 IPv4 / IPv6 地址；自动剥离 IPv4-mapped IPv6（::ffff:x.x.x.x）。"""
    text = clean_str(val)
    if text is None:
        return None
    return _normalize_ip_cached(text)


def normalize_protocol(val: Any) -> str | None:
    """统一网络协议名（tcp/udp/icmp 等，兼容 Windows 数字协议号）。"""
    text = clean_str(val)
    if text is None:
        return None
    low = text.lower()
    if low in _IP_PROTO_MAP:
        return _IP_PROTO_MAP[low]
    return low


@dataclass(frozen=True)
class NormalizedPath:
    """路径规范化结果：保留原文，区分 Windows 大小写折叠与 Linux 大小写敏感。"""

    raw: str
    compare_key: str
    is_windows: bool
    unc_server: str | None = None
    unc_share: str | None = None


@lru_cache(maxsize=16384)
def _normalize_path_cached(text: str, is_windows: bool | None) -> NormalizedPath:
    unc_match = _UNC_RE.match(text)
    if unc_match:
        server = unc_match.group(1).lower()
        share = unc_match.group(2).lower()
        rest = (unc_match.group(3) or "").replace("/", "\\").lower()
        key = f"\\\\{server}\\{share}" + (f"\\{rest}" if rest else "")
        return NormalizedPath(
            raw=text,
            compare_key=key,
            is_windows=True,
            unc_server=server,
            unc_share=share,
        )

    detected_win = is_windows
    if detected_win is None:
        if _WINDOWS_DRIVE_RE.match(text) or text.startswith("\\") or "\\" in text:
            detected_win = True
        else:
            detected_win = False

    if detected_win:
        unified = text.replace("/", "\\")
        # 折叠多余反斜杠（保留开头可能存在的单反斜杠如 \device\...）
        if unified.startswith("\\"):
            key = "\\" + _MULTI_BACKSLASH_RE.sub(r"\\", unified.lstrip("\\")).lower()
        else:
            key = _MULTI_BACKSLASH_RE.sub(r"\\", unified).lower()
        return NormalizedPath(raw=text, compare_key=key, is_windows=True)

    # Linux 区分大小写，仅折叠多余斜杠
    key = _MULTI_SLASH_RE.sub("/", text)
    if len(key) > 1 and key.endswith("/"):
        key = key.rstrip("/")
    return NormalizedPath(raw=text, compare_key=key, is_windows=False)


def normalize_path(val: Any, *, is_windows: bool | None = None) -> NormalizedPath | None:
    """规范化文件路径：Windows 统一反斜杠并小写折叠，Linux 保留大小写。"""
    text = clean_str(val)
    if text is None:
        return None
    return _normalize_path_cached(text, is_windows)


def normalize_outcome(val: Any) -> Literal["success", "failure", "unknown"]:
    """统一动作结果状态。"""
    text = clean_str(val)
    if text is None:
        return "unknown"
    low = text.lower()
    if low in {"success", "succeeded", "ok", "true", "allow", "allowed", "accepted", "0", "0x0"}:
        return "success"
    if low in {"failure", "failed", "fail", "false", "deny", "denied", "rejected", "error"}:
        return "failure"
    return "unknown"


def windows_status_to_outcome(val: Any) -> Literal["success", "failure", "unknown"]:
    """根据 Windows Status 码（0x0 表示成功，其他非零表示失败）判断成败。"""
    num = parse_int(val)
    if num is None:
        return "unknown"
    return "success" if num == 0 else "failure"


def infer_host_from_filepath(filepath: str) -> str | None:
    """从 data/<dir>/... 提取顶层目录名作为主机/传感器标识（规范小写）。"""
    parts = filepath.split("/")
    if len(parts) >= 2 and parts[0] == "data":
        return normalize_host(parts[1])
    if parts:
        return normalize_host(parts[0])
    return None


# ==================== C3-1：确定性静态命令预解码（纯只读、绝不执行） ====================

_MAX_B64_TOKEN_CHARS = 16384
_MAX_DECODED_OUTPUT_CHARS = 2048

_PS_ENC_FLAG_RE = re.compile(
    r"""(?:^|\s)-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+['"]?([A-Za-z0-9+/=_-]{12,})['"]?""",
    re.IGNORECASE,
)
_PS_FROM_B64_RE = re.compile(
    r"""FromBase64String\s*\(\s*['"]([A-Za-z0-9+/=]{12,})['"]\s*\)""",
    re.IGNORECASE,
)
_UNIX_B64_PIPE_RE = re.compile(
    r"""(?:echo(?:\s+-[en]+)?\s+['"]?([A-Za-z0-9+/=]{12,})['"]?\s*\|\s*base64\s+(?:-d|--decode)|base64\s+(?:-d|--decode)\s*<<<\s*['"]?([A-Za-z0-9+/=]{12,})['"]?)""",
    re.IGNORECASE,
)
_PCT_ENCODED_RE = re.compile(r"%[0-9a-fA-F]{2}")

# 严格只读 PowerShell 运维诊断白名单（仅限常见只读 Get/Test 查询与纯管道筛选）
_BENIGN_PS_LEAD_RE = re.compile(
    r"""^\s*(?:Get-HotFix|Get-Process|Get-Service|Get-EventLog|Get-WinEvent|Get-ScheduledTask|Get-ChildItem|Get-Item|Get-Date|Get-ComputerInfo|Get-Disk|Get-Volume|Get-NetAdapter|Get-NetIPAddress|Test-NetConnection|(?:Get-WmiObject|Get-CimInstance)\s+(?:Win32_LogicalDisk|Win32_OperatingSystem|Win32_ComputerSystem|Win32_QuickFixEngineering|Win32_Service|Win32_Process|Win32_Product))\b""",
    re.IGNORECASE,
)
_BENIGN_PS_PIPE_CMDLETS = frozenset(
    {
        "where-object",
        "where",
        "select-object",
        "select",
        "sort-object",
        "sort",
        "measure-object",
        "measure",
        "format-table",
        "ft",
        "format-list",
        "fl",
        "group-object",
        "group",
        "out-string",
    }
)
_OFFENSIVE_DECODED_TOKENS_RE = re.compile(
    r"""(?:\biex\b|invoke-expression|invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod|downloadstring|downloadfile|downloaddata|net\.webclient|net\.sockets|tcpclient|start-process|new-object\s+.*(?:webclient|socket|memorystream|gzipstream|scriptblock|comobject)|frombase64string|reflection\.assembly|virtualalloc|amsiutils|amsiinitfailed|set-mppreference|add-mppreference|disable-windowsoptionalfeature|out-file|set-content|add-content|export-csv|compress-archive|copy-item|move-item|remove-item|new-service|set-itemproperty|new-itemproperty|\breg\s+(?:add|save|export|delete)|schtasks|vssadmin|wevtutil|wbadmin|bcdedit|certutil|bitsadmin|mshta|rundll32|regsvr32|mimikatz|sekurlsa|lsass|procdump|comsvcs|ntdsutil|rubeus|sharphound|whoami|nltest|dsquery|adfind|get-ad\w+|net\s+(?:user|group|localgroup|share|view|use)|cmd(?:\.exe)?\s+/c|powershell(?:\.exe)?\s+-(?:e|en|enc|c|w|nop)|https?://|ftp://|/dev/tcp/|bash\s+-i|chmod\s+\+x|curl\s+|wget\s+|nc\s+-|ncat\s+|python3?\s+-c)""",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CommandDecodeResult:
    """静态命令解码结果（只读派生，绝不修改原始命令）。"""

    has_encoded: bool
    decoded_text: str | None
    encoding_kind: str | None = None
    is_benign_readonly: bool = False


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(1 for ch in text if ch in "\t\r\n" or (" " <= ch <= "~") or ("\u4e00" <= ch <= "\u9fff"))
    return printable / len(text)


def _try_decode_base64_payload(token: str, *, prefer_utf16le: bool) -> str | None:
    cleaned = token.strip().strip("'\"")
    if not cleaned or len(cleaned) > _MAX_B64_TOKEN_CHARS:
        return None
    # 兼容 URL-safe base64 字符
    b64_norm = cleaned.replace("-", "+").replace("_", "/")
    pad = "=" * (-len(b64_norm) % 4)
    try:
        raw = base64.b64decode(b64_norm + pad, validate=False)
    except Exception:
        return None
    if not raw or len(raw) > _MAX_B64_TOKEN_CHARS:
        return None

    candidates: list[tuple[float, str]] = []
    encodings = ("utf-16le", "utf-8") if prefer_utf16le else ("utf-8", "utf-16le")
    for enc in encodings:
        if enc == "utf-16le" and len(raw) % 2 != 0:
            continue
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        text = text.replace("\x00", "").strip()
        if not text:
            continue
        ratio = _printable_ratio(text)
        if ratio >= 0.80:
            candidates.append((ratio, text))
            if enc == encodings[0] and ratio >= 0.90:
                break

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1][:_MAX_DECODED_OUTPUT_CHARS]


def is_benign_readonly_ps_command(decoded: str | None) -> bool:
    """严格判定解码后的 PowerShell 载荷是否属于纯只读常规运维查询。"""
    if not decoded:
        return False
    text = decoded.strip()
    if not text or len(text) > 512:
        return False
    # 多语句（分号或换行）直接视为非纯只读，防止隐藏第二阶段载荷
    if ";" in text or "\n" in text or "\r" in text:
        return False
    # 存在任意攻击/写入/外联/下载/凭据/AD枚举/二级执行特征则直接返回 False
    if _OFFENSIVE_DECODED_TOKENS_RE.search(text):
        return False
    # 存在重定向写入或子表达式执行 $(...) 时不视为纯只读
    if ">" in text or "$(" in text or "`" in text:
        return False
    if not _BENIGN_PS_LEAD_RE.match(text):
        return False

    # 校验管道后续每段均仅使用只读筛选/排序/统计 cmdlet
    segments = [seg.strip() for seg in text.split("|")]
    for seg in segments[1:]:
        if not seg:
            return False
        first_tok = seg.split(None, 1)[0].strip().lower()
        if first_tok not in _BENIGN_PS_PIPE_CMDLETS:
            return False
    return True


def decode_command_line(command_line: str | None) -> CommandDecodeResult:
    """静态、安全、有界地预解码命令行中的 Base64/URL 编码片段。"""
    if not command_line or not isinstance(command_line, str):
        return CommandDecodeResult(has_encoded=False, decoded_text=None)

    # 1. PowerShell -e/-en/-enc/-EncodedCommand（优先 UTF-16LE）
    m_ps = _PS_ENC_FLAG_RE.search(command_line)
    if m_ps:
        dec = _try_decode_base64_payload(m_ps.group(1), prefer_utf16le=True)
        return CommandDecodeResult(
            has_encoded=True,
            decoded_text=dec,
            encoding_kind="ps_encoded_command",
            is_benign_readonly=is_benign_readonly_ps_command(dec),
        )

    # 2. PowerShell [Convert]::FromBase64String(...)
    m_fb = _PS_FROM_B64_RE.search(command_line)
    if m_fb:
        dec = _try_decode_base64_payload(m_fb.group(1), prefer_utf16le=False)
        return CommandDecodeResult(
            has_encoded=True,
            decoded_text=dec,
            encoding_kind="from_base64_string",
            is_benign_readonly=False,
        )

    # 3. Linux echo <b64> | base64 -d / base64 -d <<< <b64>
    m_ux = _UNIX_B64_PIPE_RE.search(command_line)
    if m_ux:
        token = m_ux.group(1) or m_ux.group(2) or ""
        dec = _try_decode_base64_payload(token, prefer_utf16le=False)
        return CommandDecodeResult(
            has_encoded=True,
            decoded_text=dec,
            encoding_kind="unix_base64",
            is_benign_readonly=False,
        )

    # 4. URL 百分号编码（仅当出现 >=3 个 %XX 且解码结果不同时派生）
    if len(_PCT_ENCODED_RE.findall(command_line)) >= 3 and len(command_line) <= _MAX_B64_TOKEN_CHARS:
        unq = urllib.parse.unquote(command_line)
        if unq != command_line and _printable_ratio(unq) >= 0.80:
            return CommandDecodeResult(
                has_encoded=True,
                decoded_text=unq[:_MAX_DECODED_OUTPUT_CHARS],
                encoding_kind="url_encoded",
                is_benign_readonly=False,
            )

    return CommandDecodeResult(has_encoded=False, decoded_text=None)


def enrich_compact_command_attrs(
    attrs: dict[str, Any] | None,
    target: dict[str, Any],
    *,
    max_len: int = 240,
) -> None:
    """在面向 LLM 的紧凑属性视图中派生 decoded_command_line（不改原始属性）。"""
    if not attrs:
        return
    cmd = attrs.get("command_line")
    if not isinstance(cmd, str) or not cmd:
        return
    res = decode_command_line(cmd)
    if not res.has_encoded or not res.decoded_text:
        return
    dec = res.decoded_text
    if len(dec) > max_len:
        dec = dec[:max_len] + "...[truncated]"
    target["decoded_command_line"] = dec
    if res.is_benign_readonly:
        target["decoded_is_benign_readonly"] = True
