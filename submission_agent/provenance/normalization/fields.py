"""阶段 1.2a：统一字段规范化工具（时间、PID/端口、GUID/SID、主机、路径、IP、协议、成败）。"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Literal

_NULL_TOKENS = frozenset({"", "-", "null", "none", "n/a", "(null)"})

_ISO_FRAC_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$"
)
_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:[\\/]")
_UNC_RE = re.compile(r"^\\\\([^\\]+)\\([^\\]+)(?:\\(.*))?$")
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
    """Zeek 浮点秒时间戳用 Decimal 精确转 UTC 微秒，精度 1us。"""
    if val is None or isinstance(val, bool):
        return None, None
    try:
        dec = Decimal(str(val).strip())
    except (InvalidOperation, ValueError):
        return None, None
    if not dec.is_finite() or dec <= 0:
        return None, None
    us = int((dec * Decimal(1_000_000)).to_integral_value())
    return us, 1


def parse_unix_seconds(val: Any) -> tuple[int | None, int | None]:
    """Unix 秒级时间戳（如 Bash History）转 UTC 微秒，精度 1_000_000us。"""
    if val is None or isinstance(val, bool):
        return None, None
    try:
        sec = int(str(val).strip())
    except (TypeError, ValueError):
        return None, None
    if sec <= 0:
        return None, None
    return sec * 1_000_000, 1_000_000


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

    if tz_part is None:
        if not assume_utc:
            return None, None
        tz_norm = "+00:00"
    elif tz_part == "Z":
        tz_norm = "+00:00"
    elif ":" not in tz_part and len(tz_part) == 5:
        tz_norm = f"{tz_part[:3]}:{tz_part[3:]}"
    else:
        tz_norm = tz_part

    iso_str = f"{date_part}T{time_part}.{microseconds:06d}{tz_norm}"
    try:
        dt = datetime.fromisoformat(iso_str).astimezone(timezone.utc)
    except ValueError:
        return None, None

    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    delta = dt - epoch
    total_us = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
    return total_us, precision_us


def parse_web_access_time(val: Any) -> tuple[int | None, int | None]:
    """解析 Apache/Nginx 访问日志时间（如 29/Dec/2023:15:12:53 +0000）为 UTC 微秒。"""
    text = clean_str(val)
    if text is None:
        return None, None
    try:
        dt = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
    except ValueError:
        return None, None
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    delta = dt - epoch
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


def normalize_ip(val: Any) -> str | None:
    """标准化 IPv4 / IPv6 地址；自动剥离 IPv4-mapped IPv6（::ffff:x.x.x.x）。"""
    text = clean_str(val)
    if text is None:
        return None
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


def normalize_path(val: Any, *, is_windows: bool | None = None) -> NormalizedPath | None:
    """规范化文件路径：Windows 统一反斜杠并小写折叠，Linux 保留大小写。"""
    text = clean_str(val)
    if text is None:
        return None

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
            key = "\\" + re.sub(r"\\+", r"\\", unified.lstrip("\\")).lower()
        else:
            key = re.sub(r"\\+", r"\\", unified).lower()
        return NormalizedPath(raw=text, compare_key=key, is_windows=True)

    # Linux 区分大小写，仅折叠多余斜杠
    key = re.sub(r"/+", "/", text)
    if len(key) > 1 and key.endswith("/"):
        key = key.rstrip("/")
    return NormalizedPath(raw=text, compare_key=key, is_windows=False)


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
