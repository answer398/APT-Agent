"""阶段 1.1：四类日志格式流式读取与 Physical ID 证据绑定。

严格遵循四类逻辑记录编号规则（1 基）：
1. JSONL (.json): 第 N 个物理行；空行/坏 JSON 不移动后续编号。
2. Windows XML (.xml): 第 N 个完整 <Event> 元素；iterparse 流式解析并释放内存；
   XML 损坏时立即中止该文件，绝不顺延编号。
3. 单行文本 (syslog / web_access / .log): 第 N 个物理行。
4. Bash History (.bash_history): 第 N 个 `#<Unix时间戳>` 起始的命令块，允许多行命令。
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from submission_agent.provenance.ingestion.index import ScenarioIndex, resolve_safe_data_path

BASH_TIMESTAMP_RE = re.compile(r"^#\d+$")
WINDOWS_EVENT_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
_XML_READ_CHUNK_BYTES = 65536
_ASCII_SAFE_ENCODINGS = frozenset(
    {"utf-8", "utf8", "ascii", "us-ascii", "latin-1", "latin1", "iso-8859-1", "cp1252", "windows-1252"}
)
_SYSTEM_TEXT_TAGS = frozenset(
    {"EventID", "Version", "Level", "Task", "Opcode", "EventRecordID", "Channel", "Computer"}
)

# 注册默认 Windows Event 命名空间，避免 ET.tostring 输出 ns0: 前缀
ET.register_namespace("", WINDOWS_EVENT_NS)

ZEEK_FILE_SOURCES: dict[str, str] = {
    "conn.json": "ZEEK_CONN",
    "dns.json": "ZEEK_DNS",
    "http.json": "ZEEK_HTTP",
    "ssl.json": "ZEEK_SSL",
    "files.json": "ZEEK_FILES",
    "x509.json": "ZEEK_X509",
    "ocsp.json": "ZEEK_OCSP",
    "pe.json": "ZEEK_PE",
    "dhcp.json": "ZEEK_DHCP",
    "smtp.json": "ZEEK_SMTP",
}


class StreamReadError(RuntimeError):
    """文件流式读取过程中发生不可恢复的边界错误（例如 XML 结构损坏）。"""

    def __init__(self, filepath: str, message: str, last_valid_index: int = 0) -> None:
        super().__init__(message)
        self.filepath = filepath
        self.last_valid_index = last_valid_index


@dataclass(frozen=True)
class RawRecord:
    """已绑定 Physical ID 的单条原始逻辑记录。"""

    filepath: str
    record_index: int
    physical_ids: tuple[str, ...]
    source: str
    raw_text: str
    parse_status: str = "OK"  # OK / ERROR
    parse_error: str | None = None


def infer_source(filepath: str) -> str:
    """根据规范化 POSIX 路径推断日志来源类型。"""
    name = Path(filepath).name.lower()
    if name == "ecar.json":
        return "ECAR"
    if name in ZEEK_FILE_SOURCES:
        return ZEEK_FILE_SOURCES[name]
    if name.endswith(".json"):
        return "JSONL"
    if name.endswith(".xml"):
        if "sysmon" in name:
            return "WINDOWS_SYSMON"
        if "security" in name:
            return "WINDOWS_SECURITY"
        return "WINDOWS_XML"
    if name.endswith(".bash_history"):
        return "BASH_HISTORY"
    if "syslog" in name:
        return "SYSLOG"
    if "web_access" in name:
        return "WEB_ACCESS"
    return "TEXT_LOG"


def infer_format(filepath: str) -> str:
    """根据文件后缀推断四类逻辑编号格式。"""
    suffix = Path(filepath).suffix.lower()
    if suffix == ".json":
        return "jsonl"
    if suffix == ".xml":
        return "xml"
    if suffix == ".bash_history":
        return "bash_history"
    return "text_line"


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


class _FallbackToElementTree(Exception):
    """内部哨兵：遇到非 ASCII 安全编码（如 UTF-16）或父级带前缀命名空间时回退至 ET.iterparse 单遍解析。"""


def _iter_jsonl_records_with_obj(
    disk_path: Path,
    filepath: str,
    source: str,
    pos_map: dict[int, tuple[str, ...]],
) -> Iterator[tuple[RawRecord, dict[str, Any] | None]]:
    with disk_path.open("r", encoding="utf-8", errors="replace") as handle:
        for record_index, raw_line in enumerate(handle, start=1):
            text = raw_line.rstrip("\r\n")
            pids = pos_map.get(record_index, ())
            if not text.strip():
                yield (
                    RawRecord(
                        filepath=filepath,
                        record_index=record_index,
                        physical_ids=pids,
                        source=source,
                        raw_text=text,
                        parse_status="ERROR",
                        parse_error="empty JSONL line",
                    ),
                    None,
                )
                continue
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                yield (
                    RawRecord(
                        filepath=filepath,
                        record_index=record_index,
                        physical_ids=pids,
                        source=source,
                        raw_text=text,
                        parse_status="ERROR",
                        parse_error=f"invalid JSON: {exc.msg} (pos {exc.pos})",
                    ),
                    None,
                )
                continue

            if not isinstance(parsed, dict):
                yield (
                    RawRecord(
                        filepath=filepath,
                        record_index=record_index,
                        physical_ids=pids,
                        source=source,
                        raw_text=text,
                        parse_status="ERROR",
                        parse_error=f"JSONL line is not an object: {type(parsed).__name__}",
                    ),
                    None,
                )
                continue

            yield (
                RawRecord(
                    filepath=filepath,
                    record_index=record_index,
                    physical_ids=pids,
                    source=source,
                    raw_text=text,
                    parse_status="OK",
                    parse_error=None,
                ),
                parsed,
            )


def _iter_jsonl_records(
    disk_path: Path,
    filepath: str,
    source: str,
    pos_map: dict[int, tuple[str, ...]],
) -> Iterator[RawRecord]:
    for raw, _ in _iter_jsonl_records_with_obj(disk_path, filepath, source, pos_map):
        yield raw


def extract_xml_event_fields(elem: ET.Element) -> tuple[dict[str, Any], dict[str, Any]]:
    """从 ElementTree <Event> 元素提取 <System> 与 <EventData> 字典；重复 <Data Name> 保留列表。"""
    system_info: dict[str, Any] = {}
    event_data: dict[str, Any] = {}

    for child in elem:
        cname = _local_tag(child.tag)
        if cname == "System":
            for s in child:
                sname = _local_tag(s.tag)
                if sname == "Provider":
                    system_info["provider_name"] = s.attrib.get("Name")
                    system_info["provider_guid"] = s.attrib.get("Guid")
                elif sname == "TimeCreated":
                    system_info["system_time"] = s.attrib.get("SystemTime")
                elif sname == "Execution":
                    # XML System/Execution 的 PID 是日志记录器 PID，不是行为进程
                    system_info["logger_pid"] = s.attrib.get("ProcessID")
                    system_info["logger_tid"] = s.attrib.get("ThreadID")
                elif sname == "Security":
                    system_info["logger_user_sid"] = s.attrib.get("UserID")
                elif sname in _SYSTEM_TEXT_TAGS:
                    system_info[sname] = (s.text or "").strip()
        elif cname == "EventData":
            for d in child:
                if _local_tag(d.tag) != "Data":
                    continue
                name = d.attrib.get("Name")
                val = d.text if d.text is not None else ""
                if not name:
                    event_data.setdefault("_unnamed", []).append(val)
                    continue
                if name in event_data:
                    existing = event_data[name]
                    if isinstance(existing, list):
                        existing.append(val)
                    else:
                        event_data[name] = [existing, val]
                else:
                    event_data[name] = val

    return system_info, event_data


def _iter_xml_events_et_fallback(
    disk_path: Path,
    filepath: str,
    source: str,
    pos_map: dict[int, tuple[str, ...]],
    *,
    extract_fields: bool,
) -> Iterator[tuple[RawRecord, tuple[dict[str, Any], dict[str, Any]] | None]]:
    """ElementTree.iterparse 单遍回退（支持 UTF-16/UTF-32 或父级前缀命名空间），仍消除 ET.fromstring 二次解析。"""
    record_index = 0
    root: ET.Element | None = None
    event_depth = 0
    try:
        with disk_path.open("rb") as handle:
            context = ET.iterparse(handle, events=("start", "end"))
            for event_type, elem in context:
                if root is None and event_type == "start":
                    root = elem
                is_event = _local_tag(elem.tag) == "Event"
                if event_type == "start":
                    if is_event:
                        event_depth += 1
                    continue

                if is_event and event_depth == 1:
                    record_index += 1
                    pids = pos_map.get(record_index, ())
                    fields = extract_xml_event_fields(elem) if extract_fields else None
                    raw_xml = ET.tostring(elem, encoding="unicode")
                    yield (
                        RawRecord(
                            filepath=filepath,
                            record_index=record_index,
                            physical_ids=pids,
                            source=source,
                            raw_text=raw_xml,
                            parse_status="OK",
                            parse_error=None,
                        ),
                        fields,
                    )
                    elem.clear()
                    if root is not None and root is not elem:
                        try:
                            root.remove(elem)
                        except ValueError:
                            pass
                    event_depth -= 1
                elif is_event:
                    event_depth -= 1
    except ET.ParseError as exc:
        raise StreamReadError(
            filepath=filepath,
            message=f"XML 解析中断（后续记录边界不确定）: {exc}",
            last_valid_index=record_index,
        ) from exc


def _has_wide_unicode_bom_or_prefix(head: bytes) -> bool:
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if len(head) >= 2 and (head[:2] in (b"<\x00", b"\x00<")):
        return True
    return False


def _iter_xml_events_streaming(
    disk_path: Path,
    filepath: str,
    source: str,
    pos_map: dict[int, tuple[str, ...]],
    *,
    extract_fields: bool,
) -> Iterator[tuple[RawRecord, tuple[dict[str, Any], dict[str, Any]] | None]]:
    """基于 expat 滚动缓冲的 Windows XML 单遍流式读取：同步切片精确原文并直接提取业务字段。"""
    record_index = 0
    buf = bytearray()
    buf_base = 0
    last_event_end_abs = 0
    encoding = "utf-8"

    event_depth = 0
    rel_depth = 0
    ev_start = 0
    section = 0  # 0=none, 1=System, 2=EventData
    capture_kind = 0  # 0=none, 1=system text tag, 2=EventData/Data
    capture_key = ""
    text_chunks: list[str] = []
    sys_info: dict[str, Any] = {}
    ed: dict[str, Any] = {}
    pending: list[tuple[str, tuple[dict[str, Any], dict[str, Any]] | None]] = []

    parser = expat.ParserCreate(namespace_separator="}")
    parser.buffer_text = True

    def on_xml_decl(version: str, enc: str | None, standalone: int) -> None:
        nonlocal encoding
        if enc:
            low = enc.strip().lower()
            if low not in _ASCII_SAFE_ENCODINGS:
                raise _FallbackToElementTree()
            encoding = "utf-8" if low in {"utf-8", "utf8", "ascii", "us-ascii"} else low

    def on_ns_decl(prefix: str | None, uri: str | None) -> None:
        # 父级声明非默认前缀（如 xmlns:ev="..."）时，直接字节切片无法独立保留前缀绑定，回退至 ET.iterparse 单遍解析
        if event_depth == 0 and prefix is not None:
            raise _FallbackToElementTree()

    def on_start(name: str, attrs: dict[str, str]) -> None:
        nonlocal event_depth, rel_depth, ev_start, section, capture_kind, capture_key, sys_info, ed
        local = name.rsplit("}", 1)[1] if "}" in name else name
        if event_depth == 0:
            if local == "Event":
                event_depth = 1
                rel_depth = 0
                ev_start = parser.CurrentByteIndex
                if extract_fields:
                    sys_info = {}
                    ed = {}
                    section = 0
                    capture_kind = 0
                    capture_key = ""
                    text_chunks.clear()
            return

        if local == "Event":
            event_depth += 1
        rel_depth += 1
        if not extract_fields or event_depth != 1:
            return

        if rel_depth == 1:
            if local == "System":
                section = 1
            elif local == "EventData":
                section = 2
        elif rel_depth == 2:
            if section == 1:
                if local == "Provider":
                    sys_info["provider_name"] = attrs.get("Name")
                    sys_info["provider_guid"] = attrs.get("Guid")
                elif local == "TimeCreated":
                    sys_info["system_time"] = attrs.get("SystemTime")
                elif local == "Execution":
                    sys_info["logger_pid"] = attrs.get("ProcessID")
                    sys_info["logger_tid"] = attrs.get("ThreadID")
                elif local == "Security":
                    sys_info["logger_user_sid"] = attrs.get("UserID")
                elif local in _SYSTEM_TEXT_TAGS:
                    capture_kind = 1
                    capture_key = local
                    text_chunks.clear()
            elif section == 2 and local == "Data":
                capture_kind = 2
                capture_key = attrs.get("Name") or ""
                text_chunks.clear()

    def on_char(data: str) -> None:
        if capture_kind != 0 and rel_depth == 2:
            text_chunks.append(data)

    def on_end(name: str) -> None:
        nonlocal event_depth, rel_depth, section, capture_kind, last_event_end_abs
        if event_depth == 0:
            return

        if rel_depth == 0:
            end_idx = parser.CurrentByteIndex
            rel_start = ev_start - buf_base
            rel_end_tag = end_idx - buf_base
            if buf[rel_end_tag : rel_end_tag + 2] == b"</":
                gt = buf.find(b">", rel_end_tag)
                rel_end = (gt + 1) if gt != -1 else len(buf)
            else:
                # 自闭合 <Event .../>：expat 已将 CurrentByteIndex 置于 '/>' 之后
                rel_end = rel_end_tag
            raw_xml = buf[rel_start:rel_end].decode(encoding, errors="replace")
            last_event_end_abs = buf_base + rel_end
            pending.append((raw_xml, (sys_info, ed) if extract_fields else None))
            event_depth = 0
            section = 0
            capture_kind = 0
            return

        if extract_fields and event_depth == 1:
            if rel_depth == 2:
                if capture_kind == 1:
                    if not text_chunks:
                        val = ""
                    elif len(text_chunks) == 1:
                        val = text_chunks[0].strip()
                    else:
                        val = "".join(text_chunks).strip()
                    sys_info[capture_key] = val
                    capture_kind = 0
                elif capture_kind == 2:
                    if not text_chunks:
                        val = ""
                    elif len(text_chunks) == 1:
                        val = text_chunks[0]
                    else:
                        val = "".join(text_chunks)
                    if not capture_key:
                        ed.setdefault("_unnamed", []).append(val)
                    elif capture_key in ed:
                        existing = ed[capture_key]
                        if isinstance(existing, list):
                            existing.append(val)
                        else:
                            ed[capture_key] = [existing, val]
                    else:
                        ed[capture_key] = val
                    capture_kind = 0
            elif rel_depth == 1:
                section = 0

        rel_depth -= 1
        local = name.rsplit("}", 1)[1] if "}" in name else name
        if local == "Event":
            event_depth -= 1

    parser.XmlDeclHandler = on_xml_decl
    parser.StartNamespaceDeclHandler = on_ns_decl
    parser.StartElementHandler = on_start
    parser.EndElementHandler = on_end
    if extract_fields:
        parser.CharacterDataHandler = on_char

    fallback_needed = False
    try:
        with disk_path.open("rb") as handle:
            first_chunk = handle.read(_XML_READ_CHUNK_BYTES)
            if not first_chunk:
                return
            if _has_wide_unicode_bom_or_prefix(first_chunk[:4]):
                fallback_needed = True
            else:
                chunk: bytes = first_chunk
                while True:
                    next_chunk = handle.read(_XML_READ_CHUNK_BYTES)
                    is_final = not next_chunk
                    buf.extend(chunk)
                    try:
                        parser.Parse(chunk, is_final)
                    except expat.ExpatError as exc:
                        # 先产出本块内损坏前已完整解析的 <Event>，再立即报错中止且不顺延编号
                        for raw_xml, fields in pending:
                            record_index += 1
                            yield (
                                RawRecord(
                                    filepath=filepath,
                                    record_index=record_index,
                                    physical_ids=pos_map.get(record_index, ()),
                                    source=source,
                                    raw_text=raw_xml,
                                    parse_status="OK",
                                    parse_error=None,
                                ),
                                fields,
                            )
                        pending.clear()
                        raise StreamReadError(
                            filepath=filepath,
                            message=f"XML 解析中断（后续记录边界不确定）: {exc}",
                            last_valid_index=record_index,
                        ) from exc

                    if pending:
                        for raw_xml, fields in pending:
                            record_index += 1
                            yield (
                                RawRecord(
                                    filepath=filepath,
                                    record_index=record_index,
                                    physical_ids=pos_map.get(record_index, ()),
                                    source=source,
                                    raw_text=raw_xml,
                                    parse_status="OK",
                                    parse_error=None,
                                ),
                                fields,
                            )
                        pending.clear()

                    # 滚动释放已消费字节，保持 O(chunk + single_event) 常量级内存
                    if event_depth > 0:
                        drop = ev_start - buf_base
                    elif last_event_end_abs > buf_base:
                        drop = last_event_end_abs - buf_base
                    elif len(buf) > _XML_READ_CHUNK_BYTES * 2:
                        drop = max(0, parser.CurrentByteIndex - buf_base - 64)
                    else:
                        drop = 0
                    if drop > 0:
                        del buf[:drop]
                        buf_base += drop

                    if is_final:
                        break
                    chunk = next_chunk
    except _FallbackToElementTree:
        fallback_needed = True

    if fallback_needed:
        yield from _iter_xml_events_et_fallback(
            disk_path, filepath, source, pos_map, extract_fields=extract_fields
        )


def _iter_xml_event_records(
    disk_path: Path,
    filepath: str,
    source: str,
    pos_map: dict[int, tuple[str, ...]],
) -> Iterator[RawRecord]:
    for raw, _ in _iter_xml_events_streaming(
        disk_path, filepath, source, pos_map, extract_fields=False
    ):
        yield raw


def _iter_text_line_records(
    disk_path: Path,
    filepath: str,
    source: str,
    pos_map: dict[int, tuple[str, ...]],
) -> Iterator[RawRecord]:
    with disk_path.open("r", encoding="utf-8", errors="replace") as handle:
        for record_index, raw_line in enumerate(handle, start=1):
            text = raw_line.rstrip("\r\n")
            pids = pos_map.get(record_index, ())
            yield RawRecord(
                filepath=filepath,
                record_index=record_index,
                physical_ids=pids,
                source=source,
                raw_text=text,
                parse_status="OK",
                parse_error=None,
            )


def _iter_bash_history_records(
    disk_path: Path,
    filepath: str,
    source: str,
    pos_map: dict[int, tuple[str, ...]],
) -> Iterator[RawRecord]:
    """流式读取 Bash history 命令块，编号语义与官方 runner 完全一致。"""
    record_index = 0
    current_ts: str | None = None
    current_lines: list[str] = []
    pending_lines: list[str] = []
    saw_timestamp = False

    with disk_path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            text = raw_line.rstrip("\r\n")
            if BASH_TIMESTAMP_RE.fullmatch(text):
                saw_timestamp = True
                if current_ts is not None:
                    record_index += 1
                    block_lines = [current_ts, *current_lines]
                    yield RawRecord(
                        filepath=filepath,
                        record_index=record_index,
                        physical_ids=pos_map.get(record_index, ()),
                        source=source,
                        raw_text="\n".join(block_lines),
                        parse_status="OK",
                        parse_error=None,
                    )
                current_ts = text
                current_lines = list(pending_lines) if (record_index == 0 and pending_lines) else []
                pending_lines = []
            elif current_ts is None:
                pending_lines.append(text)
            else:
                current_lines.append(text)

    if current_ts is not None:
        record_index += 1
        block_lines = [current_ts, *current_lines]
        yield RawRecord(
            filepath=filepath,
            record_index=record_index,
            physical_ids=pos_map.get(record_index, ()),
            source=source,
            raw_text="\n".join(block_lines),
            parse_status="OK",
            parse_error=None,
        )
    elif not saw_timestamp:
        # 与官方 runner 一致：无任何时间戳行时，按非空行 fallback
        for line in pending_lines:
            if not line.strip():
                continue
            record_index += 1
            yield RawRecord(
                filepath=filepath,
                record_index=record_index,
                physical_ids=pos_map.get(record_index, ()),
                source=source,
                raw_text=line,
                parse_status="OK",
                parse_error=None,
            )


def iter_records_with_parsed(
    filepath: str,
    disk_path: Path,
    pos_map: dict[int, tuple[str, ...]],
) -> Iterator[tuple[RawRecord, Any]]:
    """单遍流式读取单个文件，同步返回预解析载荷（JSON dict 或 XML (sys_info, event_data)）以消除二次解析。"""
    if not disk_path.is_file():
        raise FileNotFoundError(f"索引指向的数据文件不存在: {filepath} ({disk_path})")

    source = infer_source(filepath)
    fmt = infer_format(filepath)

    if fmt == "jsonl":
        yield from _iter_jsonl_records_with_obj(disk_path, filepath, source, pos_map)
    elif fmt == "xml":
        yield from _iter_xml_events_streaming(
            disk_path, filepath, source, pos_map, extract_fields=True
        )
    elif fmt == "bash_history":
        for rec in _iter_bash_history_records(disk_path, filepath, source, pos_map):
            yield rec, None
    else:
        for rec in _iter_text_line_records(disk_path, filepath, source, pos_map):
            yield rec, None


def iter_records(
    filepath: str,
    index: ScenarioIndex,
    *,
    disk_path: Path | None = None,
) -> Iterator[RawRecord]:
    """按四类逻辑编号流式读取单个文件，并先绑定 Physical ID 再返回 RawRecord。"""
    resolved_path = disk_path or resolve_safe_data_path(filepath, index.data_dir)
    if not resolved_path.is_file():
        raise FileNotFoundError(f"索引指向的数据文件不存在: {filepath} ({resolved_path})")

    pos_map = index.get_file_positions(filepath)
    source = infer_source(filepath)
    fmt = infer_format(filepath)

    if fmt == "jsonl":
        yield from _iter_jsonl_records(resolved_path, filepath, source, pos_map)
    elif fmt == "xml":
        yield from _iter_xml_event_records(resolved_path, filepath, source, pos_map)
    elif fmt == "bash_history":
        yield from _iter_bash_history_records(resolved_path, filepath, source, pos_map)
    else:
        yield from _iter_text_line_records(resolved_path, filepath, source, pos_map)


def lookup_raw_record(physical_id: str, index: ScenarioIndex) -> RawRecord:
    """按 physical_id 反查原始记录（用于抽样核验与离线定位）。"""
    loc = index.id_to_location.get(physical_id)
    if loc is None:
        raise KeyError(f"physical_id 不在当前索引中: {physical_id!r}")
    filepath, target_index = loc
    for rec in iter_records(filepath, index):
        if rec.record_index == target_index:
            return rec
    raise LookupError(f"未能定位记录: {physical_id} ({filepath}#{target_index})")
