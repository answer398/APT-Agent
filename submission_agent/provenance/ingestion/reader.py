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
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from submission_agent.provenance.ingestion.index import ScenarioIndex, resolve_safe_data_path

BASH_TIMESTAMP_RE = re.compile(r"^#\d+$")
WINDOWS_EVENT_NS = "http://schemas.microsoft.com/win/2004/08/events/event"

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


def _iter_jsonl_records(
    disk_path: Path,
    filepath: str,
    source: str,
    pos_map: dict[int, tuple[str, ...]],
) -> Iterator[RawRecord]:
    with disk_path.open("r", encoding="utf-8", errors="replace") as handle:
        for record_index, raw_line in enumerate(handle, start=1):
            text = raw_line.rstrip("\r\n")
            pids = pos_map.get(record_index, ())
            if not text.strip():
                yield RawRecord(
                    filepath=filepath,
                    record_index=record_index,
                    physical_ids=pids,
                    source=source,
                    raw_text=text,
                    parse_status="ERROR",
                    parse_error="empty JSONL line",
                )
                continue
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                yield RawRecord(
                    filepath=filepath,
                    record_index=record_index,
                    physical_ids=pids,
                    source=source,
                    raw_text=text,
                    parse_status="ERROR",
                    parse_error=f"invalid JSON: {exc.msg} (pos {exc.pos})",
                )
                continue

            if not isinstance(parsed, dict):
                yield RawRecord(
                    filepath=filepath,
                    record_index=record_index,
                    physical_ids=pids,
                    source=source,
                    raw_text=text,
                    parse_status="ERROR",
                    parse_error=f"JSONL line is not an object: {type(parsed).__name__}",
                )
                continue

            yield RawRecord(
                filepath=filepath,
                record_index=record_index,
                physical_ids=pids,
                source=source,
                raw_text=text,
                parse_status="OK",
                parse_error=None,
            )


def _iter_xml_event_records(
    disk_path: Path,
    filepath: str,
    source: str,
    pos_map: dict[int, tuple[str, ...]],
) -> Iterator[RawRecord]:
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

                # event_type == "end"
                if is_event and event_depth == 1:
                    record_index += 1
                    pids = pos_map.get(record_index, ())
                    raw_xml = ET.tostring(elem, encoding="unicode")
                    yield RawRecord(
                        filepath=filepath,
                        record_index=record_index,
                        physical_ids=pids,
                        source=source,
                        raw_text=raw_xml,
                        parse_status="OK",
                        parse_error=None,
                    )
                    elem.clear()
                    # 从父 root 移除已处理的 <Event> 元素，释放内存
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
