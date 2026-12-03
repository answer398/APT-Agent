"""阶段 1.2：统一 Parser 分发器与全场景解析质量统计报告。"""

from __future__ import annotations

import json
import time
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.provenance.ingestion.index import load_scenario_index
from submission_agent.provenance.ingestion.reader import (
    RawRecord,
    iter_records_with_parsed,
)
from submission_agent.provenance.normalization.fields import infer_host_from_filepath
from submission_agent.provenance.normalization.models import ObservationCandidate
from submission_agent.provenance.normalization.parsers.ecar import parse_ecar
from submission_agent.provenance.normalization.parsers.text_logs import (
    parse_bash_history,
    parse_syslog,
    parse_web_access,
)
from submission_agent.provenance.normalization.parsers.windows_xml import (
    parse_windows_xml,
    parse_windows_xml_fields,
)
from submission_agent.provenance.normalization.parsers.zeek import parse_zeek


def parse_record(raw: RawRecord, *, pre_parsed: Any = None) -> list[ObservationCandidate]:
    """统一入口：将单条 RawRecord 解析为一个或多个 ObservationCandidate（可选复用单遍预解析载荷）。"""
    src = raw.source
    if src == "ECAR":
        return parse_ecar(raw, parsed_obj=pre_parsed if isinstance(pre_parsed, dict) else None)
    if src in {"WINDOWS_SYSMON", "WINDOWS_SECURITY", "WINDOWS_XML"}:
        return parse_windows_xml(
            raw,
            pre_extracted=pre_parsed if isinstance(pre_parsed, tuple) else None,
        )
    if src.startswith("ZEEK_"):
        return parse_zeek(raw, parsed_obj=pre_parsed if isinstance(pre_parsed, dict) else None)
    if src == "SYSLOG":
        return parse_syslog(raw)
    if src == "BASH_HISTORY":
        return parse_bash_history(raw)
    if src == "WEB_ACCESS":
        return parse_web_access(raw)

    return [
        ObservationCandidate(
            source=src,
            native_key=f"{raw.filepath}:{raw.record_index}",
            relation="OBSERVED_EVENT",
            host_key=infer_host_from_filepath(raw.filepath),
            subject_hint={"type": "HOST", "host_key": infer_host_from_filepath(raw.filepath)},
            object_hint={"type": "EVENT", "event_kind": "UNKNOWN_SOURCE"},
            attributes={"raw_text": raw.raw_text},
            physical_ids=list(raw.physical_ids),
            parse_status="PARTIAL",
            warnings=[f"unknown_source:{src}"],
        )
    ]


def iter_parsed_file_records(
    filepath: str,
    disk_path: Path,
    pos_map: dict[int, tuple[str, ...]],
) -> Iterator[tuple[RawRecord, list[ObservationCandidate]]]:
    """单遍流式读取并语义解析单个日志文件（消除 XML 二次解析与 JSONL 二次 json.loads）。"""
    for raw, pre_parsed in iter_records_with_parsed(filepath, disk_path, pos_map):
        yield raw, parse_record(raw, pre_parsed=pre_parsed)


@dataclass
class ParseReport:
    """阶段 1.2 全场景解析与语义映射质量报告。"""

    scenario_id: str
    raw_records: int = 0
    observations: int = 0
    retained_physical_ids: int = 0
    by_source: dict[str, int] = field(default_factory=dict)
    by_relation: dict[str, int] = field(default_factory=dict)
    by_parse_status: dict[str, int] = field(default_factory=dict)
    by_warning: dict[str, int] = field(default_factory=dict)
    missing_fields: dict[str, int] = field(default_factory=dict)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def write_json(self, output_path: Path) -> None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = output_path.with_suffix(output_path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        tmp.replace(output_path)


def parse_scenario_report(
    scenario_dir: Path,
    *,
    output_report_path: Path | None = None,
) -> ParseReport:
    """流式解析整个场景并汇总 source / relation / parse_status / 缺字段统计。"""
    t0 = time.monotonic()
    idx = load_scenario_index(scenario_dir)

    by_source: Counter[str] = Counter()
    by_relation: Counter[str] = Counter()
    by_status: Counter[str] = Counter()
    by_warning: Counter[str] = Counter()
    missing_fields: Counter[str] = Counter()
    seen_pids: set[str] = set()
    raw_count = 0
    obs_count = 0

    for fp in idx.indexed_files:
        disk_path = idx.resolve_disk_path(fp)
        pos_map = idx.get_file_positions(fp)
        for _raw, candidates in iter_parsed_file_records(fp, disk_path, pos_map):
            raw_count += 1
            for cand in candidates:
                obs_count += 1
                by_source[cand.source] += 1
                by_relation[cand.relation] += 1
                by_status[cand.parse_status] += 1
                for pid in cand.physical_ids:
                    seen_pids.add(pid)
                for w in cand.warnings:
                    by_warning[w] += 1
                if cand.observed_us is None and cand.start_us is None:
                    missing_fields["timestamp"] += 1
                if not cand.subject_hint:
                    missing_fields["subject_hint"] += 1
                if not cand.object_hint:
                    missing_fields["object_hint"] += 1

    report = ParseReport(
        scenario_id=scenario_dir.resolve().name,
        raw_records=raw_count,
        observations=obs_count,
        retained_physical_ids=len(seen_pids),
        by_source=dict(sorted(by_source.items())),
        by_relation=dict(sorted(by_relation.items())),
        by_parse_status=dict(sorted(by_status.items())),
        by_warning=dict(sorted(by_warning.items())),
        missing_fields=dict(sorted(missing_fields.items())),
        elapsed_seconds=round(time.monotonic() - t0, 3),
    )
    if output_report_path is not None:
        report.write_json(output_report_path)
    return report


__all__ = [
    "ParseReport",
    "iter_parsed_file_records",
    "parse_bash_history",
    "parse_ecar",
    "parse_record",
    "parse_scenario_report",
    "parse_syslog",
    "parse_web_access",
    "parse_windows_xml",
    "parse_windows_xml_fields",
    "parse_zeek",
]
