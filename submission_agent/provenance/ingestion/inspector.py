"""阶段 1.1：场景文件清点、索引-记录全量核对与 inspect_report.json 输出。"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.provenance.ingestion.index import (
    ScenarioIndex,
    discover_data_files,
    load_scenario_index,
)
from submission_agent.provenance.ingestion.reader import (
    StreamReadError,
    infer_format,
    infer_source,
    iter_records,
)


@dataclass
class FileInspectResult:
    """单文件清点与逻辑计数核对结果。"""

    filepath: str
    source: str
    format: str
    exists: bool
    indexed_count: int
    unique_indexed_positions: int
    max_indexed_position: int
    actual_record_count: int
    bound_physical_id_count: int
    missing_physical_id_count: int
    unindexed_record_count: int
    parse_error_count: int
    duplicate_position_count: int
    count_matched: bool
    error: str | None = None


@dataclass
class InspectReport:
    """阶段 1.1 场景清点与索引核对报告。"""

    scenario_id: str
    scenario_dir: str
    index_count: int
    valid_index_count: int
    invalid_index_count: int
    indexed_file_count: int
    existing_indexed_file_count: int
    missing_files: list[str] = field(default_factory=list)
    unindexed_files: list[str] = field(default_factory=list)
    total_actual_records: int = 0
    bound_physical_id_count: int = 0
    missing_physical_ids: list[str] = field(default_factory=list)
    duplicate_locations: list[dict[str, Any]] = field(default_factory=list)
    invalid_entries: list[dict[str, Any]] = field(default_factory=list)
    file_errors: list[dict[str, Any]] = field(default_factory=list)
    parse_error_count: int = 0
    all_files_count_matched: bool = False
    id_mapping_coverage: float = 0.0
    elapsed_seconds: float = 0.0
    status: str = "OK"  # OK / WARN / ERROR
    files: list[FileInspectResult] = field(default_factory=list)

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


def inspect_scenario(
    scenario_dir: Path,
    *,
    index_path: Path | None = None,
    data_dir: Path | None = None,
    output_report_path: Path | None = None,
    max_missing_ids_in_report: int = 200,
) -> tuple[ScenarioIndex, InspectReport]:
    """执行阶段 1.1 全量清点：加载索引、扫描目录、流式读取所有文件并核对覆盖率。"""
    t0 = time.monotonic()
    resolved_scenario = scenario_dir.resolve()
    scenario_index = load_scenario_index(
        resolved_scenario,
        index_path=index_path,
        data_dir=data_dir,
        strict=False,
    )

    disk_files = set(discover_data_files(scenario_index.data_dir))
    indexed_files = scenario_index.indexed_files
    indexed_file_set = set(indexed_files)

    unindexed_files = sorted(disk_files - indexed_file_set)
    missing_files: list[str] = []
    file_results: list[FileInspectResult] = []
    file_errors: list[dict[str, Any]] = []
    missing_physical_ids: list[str] = []

    total_actual_records = 0
    total_bound_ids = 0
    total_parse_errors = 0
    existing_indexed_count = 0

    for fp in indexed_files:
        summary = scenario_index.file_summaries[fp]
        pos_map = scenario_index.get_file_positions(fp)
        source = infer_source(fp)
        fmt = infer_format(fp)
        disk_path = scenario_index.resolve_disk_path(fp)

        if not disk_path.is_file():
            missing_files.append(fp)
            all_file_pids = [pid for pids in pos_map.values() for pid in pids]
            missing_physical_ids.extend(all_file_pids)
            file_errors.append({"filepath": fp, "error": "file not found on disk"})
            file_results.append(
                FileInspectResult(
                    filepath=fp,
                    source=source,
                    format=fmt,
                    exists=False,
                    indexed_count=summary.indexed_count,
                    unique_indexed_positions=summary.unique_positions,
                    max_indexed_position=summary.max_index,
                    actual_record_count=0,
                    bound_physical_id_count=0,
                    missing_physical_id_count=summary.indexed_count,
                    unindexed_record_count=0,
                    parse_error_count=0,
                    duplicate_position_count=summary.duplicate_positions,
                    count_matched=False,
                    error="file not found on disk",
                )
            )
            continue

        existing_indexed_count += 1
        actual_count = 0
        bound_count = 0
        unindexed_rec_count = 0
        parse_err_count = 0
        seen_positions: set[int] = set()
        read_error: str | None = None

        try:
            for rec in iter_records(fp, scenario_index, disk_path=disk_path):
                actual_count += 1
                if rec.parse_status != "OK":
                    parse_err_count += 1
                if rec.physical_ids:
                    seen_positions.add(rec.record_index)
                    bound_count += len(rec.physical_ids)
                else:
                    unindexed_rec_count += 1
        except StreamReadError as exc:
            read_error = str(exc)
            file_errors.append(
                {
                    "filepath": fp,
                    "error": read_error,
                    "last_valid_index": exc.last_valid_index,
                }
            )

        file_missing_pids: list[str] = []
        for pos, pids in pos_map.items():
            if pos not in seen_positions:
                file_missing_pids.extend(pids)
        missing_physical_ids.extend(file_missing_pids)

        total_actual_records += actual_count
        total_bound_ids += bound_count
        total_parse_errors += parse_err_count

        count_matched = (
            read_error is None
            and actual_count == summary.unique_positions
            and len(file_missing_pids) == 0
            and unindexed_rec_count == 0
        )

        file_results.append(
            FileInspectResult(
                filepath=fp,
                source=source,
                format=fmt,
                exists=True,
                indexed_count=summary.indexed_count,
                unique_indexed_positions=summary.unique_positions,
                max_indexed_position=summary.max_index,
                actual_record_count=actual_count,
                bound_physical_id_count=bound_count,
                missing_physical_id_count=len(file_missing_pids),
                unindexed_record_count=unindexed_rec_count,
                parse_error_count=parse_err_count,
                duplicate_position_count=summary.duplicate_positions,
                count_matched=count_matched,
                error=read_error,
            )
        )

    elapsed = round(time.monotonic() - t0, 3)
    valid_count = scenario_index.valid_count
    coverage = (total_bound_ids / valid_count) if valid_count > 0 else 1.0
    all_matched = all(item.count_matched for item in file_results)

    if (
        missing_files
        or missing_physical_ids
        or file_errors
        or scenario_index.invalid_entries
    ):
        status = "ERROR"
    elif scenario_index.duplicate_locations or total_parse_errors > 0 or not all_matched:
        status = "WARN"
    else:
        status = "OK"

    report = InspectReport(
        scenario_id=resolved_scenario.name,
        scenario_dir=str(resolved_scenario),
        index_count=scenario_index.total_raw_entries,
        valid_index_count=valid_count,
        invalid_index_count=len(scenario_index.invalid_entries),
        indexed_file_count=len(indexed_files),
        existing_indexed_file_count=existing_indexed_count,
        missing_files=missing_files,
        unindexed_files=unindexed_files,
        total_actual_records=total_actual_records,
        bound_physical_id_count=total_bound_ids,
        missing_physical_ids=missing_physical_ids[:max_missing_ids_in_report],
        duplicate_locations=[asdict(d) for d in scenario_index.duplicate_locations],
        invalid_entries=[asdict(e) for e in scenario_index.invalid_entries],
        file_errors=file_errors,
        parse_error_count=total_parse_errors,
        all_files_count_matched=all_matched,
        id_mapping_coverage=round(coverage, 6),
        elapsed_seconds=elapsed,
        status=status,
        files=file_results,
    )

    if output_report_path is not None:
        report.write_json(output_report_path)

    return scenario_index, report
