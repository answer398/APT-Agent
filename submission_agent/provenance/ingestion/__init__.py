"""阶段 1.1：文件清点、索引加载与四类日志流式读取。"""

from submission_agent.provenance.ingestion.index import (
    DuplicateLocation,
    FileIndexSummary,
    IndexEntry,
    IndexValidationError,
    InvalidIndexEntry,
    ScenarioIndex,
    discover_data_files,
    is_ignored_path,
    load_scenario_index,
    normalize_index_filepath,
    resolve_safe_data_path,
    safe_extract_zip,
    validate_record_index,
)
from submission_agent.provenance.ingestion.inspector import (
    FileInspectResult,
    InspectReport,
    inspect_scenario,
)
from submission_agent.provenance.ingestion.reader import (
    RawRecord,
    StreamReadError,
    extract_xml_event_fields,
    infer_format,
    infer_source,
    iter_records,
    iter_records_with_parsed,
    lookup_raw_record,
)

__all__ = [
    "DuplicateLocation",
    "FileIndexSummary",
    "FileInspectResult",
    "IndexEntry",
    "IndexValidationError",
    "InspectReport",
    "InvalidIndexEntry",
    "RawRecord",
    "ScenarioIndex",
    "StreamReadError",
    "discover_data_files",
    "extract_xml_event_fields",
    "infer_format",
    "infer_source",
    "inspect_scenario",
    "is_ignored_path",
    "iter_records",
    "iter_records_with_parsed",
    "load_scenario_index",
    "lookup_raw_record",
    "normalize_index_filepath",
    "resolve_safe_data_path",
    "safe_extract_zip",
    "validate_record_index",
]
