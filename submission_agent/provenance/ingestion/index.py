"""阶段 1.1：Label_Index.json 索引加载、路径安全校验与证据位置映射。"""

from __future__ import annotations

import json
import posixpath
import zipfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

IGNORED_FILENAMES = frozenset({".DS_Store", "Thumbs.db", "desktop.ini"})
IGNORED_DIR_PARTS = frozenset({"__MACOSX"})


class IndexValidationError(ValueError):
    """索引文件结构或路径安全校验失败。"""


@dataclass(frozen=True)
class IndexEntry:
    """单条合法索引记录。"""

    physical_id: str
    filepath: str  # 相对于场景根目录的 POSIX 路径，如 data/DC-01/ecar.json
    record_index: int  # 1 基逻辑记录编号


@dataclass(frozen=True)
class InvalidIndexEntry:
    """索引中不合法的条目记录（不静默丢弃）。"""

    physical_id: str
    reason: str
    raw_value: Any


@dataclass(frozen=True)
class DuplicateLocation:
    """同一 (filepath, record_index) 绑定了多个 physical_id。"""

    filepath: str
    record_index: int
    physical_ids: tuple[str, ...]


@dataclass
class FileIndexSummary:
    """单个索引文件的统计摘要。"""

    filepath: str
    indexed_count: int
    min_index: int
    max_index: int
    unique_positions: int
    duplicate_positions: int = 0


@dataclass
class ScenarioIndex:
    """已加载并校验的场景索引，支持正向/反向定位。"""

    scenario_dir: Path
    data_dir: Path
    index_path: Path
    total_raw_entries: int
    id_to_location: dict[str, tuple[str, int]] = field(default_factory=dict)
    index_by_location: dict[tuple[str, int], tuple[str, ...]] = field(default_factory=dict)
    files_to_positions: dict[str, dict[int, tuple[str, ...]]] = field(default_factory=dict)
    file_summaries: dict[str, FileIndexSummary] = field(default_factory=dict)
    duplicate_locations: list[DuplicateLocation] = field(default_factory=list)
    invalid_entries: list[InvalidIndexEntry] = field(default_factory=list)

    @property
    def valid_count(self) -> int:
        return len(self.id_to_location)

    @property
    def indexed_files(self) -> list[str]:
        return sorted(self.files_to_positions.keys())

    def get_physical_ids(self, filepath: str, record_index: int) -> tuple[str, ...]:
        return self.index_by_location.get((filepath, record_index), ())

    def get_file_positions(self, filepath: str) -> dict[int, tuple[str, ...]]:
        return self.files_to_positions.get(filepath, {})

    def resolve_disk_path(self, filepath: str) -> Path:
        """将规范化的索引 POSIX 路径解析为场景 data_dir 内的真实磁盘路径。"""
        return resolve_safe_data_path(filepath, self.data_dir)


def is_ignored_path(rel_parts: tuple[str, ...]) -> bool:
    """判断路径是否属于系统垃圾文件（如 __MACOSX、.DS_Store）。"""
    if not rel_parts:
        return True
    if any(part in IGNORED_DIR_PARTS for part in rel_parts):
        return True
    if rel_parts[-1] in IGNORED_FILENAMES or rel_parts[-1].startswith("._"):
        return True
    return False


def normalize_index_filepath(raw_filepath: Any) -> str:
    """校验并规范化索引中的 filepath（相对场景根目录的 POSIX 路径，保留大小写）。"""
    if not isinstance(raw_filepath, str) or not raw_filepath.strip():
        raise IndexValidationError("filepath 必须为非空字符串")
    if "\\" in raw_filepath:
        raise IndexValidationError(f"filepath 必须使用 POSIX 分隔符: {raw_filepath!r}")
    if raw_filepath.startswith("/") or raw_filepath.startswith("~"):
        raise IndexValidationError(f"filepath 不允许绝对路径: {raw_filepath!r}")

    parts = raw_filepath.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise IndexValidationError(f"filepath 包含非法路径段: {raw_filepath!r}")

    if parts[0] != "data":
        # 兼容不带 data/ 前缀的相对路径，但统一规范为 data/<...>
        parts = ["data", *parts]
    if len(parts) < 2:
        raise IndexValidationError(f"filepath 未指向 data/ 下的具体文件: {raw_filepath!r}")

    return posixpath.join(*parts)


def resolve_safe_data_path(normalized_filepath: str, data_dir: Path) -> Path:
    """将已规范化的 data/... 路径映射到 data_dir 内，并阻止符号链接逃逸。"""
    parts = normalized_filepath.split("/")
    if not parts or parts[0] != "data" or len(parts) < 2 or ".." in parts:
        raise IndexValidationError(f"非法的规范化路径: {normalized_filepath!r}")

    rel_parts = parts[1:]
    base_resolved = data_dir.resolve()
    candidate = data_dir.joinpath(*rel_parts)

    # 逐级检查符号链接目标，防止通过 symlink 逃出 data_dir
    current = data_dir
    for part in rel_parts:
        current = current / part
        if current.is_symlink():
            target = current.resolve()
            if target != base_resolved and base_resolved not in target.parents:
                raise IndexValidationError(
                    f"符号链接逃逸数据目录: {normalized_filepath!r} -> {target}"
                )

    resolved = candidate.resolve()
    if resolved != base_resolved and base_resolved not in resolved.parents:
        raise IndexValidationError(f"数据路径越过数据目录: {normalized_filepath!r}")
    return resolved


def validate_record_index(raw_linenumber: Any) -> int:
    """校验 1 基记录编号（拒绝 bool、非整数、<=0）。"""
    if isinstance(raw_linenumber, bool) or not isinstance(raw_linenumber, int) or raw_linenumber < 1:
        raise IndexValidationError(f"linenumber 必须为 >= 1 的整数: {raw_linenumber!r}")
    return raw_linenumber


def load_scenario_index(
    scenario_dir: Path,
    *,
    index_path: Path | None = None,
    data_dir: Path | None = None,
    strict: bool = False,
) -> ScenarioIndex:
    """加载并验证 Label_Index.json，构建双向映射与重复位置报告。"""
    resolved_scenario = scenario_dir.resolve()
    resolved_index = (index_path or (resolved_scenario / "Label_Index.json")).resolve()
    resolved_data = (data_dir or (resolved_scenario / "data")).resolve()

    if not resolved_index.is_file():
        raise FileNotFoundError(f"未找到索引文件: {resolved_index}")
    if not resolved_data.is_dir():
        raise FileNotFoundError(f"未找到数据目录: {resolved_data}")

    raw_obj = json.loads(resolved_index.read_text(encoding="utf-8"))
    if not isinstance(raw_obj, dict):
        raise IndexValidationError(f"{resolved_index} 顶层必须为 JSON 对象（字典）")

    id_to_location: dict[str, tuple[str, int]] = {}
    location_buckets: dict[tuple[str, int], list[str]] = defaultdict(list)
    invalid_entries: list[InvalidIndexEntry] = []
    # 同一场景通常仅数十个文件路径，按原始 filepath 字符串缓存规范化与符号链接逃逸校验结果，
    # 避免对数十万索引条目重复执行数百万次 realpath/lstat 系统调用。
    validated_paths: dict[str, tuple[str | None, str | None]] = {}

    for physical_id, raw_entry in raw_obj.items():
        if not isinstance(physical_id, str) or not physical_id.strip() or physical_id != physical_id.strip():
            err = InvalidIndexEntry(str(physical_id), "physical_id 非法（空或含首尾空白）", raw_entry)
            if strict:
                raise IndexValidationError(err.reason)
            invalid_entries.append(err)
            continue

        if not isinstance(raw_entry, dict):
            err = InvalidIndexEntry(physical_id, "索引值必须为字典对象", raw_entry)
            if strict:
                raise IndexValidationError(f"{physical_id}: {err.reason}")
            invalid_entries.append(err)
            continue

        raw_fp = raw_entry.get("filepath")
        try:
            if isinstance(raw_fp, str) and raw_fp in validated_paths:
                norm_path, cached_err = validated_paths[raw_fp]
                if cached_err is not None or norm_path is None:
                    raise IndexValidationError(cached_err or "filepath 校验失败")
            else:
                try:
                    norm_path = normalize_index_filepath(raw_fp)
                    # 提前校验路径安全（含已存在文件的符号链接逃逸检查）
                    resolve_safe_data_path(norm_path, resolved_data)
                except IndexValidationError as path_exc:
                    if isinstance(raw_fp, str):
                        validated_paths[raw_fp] = (None, str(path_exc))
                    raise
                if isinstance(raw_fp, str):
                    validated_paths[raw_fp] = (norm_path, None)
            rec_idx = validate_record_index(raw_entry.get("linenumber"))
        except IndexValidationError as exc:
            if strict:
                raise IndexValidationError(f"{physical_id}: {exc}") from exc
            invalid_entries.append(InvalidIndexEntry(physical_id, str(exc), raw_entry))
            continue

        loc = (norm_path, rec_idx)
        id_to_location[physical_id] = loc
        location_buckets[loc].append(physical_id)

    index_by_location: dict[tuple[str, int], tuple[str, ...]] = {}
    files_to_positions: dict[str, dict[int, tuple[str, ...]]] = defaultdict(dict)
    duplicate_locations: list[DuplicateLocation] = []

    for (fp, rec_idx), pids in location_buckets.items():
        pid_tuple = tuple(pids)
        index_by_location[(fp, rec_idx)] = pid_tuple
        files_to_positions[fp][rec_idx] = pid_tuple
        if len(pid_tuple) > 1:
            duplicate_locations.append(
                DuplicateLocation(filepath=fp, record_index=rec_idx, physical_ids=pid_tuple)
            )
    duplicate_locations.sort(key=lambda d: (d.filepath, d.record_index))

    file_summaries: dict[str, FileIndexSummary] = {}
    for fp, pos_map in sorted(files_to_positions.items()):
        indices = pos_map.keys()
        indexed_count = sum(len(pids) for pids in pos_map.values())
        dup_pos = sum(1 for pids in pos_map.values() if len(pids) > 1)
        file_summaries[fp] = FileIndexSummary(
            filepath=fp,
            indexed_count=indexed_count,
            min_index=min(indices),
            max_index=max(indices),
            unique_positions=len(pos_map),
            duplicate_positions=dup_pos,
        )

    return ScenarioIndex(
        scenario_dir=resolved_scenario,
        data_dir=resolved_data,
        index_path=resolved_index,
        total_raw_entries=len(raw_obj),
        id_to_location=id_to_location,
        index_by_location=index_by_location,
        files_to_positions=dict(files_to_positions),
        file_summaries=file_summaries,
        duplicate_locations=duplicate_locations,
        invalid_entries=invalid_entries,
    )


def discover_data_files(data_dir: Path) -> list[str]:
    """扫描 data_dir 下所有非忽略文件，返回规范化 POSIX 路径（data/...）。"""
    base = data_dir.resolve()
    discovered: list[str] = []
    for path in sorted(base.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(base)
        if is_ignored_path(rel.parts):
            continue
        discovered.append(posixpath.join("data", *rel.parts))
    return discovered


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> list[Path]:
    """安全解压 ZIP：禁止路径穿越与符号链接逃逸，忽略 __MACOSX 和 .DS_Store。"""
    dest_resolved = dest_dir.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if not name or name.endswith("/"):
                continue
            if "\\" in name or name.startswith("/"):
                raise IndexValidationError(f"ZIP 条目路径非法: {name!r}")
            parts = tuple(p for p in name.split("/") if p != "")
            if any(p in (".", "..") for p in parts):
                raise IndexValidationError(f"ZIP 条目存在路径穿越: {name!r}")
            # 检查 Unix symlink 位 (0o120000)
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == 0o120000:
                raise IndexValidationError(f"ZIP 不允许符号链接条目: {name!r}")
            if is_ignored_path(parts):
                continue

            target = (dest_resolved.joinpath(*parts)).resolve()
            if target != dest_resolved and dest_resolved not in target.parents:
                raise IndexValidationError(f"ZIP 条目越过目标目录: {name!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as dst:
                while chunk := src.read(65536):
                    dst.write(chunk)
            extracted.append(target)

    return extracted
