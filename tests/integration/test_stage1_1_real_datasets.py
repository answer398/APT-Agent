"""阶段 1.1 真实数据集验收测试：A1 / A2 / A3 索引数量、逐文件计数与反向抽查。"""

from __future__ import annotations

from pathlib import Path

import pytest

from submission_agent.provenance.ingestion.inspector import inspect_scenario
from submission_agent.provenance.ingestion.reader import lookup_raw_record

REPO_ROOT = Path(__file__).resolve().parents[2]
TRAIN_ROOT = REPO_ROOT / "data" / "train"

EXPECTED_SCENARIOS = {
    "A1": (35, 409495),
    "A2": (39, 209109),
    "A3": (38, 312299),
}


@pytest.mark.parametrize("scenario_name,expected", list(EXPECTED_SCENARIOS.items()))
def test_real_dataset_inspect_and_reverse_lookup(
    scenario_name: str, expected: tuple[int, int]
) -> None:
    scenario_dir = TRAIN_ROOT / scenario_name
    if not scenario_dir.is_dir():
        pytest.skip(f"本地未放置训练场景目录: {scenario_dir}")

    expected_files, expected_records = expected
    idx, report = inspect_scenario(scenario_dir)

    assert report.status == "OK", f"{scenario_name} 验收异常: {report.file_errors}"
    assert report.indexed_file_count == expected_files
    assert report.index_count == expected_records
    assert report.valid_index_count == expected_records
    assert report.bound_physical_id_count == expected_records
    assert report.total_actual_records == expected_records
    assert report.id_mapping_coverage == 1.0
    assert report.all_files_count_matched is True
    assert report.missing_files == []
    assert report.missing_physical_ids == []
    assert report.duplicate_locations == []
    assert report.parse_error_count == 0

    # 按来源各抽查首、中、尾 3 条记录进行反向定位核验
    checked_sources: set[str] = set()
    for file_res in report.files:
        if file_res.source in checked_sources:
            continue
        checked_sources.add(file_res.source)
        pos_map = idx.get_file_positions(file_res.filepath)
        positions = sorted(pos_map.keys())
        sample_positions = sorted({positions[0], positions[len(positions) // 2], positions[-1]})
        for pos in sample_positions:
            pid = pos_map[pos][0]
            raw = lookup_raw_record(pid, idx)
            assert raw.record_index == pos
            assert pid in raw.physical_ids
            assert raw.raw_text.strip() != ""
