"""阶段 1.1 单元测试：索引加载、路径安全、四类日志逻辑编号与证据绑定。"""

from __future__ import annotations

import json
import os
import zipfile
from pathlib import Path

import pytest

from submission_agent.provenance.ingestion.index import (
    IndexValidationError,
    discover_data_files,
    load_scenario_index,
    normalize_index_filepath,
    safe_extract_zip,
    validate_record_index,
)
from submission_agent.provenance.ingestion.inspector import inspect_scenario
from submission_agent.provenance.ingestion.reader import (
    StreamReadError,
    infer_source,
    iter_records,
    lookup_raw_record,
)


def _make_scenario(tmp_path: Path, files: dict[str, str], index_obj: dict) -> Path:
    scenario_dir = tmp_path / "S_SYNTH"
    data_dir = scenario_dir / "data"
    for rel, content in files.items():
        target = data_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    (scenario_dir / "Label_Index.json").write_text(
        json.dumps(index_obj, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return scenario_dir


class TestIndexAndPathSafety:
    def test_normalize_filepath_preserves_case_and_rejects_traversal(self) -> None:
        assert (
            normalize_index_filepath("data/DC-01.example.local/ecar.json")
            == "data/DC-01.example.local/ecar.json"
        )
        assert normalize_index_filepath("Host-A/syslog.log") == "data/Host-A/syslog.log"

        for bad in (
            "",
            "   ",
            None,
            "/etc/passwd",
            "~/secret",
            "data/../Label.json",
            "data/Host/../../etc/passwd",
            "data\\Host\\ecar.json",
            "data/",
            "data",
            "data/Host//ecar.json",
            "data/./ecar.json",
        ):
            with pytest.raises(IndexValidationError):
                normalize_index_filepath(bad)

    def test_validate_record_index(self) -> None:
        assert validate_record_index(1) == 1
        assert validate_record_index(999) == 999
        for bad in (0, -1, True, False, "1", 1.5, None):
            with pytest.raises(IndexValidationError):
                validate_record_index(bad)

    def test_symlink_escape_rejected(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside.json"
        outside.write_text('{"secret": true}\n', encoding="utf-8")

        scenario_dir = tmp_path / "S_SYM"
        host_dir = scenario_dir / "data" / "HOST-1"
        host_dir.mkdir(parents=True)
        escape_link = host_dir / "ecar.json"
        os.symlink(outside, escape_link)

        (scenario_dir / "Label_Index.json").write_text(
            json.dumps(
                {"pr-escape": {"filepath": "data/HOST-1/ecar.json", "linenumber": 1}}
            ),
            encoding="utf-8",
        )

        with pytest.raises(IndexValidationError):
            load_scenario_index(scenario_dir, strict=True)

        idx = load_scenario_index(scenario_dir, strict=False)
        assert idx.valid_count == 0
        assert len(idx.invalid_entries) == 1
        assert "符号链接逃逸" in idx.invalid_entries[0].reason

    def test_duplicate_location_retains_all_ids(self, tmp_path: Path) -> None:
        scenario_dir = _make_scenario(
            tmp_path,
            {"H1/syslog.log": "line1\nline2\n"},
            {
                "pr-a": {"filepath": "data/H1/syslog.log", "linenumber": 1},
                "pr-b": {"filepath": "data/H1/syslog.log", "linenumber": 1},
                "pr-c": {"filepath": "data/H1/syslog.log", "linenumber": 2},
            },
        )
        idx = load_scenario_index(scenario_dir)
        assert idx.valid_count == 3
        assert len(idx.duplicate_locations) == 1
        dup = idx.duplicate_locations[0]
        assert dup.filepath == "data/H1/syslog.log"
        assert dup.record_index == 1
        assert set(dup.physical_ids) == {"pr-a", "pr-b"}

        records = list(iter_records("data/H1/syslog.log", idx))
        assert len(records) == 2
        assert set(records[0].physical_ids) == {"pr-a", "pr-b"}
        assert records[1].physical_ids == ("pr-c",)

    def test_safe_extract_zip_blocks_traversal_and_ignores_junk(self, tmp_path: Path) -> None:
        good_zip = tmp_path / "good.zip"
        with zipfile.ZipFile(good_zip, "w") as zf:
            zf.writestr("data/H1/syslog.log", "hello\n")
            zf.writestr("__MACOSX/data/H1/._syslog.log", "junk")
            zf.writestr("data/.DS_Store", "junk")

        out = tmp_path / "extracted"
        extracted = safe_extract_zip(good_zip, out)
        assert len(extracted) == 1
        assert extracted[0].name == "syslog.log"
        assert discover_data_files(out / "data") == ["data/H1/syslog.log"]

        bad_zip = tmp_path / "bad.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("../evil.txt", "pwned")
        with pytest.raises(IndexValidationError):
            safe_extract_zip(bad_zip, tmp_path / "out_bad")


class TestFormatReaders:
    def test_jsonl_bad_and_empty_lines_do_not_shift_indices(self, tmp_path: Path) -> None:
        content = (
            '{"id": 1, "action": "CREATE"}\n'
            "{not-valid-json\n"
            "\n"
            '{"id": 4, "action": "WRITE"}\n'
        )
        scenario_dir = _make_scenario(
            tmp_path,
            {"H1/ecar.json": content},
            {
                "pr-1": {"filepath": "data/H1/ecar.json", "linenumber": 1},
                "pr-2": {"filepath": "data/H1/ecar.json", "linenumber": 2},
                "pr-3": {"filepath": "data/H1/ecar.json", "linenumber": 3},
                "pr-4": {"filepath": "data/H1/ecar.json", "linenumber": 4},
            },
        )
        idx = load_scenario_index(scenario_dir)
        recs = list(iter_records("data/H1/ecar.json", idx))
        assert len(recs) == 4
        assert [r.record_index for r in recs] == [1, 2, 3, 4]
        assert [r.physical_ids for r in recs] == [("pr-1",), ("pr-2",), ("pr-3",), ("pr-4",)]
        assert recs[0].parse_status == "OK"
        assert recs[1].parse_status == "ERROR"
        assert recs[2].parse_status == "ERROR"
        assert recs[3].parse_status == "OK"
        assert '"id": 4' in recs[3].raw_text

    def test_xml_multiline_events_and_namespace_counted_by_element(self, tmp_path: Path) -> None:
        xml_content = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            "<Events>\n"
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
            "  <System>\n"
            "    <EventID>1</EventID>\n"
            "    <EventRecordID>50010</EventRecordID>\n"
            "  </System>\n"
            '  <EventData><Data Name="Image">C:\\Windows\\cmd.exe</Data></EventData>\n'
            "</Event>\n"
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
            "  <System>\n"
            "    <EventID>3</EventID>\n"
            "    <EventRecordID>50099</EventRecordID>\n"
            "  </System>\n"
            '  <EventData><Data Name="DestinationIp">10.0.0.5</Data></EventData>\n'
            "</Event>\n"
            "</Events>\n"
        )
        scenario_dir = _make_scenario(
            tmp_path,
            {"DC-01/windows_event_sysmon.xml": xml_content},
            {
                "pr-xml-1": {"filepath": "data/DC-01/windows_event_sysmon.xml", "linenumber": 1},
                "pr-xml-2": {"filepath": "data/DC-01/windows_event_sysmon.xml", "linenumber": 2},
            },
        )
        idx = load_scenario_index(scenario_dir)
        recs = list(iter_records("data/DC-01/windows_event_sysmon.xml", idx))
        assert len(recs) == 2
        assert recs[0].source == "WINDOWS_SYSMON"
        assert recs[0].physical_ids == ("pr-xml-1",)
        assert "50010" in recs[0].raw_text
        assert recs[1].physical_ids == ("pr-xml-2",)
        assert "50099" in recs[1].raw_text

        found = lookup_raw_record("pr-xml-2", idx)
        assert found.record_index == 2
        assert "10.0.0.5" in found.raw_text

    def test_xml_corruption_stops_without_shifting(self, tmp_path: Path) -> None:
        broken_xml = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            "<Events>\n"
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1</EventID></System></Event>\n'
            "<Event><System><EventID>BROKEN</Event>\n"
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>3</EventID></System></Event>\n'
            "</Events>\n"
        )
        scenario_dir = _make_scenario(
            tmp_path,
            {"DC-01/windows_event_security.xml": broken_xml},
            {
                "pr-1": {"filepath": "data/DC-01/windows_event_security.xml", "linenumber": 1},
                "pr-2": {"filepath": "data/DC-01/windows_event_security.xml", "linenumber": 2},
                "pr-3": {"filepath": "data/DC-01/windows_event_security.xml", "linenumber": 3},
            },
        )
        idx = load_scenario_index(scenario_dir)
        collected = []
        with pytest.raises(StreamReadError) as exc_info:
            for rec in iter_records("data/DC-01/windows_event_security.xml", idx):
                collected.append(rec)
        assert len(collected) == 1
        assert collected[0].physical_ids == ("pr-1",)
        assert exc_info.value.last_valid_index == 1

        _, report = inspect_scenario(scenario_dir)
        assert report.status == "ERROR"
        assert report.bound_physical_id_count == 1
        assert set(report.missing_physical_ids) == {"pr-2", "pr-3"}
        assert len(report.file_errors) == 1

    def test_bash_history_multiline_command_is_single_block(self, tmp_path: Path) -> None:
        bash_content = (
            "#1717002512\n"
            "whoami\n"
            "#1717002649\n"
            "cat << 'EOF' > /tmp/run.sh\n"
            "echo hello\n"
            "id\n"
            "EOF\n"
            "#1717002699\n"
            "chmod +x /tmp/run.sh\n"
        )
        scenario_dir = _make_scenario(
            tmp_path,
            {"LNX-01/bash_history/alice.bash_history": bash_content},
            {
                "pr-b1": {
                    "filepath": "data/LNX-01/bash_history/alice.bash_history",
                    "linenumber": 1,
                },
                "pr-b2": {
                    "filepath": "data/LNX-01/bash_history/alice.bash_history",
                    "linenumber": 2,
                },
                "pr-b3": {
                    "filepath": "data/LNX-01/bash_history/alice.bash_history",
                    "linenumber": 3,
                },
            },
        )
        idx = load_scenario_index(scenario_dir)
        recs = list(iter_records("data/LNX-01/bash_history/alice.bash_history", idx))
        assert len(recs) == 3
        assert recs[0].source == "BASH_HISTORY"
        assert recs[0].raw_text == "#1717002512\nwhoami"
        assert recs[1].physical_ids == ("pr-b2",)
        assert "cat << 'EOF'" in recs[1].raw_text
        assert "EOF" in recs[1].raw_text
        assert recs[2].physical_ids == ("pr-b3",)
        assert "chmod +x" in recs[2].raw_text

    def test_infer_source_all_known_types(self) -> None:
        assert infer_source("data/H1/ecar.json") == "ECAR"
        assert infer_source("data/NET/conn.json") == "ZEEK_CONN"
        assert infer_source("data/NET/smtp.json") == "ZEEK_SMTP"
        assert infer_source("data/H1/windows_event_sysmon.xml") == "WINDOWS_SYSMON"
        assert infer_source("data/H1/windows_event_security.xml") == "WINDOWS_SECURITY"
        assert infer_source("data/H1/syslog.log") == "SYSLOG"
        assert infer_source("data/H1/web_access.log") == "WEB_ACCESS"
        assert infer_source("data/H1/bash_history/u.bash_history") == "BASH_HISTORY"


class TestInspectReport:
    def test_inspect_scenario_writes_report_and_detects_unindexed_files(
        self, tmp_path: Path
    ) -> None:
        scenario_dir = _make_scenario(
            tmp_path,
            {
                "H1/syslog.log": "msg1\nmsg2\n",
                "H1/extra_unindexed.log": "ignored\n",
                ".DS_Store": "mac junk",
            },
            {
                "pr-1": {"filepath": "data/H1/syslog.log", "linenumber": 1},
                "pr-2": {"filepath": "data/H1/syslog.log", "linenumber": 2},
            },
        )
        report_path = tmp_path / "inspect_report.json"
        _, report = inspect_scenario(scenario_dir, output_report_path=report_path)

        assert report.status == "OK"
        assert report.id_mapping_coverage == 1.0
        assert report.all_files_count_matched is True
        assert report.unindexed_files == ["data/H1/extra_unindexed.log"]
        assert report_path.is_file()
        loaded = json.loads(report_path.read_text(encoding="utf-8"))
        assert loaded["bound_physical_id_count"] == 2
