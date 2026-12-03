"""阶段 4.3 单元测试：攻击故事线整理、TA Top-3 排序、两字段独立性、严格校验与异常快照保护。"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from scoring.score_predictions_v2 import parse_prediction, score_submission
from submission_agent.provenance.audit.exporter import (
    run_export_stage,
    validate_prediction_for_export,
    write_prediction_snapshot_safe,
)
from submission_agent.provenance.config import ExportConfig
from submission_agent.provenance.models import Prediction, empty_prediction
from submission_agent.provenance.storage.db import init_schema, open_writer_connection
from submission_agent.provenance.storage.run_store import RunStore
from submission_agent.runner import run_from_paths, validate_prediction

SCENARIO_ID = "BLIND-EXP-43"
BUILD_ID = "build-exp-43"
RUN_ID = "run-exp-43"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _build_blind_export_db(db_path: Path) -> set[str]:
    """构造通用盲测事实库：含多个攻击边、多源证据、上下文边及无效证据。"""
    conn = open_writer_connection(db_path)
    init_schema(conn, enable_fts5=False)
    with conn:
        meta = [
            ("schema_version", "v1"),
            ("parser_version", "v1"),
            ("scenario_id", SCENARIO_ID),
            ("build_id", BUILD_ID),
            ("config_hash", "cfg-exp-43"),
            ("index_sha256", "idx-exp-43"),
            ("fts5_enabled", "false"),
        ]
        conn.executemany("INSERT INTO meta(key, value) VALUES (?, ?);", meta)

        # 实体：主机、进程、文件、网络
        entities = [
            (1, "HOST", "host:srv-blind-01", "srv-blind-01", None, "{}"),
            (10, "PROCESS", "proc:srv-blind-01:p1", "runner.exe", 1, '{"pid":"100"}'),
            (11, "PROCESS", "proc:srv-blind-01:p2", "worker.exe", 1, '{"pid":"200"}'),
            (20, "FILE", "file:srv-blind-01:/tmp/a.bin", "/tmp/a.bin", 1, "{}"),
            (30, "NET", "net:198.51.100.77:443", "198.51.100.77:443", 1, "{}"),
        ]
        conn.executemany(
            "INSERT INTO entities(entity_id, type, canonical_key, display_name, host_id, attrs_json) "
            "VALUES (?,?,?,?,?,?);",
            entities,
        )

        # 原始证据（全部合法，另加一条故意 parse_status=ERROR）
        raw_specs = [
            # edge 101 (ATTACK, TA0002): 1 DIRECT (ecar) + 1 CORROBORATING (windows) + 2 冗余 CORROBORATING
            ("pr-exp-101-dir", "data/ecar.json", 1, "ecar", '{"ev":"101-direct"}', "OK"),
            ("pr-exp-101-cor1", "data/win.xml", 1, "windows_xml", "<Event>101-win</Event>", "OK"),
            ("pr-exp-101-cor2", "data/ecar.json", 2, "ecar", '{"ev":"101-dup-ecar"}', "OK"),
            ("pr-exp-101-cor3", "data/zeek.log", 1, "zeek", '{"ev":"101-zeek"}', "OK"),
            # edge 102 (ATTACK, TA0002): 1 DIRECT (ecar)
            ("pr-exp-102-dir", "data/ecar.json", 3, "ecar", '{"ev":"102-direct"}', "OK"),
            # edge 103 (ATTACK, TA0002 & TA0011 共享边，用于测试 TA 专属性)
            ("pr-exp-103-shared", "data/ecar.json", 4, "ecar", '{"ev":"103-shared"}', "OK"),
            # edge 104 (ATTACK, TA0011 专属): 2 DIRECT (zeek + ecar)
            ("pr-exp-104-z1", "data/zeek.log", 2, "zeek", '{"ev":"104-c2-zeek"}', "OK"),
            ("pr-exp-104-e1", "data/ecar.json", 5, "ecar", '{"ev":"104-c2-ecar"}', "OK"),
            # edge 105 (ATTACK, 无战术 UNKNOWN): 仅进入 physical_id_set，不进入 ta_physical_ids
            ("pr-exp-105-unk", "data/ecar.json", 6, "ecar", '{"ev":"105-unknown-ta"}', "OK"),
            # edge 106 (CONTEXT 边): 绝不进入 predict.json
            ("pr-exp-106-ctx", "data/ecar.json", 7, "ecar", '{"ev":"106-context"}', "OK"),
            # edge 107 (ATTACK, 损坏证据): 必须被确定性硬校验阻止
            ("pr-exp-107-bad", "data/ecar.json", 8, "ecar", '{"ev":"107-bad"}', "ERROR"),
        ]
        for pid, fp, idx, src, text, status in raw_specs:
            conn.execute(
                "INSERT INTO raw_evidence(physical_id, filepath, record_index, source, host, "
                "observed_us, raw_text, raw_hash, parse_status, parse_error) "
                "VALUES (?,?,?,?,?,?,?,?,?,?);",
                (pid, fp, idx, src, "srv-blind-01", 3000, text, _sha(text), status, None),
            )

        edges = [
            (101, "SPAWN", 10, 11, 2100, 2100, 2100, 2100, 1000, 1, None, None, None, "success", "RESOLVED", "{}"),
            (102, "WRITE_FILE", 11, 20, 2200, 2200, 2200, 2200, 1000, 1, None, None, None, "success", "RESOLVED", "{}"),
            (103, "SPAWN", 11, 11, 2300, 2300, 2300, 2300, 1000, 1, None, None, None, "success", "RESOLVED", "{}"),
            (104, "CONNECT", 11, 30, 2400, 2400, 2400, 2400, 1000, 1, None, None, None, "success", "RESOLVED", "{}"),
            (
                105,
                "MODIFY_REGISTRY",
                11,
                20,
                2500,
                2500,
                2500,
                2500,
                1000,
                1,
                None,
                None,
                None,
                "success",
                "RESOLVED",
                "{}",
            ),
            (106, "READ_FILE", 10, 20, 2050, 2050, 2050, 2050, 1000, 1, None, None, None, "success", "RESOLVED", "{}"),
            (107, "CONNECT", 11, 30, 2600, 2600, 2600, 2600, 1000, 1, None, None, None, "success", "RESOLVED", "{}"),
        ]
        conn.executemany(
            "INSERT INTO edges(edge_id, relation, subject_id, object_id, start_us, end_us, "
            "observed_min_us, observed_max_us, precision_us, host_id, user_id, session_id, "
            "flow_id, outcome, resolution_status, attrs_json) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);",
            edges,
        )

        ev_links = [
            (101, "pr-exp-101-dir", "DIRECT", "EXACT", "{}"),
            (101, "pr-exp-101-cor1", "CORROBORATING", "CROSS_SOURCE_MATCH", "{}"),
            (101, "pr-exp-101-cor2", "CORROBORATING", "CROSS_SOURCE_MATCH", "{}"),
            (101, "pr-exp-101-cor3", "CORROBORATING", "CROSS_SOURCE_MATCH", "{}"),
            (102, "pr-exp-102-dir", "DIRECT", "EXACT", "{}"),
            (103, "pr-exp-103-shared", "DIRECT", "EXACT", "{}"),
            (104, "pr-exp-104-z1", "DIRECT", "EXACT", "{}"),
            (104, "pr-exp-104-e1", "DIRECT", "EXACT", "{}"),
            (105, "pr-exp-105-unk", "DIRECT", "EXACT", "{}"),
            (106, "pr-exp-106-ctx", "DIRECT", "EXACT", "{}"),
            (107, "pr-exp-107-bad", "DIRECT", "EXACT", "{}"),
        ]
        conn.executemany(
            "INSERT INTO edge_evidence(edge_id, physical_id, role, match_strength, basis_json) "
            "VALUES (?,?,?,?,?);",
            ev_links,
        )
    conn.close()
    return {row[0] for row in raw_specs}


def _populate_run_db(run_db: Path) -> None:
    with RunStore(run_db) as store:
        store.init_run(
            run_id=RUN_ID,
            scenario_id=SCENARIO_ID,
            build_id=BUILD_ID,
            feature_version="v1",
            config_hash="cfg-exp-43",
        )
        gid, _ = store.commit_seed_decision(
            run_id=RUN_ID,
            edge_id=101,
            verdict="SUSPICIOUS",
            confidence="HIGH",
            priority=90.0,
            hypothesis="spawned payload",
            support_edge_ids=[],
            questions=[],
            reason="spawned payload",
            detection_basis={},
            model="NONE",
            prompt_version="fixture",
            create_trace_tasks=True,
        )
        assert gid is not None
        with store._conn:  # noqa: SLF001
            members = [
                (gid, 101, "ATTACK", "HIGH", "spawned payload"),
                (gid, 102, "ATTACK", "HIGH", "dropped stage2"),
                (gid, 103, "ATTACK", "MEDIUM", "dual-purpose stage"),
                (gid, 104, "ATTACK", "HIGH", "outbound c2"),
                (gid, 105, "ATTACK", "MEDIUM", "unclassified persistence"),
                (gid, 106, "CONTEXT", "MEDIUM", "benign parent read"),
                (gid, 107, "ATTACK", "HIGH", "corrupted log record"),
            ]
            store._conn.executemany(  # noqa: SLF001
                "INSERT OR REPLACE INTO graph_members(graph_id, edge_id, role, confidence, reason) "
                "VALUES (?,?,?,?,?);",
                members,
            )
            store._conn.execute(  # noqa: SLF001
                "INSERT INTO causal_links(graph_id, from_edge_id, to_edge_id, link_type, strength, "
                "evidence_ids_json, reason) VALUES (?,?,?,?,?,?,?);",
                (gid, 101, 102, "PROCESS_TO_FILE", "STRONG", '["pr-exp-101-dir"]', "spawn then write"),
            )


def test_exporter_storyline_ta_top3_independence_and_official_scorer(tmp_path: Path) -> None:
    """验证 TA Top-3 排序（专属性/多样性/上限）、两字段独立、CONTEXT 隔离、硬校验阻断与官方 scorer 兼容。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    pred_path = tmp_path / "answers" / SCENARIO_ID / "predict.json"
    graph_path = tmp_path / "work" / "attack_graph.json"

    valid_ids = _build_blind_export_db(fact_db)
    _populate_run_db(run_db)

    audit_steps = [
        {
            "step_id": "S1",
            "tactic": "TA0002",
            "edge_ids": [101, 102, 103],
            "evidence_ids": ["pr-exp-101-dir", "pr-exp-102-dir", "pr-exp-103-shared"],
            "confidence": "HIGH",
            "description": "进程派生并落盘执行载荷",
        },
        {
            "step_id": "S2",
            "tactic": "TA0011",
            "edge_ids": [103, 104],
            "evidence_ids": ["pr-exp-103-shared", "pr-exp-104-z1", "pr-exp-104-e1"],
            "confidence": "HIGH",
            "description": "向外部控制端建立通信连接",
        },
        {
            "step_id": "S3",
            "tactic": "TA0005",
            "edge_ids": [105],
            "evidence_ids": ["pr-exp-105-unk"],
            "confidence": "LOW",  # 低于默认 min_ta_step_confidence=MEDIUM，不应盲目报 TA0005
            "description": "低置信度防御规避猜测",
        },
    ]

    bundle = run_export_stage(
        fact_db,
        run_db,
        run_id=RUN_ID,
        export_config=ExportConfig(
            ta_evidence_limit=3,
            min_ta_step_confidence="MEDIUM",
            max_physical_ids_per_edge=3,
            include_corroborating_evidence=True,
            corroborating_max_per_edge=1,
        ),
        valid_physical_ids=valid_ids,
        audit_attack_steps=audit_steps,
        audit_round=2,
        audit_status="PARTIAL",
        stop_reason="COMPLETE",
        prediction_output_path=pred_path,
        attack_graph_output_path=graph_path,
    )

    # 1) 正式 predict.json 严格只有两个顶层字段，绝不包含 storyline_attack_steps 或审计状态
    pred_doc = json.loads(pred_path.read_text(encoding="utf-8"))
    assert set(pred_doc.keys()) == {"ta_physical_ids", "physical_id_set"}
    validate_prediction(pred_doc, valid_ids=valid_ids)
    parsed_official = parse_prediction(pred_doc, ta_evidence_limit=3)
    assert parsed_official.duplicate_physical_ids_ignored == 0
    assert parsed_official.ta_extra_evidence_ignored == 0

    # 2) TA Top-3 排序：每 TA 至多 3 条、去重、低置信度 TA0005 不提交
    ta_map = pred_doc["ta_physical_ids"]
    assert set(ta_map.keys()) == {"TA0002", "TA0011"}
    for _tactic, ids in ta_map.items():
        assert 1 <= len(ids) <= 3
        assert len(ids) == len(set(ids))
    # TA0002：专属边 101/102 的 DIRECT 证据排在跨 TA 共享边 103 之前
    assert ta_map["TA0002"][:2] == ["pr-exp-101-dir", "pr-exp-102-dir"] or set(ta_map["TA0002"][:2]) == {
        "pr-exp-101-dir",
        "pr-exp-102-dir",
    }
    # TA0011：专属 C2 边 104 的两条证据优先于跨 TA 共享边 103
    assert set(ta_map["TA0011"][:2]) == {"pr-exp-104-e1", "pr-exp-104-z1"}

    # 3) physical_id_set 独立性 + CONTEXT 隔离 + 非盲目并集 + 损坏证据阻断
    pid_set = set(pred_doc["physical_id_set"])
    assert "pr-exp-105-unk" in pid_set  # 无 TA 归属但为已确认 ATTACK 边 -> 仍在 physical_id_set
    assert "pr-exp-105-unk" not in {p for ids in ta_map.values() for p in ids}
    assert "pr-exp-106-ctx" not in pid_set  # CONTEXT 边默认不提交
    assert "pr-exp-107-bad" not in pid_set  # ERROR 损坏记录被硬校验阻断
    # edge 101 同源冗余 pr-exp-101-cor2 不应被盲目并入
    assert "pr-exp-101-cor2" not in pid_set

    # 4) 内部 attack_graph.json 保留故事线步骤、证据选择理由与图结构，不污染答案目录
    ag_doc = json.loads(graph_path.read_text(encoding="utf-8"))
    assert len(ag_doc["storyline_attack_steps"]) >= 3
    assert len(ag_doc["evidence_selection"]) >= 8
    assert ag_doc["prediction_summary"]["context_edges_excluded"] == 1
    assert ag_doc["prediction_summary"]["blocked_physical_ids"] == 1

    # 5) selected_evidence 持久化可查
    with RunStore(run_db) as store:
        rows = store.list_selected_evidence(RUN_ID)
        assert any(r["tactic"] == "TA0002" for r in rows)
        assert any(r["tactic"] == "" and r["physical_id"] == "pr-exp-105-unk" for r in rows)

    # 6) 官方 scorer 可直接评分（使用盲测合成 gold）
    synthetic_gold = {
        "ta_physical_ids": {
            "TA0002": ["pr-exp-101-dir", "pr-exp-102-dir"],
            "TA0011": ["pr-exp-104-z1"],
        },
        "physical_id_set": ["pr-exp-101-dir", "pr-exp-102-dir", "pr-exp-104-z1", "pr-exp-105-unk"],
        "storyline_attack_steps": {
            "S1": ["pr-exp-101-dir"],
            "S2": ["pr-exp-104-z1"],
        },
    }
    assert bundle.prediction.to_output_dict() == pred_doc
    score_report = score_submission(synthetic_gold, pred_doc, ta_evidence_limit=3)
    assert score_report["status"] == "ok"
    assert score_report["ta_stage"]["f1"] == pytest.approx(1.0)
    assert score_report["storyline_attack_steps"]["recall"] == pytest.approx(1.0)
    assert score_report["overall_score_100"] > 70.0


def test_exporter_strict_validation_empty_prediction_and_snapshot_protection(tmp_path: Path) -> None:
    """验证空白/额外字段/跨索引拒绝、空预测合法性、以及校验失败不覆盖已有有效快照。"""
    valid_ids = {"pr-a", "pr-b", "pr-c", "pr-d"}

    # 1) 空预测严格合法且通过官方 validate_prediction 与 scorer
    empty = empty_prediction()
    assert empty.to_output_dict() == {"ta_physical_ids": {}, "physical_id_set": []}
    validate_prediction(empty.to_output_dict(), valid_ids=valid_ids)
    empty_score = score_submission(
        {"ta_physical_ids": {}, "physical_id_set": [], "storyline_attack_steps": {}},
        empty.to_output_dict(),
        ta_evidence_limit=3,
    )
    assert empty_score["overall_score_100"] == pytest.approx(100.0)

    # 2) 空白 ID、非法 TA、额外顶层字段、越界索引均被拒绝
    with pytest.raises(ValueError):
        validate_prediction_for_export(
            {"ta_physical_ids": {"TA0002": [" pr-a"]}, "physical_id_set": ["pr-a"]},
            valid_physical_ids=valid_ids,
        )
    with pytest.raises(ValueError):
        validate_prediction_for_export(
            {"ta_physical_ids": {}, "physical_id_set": ["pr-a "]},
            valid_physical_ids=valid_ids,
        )
    with pytest.raises(ValueError):
        validate_prediction_for_export(
            {
                "ta_physical_ids": {},
                "physical_id_set": ["pr-a"],
                "storyline_attack_steps": {"S1": ["pr-a"]},
            },
            valid_physical_ids=valid_ids,
        )
    with pytest.raises(ValueError):
        validate_prediction_for_export(
            {"ta_physical_ids": {"TA0002": ["pr-outside"]}, "physical_id_set": []},
            valid_physical_ids=valid_ids,
        )

    # 3) 两字段独立性：允许 TA 证据不在 physical_id_set 中，也允许 physical_id_set 不在 TA 中
    indep = validate_prediction_for_export(
        {"ta_physical_ids": {"TA0002": ["pr-a"]}, "physical_id_set": ["pr-b"]},
        valid_physical_ids=valid_ids,
    )
    assert indep.ta_physical_ids == {"TA0002": ["pr-a"]}
    assert indep.physical_id_set == ["pr-b"]

    # 4) 异常保护：写入有效快照后，非法更新必须抛异常且不破坏原有 predict.json
    snap_path = tmp_path / "predict.json"
    write_prediction_snapshot_safe(
        snap_path,
        Prediction(ta_physical_ids={"TA0002": ["pr-a"]}, physical_id_set=["pr-a", "pr-b"]),
        valid_physical_ids=valid_ids,
    )
    original_content = snap_path.read_text(encoding="utf-8")

    with pytest.raises(ValueError):
        write_prediction_snapshot_safe(
            snap_path,
            {"ta_physical_ids": {"TA0002": ["pr-invalid"]}, "physical_id_set": ["pr-invalid"]},
            valid_physical_ids=valid_ids,
        )

    assert snap_path.read_text(encoding="utf-8") == original_content
    assert not snap_path.with_suffix(".json.tmp").exists()


def test_exporter_empty_attack_graph_produces_valid_empty_prediction(tmp_path: Path) -> None:
    """无确认攻击边（仅有 CONTEXT/REJECT）时导出合法空预测。"""
    fact_db = tmp_path / "provenance.sqlite"
    run_db = tmp_path / "run.sqlite"
    pred_path = tmp_path / "predict.json"

    valid_ids = _build_blind_export_db(fact_db)
    with RunStore(run_db) as store:
        store.init_run(
            run_id="run-empty",
            scenario_id=SCENARIO_ID,
            build_id=BUILD_ID,
            feature_version="v1",
            config_hash="cfg-exp-43",
        )
        gid, _ = store.commit_seed_decision(
            run_id="run-empty",
            edge_id=106,
            verdict="SUSPICIOUS",
            confidence="MEDIUM",
            priority=50.0,
            hypothesis="context only",
            support_edge_ids=[],
            questions=[],
            reason="context only",
            detection_basis={},
            model="NONE",
            prompt_version="fixture",
            create_trace_tasks=True,
        )
        assert gid is not None
        with store._conn:  # noqa: SLF001
            store._conn.execute(  # noqa: SLF001
                "INSERT OR REPLACE INTO graph_members(graph_id, edge_id, role, confidence, reason) "
                "VALUES (?, 106, 'CONTEXT', 'MEDIUM', 'only context');",
                (gid,),
            )

    bundle = run_export_stage(
        fact_db,
        run_db,
        run_id="run-empty",
        valid_physical_ids=valid_ids,
        prediction_output_path=pred_path,
    )
    assert bundle.prediction.to_output_dict() == {"ta_physical_ids": {}, "physical_id_set": []}
    doc = json.loads(pred_path.read_text(encoding="utf-8"))
    validate_prediction(doc, valid_ids=valid_ids)
    assert doc == {"ta_physical_ids": {}, "physical_id_set": []}


def test_multi_scenario_runner_answer_dir_clean_and_done_empty(tmp_path: Path) -> None:
    """多场景完整流水线（Mock 模型）结束后，答案目录仅含各场景 predict.json 与空 done.txt。"""
    data_root = tmp_path / "data"
    answer_root = tmp_path / "answers"
    work_root = tmp_path / "work"

    names = ["blind_z01", "blind_z02"]
    for name in names:
        sc = data_root / name
        (sc / "data").mkdir(parents=True)
        (sc / "data" / "ecar.json").write_text(
            '{"object":"PROCESS","action":"CREATE","hostname":"h1","timestamp":"2026-01-01T00:00:00Z",'
            '"pid":101,"ppid":1,"properties":{"image_path":"C:\\\\Windows\\\\cmd.exe",'
            '"command_line":"cmd /c whoami"}}\n',
            encoding="utf-8",
        )
        idx = {f"pr-{name}-01": {"filepath": "data/ecar.json", "linenumber": 1}}
        (sc / "Label_Index.json").write_text(json.dumps(idx), encoding="utf-8")

    rc = run_from_paths(
        data_root=data_root,
        answer_root=answer_root,
        work_root=work_root,
        use_mock_model=True,
    )
    assert rc == 0
    done = answer_root / "done.txt"
    assert done.is_file() and done.stat().st_size == 0

    answer_files = {p.relative_to(answer_root).as_posix() for p in answer_root.rglob("*") if p.is_file()}
    assert answer_files == {"done.txt", "blind_z01/predict.json", "blind_z02/predict.json"}

    for name in names:
        pred = json.loads((answer_root / name / "predict.json").read_text(encoding="utf-8"))
        valid = set(json.loads((data_root / name / "Label_Index.json").read_text(encoding="utf-8")).keys())
        validate_prediction(pred, valid_ids=valid)
        parse_prediction(pred, ta_evidence_limit=3)
        # 内部产物保存在 work_dir，不污染 answer_root
        assert (work_root / name / "workflow" / "attack_graph.json").is_file()
        assert (work_root / name / "workflow" / "audit.json").is_file()
