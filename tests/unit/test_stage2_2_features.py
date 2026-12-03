"""阶段 2.2：行为签名、统计稀有度、数值异常（MAD）与 edge_features 持久化单元测试。"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from submission_agent.provenance.detection import (
    build_behavior_signature,
    compute_edge_features,
    infer_host_role,
    run_rule_detection,
)
from submission_agent.provenance.storage.db import (
    create_secondary_indexes,
    init_schema,
    open_writer_connection,
    verify_and_finalize_db,
)
from submission_agent.provenance.storage.repository import ProvenanceRepository


class _SynthFeatureDB:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.conn = open_writer_connection(db_path)
        init_schema(self.conn, enable_fts5=False)
        self.conn.executemany(
            "INSERT INTO meta(key, value) VALUES (?, ?);",
            [
                ("scenario_id", "SYNTH-22"),
                ("build_id", "build-22"),
                ("fts5_enabled", "false"),
            ],
        )
        self._eid = 1
        self._edge_id = 1
        self._rec = 1
        self._gid = 1

    def add_entity(
        self,
        etype: str,
        key: str,
        display_name: str,
        *,
        host_id: int | None = None,
        attrs: dict[str, Any] | None = None,
    ) -> int:
        eid = self._eid
        self._eid += 1
        self.conn.execute(
            "INSERT INTO entities(entity_id, type, canonical_key, display_name, host_id, attrs_json) "
            "VALUES (?, ?, ?, ?, ?, ?);",
            (eid, etype, key, display_name, host_id, json.dumps(attrs or {})),
        )
        return eid

    def add_edge(
        self,
        relation: str,
        subject_id: int,
        object_id: int,
        *,
        host_id: int | None = None,
        start_us: int = 1_000_000_000,
        outcome: str = "success",
        attrs: dict[str, Any] | None = None,
        evidence_count: int = 1,
    ) -> int:
        edge_id = self._edge_id
        self._edge_id += 1
        self.conn.execute(
            "INSERT INTO edges(edge_id, relation, subject_id, object_id, start_us, host_id, outcome, resolution_status, attrs_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'RESOLVED', ?);",
            (edge_id, relation, subject_id, object_id, start_us, host_id, outcome, json.dumps(attrs or {})),
        )
        for i in range(evidence_count):
            pid = f"pr-f22-{edge_id:04d}-{i}"
            rec_idx = self._rec
            self._rec += 1
            self.conn.execute(
                "INSERT INTO raw_evidence(physical_id, filepath, record_index, source, observed_us, raw_text, raw_hash, parse_status) "
                "VALUES (?, 'data/h/ecar.json', ?, 'ECAR', ?, '{}', 'h', 'OK');",
                (pid, rec_idx, start_us),
            )
            self.conn.execute(
                "INSERT INTO edge_evidence(edge_id, physical_id, role, match_strength) "
                "VALUES (?, ?, 'DIRECT', 'EXACT');",
                (edge_id, pid),
            )
        return edge_id

    def add_group(self, relation: str, edge_ids: list[int], first_us: int, last_us: int) -> int:
        gid = self._gid
        self._gid += 1
        self.conn.execute(
            "INSERT INTO edge_groups(group_id, signature, relation, bucket_us, first_us, last_us, occurrence_count) "
            "VALUES (?, ?, ?, 0, ?, ?, ?);",
            (gid, f"sig:{gid}", relation, first_us, last_us, len(edge_ids)),
        )
        for eid in edge_ids:
            self.conn.execute(
                "INSERT INTO group_members(group_id, edge_id) VALUES (?, ?);",
                (gid, eid),
            )
        return gid

    def finalize(self) -> Path:
        create_secondary_indexes(self.conn)
        ok, errs = verify_and_finalize_db(self.conn)
        assert ok, f"db verify failed: {errs}"
        self.conn.close()
        return self.db_path


def test_pid_reuse_shares_signature_but_keeps_distinct_edges() -> None:
    sig1 = build_behavior_signature(
        relation="SPAWN",
        host_role="workstation",
        outcome="success",
        subject_type="PROCESS",
        subject_name="C:\\Windows\\explorer.exe",
        subject_attrs={"pid": 1001},
        object_type="PROCESS",
        object_name="C:\\Windows\\System32\\notepad.exe",
        object_attrs={"pid": 2001},
        edge_attrs={},
    )
    sig2 = build_behavior_signature(
        relation="SPAWN",
        host_role="workstation",
        outcome="success",
        subject_type="PROCESS",
        subject_name="C:\\Windows\\explorer.exe",
        subject_attrs={"pid": 5555},
        object_type="PROCESS",
        object_name="C:\\Windows\\System32\\notepad.exe",
        object_attrs={"pid": 9999},
        edge_attrs={},
    )
    assert sig1 == sig2 == "SPAWN|workstation|explorer.exe->notepad.exe"
    assert infer_host_role("DC-01.example.local") == "domain_controller"
    assert infer_host_role("wks-hr-009.example.local") == "workstation"


def test_rarity_numeric_mad_missing_fields_and_version_isolation(tmp_path: Path) -> None:
    db = _SynthFeatureDB(tmp_path / "provenance.sqlite")
    h_wks = db.add_entity("HOST", "host:wks-01.local", "wks-01.local")
    p_exp = db.add_entity("PROCESS", "proc:1", "C:\\Windows\\explorer.exe", host_id=h_wks)
    p_note = db.add_entity("PROCESS", "proc:2", "C:\\Windows\\System32\\notepad.exe", host_id=h_wks)
    p_word = db.add_entity("PROCESS", "proc:3", "C:\\Program Files\\WINWORD.EXE", host_id=h_wks)
    p_ps = db.add_entity("PROCESS", "proc:4", "C:\\Windows\\System32\\powershell.exe", host_id=h_wks)

    # 15 条常见 SPAWN（不同 PID 实例，但同行为签名；其中 1 条携带 3 条跨源证据，检验不膨胀计数）
    common_spawns: list[int] = []
    for i in range(15):
        child_i = db.add_entity(
            "PROCESS", f"proc:note:{i}", "C:\\Windows\\System32\\notepad.exe", host_id=h_wks, attrs={"pid": 3000 + i}
        )
        eid = db.add_edge(
            "SPAWN",
            p_exp,
            child_i,
            host_id=h_wks,
            start_us=1_000_000_000 + i * 1_000_000,
            evidence_count=3 if i == 0 else 1,
        )
        common_spawns.append(eid)
    db.add_group("SPAWN", common_spawns, 1_000_000_000, 1_014_000_000)

    # 1 条罕见 SPAWN（winword -> powershell）
    rare_spawn = db.add_edge(
        "SPAWN",
        p_word,
        p_ps,
        host_id=h_wks,
        start_us=1_020_000_000,
        attrs={"command_line": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA="},
    )

    # 12 条 NETWORK_CONNECT：10 条正常小流量，1 条超大流量离群值，1 条缺失字节字段（不得填 0 误报）
    ep_src = db.add_entity("ENDPOINT", "ep:10.0.0.5", "10.0.0.5:50000/tcp", attrs={"ip": "10.0.0.5"})
    ep_dst = db.add_entity("ENDPOINT", "ep:93.184.216.34:443", "93.184.216.34:443/tcp", attrs={"ip": "93.184.216.34", "port": 443})
    normal_net_ids: list[int] = []
    for i in range(10):
        nid = db.add_edge(
            "NETWORK_CONNECT",
            ep_src,
            ep_dst,
            start_us=2_000_000_000 + i * 1_000_000,
            attrs={"orig_bytes": 500 + i * 10, "resp_bytes": 1200 + i * 15, "duration_us": 500_000},
        )
        normal_net_ids.append(nid)
    outlier_net = db.add_edge(
        "NETWORK_CONNECT",
        ep_src,
        ep_dst,
        start_us=2_020_000_000,
        attrs={"orig_bytes": 50_000_000, "resp_bytes": 1200, "duration_us": 500_000},
    )
    missing_net = db.add_edge(
        "NETWORK_CONNECT",
        ep_src,
        ep_dst,
        start_us=2_030_000_000,
        attrs={},  # 缺失字节与时长
    )

    # 1 条单样本关系（DELETE_FILE）用于检验小样本回退与无 NaN
    f_one = db.add_entity("FILE", "file:1:a.tmp", "C:\\Temp\\a.tmp", host_id=h_wks)
    single_del = db.add_edge("DELETE_FILE", p_note, f_one, host_id=h_wks, start_us=3_000_000_000)

    # 12 条全等常量分布（SESSION_LOCK），所有签名完全一致，检验无 NaN 且标记 constant_distribution
    ev_lock = db.add_entity("EVENT", "ev:lock", "SESSION_LOCK")
    lock_ids = [
        db.add_edge("SESSION_LOCK", p_exp, ev_lock, host_id=h_wks, start_us=4_000_000_000 + i * 1_000_000)
        for i in range(12)
    ]

    db_path = db.finalize()
    run_rule_detection(db_path, feature_version="v1", persist=True)
    report_v1 = compute_edge_features(db_path, feature_version="v1", persist=True, top_k_per_relation=5)

    assert report_v1.persisted is True
    assert report_v1.total_edges == 15 + 1 + 12 + 1 + 12
    assert "SPAWN" in report_v1.top_by_relation
    assert report_v1.top_by_relation["SPAWN"][0]["edge_id"] == rare_spawn

    with ProvenanceRepository(db_path) as repo:
        rare_feat = repo.get_edge_features(feature_version="v1", edge_id=rare_spawn)["items"][0]
        common_feat = repo.get_edge_features(feature_version="v1", edge_id=common_spawns[0])["items"][0]
        # 罕见 SPAWN 稀有度远高于常见 SPAWN，且常见组 occurrence_count 精确等于 15（未因 3 条证据膨胀）
        assert rare_feat["rarity_score"] > common_feat["rarity_score"]
        assert rare_feat["rank_score"] > common_feat["rank_score"]
        assert common_feat["features"]["sig_count"] == 15
        assert common_feat["features"]["group_occurrence_count"] == 15

        # 超大字节离群值命中数值异常，缺失字节字段不产生虚假数值异常
        out_feat = repo.get_edge_features(feature_version="v1", edge_id=outlier_net)["items"][0]
        miss_feat = repo.get_edge_features(feature_version="v1", edge_id=missing_net)["items"][0]
        assert out_feat["features"]["numeric_anomalies"].get("orig_bytes", 0) >= 90.0
        assert miss_feat["features"]["numeric_anomalies"] == {}

        # 单样本回退与全等分布均不产生 NaN
        del_feat = repo.get_edge_features(feature_version="v1", edge_id=single_del)["items"][0]
        lock_feat = repo.get_edge_features(feature_version="v1", edge_id=lock_ids[0])["items"][0]
        for feat in (rare_feat, common_feat, out_feat, miss_feat, del_feat, lock_feat):
            assert math.isfinite(feat["rank_score"])
            assert math.isfinite(feat["rarity_score"])
        assert del_feat["features"]["low_support"] is True
        assert lock_feat["features"]["constant_distribution"] is True

    # 版本变更写入 v2 不覆盖 v1
    compute_edge_features(db_path, feature_version="v2", persist=True, top_k_per_relation=5)
    with ProvenanceRepository(db_path) as repo:
        assert len(repo.get_edge_features(feature_version="v1", edge_id=rare_spawn)["items"]) == 1
        assert len(repo.get_edge_features(feature_version="v2", edge_id=rare_spawn)["items"]) == 1
