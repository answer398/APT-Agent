"""阶段 2.3：多池候选排名、分组配额、游标分页与未知场景泛化单元测试。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from submission_agent.provenance.config import DetectionConfig
from submission_agent.provenance.detection import (
    compute_edge_features,
    get_seed_candidates,
    rank_seed_candidates,
    run_rule_detection,
)
from submission_agent.provenance.storage.db import (
    create_secondary_indexes,
    init_schema,
    open_writer_connection,
    verify_and_finalize_db,
)
from submission_agent.provenance.storage.repository import ProvenanceRepository


class _SynthRankDB:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.conn = open_writer_connection(db_path)
        init_schema(self.conn, enable_fts5=False)
        self.conn.executemany(
            "INSERT INTO meta(key, value) VALUES (?, ?);",
            [
                ("scenario_id", "BLIND-UNKNOWN-99"),
                ("build_id", "build-23"),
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
    ) -> int:
        edge_id = self._edge_id
        self._edge_id += 1
        pid = f"pr-r23-{edge_id:05d}"
        rec_idx = self._rec
        self._rec += 1
        self.conn.execute(
            "INSERT INTO raw_evidence(physical_id, filepath, record_index, source, observed_us, raw_text, raw_hash, parse_status) "
            "VALUES (?, 'data/h/ecar.json', ?, 'ECAR', ?, '{}', 'h', 'OK');",
            (pid, rec_idx, start_us),
        )
        self.conn.execute(
            "INSERT INTO edges(edge_id, relation, subject_id, object_id, start_us, host_id, outcome, resolution_status, attrs_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'RESOLVED', ?);",
            (edge_id, relation, subject_id, object_id, start_us, host_id, outcome, json.dumps(attrs or {})),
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
            (gid, f"grp:{gid}", relation, first_us, last_us, len(edge_ids)),
        )
        for eid in edge_ids:
            self.conn.execute("INSERT INTO group_members(group_id, edge_id) VALUES (?, ?);", (gid, eid))
        return gid

    def finalize(self) -> Path:
        create_secondary_indexes(self.conn)
        ok, errs = verify_and_finalize_db(self.conn)
        assert ok, f"db verify failed: {errs}"
        self.conn.close()
        return self.db_path


def test_high_volume_network_does_not_starve_file_auth_or_unknown_relations(tmp_path: Path) -> None:
    db = _SynthRankDB(tmp_path / "provenance.sqlite")
    # 使用非训练集命名的任意盲测主机名
    h_net = db.add_entity("HOST", "host:k8s-node-99.prod", "k8s-node-99.prod")
    h_bastion = db.add_entity("HOST", "host:bastion-eu-01.prod", "bastion-eu-01.prod")
    h_mystery = db.add_entity("HOST", "host:iot-gateway-7.prod", "iot-gateway-7.prod")

    p_curl = db.add_entity("PROCESS", "proc:curl", "/usr/bin/curl", host_id=h_net)
    flow_ext = db.add_entity("FLOW", "flow:ext", "flow:ext")

    # 1000 条高频公网外联（其中 20 条归属同一 group 以检验同组最多 3 个代表）
    net_group_ids: list[int] = []
    for i in range(1000):
        eid = db.add_edge(
            "CONNECT",
            p_curl,
            flow_ext,
            host_id=h_net,
            start_us=1_000_000_000 + i * 1000,
            attrs={"dst_ip": "93.184.216.34", "dst_port": 8443 + (i % 5), "direction": "outbound"},
        )
        if i < 20:
            net_group_ids.append(eid)
    net_gid = db.add_group("CONNECT", net_group_ids, 1_000_000_000, 1_000_019_000)

    # 1 条多规则命中的 EXECUTION 边（验证同一边只出现一次且保留全部入池原因）
    p_word = db.add_entity("PROCESS", "proc:word", "C:\\Program Files\\WINWORD.EXE", host_id=h_bastion)
    p_ps = db.add_entity("PROCESS", "proc:ps", "C:\\Windows\\System32\\powershell.exe", host_id=h_bastion)
    multi_hit_exec = db.add_edge(
        "SPAWN",
        p_word,
        p_ps,
        host_id=h_bastion,
        start_us=2_000_000_000,
        attrs={"command_line": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA="},
    )

    # 2 条少量 FILE_CONFIG 与 AUTH 候选
    f_drop = db.add_entity("FILE", "file:drop", "/tmp/payload.sh", host_id=h_bastion)
    file_eid = db.add_edge("CREATE_FILE", p_ps, f_drop, host_id=h_bastion, start_us=2_001_000_000)

    u_ops = db.add_entity("USER", "user:ops", "ops-admin", attrs={"high_freq_system": False})
    att = db.add_entity("AUTH_ATTEMPT", "att:1", "att:1")
    auth_eid = db.add_edge(
        "LOGIN_FAILED",
        u_ops,
        att,
        host_id=h_bastion,
        start_us=2_002_000_000,
        outcome="failure",
        attrs={"src_ip": "198.18.0.5"},
    )

    # 1 条来自全新未知主机与未知关系（B 榜泛化场景）
    ent_custom = db.add_entity("EVENT", "ev:custom1", "CUSTOM_FIRMWARE_EVENT", host_id=h_mystery)
    unknown_rel_eid = db.add_edge(
        "OBSERVED_EVENT",
        ent_custom,
        ent_custom,
        host_id=h_mystery,
        start_us=2_003_000_000,
        attrs={"detail": "unexpected_sensor_event"},
    )

    db_path = db.finalize()
    run_rule_detection(db_path, feature_version="v1", persist=True)
    compute_edge_features(db_path, feature_version="v1", persist=True, top_k_per_relation=5)

    cfg = DetectionConfig(
        feature_version="v1",
        pool_limits={
            "HIGH_RULE": 15,
            "EXECUTION": 10,
            "FILE_CONFIG": 10,
            "NETWORK": 20,
            "AUTH": 10,
            "PATTERN": 10,
            "EXPLORE": 10,
        },
        group_representative_limit=3,
    )

    jsonl_path = tmp_path / "seed_candidates.jsonl"
    report_path = tmp_path / "ranking_report.json"
    merged_1, by_pool_1, report_1 = rank_seed_candidates(
        db_path,
        feature_version="v1",
        detection_config=cfg,
        output_jsonl_path=jsonl_path,
        output_report_path=report_path,
    )
    # 1. 同输入排名完全确定
    merged_2, _, _ = rank_seed_candidates(db_path, feature_version="v1", detection_config=cfg)
    assert [c.edge_id for c in merged_1] == [c.edge_id for c in merged_2]
    assert jsonl_path.is_file() and report_path.is_file()

    # 2. 1000 条高频网络不会饿死 FILE_CONFIG / AUTH / EXECUTION / EXPLORE（首轮前 12 条全部出现）
    first_batch_ids = {c.edge_id for c in merged_1[:12]}
    assert multi_hit_exec in first_batch_ids
    assert file_eid in first_batch_ids
    assert auth_eid in first_batch_ids
    assert unknown_rel_eid in first_batch_ids
    assert report_1.covered_hosts == 3  # 含未知主机 h_mystery

    # 3. 同一边多规则/多池合并去重，只出现一次且保留全部入池原因
    all_ids = [c.edge_id for c in merged_1]
    assert len(all_ids) == len(set(all_ids))
    multi_cand = next(c for c in merged_1 if c.edge_id == multi_hit_exec)
    assert "HIGH_RULE" in multi_cand.pools and "EXECUTION" in multi_cand.pools
    assert len(multi_cand.pool_reasons) >= 2
    assert len(multi_cand.rule_ids) >= 2

    # 4. 同组 20 条成员在 NETWORK 池中最多保留 3 个代表，且可通过 Repository 展开全部 20 条
    net_in_grp = [c for c in by_pool_1["NETWORK"] if c.group_id == net_gid]
    assert len(net_in_grp) <= 3
    with ProvenanceRepository(db_path) as repo:
        expanded = repo.expand_group(net_gid, limit=50)
        assert len(expanded["items"]) == 20

    # 5. 游标分页续读无重复无漏取
    paged_ids: list[int] = []
    cur: str | None = None
    while True:
        res = get_seed_candidates(db_path, pool="ALL", cursor=cur, limit=7, detection_config=cfg)
        paged_ids.extend(item["edge_id"] for item in res["items"])
        cur = res["next_cursor"]
        if not res["truncated"]:
            break
    assert paged_ids == all_ids

    # 6. 定向条件过滤（按指定主机与排除已检查边）
    filtered = get_seed_candidates(
        db_path,
        pool="ALL",
        filters={"host": "iot-gateway-7", "exclude_edge_ids": [multi_hit_exec]},
        limit=10,
        detection_config=cfg,
    )
    assert [item["edge_id"] for item in filtered["items"]] == [unknown_rel_eid]


def test_rule_decay_signature_dedup_and_rarity_subquota(tmp_path: Path) -> None:
    """验证高频噪声规则自适应衰减、跨时间桶同签名代表配额，以及未命中规则的极罕见行为进入功能池。"""
    db = _SynthRankDB(tmp_path / "provenance.sqlite")
    h1 = db.add_entity("HOST", "host:srv-alpha", "srv-alpha")

    # 1. 构造 60 条跨不同时间桶（ungrouped）的高频规则命中噪声（全部同签名：updater 修改 Run 键）
    p_upd = db.add_entity("PROCESS", "proc:upd", "C:\\Program Files\\Vendor\\updater.exe", host_id=h1)
    reg_run = db.add_entity(
        "REGISTRY",
        "reg:run:vendor",
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\VendorSync",
    )
    noisy_rule_eids = [
        db.add_edge(
            "MODIFY_REGISTRY",
            p_upd,
            reg_run,
            host_id=h1,
            start_us=1_000_000_000 + i * 400_000_000,  # 跨多个 5 分钟桶，无同 group_id
            attrs={"details": "sync"},
        )
        for i in range(60)
    ]

    # 2. 构造 40 条常见正常文件写入背景（无规则命中）
    p_app = db.add_entity("PROCESS", "proc:app", "/opt/app/worker", host_id=h1)
    f_cache = db.add_entity("FILE", "file:cache", "/opt/app/cache/item.dat", host_id=h1)
    for i in range(40):
        db.add_edge("WRITE_FILE", p_app, f_cache, host_id=h1, start_us=2_000_000_000 + i * 1_000_000)

    # 3. 构造 1 条完全未命中任何静态规则、但签名在全场景只出现 1 次的罕见文件写入
    p_backup = db.add_entity("PROCESS", "proc:rare_writer", "/opt/custom/exporter", host_id=h1)
    f_secret = db.add_entity("FILE", "file:secret_dump", "/var/backups/db_snapshot.raw", host_id=h1)
    rare_unruled_eid = db.add_edge("WRITE_FILE", p_backup, f_secret, host_id=h1, start_us=3_000_000_000)

    db_path = db.finalize()
    run_rule_detection(db_path, feature_version="v1", persist=True)
    compute_edge_features(db_path, feature_version="v1", rule_frequency_pivot=10, persist=True)

    # 验证高频规则分已被自适应对数衰减（原始 severity=75，命中 60 次 > pivot=10，衰减后明显低于 75）
    with ProvenanceRepository(db_path) as repo:
        noisy_feat = repo.get_edge_features(feature_version="v1", edge_id=noisy_rule_eids[0])["items"][0]
        assert noisy_feat["rule_score"] < 60.0

    cfg = DetectionConfig(
        feature_version="v1",
        pool_limits={
            "HIGH_RULE": 10,
            "EXECUTION": 5,
            "FILE_CONFIG": 6,
            "NETWORK": 5,
            "AUTH": 5,
            "PATTERN": 5,
            "EXPLORE": 5,
        },
        group_representative_limit=3,
        signature_representative_limit=2,
        domain_rarity_quota_fraction=0.5,
    )
    merged, by_pool, _ = rank_seed_candidates(db_path, feature_version="v1", detection_config=cfg)

    # 60 条跨桶同签名的规则命中在 FILE_CONFIG 池最多保留 2 个代表
    noisy_in_file_pool = [c for c in by_pool["FILE_CONFIG"] if c.edge_id in set(noisy_rule_eids)]
    assert len(noisy_in_file_pool) <= 2

    # 未命中任何规则的极罕见文件写入成功进入 FILE_CONFIG 池与总候选池
    assert any(c.edge_id == rare_unruled_eid for c in by_pool["FILE_CONFIG"])
    assert any(c.edge_id == rare_unruled_eid for c in merged)

