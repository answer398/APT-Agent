"""阶段 2.1：通用规则检测引擎、条件求值器、局部序列匹配与持久化单元测试。"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from submission_agent.provenance.detection import (
    RuleDefinition,
    RuleSetConfig,
    load_ruleset,
    run_rule_detection,
)
from submission_agent.provenance.detection.conditions import (
    check_required_fields,
    evaluate_condition,
    validate_condition_tree,
)
from submission_agent.provenance.storage.db import (
    create_secondary_indexes,
    init_schema,
    open_writer_connection,
    verify_and_finalize_db,
)
from submission_agent.provenance.storage.repository import ProvenanceRepository


class _MiniFactDB:
    """构造最小合规事实库，用于验证规则正/负例、缺字段与序列边界。"""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.conn = open_writer_connection(db_path)
        init_schema(self.conn, enable_fts5=False)
        self.conn.executemany(
            "INSERT INTO meta(key, value) VALUES (?, ?);",
            [
                ("scenario_id", "SYNTH-21"),
                ("build_id", "test-build-21"),
                ("fts5_enabled", "false"),
            ],
        )
        self._next_eid = 1
        self._next_edge_id = 1
        self._next_rec = 1

    def add_entity(
        self,
        etype: str,
        canonical_key: str,
        display_name: str | None = None,
        *,
        host_id: int | None = None,
        attrs: dict[str, Any] | None = None,
    ) -> int:
        eid = self._next_eid
        self._next_eid += 1
        self.conn.execute(
            "INSERT INTO entities(entity_id, type, canonical_key, display_name, host_id, attrs_json) "
            "VALUES (?, ?, ?, ?, ?, ?);",
            (
                eid,
                etype,
                canonical_key,
                display_name,
                host_id,
                json.dumps(attrs or {}, ensure_ascii=False),
            ),
        )
        return eid

    def add_process(
        self,
        host_id: int,
        pid: int,
        image: str,
        *,
        parent_id: int | None = None,
        start_us: int | None = None,
    ) -> int:
        eid = self.add_entity(
            "PROCESS",
            f"proc:{host_id}:{pid}:{self._next_eid}",
            image,
            host_id=host_id,
            attrs={"pid": pid, "image_key": image.lower()},
        )
        self.conn.execute(
            "INSERT INTO process_instances(entity_id, host_id, pid, start_us, image_key, parent_id, status) "
            "VALUES (?, ?, ?, ?, ?, ?, 'RESOLVED');",
            (eid, host_id, pid, start_us, image.lower(), parent_id),
        )
        return eid

    def add_edge(
        self,
        relation: str,
        subject_id: int,
        object_id: int,
        *,
        host_id: int | None = None,
        user_id: int | None = None,
        session_id: int | None = None,
        flow_id: int | None = None,
        start_us: int | None = None,
        outcome: str = "unknown",
        attrs: dict[str, Any] | None = None,
        physical_id: str | None = None,
    ) -> tuple[int, str]:
        edge_id = self._next_edge_id
        self._next_edge_id += 1
        pid = physical_id or f"pr-synth-{edge_id:04d}"
        rec_idx = self._next_rec
        self._next_rec += 1
        self.conn.execute(
            "INSERT INTO raw_evidence(physical_id, filepath, record_index, source, observed_us, raw_text, raw_hash, parse_status) "
            "VALUES (?, 'data/host1/ecar.json', ?, 'ECAR', ?, '{}', 'hash', 'OK');",
            (pid, rec_idx, start_us),
        )
        self.conn.execute(
            "INSERT INTO edges(edge_id, relation, subject_id, object_id, start_us, host_id, user_id, session_id, flow_id, outcome, resolution_status, attrs_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'RESOLVED', ?);",
            (
                edge_id,
                relation,
                subject_id,
                object_id,
                start_us,
                host_id,
                user_id,
                session_id,
                flow_id,
                outcome,
                json.dumps(attrs or {}, ensure_ascii=False),
            ),
        )
        self.conn.execute(
            "INSERT INTO edge_evidence(edge_id, physical_id, role, match_strength) "
            "VALUES (?, ?, 'DIRECT', 'EXACT');",
            (edge_id, pid),
        )
        return edge_id, pid

    def finalize(self) -> Path:
        create_secondary_indexes(self.conn)
        ok, errs = verify_and_finalize_db(self.conn)
        assert ok, f"synthetic db verify failed: {errs}"
        self.conn.close()
        return self.db_path


def test_load_default_ruleset_covers_all_families() -> None:
    ruleset = load_ruleset()
    assert ruleset.ruleset_version == "v2"
    families = {r.family for r in ruleset.rules if r.enabled}
    assert families == {
        "EXECUTION",
        "FILE_CONFIG",
        "PROCESS_ACCESS",
        "NETWORK",
        "AUTH",
        "WEB_MAIL",
        "PATTERN",
    }
    assert len(ruleset.rules) >= 25
    # 确认旧版 rules_v1.yaml 仍保留可供消融对比
    v1_path = Path(__file__).resolve().parents[2] / "submission_agent" / "provenance" / "configs" / "rules_v1.yaml"
    v1_ruleset = load_ruleset(v1_path)
    assert v1_ruleset.ruleset_version == "v1"


def test_condition_validation_and_missing_required_fields() -> None:
    with pytest.raises(ValueError, match="不支持的操作符"):
        validate_condition_tree({"field": "attrs.command_line", "op": "eval_python", "value": "1"})

    rec = {"attrs": {"command_line": ""}, "subject": {"basename": "cmd.exe"}}
    assert check_required_fields(rec, ["attrs.command_line"]) == ["attrs.command_line"]
    assert check_required_fields(rec, ["subject.basename"]) == []

    ok, matched = evaluate_condition(
        {"attrs": {"granted_access": "0x1010", "dst_ip": "93.184.216.34"}},
        {
            "all": [
                {"field": "attrs.granted_access", "op": "bitmask_any", "value": "0x0010"},
                {"field": "attrs.dst_ip", "op": "is_public_ip"},
            ]
        },
    )
    assert ok is True
    assert matched["attrs.granted_access"] == "0x1010"
    assert matched["attrs.dst_ip"] == "93.184.216.34"


def test_declarative_rules_positive_negative_and_not_applicable(tmp_path: Path) -> None:
    builder = _MiniFactDB(tmp_path / "provenance.sqlite")
    h1 = builder.add_entity("HOST", "host:srv-01", "srv-01")
    u_alice = builder.add_entity("USER", "user:example\\alice", "EXAMPLE\\alice", attrs={"high_freq_system": False})

    # 1. EXECUTION 正例 + 负例 + 缺字段 NOT_APPLICABLE
    p_word = builder.add_process(h1, 100, "C:\\Program Files\\Microsoft Office\\WINWORD.EXE")
    p_ps = builder.add_process(h1, 101, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
    e_exec_pos, pid_exec_pos = builder.add_edge(
        "SPAWN",
        p_word,
        p_ps,
        host_id=h1,
        user_id=u_alice,
        start_us=1_000_000_000,
        attrs={"command_line": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA="},
    )
    p_explorer = builder.add_process(h1, 102, "C:\\Windows\\explorer.exe")
    p_notepad = builder.add_process(h1, 103, "C:\\Windows\\System32\\notepad.exe")
    e_exec_neg, _ = builder.add_edge(
        "SPAWN",
        p_explorer,
        p_notepad,
        host_id=h1,
        start_us=1_001_000_000,
        attrs={"command_line": "notepad.exe notes.txt"},
    )
    # 缺失 command_line 的 SPAWN（对依赖 command_line 的规则应记为 NOT_APPLICABLE）
    e_exec_missing, _ = builder.add_edge(
        "SPAWN",
        p_explorer,
        p_notepad,
        host_id=h1,
        start_us=1_002_000_000,
        attrs={},
    )

    # 2. PROCESS_ACCESS 正例（powershell 打开 lsass）与负例（csrss 打开 lsass）
    p_lsass = builder.add_process(h1, 500, "C:\\Windows\\System32\\lsass.exe")
    p_csrss = builder.add_process(h1, 501, "C:\\Windows\\System32\\csrss.exe")
    e_lsass_pos, _ = builder.add_edge(
        "OPEN_PROCESS",
        p_ps,
        p_lsass,
        host_id=h1,
        start_us=1_003_000_000,
        attrs={"granted_access": "0x1010"},
    )
    e_lsass_neg, _ = builder.add_edge(
        "OPEN_PROCESS",
        p_csrss,
        p_lsass,
        host_id=h1,
        start_us=1_004_000_000,
        attrs={"granted_access": "0x1010"},
    )

    # 3. FILE_CONFIG 正例（持久化注册表）与负例（msiexec）
    reg_run = builder.add_entity(
        "REGISTRY",
        "reg:1:hklm\\software\\microsoft\\windows\\currentversion\\run\\updater",
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
    )
    p_msi = builder.add_process(h1, 600, "C:\\Windows\\System32\\msiexec.exe")
    e_reg_pos, _ = builder.add_edge(
        "MODIFY_REGISTRY", p_ps, reg_run, host_id=h1, start_us=1_005_000_000, attrs={"details": "C:\\Users\\Public\\a.exe"}
    )
    e_reg_neg, _ = builder.add_edge(
        "MODIFY_REGISTRY", p_msi, reg_run, host_id=h1, start_us=1_006_000_000, attrs={"details": "ok"}
    )

    # 4. NETWORK 正例（公网非标端口）与负例（常规浏览器内网 443）
    p_browser = builder.add_process(h1, 104, "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe")
    flow_pub = builder.add_entity("FLOW", "flow:pub1", "flow:pub1")
    flow_priv = builder.add_entity("FLOW", "flow:priv1", "flow:priv1")
    e_net_pos, _ = builder.add_edge(
        "CONNECT",
        p_browser,
        flow_pub,
        host_id=h1,
        start_us=1_007_000_000,
        attrs={"dst_ip": "93.184.216.34", "dst_port": 8443, "direction": "outbound"},
    )
    e_net_neg, _ = builder.add_edge(
        "CONNECT",
        p_browser,
        flow_priv,
        host_id=h1,
        start_us=1_008_000_000,
        attrs={"dst_ip": "10.20.10.10", "dst_port": 443, "direction": "outbound"},
    )

    # 5. AUTH 正例（4648 + Kerberos RC4 非机器账号）
    svc_sql = builder.add_entity("SERVICE", "svc:1:mssqlsvc/db-01", "MSSQLSvc/db-01")
    e_4648, _ = builder.add_edge(
        "EXPLICIT_CREDENTIAL_USE", p_ps, u_alice, host_id=h1, start_us=1_009_000_000, attrs={"target_server_name": "dc-01"}
    )
    e_krb, _ = builder.add_edge(
        "SERVICE_TICKET",
        u_alice,
        svc_sql,
        host_id=h1,
        start_us=1_010_000_000,
        outcome="success",
        attrs={"ticket_encryption_type": "0x17"},
    )

    # 6. WEB_MAIL 正例（Web 路径穿越 + 带附件 SMTP）
    url_bad = builder.add_entity("URL", "url:web01/bad", "web01/../../etc/passwd")
    e_http, _ = builder.add_edge(
        "HTTP_REQUEST",
        flow_pub,
        url_bad,
        host_id=h1,
        start_us=1_011_000_000,
        attrs={"method": "GET", "uri": "/download?file=../../etc/passwd", "status_code": 200},
    )
    ev_smtp = builder.add_entity("EVENT", "event:smtp1", "SMTP_MESSAGE")
    e_smtp, _ = builder.add_edge(
        "SMTP_MESSAGE",
        flow_pub,
        ev_smtp,
        host_id=h1,
        start_us=1_012_000_000,
        attrs={"fuids": ["F123456"], "helo": "mail.external.test"},
    )

    db_path = builder.finalize()
    hits, report = run_rule_detection(db_path, feature_version="v1", persist=True)

    hit_pairs = {(h.anchor_edge_id, h.rule_id) for h in hits}
    assert (e_exec_pos, "exec_encoded_or_obfuscated_command") in hit_pairs
    assert (e_exec_pos, "exec_abnormal_parent_shell") in hit_pairs
    assert (e_lsass_pos, "proc_open_sensitive_process") in hit_pairs
    assert (e_reg_pos, "reg_persistence_or_defense_modify") in hit_pairs
    assert (e_net_pos, "net_outbound_public_nonstandard_port") in hit_pairs
    assert (e_4648, "auth_explicit_credential_use") in hit_pairs
    assert (e_krb, "auth_kerberos_rc4_or_failure") in hit_pairs
    assert (e_http, "web_suspicious_request_pattern") in hit_pairs
    assert (e_smtp, "mail_with_attachment_transfer") in hit_pairs

    # 负例不得命中
    assert all(h.anchor_edge_id != e_exec_neg for h in hits)
    assert all(h.anchor_edge_id != e_exec_missing for h in hits)
    assert all(h.anchor_edge_id != e_lsass_neg for h in hits)
    assert all(h.anchor_edge_id != e_reg_neg for h in hits)
    assert all(h.anchor_edge_id != e_net_neg for h in hits)

    # 校验 NOT_APPLICABLE 统计
    enc_stat = next(s for s in report.rule_stats if s.rule_id == "exec_encoded_or_obfuscated_command")
    assert enc_stat.not_applicable_count == 1

    # 校验原始证据可追溯与持久化版本隔离
    exec_hit = next(
        h for h in hits if h.anchor_edge_id == e_exec_pos and h.rule_id == "exec_encoded_or_obfuscated_command"
    )
    assert exec_hit.evidence_physical_ids == [pid_exec_pos]
    assert "attrs.command_line" in exec_hit.matched_fields

    # 二次写入不同 feature_version 不覆盖 v1
    run_rule_detection(db_path, feature_version="v2", persist=True)
    with ProvenanceRepository(db_path) as repo:
        v1_rows = repo.get_rule_hits(feature_version="v1", limit=50)
        v2_rows = repo.get_rule_hits(feature_version="v2", limit=50)
        assert len(v1_rows["items"]) == len(hits)
        assert len(v2_rows["items"]) == len(hits)
        # 确认原始事实表未被修改
        assert repo.get_edge(e_exec_pos) is not None


def test_sequence_matchers_respect_version_boundaries_and_windows(tmp_path: Path) -> None:
    builder = _MiniFactDB(tmp_path / "provenance.sqlite")
    h1 = builder.add_entity("HOST", "host:wks-01", "wks-01")
    u_bob = builder.add_entity("USER", "user:example\\bob", "EXAMPLE\\bob", attrs={"high_freq_system": False})

    # 1. file_version_then_load: 版本 1 创建后被删除再加载（不命中）；版本 2 创建后 30 秒内加载（命中）
    f_dll = builder.add_entity(
        "FILE", "file:1:c:\\users\\public\\helper.dll", "C:\\Users\\Public\\helper.dll", host_id=h1
    )
    p_dropper = builder.add_process(h1, 200, "C:\\Windows\\System32\\curl.exe")
    p_loader = builder.add_process(h1, 201, "C:\\Windows\\System32\\rundll32.exe")
    e_v1_create, _ = builder.add_edge("CREATE_FILE", p_dropper, f_dll, host_id=h1, start_us=10_000_000)
    builder.add_edge("DELETE_FILE", p_dropper, f_dll, host_id=h1, start_us=20_000_000)
    builder.add_edge("LOAD_MODULE", p_loader, f_dll, host_id=h1, start_us=30_000_000)

    e_v2_create, _ = builder.add_edge("CREATE_FILE", p_dropper, f_dll, host_id=h1, start_us=100_000_000)
    e_v2_load, _ = builder.add_edge("LOAD_MODULE", p_loader, f_dll, host_id=h1, start_us=130_000_000)

    # 2. file_write_then_spawn + network_to_file_write
    f_bin = builder.add_entity(
        "FILE",
        "file:1:c:\\users\\public\\stage2.exe",
        "C:\\Users\\Public\\stage2.exe",
        host_id=h1,
        attrs={"path_key": "c:\\users\\public\\stage2.exe"},
    )
    flow_dl = builder.add_entity("FLOW", "flow:dl1", "flow:dl1")
    e_conn, _ = builder.add_edge(
        "CONNECT",
        p_dropper,
        flow_dl,
        host_id=h1,
        start_us=200_000_000,
        attrs={"dst_ip": "198.51.100.88", "dst_port": 8080},
    )
    e_drop_exe, _ = builder.add_edge("WRITE_FILE", p_dropper, f_bin, host_id=h1, start_us=215_000_000)
    p_stage2 = builder.add_process(h1, 202, "C:\\Users\\Public\\stage2.exe")
    e_spawn_exe, _ = builder.add_edge("SPAWN", p_dropper, p_stage2, host_id=h1, start_us=225_000_000)

    # 3. auth_fail_then_success + login_then_suspicious_spawn
    att1 = builder.add_entity("AUTH_ATTEMPT", "att:1", "att:1")
    att2 = builder.add_entity("AUTH_ATTEMPT", "att:2", "att:2")
    sess_bob = builder.add_entity("SESSION", "sess:1:0x999:g1", "session:0x999", host_id=h1)
    e_fail1, _ = builder.add_edge(
        "LOGIN_FAILED", u_bob, att1, host_id=h1, start_us=300_000_000, outcome="failure", attrs={"src_ip": "10.20.30.99"}
    )
    e_fail2, _ = builder.add_edge(
        "LOGIN_FAILED", u_bob, att2, host_id=h1, start_us=310_000_000, outcome="failure", attrs={"src_ip": "10.20.30.99"}
    )
    e_login_ok, _ = builder.add_edge(
        "LOGIN", u_bob, sess_bob, host_id=h1, start_us=325_000_000, outcome="success", attrs={"src_ip": "10.20.30.99"}
    )
    p_cmd = builder.add_process(h1, 300, "C:\\Windows\\System32\\cmd.exe")
    e_sess_spawn, _ = builder.add_edge(
        "SPAWN", p_dropper, p_cmd, host_id=h1, session_id=sess_bob, start_us=340_000_000, attrs={"command_line": "cmd.exe /c whoami"}
    )

    db_path = builder.finalize()
    hits, _ = run_rule_detection(db_path, feature_version="v1", persist=False)

    by_rule = {(h.rule_id, h.anchor_edge_id): h for h in hits}

    # file_version_then_load 仅命中版本 2，不跨 DELETE 命中版本 1
    assert ("pattern_file_write_then_load", e_v1_create) not in by_rule
    h_load = by_rule[("pattern_file_write_then_load", e_v2_create)]
    assert h_load.support_edge_ids == [e_v2_load]
    assert h_load.time_delta_seconds == 30.0
    assert len(h_load.evidence_physical_ids) == 2

    # file_write_then_spawn 与 network_to_file_write
    h_spawn = by_rule[("pattern_file_write_then_spawn", e_drop_exe)]
    assert h_spawn.support_edge_ids == [e_spawn_exe]
    assert h_spawn.time_delta_seconds == 10.0

    h_net_drop = by_rule[("pattern_network_to_file_write", e_drop_exe)]
    assert h_net_drop.support_edge_ids == [e_conn]
    assert h_net_drop.time_delta_seconds == 15.0

    # auth_fail_then_success 与 login_then_suspicious_spawn
    h_brute = by_rule[("pattern_auth_fail_then_success", e_login_ok)]
    assert h_brute.support_edge_ids == [e_fail1, e_fail2]
    assert h_brute.matched_fields["prior_failure_count"] == 2

    h_login_sh = by_rule[("pattern_login_then_suspicious_spawn", e_sess_spawn)]
    assert h_login_sh.support_edge_ids == [e_login_ok]
    assert h_login_sh.time_delta_seconds == 15.0


def test_custom_ruleset_rejects_duplicate_ids(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad_rules.yaml"
    bad_yaml.write_text(
        """
ruleset_version: v1
rules:
  - id: dup_rule
    family: EXECUTION
    relation: [SPAWN]
    severity: 50
    rationale: test1
    condition: {field: edge.outcome, op: eq, value: success}
  - id: dup_rule
    family: EXECUTION
    relation: [SPAWN]
    severity: 60
    rationale: test2
    condition: {field: edge.outcome, op: eq, value: failure}
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="重复的 rule_id"):
        load_ruleset(bad_yaml)
