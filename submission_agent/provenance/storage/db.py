"""阶段 1.5：SQLite 事实库 Schema DDL、索引、连接管理与完整性检查。"""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA_VERSION = "v1"

CORE_TABLES_DDL = """
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE raw_evidence (
    physical_id TEXT PRIMARY KEY,
    filepath TEXT NOT NULL,
    record_index INTEGER NOT NULL CHECK(record_index >= 1),
    source TEXT NOT NULL,
    host TEXT,
    observed_us INTEGER,
    raw_text TEXT NOT NULL,
    raw_hash TEXT NOT NULL,
    parse_status TEXT NOT NULL CHECK(parse_status IN ('OK','PARTIAL','ERROR')),
    parse_error TEXT
);

CREATE TABLE entities (
    entity_id INTEGER PRIMARY KEY,
    type TEXT NOT NULL,
    canonical_key TEXT NOT NULL,
    display_name TEXT,
    host_id INTEGER REFERENCES entities(entity_id),
    first_us INTEGER,
    last_us INTEGER,
    attrs_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(type, canonical_key)
);

CREATE TABLE entity_aliases (
    alias_id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id INTEGER NOT NULL REFERENCES entities(entity_id),
    namespace TEXT NOT NULL,
    alias_key TEXT NOT NULL,
    valid_from_us INTEGER,
    valid_to_us INTEGER,
    status TEXT NOT NULL,
    basis_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(entity_id, namespace, alias_key)
);

CREATE TABLE process_instances (
    entity_id INTEGER PRIMARY KEY REFERENCES entities(entity_id),
    host_id INTEGER NOT NULL REFERENCES entities(entity_id),
    pid INTEGER,
    start_us INTEGER,
    end_us INTEGER,
    upper_bound_us INTEGER,
    image_key TEXT,
    parent_id INTEGER REFERENCES entities(entity_id),
    status TEXT NOT NULL CHECK(status IN ('RESOLVED','PARTIAL','AMBIGUOUS','UNRESOLVED'))
);

CREATE TABLE sessions (
    entity_id INTEGER PRIMARY KEY REFERENCES entities(entity_id),
    host_id INTEGER NOT NULL REFERENCES entities(entity_id),
    logon_id TEXT,
    session_id_raw TEXT,
    generation INTEGER NOT NULL DEFAULT 1,
    start_us INTEGER,
    end_us INTEGER,
    user_id INTEGER REFERENCES entities(entity_id)
);

CREATE TABLE file_versions (
    version_id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_entity_id INTEGER NOT NULL REFERENCES entities(entity_id),
    version_index INTEGER NOT NULL,
    start_us INTEGER,
    last_write_us INTEGER,
    deleted_us INTEGER,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    UNIQUE(file_entity_id, version_index)
);

CREATE TABLE ip_leases (
    lease_id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    host_id INTEGER REFERENCES entities(entity_id),
    host_name TEXT,
    mac TEXT,
    valid_from_us INTEGER,
    valid_to_us INTEGER,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE observations (
    observation_id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    native_key TEXT,
    observed_us INTEGER,
    start_us INTEGER,
    precision_us INTEGER,
    relation TEXT NOT NULL,
    fields_json TEXT NOT NULL DEFAULT '{}',
    resolution_status TEXT NOT NULL CHECK(resolution_status IN ('RESOLVED','PARTIAL','AMBIGUOUS','UNRESOLVED'))
);

CREATE TABLE observation_evidence (
    observation_id INTEGER NOT NULL REFERENCES observations(observation_id),
    physical_id TEXT NOT NULL REFERENCES raw_evidence(physical_id),
    PRIMARY KEY(observation_id, physical_id)
);

CREATE TABLE edges (
    edge_id INTEGER PRIMARY KEY,
    relation TEXT NOT NULL,
    subject_id INTEGER NOT NULL REFERENCES entities(entity_id),
    object_id INTEGER NOT NULL REFERENCES entities(entity_id),
    start_us INTEGER,
    end_us INTEGER,
    observed_min_us INTEGER,
    observed_max_us INTEGER,
    precision_us INTEGER,
    host_id INTEGER REFERENCES entities(entity_id),
    user_id INTEGER REFERENCES entities(entity_id),
    session_id INTEGER REFERENCES entities(entity_id),
    flow_id INTEGER REFERENCES entities(entity_id),
    outcome TEXT NOT NULL DEFAULT 'unknown' CHECK(outcome IN ('success','failure','unknown')),
    resolution_status TEXT NOT NULL CHECK(resolution_status IN ('RESOLVED','PARTIAL','AMBIGUOUS','UNRESOLVED')),
    attrs_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE edge_observations (
    edge_id INTEGER NOT NULL REFERENCES edges(edge_id),
    observation_id INTEGER NOT NULL REFERENCES observations(observation_id),
    PRIMARY KEY(edge_id, observation_id)
);

CREATE TABLE edge_evidence (
    edge_id INTEGER NOT NULL REFERENCES edges(edge_id),
    physical_id TEXT NOT NULL REFERENCES raw_evidence(physical_id),
    role TEXT NOT NULL CHECK(role IN ('DIRECT','CORROBORATING','ENRICHMENT','DERIVED')),
    match_strength TEXT NOT NULL,
    basis_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY(edge_id, physical_id)
);

CREATE TABLE flows (
    flow_id INTEGER PRIMARY KEY REFERENCES entities(entity_id),
    sensor TEXT,
    uid TEXT,
    src_ip TEXT,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    proto TEXT,
    start_us INTEGER,
    end_us INTEGER,
    attrs_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE edge_links (
    link_id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_edge_id INTEGER NOT NULL REFERENCES edges(edge_id),
    to_edge_id INTEGER NOT NULL REFERENCES edges(edge_id),
    link_type TEXT NOT NULL,
    strength TEXT NOT NULL,
    basis_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(from_edge_id, to_edge_id, link_type)
);

CREATE TABLE edge_groups (
    group_id INTEGER PRIMARY KEY,
    signature TEXT NOT NULL,
    relation TEXT NOT NULL,
    bucket_us INTEGER NOT NULL,
    first_us INTEGER,
    last_us INTEGER,
    occurrence_count INTEGER NOT NULL CHECK(occurrence_count >= 1),
    stats_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(signature, bucket_us)
);

CREATE TABLE group_members (
    group_id INTEGER NOT NULL REFERENCES edge_groups(group_id),
    edge_id INTEGER NOT NULL REFERENCES edges(edge_id),
    PRIMARY KEY(group_id, edge_id)
);

CREATE TABLE edge_features (
    feature_version TEXT NOT NULL,
    edge_id INTEGER NOT NULL REFERENCES edges(edge_id),
    rule_score REAL NOT NULL,
    rarity_score REAL NOT NULL,
    context_score REAL NOT NULL,
    rank_score REAL NOT NULL,
    feature_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY(feature_version, edge_id)
);

CREATE TABLE rule_hits (
    feature_version TEXT NOT NULL,
    edge_id INTEGER NOT NULL REFERENCES edges(edge_id),
    rule_id TEXT NOT NULL,
    severity INTEGER NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY(feature_version, edge_id, rule_id)
);
"""

SECONDARY_INDEXES_DDL = """
CREATE INDEX raw_position ON raw_evidence(filepath, record_index);
CREATE INDEX proc_pid_time ON process_instances(host_id, pid, start_us);
CREATE INDEX alias_key_idx ON entity_aliases(namespace, alias_key, valid_from_us);
CREATE INDEX obs_native ON observations(source, native_key);
CREATE INDEX edge_by_subject ON edges(subject_id, start_us, edge_id);
CREATE INDEX edge_by_object ON edges(object_id, start_us, edge_id);
CREATE INDEX edge_by_host_time ON edges(host_id, start_us, edge_id);
CREATE INDEX edge_by_host_relation ON edges(host_id, relation, start_us, edge_id);
CREATE INDEX edge_by_user_time ON edges(user_id, start_us, edge_id);
CREATE INDEX edge_by_relation ON edges(relation, start_us, edge_id);
CREATE INDEX edge_by_session ON edges(session_id, start_us, edge_id);
CREATE INDEX edge_by_flow ON edges(flow_id, start_us, edge_id);
CREATE INDEX evidence_reverse ON edge_evidence(physical_id, edge_id);
CREATE INDEX flow_tuple_time ON flows(src_ip, src_port, dst_ip, dst_port, proto, start_us);
CREATE INDEX flow_src_ip_time ON flows(src_ip, start_us);
CREATE INDEX flow_dst_ip_time ON flows(dst_ip, start_us);
CREATE INDEX flow_uid ON flows(sensor, uid);
CREATE INDEX links_from ON edge_links(from_edge_id, link_type);
CREATE INDEX links_to ON edge_links(to_edge_id, link_type);
CREATE INDEX members_reverse ON group_members(edge_id, group_id);
CREATE INDEX feature_rank ON edge_features(feature_version, rank_score DESC, edge_id);
CREATE INDEX rule_lookup ON rule_hits(feature_version, rule_id, severity DESC, edge_id);
CREATE INDEX ip_leases_lookup ON ip_leases(ip, valid_from_us, valid_to_us);
CREATE INDEX file_versions_lookup ON file_versions(file_entity_id, version_index);
"""

FTS5_DDL = """
CREATE VIRTUAL TABLE edge_search_fts USING fts5(
    edge_id UNINDEXED,
    relation,
    search_text,
    tokenize='unicode61'
);
"""


def open_writer_connection(
    db_path: Path,
    *,
    busy_timeout_ms: int = 5000,
    bulk_build: bool = False,
) -> sqlite3.Connection:
    """打开阶段 1 单写入者连接。

    当 ``bulk_build=True`` 时（仅用于原子发布前的临时建库文件），启用
    ``synchronous=OFF``、``journal_mode=MEMORY``、``locking_mode=EXCLUSIVE``、
    256MB 页缓存并推迟外键检查至 ``verify_and_finalize_db()``，大幅加速批量装载。
    """
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)};")
    if bulk_build:
        conn.execute("PRAGMA page_size=8192;")
        conn.execute("PRAGMA locking_mode=EXCLUSIVE;")
        conn.execute("PRAGMA journal_mode=MEMORY;")
        conn.execute("PRAGMA synchronous=OFF;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute("PRAGMA cache_size=-262144;")  # ~256MB
        conn.execute("PRAGMA foreign_keys=OFF;")
    else:
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute("PRAGMA cache_size=-65536;")  # ~64MB
    return conn


def open_readonly_connection(db_path: Path, *, busy_timeout_ms: int = 5000) -> sqlite3.Connection:
    """以只读模式打开已发布的事实库，禁止任何写操作。"""
    resolved = db_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"事实库不存在: {resolved}")
    uri = f"file:{resolved}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)};")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA query_only=ON;")
    return conn


def create_fts5_table(conn: sqlite3.Connection) -> bool:
    """创建 FTS5 全文搜索虚表；若当前 SQLite 不支持 FTS5 则降级返回 False。"""
    try:
        conn.executescript(FTS5_DDL)
        return True
    except sqlite3.OperationalError:
        return False


def init_schema(conn: sqlite3.Connection, *, enable_fts5: bool = True) -> bool:
    """初始化核心表；若 enable_fts5=True 且环境支持 FTS5 则立即创建全文索引表。"""
    conn.executescript(CORE_TABLES_DDL)
    if enable_fts5:
        return create_fts5_table(conn)
    return False


def create_secondary_indexes(conn: sqlite3.Connection, *, analyze: bool = True) -> None:
    """批量装载完成后统一构建二级索引并可选执行 ANALYZE。"""
    conn.executescript(SECONDARY_INDEXES_DDL)
    if analyze:
        conn.execute("ANALYZE;")
    conn.commit()


def verify_and_finalize_db(conn: sqlite3.Connection) -> tuple[bool, list[str]]:
    """发布前执行外键检查、完整性检查与日志模式收尾，切回干净单文件模式。"""
    errors: list[str] = []

    # 无论构建期是否临时关闭外键，发布前强制开启并全表核验外键约束
    conn.execute("PRAGMA foreign_keys=ON;")
    fk_rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
    if fk_rows:
        errors.append(f"foreign_key_check failed: {len(fk_rows)} violations (first={fk_rows[0]})")

    ic_rows = conn.execute("PRAGMA integrity_check;").fetchall()
    if not ic_rows or ic_rows[0][0] != "ok":
        errors.append(f"integrity_check failed: {ic_rows[:3]}")

    jmode_row = conn.execute("PRAGMA journal_mode;").fetchone()
    if jmode_row and str(jmode_row[0]).lower() == "wal":
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    conn.execute("PRAGMA journal_mode=DELETE;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA locking_mode=NORMAL;")
    # 触发一次轻量只读访问以退出 EXCLUSIVE 锁定模式
    conn.execute("SELECT COUNT(*) FROM meta;").fetchone()
    conn.commit()
    return len(errors) == 0, errors
