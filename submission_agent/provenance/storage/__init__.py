"""阶段 1.5：SQLite 事实库 Schema、建库流水线与只读 Repository。"""

from submission_agent.provenance.storage.builder import BuildReport, build_scenario_db
from submission_agent.provenance.storage.db import (
    SCHEMA_VERSION,
    create_fts5_table,
    create_secondary_indexes,
    init_schema,
    open_readonly_connection,
    open_writer_connection,
    verify_and_finalize_db,
)
from submission_agent.provenance.storage.repository import ProvenanceRepository

__all__ = [
    "BuildReport",
    "ProvenanceRepository",
    "SCHEMA_VERSION",
    "build_scenario_db",
    "create_fts5_table",
    "create_secondary_indexes",
    "init_schema",
    "open_readonly_connection",
    "open_writer_connection",
    "verify_and_finalize_db",
]
