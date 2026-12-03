"""阶段 4.1：原始证据定位与完整性验证接口（只读，不执行原文内容）。"""

from __future__ import annotations

import hashlib
import re
from pathlib import PurePosixPath

from submission_agent.provenance.audit.models import RawEvidenceVerification
from submission_agent.provenance.storage.repository import ProvenanceRepository

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class RawEvidenceVerifier:
    """验证 Physical ID、当前索引、逻辑位置和 raw_text 完整性。"""

    def __init__(
        self,
        repo: ProvenanceRepository,
        *,
        valid_physical_ids: set[str] | None = None,
        index_locations: dict[str, tuple[str, int]] | None = None,
        raw_max_bytes: int = 4 * 1024 * 1024,
    ) -> None:
        self._repo = repo
        self._valid_physical_ids = valid_physical_ids
        self._index_locations = index_locations or {}
        self._raw_max_bytes = max(1024, int(raw_max_bytes))
        self._cache: dict[str, RawEvidenceVerification] = {}

    def verify(self, physical_id: str) -> RawEvidenceVerification:
        """验证一条原始证据；异常内容仅作为数据处理，不执行其中指令。"""
        if physical_id in self._cache:
            return self._cache[physical_id]

        reasons: list[str] = []
        record = self._repo.get_raw_record(physical_id, max_bytes=self._raw_max_bytes)
        if record is None:
            result = RawEvidenceVerification(
                physical_id=physical_id,
                valid=False,
                reasons=["physical_id 在事实库 raw_evidence 中不存在"],
            )
            self._cache[physical_id] = result
            return result

        filepath = str(record["filepath"])
        record_index = int(record["record_index"])
        parse_status = str(record["parse_status"])
        if self._valid_physical_ids is not None and physical_id not in self._valid_physical_ids:
            reasons.append("physical_id 不属于当前场景 Label_Index")
        expected = self._index_locations.get(physical_id)
        if expected is not None and expected != (filepath, record_index):
            reasons.append(
                f"逻辑位置与 Label_Index 不一致: expected={expected}, actual={(filepath, record_index)}"
            )

        path = PurePosixPath(filepath)
        if (
            path.is_absolute()
            or ".." in path.parts
            or "\\" in filepath
            or not path.parts
            or path.parts[0] != "data"
        ):
            reasons.append(f"证据路径不是受限的场景 data/ 相对 POSIX 路径: {filepath!r}")
        if record_index < 1:
            reasons.append(f"非法逻辑记录编号: {record_index}")
        if record.get("truncated"):
            reasons.append("原文超过审计读取上限，无法完成完整性验证")
        raw_text = str(record.get("raw_text") or "")
        if not raw_text:
            reasons.append("raw_text 为空，无法定位可读原文")
        if parse_status == "ERROR":
            reasons.append("原始记录解析状态为 ERROR，行为映射未通过验证")

        expected_hash = str(record.get("raw_hash") or "")
        actual_hash = hashlib.sha256(raw_text.encode("utf-8", errors="replace")).hexdigest()
        if not _SHA256_RE.fullmatch(expected_hash):
            reasons.append("raw_hash 不是合法 SHA-256，无法验证原文完整性")
        elif actual_hash != expected_hash:
            reasons.append("raw_text 的 SHA-256 与 raw_hash 不一致")

        result = RawEvidenceVerification(
            physical_id=physical_id,
            valid=not reasons,
            reasons=reasons,
            filepath=filepath,
            record_index=record_index,
            source=str(record["source"]),
            parse_status=parse_status,
        )
        self._cache[physical_id] = result
        return result

    def verify_edge_reference(self, edge_id: int, physical_id: str) -> RawEvidenceVerification:
        """同时验证证据存在且确实映射到指定行为边。"""
        result = self.verify(physical_id)
        attached = any(
            int(item["edge_id"]) == int(edge_id)
            for item in self._repo.find_edges_by_physical_id(physical_id)
        )
        if not attached:
            updated = result.model_copy(
                update={
                    "valid": False,
                    "reasons": [*result.reasons, f"证据未映射到 edge_id={int(edge_id)}"],
                }
            )
            return updated
        return result
