from __future__ import annotations

from typing import Any

from vecho_judge.adapters.common import coerce_records, stable_fingerprint
from vecho_judge.schemas.types import AffectedFile, VulnerabilityRecord


def normalize_canonical_payload(payload: Any) -> list[VulnerabilityRecord]:
    records: list[VulnerabilityRecord] = []
    for item in coerce_records(payload):
        affected = item.get("affected_files") or []
        affected_files: list[AffectedFile] = []
        for entry in affected:
            if not isinstance(entry, dict):
                continue
            lines = []
            for line in entry.get("line_numbers", []) or []:
                try:
                    value = int(line)
                except Exception:
                    continue
                if value > 0:
                    lines.append(value)
            affected_files.append(AffectedFile(file_path=str(entry.get("file_path") or ""), line_numbers=lines))
        category = str(item.get("category") or item.get("short_description") or "generic_security_flow")
        first_file = affected_files[0].file_path if affected_files else "/unknown"
        first_line = affected_files[0].line_numbers[0] if affected_files and affected_files[0].line_numbers else 1
        source_scanner = str(item.get("source_scanner") or "canonical")
        fingerprint = str(item.get("fingerprint") or stable_fingerprint(category, first_file, first_line, source_scanner))
        records.append(
            VulnerabilityRecord(
                fingerprint=fingerprint,
                description=str(item.get("description") or item.get("short_description") or ""),
                short_description=str(item.get("short_description") or item.get("description") or ""),
                affected_files=affected_files,
                source_scanner=source_scanner,
                tainted_data_flow=item.get("tainted_data_flow") or [],
                cwe=str(item.get("cwe") or ""),
                category=str(item.get("category") or ""),
                severity=str(item.get("severity") or ""),
                score=float(item.get("score") or 0.0),
                metadata=item.get("metadata") or {},
            )
        )
    return records
