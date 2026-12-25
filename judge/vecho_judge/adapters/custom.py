from __future__ import annotations

from typing import Any

from vecho_judge.adapters.common import deep_get, stable_fingerprint
from vecho_judge.schemas.types import AffectedFile, VulnerabilityRecord


def normalize_custom_payload(payload: Any) -> list[VulnerabilityRecord]:
    if not isinstance(payload, dict):
        raise TypeError("custom payload must be a mapping")
    field_map = payload.get("field_map") or {}
    findings = payload.get("findings") or payload.get("payload") or []
    if isinstance(findings, dict):
        findings = [findings]
    records: list[VulnerabilityRecord] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        file_path = str(deep_get(finding, field_map.get("file_path", "location.file"), "") or "")
        try:
            line_number = int(deep_get(finding, field_map.get("line_number", "location.line"), 1) or 1)
        except Exception:
            line_number = 1
        category = str(deep_get(finding, field_map.get("category", "rule_id"), "") or "")
        source_scanner = str(payload.get("tool_name") or "custom")
        records.append(
            VulnerabilityRecord(
                fingerprint=stable_fingerprint(category or "custom", file_path or "/unknown", line_number, source_scanner),
                description=str(deep_get(finding, field_map.get("description", "message"), "") or ""),
                short_description=str(deep_get(finding, field_map.get("short_description", "rule_name"), "") or ""),
                affected_files=[AffectedFile(file_path=file_path, line_numbers=[line_number])],
                source_scanner=source_scanner,
                tainted_data_flow=[],
                category=category,
                severity=str(deep_get(finding, field_map.get("severity", "severity"), "") or ""),
                metadata={"adapter_class": "custom", "raw_finding": finding},
            )
        )
    return records
