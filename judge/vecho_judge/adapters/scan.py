from __future__ import annotations

from typing import Any

from vecho_judge.adapters.canonical import normalize_canonical_payload


def normalize_scan_payload(payload: Any):
    records = normalize_canonical_payload(payload)
    for record in records:
        record.metadata.setdefault("adapter_class", "vecho_scan")
        record.metadata.setdefault("input_origin", record.source_scanner or "vecho_scan")
    return records
