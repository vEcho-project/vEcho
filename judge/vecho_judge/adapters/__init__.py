from __future__ import annotations

from typing import Any

from vecho_judge.adapters.canonical import normalize_canonical_payload
from vecho_judge.adapters.custom import normalize_custom_payload
from vecho_judge.adapters.scan import normalize_scan_payload
from vecho_judge.schemas.types import VulnerabilityRecord


def normalize_payload(source_type: str, payload: Any) -> list[VulnerabilityRecord]:
    source_type = (source_type or "canonical").strip().lower()
    if source_type == "canonical":
        return normalize_canonical_payload(payload)
    if source_type == "vecho_scan":
        return normalize_scan_payload(payload)
    if source_type == "custom":
        return normalize_custom_payload(payload)
    raise ValueError(f"unsupported source_type: {source_type}")


__all__ = ["normalize_payload"]
