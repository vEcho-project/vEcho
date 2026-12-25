from __future__ import annotations

from typing import Any
import hashlib


def coerce_records(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict) and isinstance(payload.get("vulnerabilities"), list):
        return [item for item in payload["vulnerabilities"] if isinstance(item, dict)]
    if isinstance(payload, dict):
        return [payload]
    raise TypeError("payload must be a dict, list, or project report")


def deep_get(data: Any, path: str, default: Any = None) -> Any:
    if not path:
        return default
    cur = data
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def stable_fingerprint(category: str, file_path: str, line_number: int, source_scanner: str) -> str:
    material = "|".join(
        [
            (category or "generic_security_flow").strip().lower(),
            (file_path or "/unknown").strip().replace("\\", "/"),
            str(line_number or 1),
            (source_scanner or "unknown").strip().lower(),
        ]
    )
    return hashlib.sha1(material.encode("utf-8")).hexdigest()[:16]
