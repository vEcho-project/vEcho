from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import json


@dataclass
class AffectedFile:
    file_path: str
    line_numbers: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"file_path": self.file_path, "line_numbers": self.line_numbers}


@dataclass
class VulnerabilityRecord:
    fingerprint: str
    description: str
    short_description: str
    affected_files: list[AffectedFile]
    source_scanner: str
    tainted_data_flow: list[list[dict[str, Any]]] = field(default_factory=list)
    cwe: str = ""
    category: str = ""
    severity: str = ""
    score: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "description": self.description,
            "short_description": self.short_description,
            "affected_files": [item.to_dict() for item in self.affected_files],
            "source_scanner": self.source_scanner,
            "tainted_data_flow": self.tainted_data_flow,
            "cwe": self.cwe,
            "category": self.category,
            "severity": self.severity,
            "score": self.score,
            "metadata": self.metadata,
        }


@dataclass
class JudgeResult:
    fingerprint: str
    vuln_status: str
    analysis: str
    re_scan_guidance: str = ""
    knowledge_refs: list[str] = field(default_factory=list)
    judge_metadata: dict[str, Any] = field(default_factory=dict)
    usage: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "vuln_status": self.vuln_status,
            "analysis": self.analysis,
            "re_scan_guidance": self.re_scan_guidance,
            "knowledge_refs": self.knowledge_refs,
            "judge_metadata": self.judge_metadata,
            "usage": self.usage,
        }


@dataclass
class GuidanceRecord:
    fingerprint: str
    source: str
    content: str
    tags: list[str] = field(default_factory=list)
    project_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "source": self.source,
            "content": self.content,
            "tags": self.tags,
            "project_id": self.project_id,
        }


def load_json_file(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def dump_json_file(path: str | Path, payload: Any) -> None:
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
