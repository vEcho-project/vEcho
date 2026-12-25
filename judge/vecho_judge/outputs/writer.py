from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import json
import re

from vecho_judge.schemas.types import GuidanceRecord, JudgeResult, VulnerabilityRecord, dump_json_file


class RunWriter:
    def __init__(self, state_dir: Path):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)

    def start_run(self) -> Path:
        run_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
        run_dir = self.state_dir / run_id
        for name in ["inputs", "results", "guidance", "transcripts", "tool_calls", "usage"]:
            (run_dir / name).mkdir(parents=True, exist_ok=True)
        return run_dir

    def write_normalized_inputs(self, run_dir: Path, records: list[VulnerabilityRecord]) -> None:
        dump_json_file(run_dir / "inputs" / "normalized.json", [record.to_dict() for record in records])
        for record in records:
            dump_json_file(run_dir / "inputs" / f"{safe_name(record.fingerprint)}.json", record.to_dict())

    def write_record_output(self, run_dir: Path, record: VulnerabilityRecord, result: JudgeResult, guidance: GuidanceRecord, transcript: list[dict[str, Any]], tool_calls: list[dict[str, Any]], usage: dict[str, int]) -> None:
        name = safe_name(record.fingerprint)
        dump_json_file(run_dir / "results" / f"{name}.json", result.to_dict())
        dump_json_file(run_dir / "guidance" / f"{name}.json", guidance.to_dict())
        write_jsonl(run_dir / "transcripts" / f"{name}.jsonl", transcript)
        write_jsonl(run_dir / "tool_calls" / f"{name}.jsonl", tool_calls)
        dump_json_file(run_dir / "usage" / f"{name}.json", usage)

    def write_guidance_index(self, run_dir: Path, guidance_records: list[GuidanceRecord]) -> None:
        dump_json_file(run_dir / "guidance" / "guidance.json", [record.to_dict() for record in guidance_records])

    def write_summary(self, run_dir: Path, normalized: list[VulnerabilityRecord], results: list[JudgeResult], guidance: list[GuidanceRecord], usage: dict[str, int], failures: list[dict[str, str]]) -> None:
        counter = Counter(result.vuln_status for result in results)
        dump_json_file(
            run_dir / "summary.json",
            {
                "run_id": run_dir.name,
                "normalized_count": len(normalized),
                "result_count": len(results),
                "guidance_count": len(guidance),
                "status_counts": dict(counter),
                "usage": usage,
                "failures": failures,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
        )

    def write_rescan_bundle(self, run_dir: Path, project_id: str, repo_path: str, normalized: list[VulnerabilityRecord], results: list[JudgeResult], guidance: list[GuidanceRecord]) -> None:
        true_fps = {result.fingerprint for result in results if result.vuln_status == "true"}
        known = [record.to_dict() for record in normalized if record.fingerprint in true_fps]
        selected_guidance = [record.to_dict() for record in guidance if record.fingerprint in true_fps]
        dump_json_file(
            run_dir / "rescan_bundle.json",
            {
                "project_id": project_id or "project",
                "repo_path": repo_path,
                "known_vulnerabilities": known,
                "guidance": selected_guidance,
                "metadata": {
                    "source": "vecho-judge",
                    "run_id": run_dir.name,
                    "true_count": len(known),
                },
            },
        )


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def safe_name(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", value or "unknown")
    return safe[:120] or "unknown"
