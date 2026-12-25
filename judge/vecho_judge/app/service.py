from __future__ import annotations

from pathlib import Path
from typing import Any

from vecho_judge.adapters import normalize_payload
from vecho_judge.app.config import JudgeConfig, default_config
from vecho_judge.memory_client import MemoryClient
from vecho_judge.outputs import RunWriter
from vecho_judge.runtime import JudgeRuntimeConfig, run_llm_judge
from vecho_judge.schemas.types import GuidanceRecord, JudgeResult, VulnerabilityRecord, dump_json_file, load_json_file


def normalize_file(input_path: str | Path, source_type: str) -> list[VulnerabilityRecord]:
    payload = load_json_file(input_path)
    return normalize_payload(source_type, payload)


def normalize_to_path(input_path: str | Path, source_type: str, output_path: str | Path) -> list[dict[str, Any]]:
    records = normalize_file(input_path, source_type)
    data = [record.to_dict() for record in records]
    dump_json_file(output_path, data)
    return data


def judge_file(input_path: str | Path, source_type: str, cfg: JudgeConfig | None = None) -> tuple[Path, list[VulnerabilityRecord], list[JudgeResult], list[GuidanceRecord]]:
    cfg = cfg or default_config(Path.cwd())
    if not cfg.api_key.strip():
        raise RuntimeError("API key is required for vecho-judge; set VECHO_JUDGE_API_KEY or SILICONFLOW_API_KEY")
    normalized = normalize_file(input_path, source_type)
    writer = RunWriter(cfg.state_dir)
    run_dir = writer.start_run()
    writer.write_normalized_inputs(run_dir, normalized)
    memory_errors: list[str] = []
    memory = MemoryClient(
        enabled=cfg.memory.enabled,
        url=cfg.memory.url,
        project=cfg.memory.project or cfg.project_name,
        timeout_seconds=cfg.memory.timeout_seconds,
        errors=memory_errors,
    )
    results: list[JudgeResult] = []
    guidance_records: list[GuidanceRecord] = []
    failures: list[dict[str, str]] = []
    total_usage: dict[str, int] = {}
    runtime_cfg = JudgeRuntimeConfig(
        repo_root=cfg.repo_root,
        model=cfg.model,
        base_url=cfg.base_url,
        api_key=cfg.api_key,
        prompt_path=cfg.prompt_path,
        max_turns=cfg.max_turns,
        project_name=cfg.project_name,
        memory=memory,
    )
    for record in normalized:
        try:
            output = run_llm_judge(record, runtime_cfg)
        except Exception as exc:
            failures.append({"fingerprint": record.fingerprint, "error": str(exc)})
            continue
        results.append(output.result)
        guidance_records.append(output.guidance)
        add_usage(total_usage, output.usage)
        writer.write_record_output(run_dir, record, output.result, output.guidance, output.transcript, output.tool_calls, output.usage)
    writer.write_guidance_index(run_dir, guidance_records)
    writer.write_summary(run_dir, normalized, results, guidance_records, total_usage, failures)
    writer.write_rescan_bundle(run_dir, cfg.project_name, str(cfg.repo_root), normalized, results, guidance_records)
    if failures and not results:
        raise RuntimeError(f"all judge records failed; first failure: {failures[0]['error']}")
    return run_dir, normalized, results, guidance_records


def judge_batch(input_dir: str | Path, source_type: str, cfg: JudgeConfig | None = None) -> list[tuple[Path, list[VulnerabilityRecord], list[JudgeResult], list[GuidanceRecord]]]:
    cfg = cfg or default_config(Path.cwd())
    outputs = []
    for path in sorted(Path(input_dir).glob("*.json")):
        outputs.append(judge_file(path, source_type, cfg))
    return outputs


def add_usage(total: dict[str, int], item: dict[str, int]) -> None:
    for key, value in item.items():
        total[key] = total.get(key, 0) + int(value or 0)
