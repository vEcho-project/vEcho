from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
import json
import os
import re
import time

from vecho_judge.memory_client import MemoryClient
from vecho_judge.schemas.types import GuidanceRecord, JudgeResult, VulnerabilityRecord
from vecho_judge.tools import LocalTools


@dataclass
class JudgeRuntimeConfig:
    repo_root: Path
    model: str
    base_url: str
    api_key: str
    prompt_path: Path
    max_turns: int = 10
    project_name: str = "unknown"
    memory: MemoryClient = field(default_factory=MemoryClient)


@dataclass
class JudgeRunOutput:
    result: JudgeResult
    guidance: GuidanceRecord
    transcript: list[dict[str, Any]]
    tool_calls: list[dict[str, Any]]
    usage: dict[str, int]
    elapsed_seconds: float


def run_llm_judge(record: VulnerabilityRecord, cfg: JudgeRuntimeConfig) -> JudgeRunOutput:
    if not cfg.api_key.strip():
        raise RuntimeError("API key is required for vecho-judge; set VECHO_JUDGE_API_KEY or SILICONFLOW_API_KEY")
    try:
        from openai import OpenAI
    except Exception as exc:  # pragma: no cover - exercised only without dependency at runtime
        raise RuntimeError("openai package is required for vecho-judge; install judge/requirements.txt") from exc

    prompt = cfg.prompt_path.read_text(encoding="utf-8")
    prompt = prompt.replace("{{GITHUB_URL}}", "unknown").replace("{{PROJECT_NAME}}", cfg.project_name or "unknown")
    user = "Analyze the following vulnerability JSON:\n```json\n" + json.dumps(record.to_dict(), ensure_ascii=False, indent=2) + "\n```\n\nProject root: " + str(cfg.repo_root)
    messages: list[dict[str, Any]] = [{"role": "system", "content": prompt}, {"role": "user", "content": user}]
    client = OpenAI(api_key=cfg.api_key, base_url=cfg.base_url)
    local = LocalTools(cfg.repo_root)
    saved_results: list[dict[str, Any]] = []
    saved_knowledge: list[dict[str, Any]] = []
    transcript: list[dict[str, Any]] = []
    tool_log: list[dict[str, Any]] = []
    usage: dict[str, int] = {}

    def save_result(fingerprint: str, vuln_status: str, analysis: str) -> str:
        status = normalize_status(vuln_status)
        item = {"fingerprint": fingerprint or record.fingerprint, "vuln_status": status, "analysis": analysis or ""}
        saved_results.append(item)
        memory_response = cfg.memory.save_result(item["fingerprint"], status, item["analysis"]) if cfg.memory.enabled else "Memory MCP disabled for this run."
        return "result saved" + (f"; {memory_response}" if memory_response else "")

    def save_knowledge(knowledge_type: str, title: str, content: str) -> str:
        item = {"type": knowledge_type or "general", "title": title or "", "content": content or ""}
        saved_knowledge.append(item)
        if cfg.memory.enabled:
            return cfg.memory.save_knowledge(item["title"], item["content"], item["type"])
        return "Memory MCP disabled for this run; local knowledge captured in transcript only."

    functions: dict[str, Callable[[dict[str, Any]], Any]] = {
        "get_file_lines_by_range": lambda a: local.read_lines(a.get("file_path", ""), a.get("start_line", 1), a.get("end_line", 5)),
        "view_file": lambda a: local.read_lines(a.get("file_path", ""), a.get("start_line") or 1, a.get("end_line") or 200),
        "get_dir_list": lambda a: local.list_dir(a.get("dir_path", "")),
        "find_java_implementation_with_annotations": lambda a: local.find_java_implementation_with_annotations(a.get("file_path", ""), a.get("target_name", ""), a.get("line_hint")),
        "analyze_java_context": lambda a: local.analyze_java_context(a.get("file_path", ""), a.get("line_number", 1), a.get("context_lines", 10)),
        "query_knowledge": lambda a: cfg.memory.query_knowledge(a.get("query", "")),
        "get_document": lambda a: cfg.memory.get_document(a.get("path") or a.get("file_path", ""), a.get("source", "kb")),
        "save_knowledge": lambda a: save_knowledge(a.get("type", "general"), a.get("title", ""), a.get("content", "")),
        "save_result": lambda a: save_result(a.get("fingerprint", record.fingerprint), a.get("vuln_status", "unknown"), a.get("analysis", "")),
    }

    start = time.time()
    final_content = ""
    for turn in range(1, cfg.max_turns + 1):
        response = client.chat.completions.create(model=cfg.model, messages=messages, tools=TOOLS, tool_choice="auto")
        add_usage(usage, response_usage_to_dict(getattr(response, "usage", None)))
        msg = response.choices[0].message
        content = getattr(msg, "content", None) or ""
        final_content = content
        transcript.append({"turn": turn, "role": "assistant", "content": content, "usage": response_usage_to_dict(getattr(response, "usage", None))})
        native_calls = native_tool_calls(msg)
        tagged_calls = parse_tagged_tool_calls(content)
        calls = native_calls or tagged_calls
        if not calls:
            messages.append({"role": "assistant", "content": content})
            break
        tool_log.append({"turn": turn, "calls": [{"name": c["name"], "arguments": c["arguments"]} for c in calls]})
        if native_calls:
            messages.append(
                {
                    "role": "assistant",
                    "content": content,
                    "tool_calls": [
                        {
                            "id": c["id"],
                            "type": "function",
                            "function": {"name": c["name"], "arguments": json.dumps(c["arguments"], ensure_ascii=False)},
                        }
                        for c in calls
                    ],
                }
            )
            for call in calls:
                result = call_function(functions, call)
                transcript.append({"turn": turn, "role": "tool", "tool": call["name"], "result": truncate(str(result), 12000)})
                messages.append({"role": "tool", "tool_call_id": call["id"], "content": truncate(str(result), 12000)})
        else:
            messages.append({"role": "assistant", "content": content})
            result_blocks = []
            for call in calls:
                result = call_function(functions, call)
                transcript.append({"turn": turn, "role": "tool", "tool": call["name"], "result": truncate(str(result), 12000)})
                result_blocks.append(f"Tool {call['name']}({json.dumps(call['arguments'], ensure_ascii=False)}) result:\n{truncate(str(result), 12000)}")
            messages.append(
                {
                    "role": "user",
                    "content": "Tool results from requested calls:\n\n" + "\n\n".join(result_blocks) + "\n\nContinue judging. If enough evidence exists, call save_result.",
                }
            )
        if any(call["name"] == "save_result" for call in calls):
            break

    if not saved_results:
        raise RuntimeError(f"LLM judge did not call save_result within {cfg.max_turns} turns; final content preview: {truncate(final_content, 500)}")
    saved = saved_results[-1]
    result = JudgeResult(
        fingerprint=str(saved.get("fingerprint") or record.fingerprint),
        vuln_status=normalize_status(str(saved.get("vuln_status") or "unknown")),
        analysis=str(saved.get("analysis") or ""),
        re_scan_guidance=extract_rescan_guidance(str(saved.get("analysis") or ""), record),
        knowledge_refs=[],
        judge_metadata={
            "model": cfg.model,
            "repo_root": str(cfg.repo_root),
            "input_origin": record.source_scanner,
            "project_name": cfg.project_name,
            "saved_knowledge_count": len(saved_knowledge),
            "memory_errors": cfg.memory.errors or [],
        },
        usage=usage,
    )
    guidance = GuidanceRecord(
        fingerprint=result.fingerprint,
        source="vecho_judge",
        content=result.re_scan_guidance,
        tags=guidance_tags(record, result.vuln_status),
        project_id=cfg.project_name,
    )
    return JudgeRunOutput(result=result, guidance=guidance, transcript=transcript, tool_calls=tool_log, usage=usage, elapsed_seconds=time.time() - start)


def tool_schema(name: str, desc: str, props: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {"type": "function", "function": {"name": name, "description": desc, "parameters": {"type": "object", "properties": props, "required": required}}}


TOOLS = [
    tool_schema("get_file_lines_by_range", "Read a file line range relative to target repo.", {"file_path": {"type": "string"}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"}}, ["file_path", "start_line", "end_line"]),
    tool_schema("view_file", "View file content with optional line range.", {"file_path": {"type": "string"}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"}}, ["file_path"]),
    tool_schema("get_dir_list", "List directory under target repo.", {"dir_path": {"type": "string"}}, ["dir_path"]),
    tool_schema("find_java_implementation_with_annotations", "Find Java implementation/window for a symbol.", {"file_path": {"type": "string"}, "target_name": {"type": "string"}, "line_hint": {"type": "integer"}}, ["file_path", "target_name"]),
    tool_schema("analyze_java_context", "Read Java context around line.", {"file_path": {"type": "string"}, "line_number": {"type": "integer"}, "context_lines": {"type": "integer"}}, ["file_path", "line_number"]),
    tool_schema("query_knowledge", "Query prior security knowledge.", {"query": {"type": "string"}}, ["query"]),
    tool_schema("get_document", "Get a knowledge document.", {"path": {"type": "string"}, "source": {"type": "string"}}, ["path"]),
    tool_schema("save_knowledge", "Save reusable security knowledge.", {"type": {"type": "string"}, "title": {"type": "string"}, "content": {"type": "string"}}, ["type", "title", "content"]),
    tool_schema("save_result", "Save final judge verdict.", {"fingerprint": {"type": "string"}, "vuln_status": {"type": "string", "enum": ["true", "false", "unknown"]}, "analysis": {"type": "string"}}, ["fingerprint", "vuln_status", "analysis"]),
]


def parse_tagged_tool_calls(content: str) -> list[dict[str, Any]]:
    if not content:
        return []
    pattern = re.compile(r"<\|tool_call_begin\|>\s*(?:functions\.)?([A-Za-z0-9_]+)(?::[^<]*)?<\|tool_call_argument_begin\|>(.*?)<\|tool_call_end\|>", re.S)
    out = []
    for match in pattern.finditer(content):
        raw = match.group(2).strip()
        try:
            args = json.loads(raw)
        except Exception as exc:
            args = {"_parse_error": str(exc), "_raw": raw}
        out.append({"id": f"tagged_{len(out)+1}", "name": match.group(1), "arguments": args})
    return out


def native_tool_calls(message: Any) -> list[dict[str, Any]]:
    calls = []
    for tc in getattr(message, "tool_calls", None) or []:
        raw = getattr(tc.function, "arguments", "") or "{}"
        try:
            args = json.loads(raw)
        except Exception as exc:
            args = {"_parse_error": str(exc), "_raw": raw}
        calls.append({"id": tc.id, "name": tc.function.name, "arguments": args})
    return calls


def call_function(functions: dict[str, Callable[[dict[str, Any]], Any]], call: dict[str, Any]) -> Any:
    fn = functions.get(call["name"])
    if fn is None:
        return f"Error: unknown tool {call['name']}"
    return fn(call.get("arguments") or {})


def response_usage_to_dict(usage_obj: Any) -> dict[str, int]:
    if usage_obj is None:
        return {}
    def get(obj: Any, name: str) -> int:
        if isinstance(obj, dict):
            return int(obj.get(name) or 0)
        return int(getattr(obj, name, 0) or 0)
    data = {
        "prompt_tokens": get(usage_obj, "prompt_tokens"),
        "completion_tokens": get(usage_obj, "completion_tokens"),
        "total_tokens": get(usage_obj, "total_tokens"),
        "prompt_cache_hit_tokens": get(usage_obj, "prompt_cache_hit_tokens"),
        "prompt_cache_miss_tokens": get(usage_obj, "prompt_cache_miss_tokens"),
    }
    details = usage_obj.get("completion_tokens_details") if isinstance(usage_obj, dict) else getattr(usage_obj, "completion_tokens_details", None)
    data["reasoning_tokens"] = get(details, "reasoning_tokens") if details is not None else 0
    return {key: value for key, value in data.items() if value}


def add_usage(total: dict[str, int], item: dict[str, int]) -> None:
    for key, value in item.items():
        total[key] = total.get(key, 0) + int(value or 0)


def normalize_status(value: Any) -> str:
    text = str(value).strip().lower()
    if text in {"true", "yes", "1"}:
        return "true"
    if text in {"false", "no", "0"}:
        return "false"
    return "unknown"


def extract_rescan_guidance(analysis: str, record: VulnerabilityRecord) -> str:
    marker = re.search(r"re[- ]?scan guidance[:\n]+(.+)$", analysis, re.I | re.S)
    if marker:
        return truncate(marker.group(1).strip(), 4000)
    category = record.category or record.short_description or "security-relevant flow"
    dirs = sorted({Path(item.file_path.lstrip("/")).parts[0] for item in record.affected_files if Path(item.file_path.lstrip("/")).parts})
    focus = ", ".join(dirs) if dirs else "."
    return f"Review sibling code paths in {focus} for patterns similar to {category}, validating source controllability, sink impact, propagation reachability, and sanitizer effectiveness."


def guidance_tags(record: VulnerabilityRecord, status: str) -> list[str]:
    tags = ["judge_status_" + status]
    if record.category:
        tags.append(record.category)
    if record.cwe:
        tags.append(record.cwe)
    return tags


def truncate(value: str, limit: int) -> str:
    if len(value) > limit:
        return value[:limit] + "\n[truncated]"
    return value
