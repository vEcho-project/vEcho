from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib import request
import json


@dataclass
class MemoryClient:
    enabled: bool = False
    url: str = ""
    project: str = ""
    timeout_seconds: int = 10
    errors: list[str] | None = None

    def _call(self, tool: str, arguments: dict[str, Any]) -> str:
        if not self.enabled or not self.url:
            return "Memory MCP disabled for this run."
        payload = json.dumps({"tool": tool, "arguments": arguments}).encode("utf-8")
        req = request.Request(self.url, data=payload, method="POST")
        req.add_header("Content-Type", "application/json")
        if self.project:
            req.add_header("project", self.project)
        try:
            with request.urlopen(req, timeout=self.timeout_seconds) as response:
                raw = response.read().decode("utf-8", errors="replace")
        except Exception as exc:
            msg = f"Memory MCP {tool} failed: {exc}"
            if self.errors is not None:
                self.errors.append(msg)
            return msg
        try:
            data = json.loads(raw)
        except Exception:
            return raw
        if isinstance(data, dict):
            if data.get("error") and not data.get("ok", False):
                msg = f"Memory MCP {tool} error: {data.get('error')}"
                if self.errors is not None:
                    self.errors.append(msg)
                return msg
            if "content" in data:
                return str(data.get("content") or "")
            if "result" in data:
                return json.dumps(data["result"], ensure_ascii=False)
        return raw

    def query_knowledge(self, query: str) -> str:
        return self._call("query_knowledge", {"query": query})

    def get_document(self, file_path: str, source: str = "kb") -> str:
        return self._call("get_document", {"file_path": file_path, "source": source})

    def save_knowledge(self, title: str, content: str, knowledge_type: str = "general") -> str:
        return self._call("save_knowledge", {"title": title, "content": content, "type": knowledge_type})

    def save_result(self, fingerprint: str, status: str, analysis: str) -> str:
        return self._call(
            "save_result",
            {"fingerprint": fingerprint, "vuln_status": map_judge_status(status), "analysis": analysis},
        )


def map_judge_status(status: str) -> str:
    value = (status or "unknown").strip().lower()
    if value in {"true", "yes"}:
        return "yes"
    if value in {"false", "no"}:
        return "no"
    return "unknown"
