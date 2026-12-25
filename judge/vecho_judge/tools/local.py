from __future__ import annotations

from pathlib import Path
import re


class LocalTools:
    def __init__(self, repo_root: str | Path):
        self.repo_root = Path(repo_root).resolve()

    def resolve_path(self, value: str | None) -> Path | None:
        if not value:
            return None
        raw = str(value)
        if raw.startswith(str(self.repo_root)):
            path = Path(raw)
        elif raw.startswith("/"):
            path = self.repo_root / raw[1:]
        else:
            path = self.repo_root / raw
        try:
            resolved = path.resolve()
            resolved.relative_to(self.repo_root)
        except Exception:
            return None
        return resolved

    def read_lines(self, file_path: str, start_line: int = 1, end_line: int = 5) -> str:
        path = self.resolve_path(file_path)
        if not path or not path.exists() or not path.is_file():
            return f"Error: file not found at {path}"
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, int(start_line or 1))
        end = max(start, int(end_line or start))
        end = min(end, len(lines))
        return "\n".join(f"{i:4d}: {lines[i-1]}" for i in range(start, end + 1))

    def list_dir(self, dir_path: str) -> str:
        path = self.resolve_path(dir_path or ".")
        if not path or not path.exists() or not path.is_dir():
            return f"Error: directory not found at {path}"
        items = sorted(path.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
        return "\n".join(("DIR  " if item.is_dir() else "FILE ") + item.name for item in items[:200])

    def analyze_java_context(self, file_path: str, line_number: int, context_lines: int = 10) -> str:
        start = max(1, int(line_number) - int(context_lines))
        end = int(line_number) + int(context_lines)
        return self.read_lines(file_path, start, end)

    def find_java_implementation_with_annotations(self, file_path: str, target_name: str, line_hint: int | None = None) -> str:
        path = self.resolve_path(file_path)
        if not path or not path.exists():
            return f"Error: file not found at {path}"
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line_hint:
            return self.read_lines(file_path, max(1, int(line_hint) - 20), min(len(lines), int(line_hint) + 40))
        pattern = re.compile(rf"\b{re.escape(target_name)}\b")
        for idx, line in enumerate(lines, start=1):
            if pattern.search(line):
                return self.read_lines(file_path, max(1, idx - 20), min(len(lines), idx + 60))
        return f"No implementation found for {target_name}"
