from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import os


@dataclass
class MemoryConfig:
    enabled: bool = False
    url: str = ""
    project: str = ""
    timeout_seconds: int = 10


@dataclass
class JudgeConfig:
    state_dir: Path
    repo_root: Path
    model: str
    base_url: str
    api_key: str
    prompt_path: Path
    max_turns: int = 10
    project_name: str = "unknown"
    memory: MemoryConfig = field(default_factory=MemoryConfig)


def default_config(cwd: Path | None = None) -> JudgeConfig:
    cwd = cwd or Path.cwd()
    judge_root = Path(__file__).resolve().parents[2]
    return JudgeConfig(
        state_dir=cwd / ".vecho" / "judge-runs",
        repo_root=cwd,
        model=env_first("VECHO_JUDGE_MODEL", "SILICONFLOW_MODEL", default="Pro/moonshotai/Kimi-K2.6"),
        base_url=normalize_base_url(env_first("VECHO_JUDGE_BASE_URL", "SILICONFLOW_BASE_URL", default="https://api.siliconflow.cn/v1")),
        api_key=env_first("VECHO_JUDGE_API_KEY", "SILICONFLOW_API_KEY", default=""),
        prompt_path=judge_root / "prompts" / "prompt_judger.txt",
        memory=MemoryConfig(
            enabled=env_bool("VECHO_MEMORY_ENABLED", False),
            url=env_first("VECHO_MEMORY_URL", default=""),
            project=env_first("VECHO_MEMORY_PROJECT", default=""),
            timeout_seconds=int(env_first("VECHO_MEMORY_TIMEOUT_SECONDS", default="10") or "10"),
        ),
    )


def env_first(*names: str, default: str = "") -> str:
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return default


def env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return default
    return value in {"1", "true", "yes", "on"}


def normalize_base_url(value: str) -> str:
    value = (value or "").strip().rstrip("/")
    suffix = "/chat/completions"
    if value.endswith(suffix):
        value = value[: -len(suffix)]
    return value or "https://api.siliconflow.cn/v1"
