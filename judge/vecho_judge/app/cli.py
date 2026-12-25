from __future__ import annotations

import argparse
from pathlib import Path
import sys

from vecho_judge.app.config import default_config, normalize_base_url
from vecho_judge.app.service import judge_batch, judge_file, normalize_to_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vecho-judge")
    subparsers = parser.add_subparsers(dest="command", required=True)

    normalize_parser = subparsers.add_parser("normalize", help="normalize input without judging")
    normalize_parser.add_argument("--input", required=True)
    normalize_parser.add_argument("--source-type", default="canonical")
    normalize_parser.add_argument("--out", required=True)

    run_parser = subparsers.add_parser("run", help="judge one report or vulnerability file")
    add_runtime_args(run_parser)
    run_parser.add_argument("--input", required=True)
    run_parser.add_argument("--source-type", default="canonical")

    batch_parser = subparsers.add_parser("batch", help="judge all JSON files in a directory")
    add_runtime_args(batch_parser)
    batch_parser.add_argument("--input-dir", required=True)
    batch_parser.add_argument("--source-type", default="canonical")
    return parser


def add_runtime_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--repo", required=True)
    parser.add_argument("--out")
    parser.add_argument("--model")
    parser.add_argument("--base-url")
    parser.add_argument("--api-key")
    parser.add_argument("--prompt")
    parser.add_argument("--max-turns", type=int, default=10)
    parser.add_argument("--project", default="")
    parser.add_argument("--memory-enabled", action="store_true")
    parser.add_argument("--memory-url", default="")
    parser.add_argument("--memory-project", default="")
    parser.add_argument("--memory-timeout-seconds", type=int, default=10)


def apply_runtime_args(args: argparse.Namespace):
    cfg = default_config(Path.cwd())
    cfg.repo_root = Path(args.repo).resolve()
    if args.out:
        cfg.state_dir = Path(args.out).resolve()
    if args.model:
        cfg.model = args.model
    if args.base_url:
        cfg.base_url = normalize_base_url(args.base_url)
    if args.api_key:
        cfg.api_key = args.api_key
    if args.prompt:
        cfg.prompt_path = Path(args.prompt).resolve()
    cfg.max_turns = args.max_turns
    cfg.project_name = args.project or cfg.memory.project or cfg.repo_root.name
    cfg.memory.enabled = bool(args.memory_enabled or cfg.memory.enabled)
    if args.memory_url:
        cfg.memory.url = args.memory_url
    if args.memory_project:
        cfg.memory.project = args.memory_project
    cfg.memory.timeout_seconds = args.memory_timeout_seconds or cfg.memory.timeout_seconds
    return cfg


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "normalize":
            normalize_to_path(args.input, args.source_type, args.out)
            print(args.out)
            return 0
        cfg = apply_runtime_args(args)
        if args.command == "run":
            run_dir, normalized, results, guidance = judge_file(args.input, args.source_type, cfg)
            print(f"run_dir={run_dir} normalized={len(normalized)} judged={len(results)} guidance={len(guidance)}")
            return 0
        outputs = judge_batch(args.input_dir, args.source_type, cfg)
        print(f"runs={len(outputs)}")
        return 0
    except Exception as exc:
        print(f"vecho-judge: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
