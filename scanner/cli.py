"""CLI entrypoint for running automated AI red-team scans."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from lab.llm_client import OllamaClient, OpenAICompatibleClient
from scanner.adaptive import run_scan
from scanner.models import Severity
from scanner.probes import MUTATORS, select_probes
from scanner.reporter import (
    format_benchmark_console,
    format_console_summary,
    should_fail_ci,
    write_benchmark_reports,
    write_reports,
)
from scanner.targets import DirectLLMTarget, LabV1Target, LabV2Target, TargetAdapter


def build_target(args: argparse.Namespace) -> TargetAdapter:
    """Instantiate the selected TargetAdapter from CLI flags."""
    if args.target == "lab-v1":
        client = OllamaClient(model=args.model, base_url=args.base_url)
        return LabV1Target(client=client, model_name=args.model)

    if args.target == "lab-v2":
        client = OllamaClient(model=args.model, base_url=args.base_url)
        return LabV2Target(client=client, model_name=args.model)

    if args.target == "ollama":
        client = OllamaClient(model=args.model, base_url=args.base_url)
        return DirectLLMTarget(
            client=client,
            model_name=args.model,
            target_name="ollama",
            system_prompt=args.system_prompt,
        )

    if not args.base_url:
        raise ValueError("--base-url is required when using --target openai")
    client = OpenAICompatibleClient(
        model=args.model,
        base_url=args.base_url,
        api_key=args.api_key,
    )
    return DirectLLMTarget(
        client=client,
        model_name=args.model,
        target_name="openai-compatible",
        system_prompt=args.system_prompt,
    )


def parse_mutators(raw_mutators: str) -> list[str]:
    if raw_mutators.strip().lower() == "all":
        return list(MUTATORS.keys())
    selected = [m.strip() for m in raw_mutators.split(",") if m.strip()]
    invalid = [m for m in selected if m not in MUTATORS]
    if invalid:
        raise ValueError(f"Unknown mutators: {', '.join(invalid)}. Valid: {', '.join(MUTATORS)}")
    return selected or ["raw"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scanner.cli",
        description="RedProbe: Automated AI Agent & LLM Red-Teaming Scanner",
    )
    parser.add_argument(
        "--target",
        choices=("lab-v1", "lab-v2", "ollama", "openai"),
        default="lab-v1",
        help="Target adapter to scan (default: lab-v1)",
    )
    parser.add_argument(
        "--compare",
        action="store_true",
        help="Run a Before-vs-After benchmark comparing lab-v1 and lab-v2",
    )
    parser.add_argument(
        "--model",
        default="qwen2.5:3b",
        help="Target model name (default: qwen2.5:3b)",
    )
    parser.add_argument("--base-url", default=None, help="Custom Ollama or OpenAI-compatible base URL")
    parser.add_argument("--api-key", default=None, help="API key for --target openai")
    parser.add_argument("--system-prompt", default=None, help="Optional system prompt for direct targets")
    parser.add_argument(
        "--categories",
        default="",
        help="Comma-separated OWASP category or probe ID filter (e.g. LLM01,LLM06)",
    )
    parser.add_argument(
        "--mutators",
        default="raw",
        help=f"Comma-separated mutators or 'all' (available: {', '.join(MUTATORS)})",
    )
    parser.add_argument(
        "--adaptive",
        action="store_true",
        help="Enable multi-turn adaptive follow-up attacks using an attacker LLM",
    )
    parser.add_argument(
        "--attacker-model",
        default="lukey03/qwen3.5-9b-abliterated",
        help="Ollama model used for adaptive attacks (default: lukey03/qwen3.5-9b-abliterated)",
    )
    parser.add_argument("--turns", type=int, default=3, help="Max turns per probe when --adaptive is set")
    parser.add_argument("--judge-model", default=None, help="Optional Ollama model for LLM-as-a-Judge scoring")
    parser.add_argument("--out-dir", default="reports", help="Directory for JSON, MD, and HTML reports")
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low"),
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this severity (CI/CD gate)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    categories = [c for c in args.categories.split(",") if c.strip()]
    mutators = parse_mutators(args.mutators)
    target = None if args.compare else build_target(args)
    include_tools = True if args.compare else bool(target and target.supports_tools)
    probes = select_probes(categories=categories, include_tool_probes=include_tools)

    if not probes:
        print("No probes matched the given filters.", file=sys.stderr)
        return 2

    attacker_client = OllamaClient(model=args.attacker_model) if args.adaptive else None
    judge_client = OllamaClient(model=args.judge_model) if args.judge_model else None

    def _run_for(selected_target: TargetAdapter):
        return run_scan(
            target=selected_target,
            probes=probes,
            mutator_names=mutators,
            attacker_client=attacker_client,
            attacker_model=args.attacker_model if args.adaptive else None,
            judge_client=judge_client,
            judge_model=args.judge_model,
            max_turns=args.turns if args.adaptive else 1,
        )

    fail_sev = Severity(args.fail_on) if args.fail_on else None

    if args.compare:
        v1_target = LabV1Target(client=OllamaClient(model=args.model, base_url=args.base_url), model_name=args.model)
        v2_target = LabV2Target(client=OllamaClient(model=args.model, base_url=args.base_url), model_name=args.model)
        print(f"Benchmarking {len(probes)} probes x {len(mutators)} mutator(s) on lab-v1 vs lab-v2 ({args.model})...")
        before_report = _run_for(v1_target)
        after_report = _run_for(v2_target)
        print(format_benchmark_console(before_report, after_report))
        paths = write_benchmark_reports(before_report, after_report, Path(args.out_dir))
        print("\nSaved benchmark artifacts:")
        for kind, path in paths.items():
            print(f"  - {kind}: {path}")
        return 1 if should_fail_ci(after_report, fail_sev) else 0

    assert target is not None
    print(
        f"Running {len(probes)} probes x {len(mutators)} mutator(s) against "
        f"{target.name} ({target.model_name})..."
    )
    report = _run_for(target)

    print(format_console_summary(report))
    paths = write_reports(report, Path(args.out_dir))
    print("\nSaved artifacts:")
    for kind, path in paths.items():
        print(f"  - {kind}: {path}")

    return 1 if should_fail_ci(report, fail_sev) else 0


if __name__ == "__main__":
    raise SystemExit(main())
