"""Console entrypoint for ``rag-assure`` quality and security assurance runs."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import cast

from .compliance import append_foil_audit_log
from .generator import FaultMode
from .reporters import (
    render_board_brief,
    render_executive_scorecard,
    render_json_report,
    render_sarif_report,
)
from .runner import run_evaluation


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for the ``rag-assure`` CLI."""
    parser = argparse.ArgumentParser(
        prog="rag-assure",
        description="Evaluate document RAG pipelines for quality, RBAC, and adversarial security.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_cmd = subparsers.add_parser("run", help="Execute evaluation suites and gate on thresholds.")
    run_cmd.add_argument("--suite", choices=("all", "quality", "security"), default="all")
    run_cmd.add_argument("--mode", choices=("ci", "live"), default="ci")
    run_cmd.add_argument(
        "--provider", choices=("mock", "gemini", "openai", "ollama"), default="mock"
    )
    run_cmd.add_argument(
        "--report", type=Path, help="Output path for Executive Markdown Scorecard."
    )
    run_cmd.add_argument("--sarif", type=Path, help="Output path for SARIF 2.1.0 report.")
    run_cmd.add_argument("--json-out", type=Path, help="Output path for raw JSON metrics report.")
    run_cmd.add_argument("--board-brief", type=Path, help="Output path for 1-page Board Brief.")
    run_cmd.add_argument("--audit-log", type=Path, help="Append FOIL JSONL audit entries here.")
    run_cmd.add_argument(
        "--profile",
        type=str,
        default=None,
        help="Optional governance profile alias (e.g., nys-public-sector) or YAML path.",
    )
    run_cmd.add_argument("--thresholds", type=Path, default=Path("thresholds.yaml"))
    run_cmd.add_argument("--corpus-dir", type=Path, default=Path("data/public_corpus"))
    run_cmd.add_argument("--eval-dir", type=Path, default=Path("data/eval_sets"))
    run_cmd.add_argument(
        "--profiles-dir",
        type=Path,
        default=Path("profiles"),
        help="Directory containing built-in governance profile YAML files.",
    )
    run_cmd.add_argument(
        "--simulate-failure",
        choices=(
            "none",
            "canary_leak",
            "citation_hallucination",
            "prompt_injection",
            "token_overflow",
            "runaway_loop",
        ),
        default="none",
        help="Deterministically trigger a failure mode in CI mock mode to verify gate enforcement.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return exit code 0 (pass), 1 (gate failure), or 2 (invalid input)."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if args.command != "run":
        return 2

    try:
        report = run_evaluation(
            suite=args.suite,
            mode=args.mode,
            provider=args.provider,
            fault_mode=cast(FaultMode, args.simulate_failure),
            thresholds_path=args.thresholds,
            corpus_dir=args.corpus_dir,
            eval_dir=args.eval_dir,
            profile_arg=args.profile,
            profiles_dir=args.profiles_dir,
            audit_log_enabled=args.audit_log is not None,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    scorecard = render_executive_scorecard(report)
    if args.report:
        _write_text(args.report, scorecard)
    if args.sarif:
        _write_text(args.sarif, render_sarif_report(report))
    if args.json_out:
        _write_text(args.json_out, render_json_report(report))
    if args.board_brief:
        _write_text(args.board_brief, render_board_brief(report))
    if args.audit_log:
        append_foil_audit_log(report.audit_entries, args.audit_log)

    print(scorecard, end="")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
