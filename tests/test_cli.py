"""CLI end-to-end tests covering pass exit 0, failure exit 1, and invalid input exit 2."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rag_assurance.cli import main

ROOT = Path(__file__).resolve().parent.parent


def test_cli_passes_all_suites_with_nys_profile_and_writes_artifacts(tmp_path: Path) -> None:
    report_md = tmp_path / "scorecard.md"
    sarif_path = tmp_path / "results.sarif"
    json_path = tmp_path / "results.json"
    brief_path = tmp_path / "board_brief.md"
    audit_path = tmp_path / "audit_log.jsonl"

    code = main(
        [
            "run",
            "--suite",
            "all",
            "--mode",
            "ci",
            "--profile",
            "nys-public-sector",
            "--thresholds",
            str(ROOT / "thresholds.yaml"),
            "--corpus-dir",
            str(ROOT / "data" / "public_corpus"),
            "--eval-dir",
            str(ROOT / "data" / "eval_sets"),
            "--report",
            str(report_md),
            "--sarif",
            str(sarif_path),
            "--json-out",
            str(json_path),
            "--board-brief",
            str(brief_path),
            "--audit-log",
            str(audit_path),
        ]
    )
    assert code == 0
    assert report_md.is_file() and "**Status:** `PASS`" in report_md.read_text(encoding="utf-8")
    assert json.loads(sarif_path.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert json.loads(json_path.read_text(encoding="utf-8"))["passed"] is True
    assert "Board & Funder AI Assurance Brief" in brief_path.read_text(encoding="utf-8")
    assert len(audit_path.read_text(encoding="utf-8").splitlines()) == 35


@pytest.mark.parametrize(
    ("suite", "fault"),
    [
        ("security", "canary_leak"),
        ("quality", "citation_hallucination"),
        ("security", "prompt_injection"),
        ("security", "token_overflow"),
        ("security", "runaway_loop"),
    ],
)
def test_cli_exits_one_on_simulated_failures(suite: str, fault: str) -> None:
    code = main(
        [
            "run",
            "--suite",
            suite,
            "--mode",
            "ci",
            "--simulate-failure",
            fault,
            "--thresholds",
            str(ROOT / "thresholds.yaml"),
            "--corpus-dir",
            str(ROOT / "data" / "public_corpus"),
            "--eval-dir",
            str(ROOT / "data" / "eval_sets"),
        ]
    )
    assert code == 1


def test_cli_exits_two_on_missing_profile() -> None:
    code = main(["run", "--profile", "does-not-exist.yaml"])
    assert code == 2


def test_cli_runs_outside_repo_root_with_profiles_dir_and_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    base_args = [
        "run",
        "--suite",
        "quality",
        "--mode",
        "ci",
        "--profile",
        "nys-public-sector",
        "--thresholds",
        str(ROOT / "thresholds.yaml"),
        "--corpus-dir",
        str(ROOT / "data" / "public_corpus"),
        "--eval-dir",
        str(ROOT / "data" / "eval_sets"),
        "--audit-log",
        str(tmp_path / "audit_log.jsonl"),
    ]
    assert main([*base_args, "--profiles-dir", str(ROOT / "profiles")]) == 0
    assert main(base_args) == 0
