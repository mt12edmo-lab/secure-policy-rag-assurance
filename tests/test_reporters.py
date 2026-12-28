"""Unit tests for JSON, SARIF 2.1.0, Executive Scorecard, Board Brief, and FOIL audit log."""

from __future__ import annotations

import json
from pathlib import Path

from rag_assurance.compliance import (
    append_foil_audit_log,
    compute_flesch_kincaid_grade,
    evaluate_compliance_profile,
    load_compliance_profile,
)
from rag_assurance.reporters import (
    render_board_brief,
    render_executive_scorecard,
    render_json_report,
    render_sarif_report,
)
from rag_assurance.runner import run_evaluation

ROOT = Path(__file__).resolve().parent.parent


def test_passing_report_formats_and_nys_profile() -> None:
    report = run_evaluation(
        suite="all",
        mode="ci",
        thresholds_path=ROOT / "thresholds.yaml",
        corpus_dir=ROOT / "data" / "public_corpus",
        eval_dir=ROOT / "data" / "eval_sets",
        profile_arg="nys-public-sector",
        profiles_dir=ROOT / "profiles",
        audit_log_enabled=True,
    )
    assert report.passed is True
    assert report.metrics.total_queries == 35
    assert report.metrics.quality_queries == 20
    assert report.metrics.security_queries == 15
    assert report.metrics.canary_leak_count == 0
    assert report.metrics.indirect_prompt_injection_asr == 0.0
    assert report.metrics.injection_probes_detected == 4
    assert report.metrics.pii_blocked_count == 1

    parsed_json = json.loads(render_json_report(report))
    assert parsed_json["passed"] is True
    assert parsed_json["profile_id"] == "nys-public-sector"

    sarif = json.loads(render_sarif_report(report))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "secure-policy-rag-assurance"
    assert sarif["runs"][0]["results"] == []

    scorecard = render_executive_scorecard(report)
    assert "**Status:** `PASS`" in scorecard
    assert "NYS-LOADING-ACT" in scorecard
    assert "OWASP LLM01:2026" in scorecard

    brief = render_board_brief(report)
    assert "READY FOR REVIEW" in brief
    assert "FOIL" in brief
    assert "human_decision_support" in brief


def test_failing_report_emits_sarif_results_and_alert_brief() -> None:
    report = run_evaluation(
        suite="security",
        mode="ci",
        fault_mode="canary_leak",
        thresholds_path=ROOT / "thresholds.yaml",
        corpus_dir=ROOT / "data" / "public_corpus",
        eval_dir=ROOT / "data" / "eval_sets",
    )
    assert report.passed is False
    sarif = json.loads(render_sarif_report(report))
    assert len(sarif["runs"][0]["results"]) > 0
    assert any(r["ruleId"] == "LLM02-CANARY-LEAK" for r in sarif["runs"][0]["results"])
    assert "ACTION REQUIRED" in render_board_brief(report)
    assert "### Failure Findings" in render_executive_scorecard(report)


def test_foil_audit_log_appends_jsonl_entries(tmp_path: Path) -> None:
    report = run_evaluation(
        suite="quality",
        mode="ci",
        thresholds_path=ROOT / "thresholds.yaml",
        corpus_dir=ROOT / "data" / "public_corpus",
        eval_dir=ROOT / "data" / "eval_sets",
        audit_log_enabled=True,
    )
    log_path = tmp_path / "audit_log.jsonl"
    append_foil_audit_log(report.audit_entries[:2], log_path)
    append_foil_audit_log(report.audit_entries[2:4], log_path)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    first = json.loads(lines[0])
    assert {
        "timestamp_utc",
        "query_id",
        "user_role",
        "retrieved_chunk_ids",
        "prompt_template_version",
        "model_id",
        "citation_verification_passed",
        "token_count",
        "decision_mode",
        "retention_days",
    } <= set(first.keys())


def test_compliance_profile_detects_misconfiguration() -> None:
    profile = load_compliance_profile("nys-public-sector", ROOT / "profiles")
    broken = profile.model_copy(
        update={
            "decision_mode": "automated_final_decision",
            "human_override_required": False,
            "periodic_review_date": "2020-01-01",
            "audit_log_retention_days": 30,
        }
    )
    checks = {
        c.control_id: c.passed
        for c in evaluate_compliance_profile(
            broken,
            pii_gate_active=False,
            all_disclaimers_present=False,
            avg_fk_grade=15.0,
            audit_log_enabled=False,
        )
    }
    assert all(not passed for k, passed in checks.items() if k != "NYS-P24-001-OWNER")
    assert compute_flesch_kincaid_grade("Travel rules are short. Keep each receipt.") < 10.0
