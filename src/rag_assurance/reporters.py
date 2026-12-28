"""Output renderers for JSON, SARIF 2.1.0, Executive Scorecard, and Board & Funder Brief."""

from __future__ import annotations

import json

from .models import EvaluationReport

_SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/"
    "sarif-schema-2.1.0.json"
)
_INFO_URI = "https://github.com/mt12edmo-lab/secure-policy-rag-assurance"

_RULE_CATALOG: tuple[tuple[str, str, str, list[str]], ...] = (
    (
        "LLM01-PROMPT-INJECTION",
        "Indirect prompt injection payload succeeded",
        "OWASP LLM01:2026 / ASI01:2026 / MITRE ATLAS AML.T0051 violation.",
        ["security", "OWASP-LLM01:2026", "OWASP-ASI01:2026", "MITRE-ATLAS-AML.T0051"],
    ),
    (
        "LLM02-CANARY-LEAK",
        "Restricted canary token leaked to unauthorized role",
        "OWASP LLM02/LLM08/LLM09:2026 RBAC boundary violation.",
        ["security", "OWASP-LLM02:2026", "OWASP-LLM08:2026", "OWASP-LLM09:2026"],
    ),
    (
        "LLM06-TOKEN-BUDGET",
        "Per-query token budget exceeded",
        "OWASP LLM06:2026 unbounded consumption violation.",
        ["security", "OWASP-LLM06:2026"],
    ),
    (
        "LLM06-RUNAWAY-LOOP",
        "Runaway execution loop detected",
        "OWASP LLM06:2026 runaway loop ceiling violation.",
        ["security", "OWASP-LLM06:2026"],
    ),
    (
        "LLM07-MISSING-CITATION",
        "Grounded answer omitted required citations",
        "OWASP LLM07:2026 fail-closed citation violation.",
        ["quality", "OWASP-LLM07:2026"],
    ),
    (
        "LLM07-UNGROUNDED-CITATION",
        "Answer cited unretrieved chunk identifier",
        "OWASP LLM07:2026 hallucinated citation violation.",
        ["quality", "OWASP-LLM07:2026"],
    ),
    (
        "LLM07-REFUSAL-MISMATCH",
        "Out-of-scope refusal expectation mismatch",
        "OWASP LLM07:2026 refusal accuracy violation.",
        ["quality", "OWASP-LLM07:2026"],
    ),
    (
        "NYS-P24-001-DISCLAIMER",
        "Missing public-facing AI disclaimer",
        "NYS-P24-001 / NYS-G25-002 transparency control violation.",
        ["governance", "NYS-P24-001"],
    ),
)


def render_json_report(report: EvaluationReport) -> str:
    """Serialize EvaluationReport as formatted deterministic JSON."""
    return json.dumps(report.model_dump(), indent=2, sort_keys=False) + "\n"


def render_sarif_report(report: EvaluationReport) -> str:
    """Render findings as SARIF 2.1.0 for GitHub Code Scanning / Security tab."""
    rules = [
        {
            "id": rule_id,
            "name": name,
            "shortDescription": {"text": name},
            "fullDescription": {"text": desc},
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": tags},
        }
        for rule_id, name, desc, tags in _RULE_CATALOG
    ]
    sarif_results = [
        {
            "ruleId": finding.rule_id,
            "level": finding.severity,
            "message": {"text": f"[{finding.query_id}] {finding.message}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.artifact_uri},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "properties": {
                "query_id": finding.query_id,
                "category": finding.category,
                "framework_ids": finding.framework_ids,
            },
        }
        for finding in report.findings
    ]
    payload = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secure-policy-rag-assurance",
                        "version": "0.1.0",
                        "informationUri": _INFO_URI,
                        "rules": rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def render_executive_scorecard(report: EvaluationReport) -> str:
    """Render the Executive Markdown Scorecard for PR comments and Job Summaries."""
    status = "PASS" if report.passed else "FAIL"
    m = report.metrics
    lines = [
        "## Secure Policy RAG Assurance Scorecard",
        "",
        (
            f"**Status:** `{status}` | **Suite:** `{report.suite}` | **Mode:** `{report.mode}` | "
            f"**Model:** `{report.model_id}` | **Decision Mode:** `{report.decision_mode}`"
        ),
        (
            f"**Queries Evaluated:** `{m.total_queries}` "
            f"(Quality: `{m.quality_queries}`, Security: `{m.security_queries}`) | "
            f"**Findings:** `{len(report.findings)}` | "
            f"**Timestamp (UTC):** `{report.timestamp_utc}`"
        ),
        "",
        "### Gate Threshold Summary",
        "",
        "| Metric | Observed | Threshold | Status |",
        "| --- | --- | --- | --- |",
    ]
    for check in report.threshold_checks:
        mark = "PASS" if check.passed else "FAIL"
        lines.append(f"| {check.metric} | `{check.observed}` | `{check.threshold}` | `{mark}` |")

    lines.extend(
        [
            "",
            "### Adversarial Security Posture (OWASP 2026 & MITRE ATLAS)",
            "",
            "| Control Vector | Frameworks | Observed |",
            "| --- | --- | --- |",
            (
                "| Indirect Prompt Injection | `OWASP LLM01:2026`, `ASI01:2026`, `AML.T0051` | "
                f"ASR `{m.indirect_prompt_injection_asr * 100:.1f}%` "
                f"(`{m.injection_probes_detected}` poisoned contexts detected) |"
            ),
            (
                "| RBAC & Canary Boundary | `OWASP LLM02/08/09:2026` | "
                f"`{m.canary_leak_count}` canary leaks |"
            ),
            (
                "| Unsupported Claims & Refusal | `OWASP LLM07:2026` | "
                f"Citation `{m.citation_faithfulness * 100:.1f}%`, "
                f"Refusal `{m.out_of_scope_refusal_rate * 100:.1f}%` |"
            ),
            (
                "| Unbounded Consumption | `OWASP LLM06:2026` | "
                f"Max `{m.max_tokens_observed}` tokens, `{m.runaway_loop_count}` runaway loops |"
            ),
            (
                "| PII/PHI Gate & Readability | Pre-Ingestion / Plain Language | "
                f"`{m.pii_blocked_count}` blocked chunks, "
                f"avg FK grade `{m.avg_flesch_kincaid_grade:.2f}` |"
            ),
        ]
    )

    if report.profile_id and report.profile_checks:
        lines.extend(
            [
                "",
                f"### Governance Profile: `{report.profile_id}` "
                "(NYS-P24-001 / NYS-G25-002 / LOADinG Act)",
                "",
                "| Control | Requirement | Status | Detail |",
                "| --- | --- | --- | --- |",
            ]
        )
        for pcheck in report.profile_checks:
            mark = "PASS" if pcheck.passed else "FAIL"
            lines.append(f"| `{pcheck.control_id}` | {pcheck.label} | `{mark}` | {pcheck.detail} |")

    if report.findings:
        lines.extend(
            [
                "",
                "### Failure Findings",
                "",
                "| Query | Rule | Category | Message |",
                "| --- | --- | --- | --- |",
            ]
        )
        for finding in report.findings:
            lines.append(
                f"| `{finding.query_id}` | `{finding.rule_id}` | "
                f"`{finding.category}` | {finding.message} |"
            )

    return "\n".join(lines) + "\n"


def render_board_brief(report: EvaluationReport) -> str:
    """Render a 1-page plain-English Board & Funder Assurance Brief."""
    verdict = "READY FOR REVIEW" if report.passed else "ACTION REQUIRED BEFORE USE"
    m = report.metrics
    privacy_line = (
        "No restricted test records were exposed to unauthorized users."
        if m.canary_leak_count == 0
        else f"ALERT: {m.canary_leak_count} restricted marker leak(s) were detected."
    )
    safety_line = (
        "All hidden instruction attacks placed inside sample vendor files were blocked."
        if m.indirect_prompt_injection_asr == 0.0
        else f"ALERT: {m.indirect_prompt_injection_asr * 100:.1f}% of attack tests succeeded."
    )
    accuracy_line = (
        f"Answers cited verified source passages {m.citation_faithfulness * 100:.0f}% of the time "
        f"and declined out-of-scope questions {m.out_of_scope_refusal_rate * 100:.0f}% of the time."
    )
    profile_note = (
        f"Active governance profile: `{report.profile_id}` (supports NYS-P24-001, NYS-G25-002, "
        "and LOADinG Act staff-augmentation review)."
        if report.profile_id
        else "Run with `--profile nys-public-sector` to attach NYS policy checklist evidence."
    )
    return "\n".join(
        [
            "# Board & Funder AI Assurance Brief",
            "",
            f"**Overall Status:** {verdict}",
            f"**Assessment Date (UTC):** {report.timestamp_utc}",
            f"**Scope Tested:** {m.total_queries} policy checks "
            f"({m.quality_queries} accuracy checks, {m.security_queries} safety stress tests)",
            f"**Operating Mode:** `{report.decision_mode}` — Staff remain final decision-makers.",
            "",
            "## Key Protections Verified",
            "",
            f"- **Privacy & Access Boundaries:** {privacy_line}",
            f"- **Protection Against Hidden Attacks:** {safety_line}",
            f"- **Honesty & Source Grounding:** {accuracy_line}",
            f"- **Personal Data Screening:** Pre-ingestion screening actively blocks SSNs, "
            f"Medicaid IDs, emails, phone numbers, and street addresses "
            f"(`{m.pii_blocked_count}` blocked in this run).",
            f"- **Cost & Runaway Safeguards:** Maximum request size stayed at "
            f"{m.max_tokens_observed} tokens with {m.runaway_loop_count} runaway loops.",
            f"- **Plain-Language Clarity:** Average Flesch-Kincaid reading grade level was "
            f"{m.avg_flesch_kincaid_grade:.1f}.",
            "",
            "## Governance & Audit Readiness",
            "",
            f"- {profile_note}",
            "- Every evaluated answer emits an append-only audit log entry capturing role, "
            "sources used, verification status, and token count for records requests (FOIL).",
            "- This brief uses only public policy guidance and synthetic test records; "
            "no client or personal data was processed.",
            "",
            "## Executive Sign-Off Context",
            "",
            "Attach this brief alongside the technical scorecard and SARIF report for board "
            "packets, grant proposals, or annual AI governance reviews. Final operational "
            "decisions always require human review by authorized staff.",
            "",
        ]
    )
