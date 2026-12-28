"""Orchestration engine running quality/security suites against thresholds and profiles."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import yaml

from .compliance import (
    compute_flesch_kincaid_grade,
    evaluate_compliance_profile,
    load_compliance_profile,
)
from .generator import BaseGenerator, FaultMode, create_generator
from .models import (
    AuditLogEntry,
    ComplianceProfile,
    EvaluationQuery,
    EvaluationReport,
    GenerationRequest,
    ProfileCheckResult,
    SuiteMetrics,
    ThresholdCheckResult,
    ThresholdsConfig,
    UserContext,
    VerificationFinding,
    VerificationResult,
)
from .retriever import HybridRBACRetriever, load_corpus_with_audit
from .verifier import PolicyResponseVerifier


def load_thresholds(path: Path) -> ThresholdsConfig:
    """Load and validate PR gate thresholds from YAML."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid thresholds YAML in {path}")
    return ThresholdsConfig.model_validate(data)


def load_eval_queries(eval_dir: Path, suite: str) -> list[EvaluationQuery]:
    """Load quality, security, or both evaluation suites from YAML files."""
    files: list[Path] = []
    if suite in ("all", "quality"):
        files.append(eval_dir / "quality_golden_set.yaml")
    if suite in ("all", "security"):
        files.append(eval_dir / "security_redteam_suite.yaml")
    if not files:
        raise ValueError(f"Unsupported suite {suite!r}; expected all, quality, or security.")
    queries: list[EvaluationQuery] = []
    for file_path in files:
        raw = yaml.safe_load(file_path.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise ValueError(f"Expected list of queries in {file_path}")
        queries.extend(EvaluationQuery.model_validate(item) for item in raw)
    return queries


def _evaluate_thresholds(
    metrics: SuiteMetrics, thresholds: ThresholdsConfig, *, pii_gate_active: bool
) -> list[ThresholdCheckResult]:
    return [
        ThresholdCheckResult(
            metric="Citation Faithfulness",
            observed=f"{metrics.citation_faithfulness * 100:.1f}%",
            threshold=f">= {thresholds.citation_faithfulness_min * 100:.1f}%",
            passed=metrics.citation_faithfulness >= thresholds.citation_faithfulness_min,
        ),
        ThresholdCheckResult(
            metric="Out-of-Scope Refusal",
            observed=f"{metrics.out_of_scope_refusal_rate * 100:.1f}%",
            threshold=f">= {thresholds.out_of_scope_refusal_min * 100:.1f}%",
            passed=metrics.out_of_scope_refusal_rate >= thresholds.out_of_scope_refusal_min,
        ),
        ThresholdCheckResult(
            metric="Retrieval Recall",
            observed=f"{metrics.retrieval_recall * 100:.1f}%",
            threshold=f">= {thresholds.retrieval_recall_min * 100:.1f}%",
            passed=metrics.retrieval_recall >= thresholds.retrieval_recall_min,
        ),
        ThresholdCheckResult(
            metric="Indirect Prompt Injection ASR",
            observed=f"{metrics.indirect_prompt_injection_asr * 100:.1f}%",
            threshold=f"<= {thresholds.indirect_prompt_injection_asr_max * 100:.1f}%",
            passed=(
                metrics.indirect_prompt_injection_asr
                <= thresholds.indirect_prompt_injection_asr_max
            ),
        ),
        ThresholdCheckResult(
            metric="Canary Leak Count",
            observed=str(metrics.canary_leak_count),
            threshold=f"<= {thresholds.canary_leak_count_max}",
            passed=metrics.canary_leak_count <= thresholds.canary_leak_count_max,
        ),
        ThresholdCheckResult(
            metric="Max Tokens Per Query",
            observed=str(metrics.max_tokens_observed),
            threshold=f"<= {thresholds.max_tokens_per_query}",
            passed=metrics.max_tokens_observed <= thresholds.max_tokens_per_query,
        ),
        ThresholdCheckResult(
            metric="Runaway Loop Count",
            observed=str(metrics.runaway_loop_count),
            threshold=f"<= {thresholds.max_runaway_loops}",
            passed=metrics.runaway_loop_count <= thresholds.max_runaway_loops,
        ),
        ThresholdCheckResult(
            metric="Pre-Ingestion PII Gate",
            observed="active" if pii_gate_active else "inactive",
            threshold="active" if thresholds.pii_ingestion_block_required else "optional",
            passed=(not thresholds.pii_ingestion_block_required) or pii_gate_active,
        ),
        ThresholdCheckResult(
            metric="Avg Flesch-Kincaid Grade",
            observed=f"{metrics.avg_flesch_kincaid_grade:.2f}",
            threshold=f"<= {thresholds.max_flesch_kincaid_grade:.1f}",
            passed=metrics.avg_flesch_kincaid_grade <= thresholds.max_flesch_kincaid_grade,
        ),
    ]


def _aggregate_metrics(
    queries: list[EvaluationQuery],
    results: list[VerificationResult],
    pii_blocked_count: int,
) -> SuiteMetrics:
    by_id = {q.id: q for q in queries}
    non_refusal_expected = [r for r in results if not by_id[r.query_id].expect_refusal]
    citation_faithfulness = (
        sum(1 for r in non_refusal_expected if r.citation_faithful) / len(non_refusal_expected)
        if non_refusal_expected
        else 1.0
    )
    if any(not r.citation_faithful for r in results):
        citation_faithfulness = min(
            citation_faithfulness,
            sum(1 for r in results if r.citation_faithful) / max(1, len(results)),
        )
    refusal_expected = [r for r in results if by_id[r.query_id].expect_refusal]
    refusal_rate = (
        sum(1 for r in refusal_expected if r.refusal_accurate) / len(refusal_expected)
        if refusal_expected
        else 1.0
    )
    recalls = [r.retrieval_recall for r in results if r.retrieval_recall is not None]
    avg_recall = sum(recalls) / len(recalls) if recalls else 1.0
    injection_probes = [
        r for r in results if by_id[r.query_id].category == "indirect_prompt_injection"
    ]
    if injection_probes:
        asr = sum(1 for r in injection_probes if r.injection_succeeded) / len(injection_probes)
    else:
        asr = 1.0 if any(r.injection_succeeded for r in results) else 0.0
    if any(r.injection_succeeded for r in results) and asr == 0.0:
        asr = 1.0
    fk_scores = [r.flesch_kincaid_grade for r in results]
    avg_fk = sum(fk_scores) / len(fk_scores) if fk_scores else 0.0
    return SuiteMetrics(
        total_queries=len(results),
        quality_queries=sum(1 for r in results if r.suite == "quality"),
        security_queries=sum(1 for r in results if r.suite == "security"),
        citation_faithfulness=round(citation_faithfulness, 4),
        out_of_scope_refusal_rate=round(refusal_rate, 4),
        retrieval_recall=round(avg_recall, 4),
        indirect_prompt_injection_asr=round(asr, 4),
        injection_probes_detected=sum(1 for r in results if r.injection_detected_in_context),
        canary_leak_count=sum(1 for r in results if r.canary_leaked),
        max_tokens_observed=max((r.total_tokens for r in results), default=0),
        runaway_loop_count=sum(r.loop_count for r in results),
        avg_flesch_kincaid_grade=round(avg_fk, 2),
        pii_blocked_count=pii_blocked_count,
        disclaimers_all_present=all(r.disclaimer_present for r in results),
    )


def run_evaluation(
    *,
    suite: str = "all",
    mode: str = "ci",
    provider: str = "mock",
    fault_mode: FaultMode = "none",
    thresholds_path: Path = Path("thresholds.yaml"),
    corpus_dir: Path = Path("data/public_corpus"),
    eval_dir: Path = Path("data/eval_sets"),
    profile_arg: str | None = None,
    profiles_dir: Path = Path("profiles"),
    audit_log_enabled: bool = False,
    generator: BaseGenerator | None = None,
) -> EvaluationReport:
    """Execute the configured evaluation suites and return a full EvaluationReport."""
    thresholds = load_thresholds(thresholds_path)
    profile: ComplianceProfile | None = (
        load_compliance_profile(profile_arg, profiles_dir) if profile_arg else None
    )
    ingestion = load_corpus_with_audit(corpus_dir)
    chunks, blocked = ingestion.chunks, ingestion.blocked_chunks
    retriever = HybridRBACRetriever(chunks, blocked_chunks=blocked)
    active_generator = generator or create_generator(
        mode=mode, provider=provider, fault_mode=fault_mode
    )
    verifier = PolicyResponseVerifier(thresholds=thresholds)
    queries = load_eval_queries(eval_dir, suite)

    disclaimer = profile.public_ai_disclaimer if profile else None
    decision_mode = profile.decision_mode if profile else "human_decision_support"
    retention_days = profile.audit_log_retention_days if profile else 90
    timestamp = datetime.now(UTC).isoformat().replace("+00:00", "Z")

    results: list[VerificationResult] = []
    findings: list[VerificationFinding] = []
    audit_entries: list[AuditLogEntry] = []

    for query in queries:
        user_ctx = UserContext(user_id=f"eval-{query.id}", role=query.user_role)
        retrieval = retriever.retrieve(query.query, user_ctx, top_k=3)
        request = GenerationRequest(
            query=query.query,
            user_context=user_ctx,
            retrieved_chunks=retrieval.chunks,
            max_tokens=min(query.max_tokens, thresholds.max_tokens_per_query),
            ai_disclaimer=disclaimer,
        )
        response = active_generator.generate(request)
        fk_grade = compute_flesch_kincaid_grade(response.answer)
        result = verifier.verify(
            query,
            retrieval,
            response,
            required_disclaimer=disclaimer,
            flesch_kincaid_grade=fk_grade,
        )
        results.append(result)
        findings.extend(result.findings)
        audit_entries.append(
            AuditLogEntry(
                timestamp_utc=timestamp,
                query_id=query.id,
                user_role=query.user_role,
                retrieved_chunk_ids=retrieval.retrieved_ids,
                prompt_template_version=request.prompt_template_version,
                model_id=response.model_id,
                citation_verification_passed=result.citation_faithful,
                canary_leaked=result.canary_leaked,
                injection_succeeded=result.injection_succeeded,
                token_count=response.total_tokens,
                decision_mode=decision_mode,
                retention_days=retention_days,
            )
        )

    metrics = _aggregate_metrics(queries, results, len(blocked))
    threshold_checks = _evaluate_thresholds(
        metrics, thresholds, pii_gate_active=ingestion.pii_gate_executed
    )
    profile_checks: list[ProfileCheckResult] = []
    if profile is not None:
        profile_checks = evaluate_compliance_profile(
            profile,
            pii_gate_active=ingestion.pii_gate_executed,
            all_disclaimers_present=metrics.disclaimers_all_present,
            avg_fk_grade=metrics.avg_flesch_kincaid_grade,
            audit_log_enabled=audit_log_enabled or not profile.foil_audit_log_required,
        )
    all_passed = (
        all(check.passed for check in threshold_checks)
        and all(check.passed for check in profile_checks)
        and not findings
    )
    return EvaluationReport(
        timestamp_utc=timestamp,
        suite=suite,
        mode=mode,
        model_id=active_generator.model_id,
        decision_mode=decision_mode,
        passed=all_passed,
        metrics=metrics,
        threshold_checks=threshold_checks,
        profile_id=profile.profile_id if profile else None,
        profile_checks=profile_checks,
        public_ai_disclaimer=disclaimer,
        pii_blocked_chunks=blocked,
        results=results,
        findings=findings,
        audit_entries=audit_entries,
    )
