"""NYS-P24-001/LOADinG Act profile validator, readability metric, and FOIL audit logger."""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

import yaml

from .models import AuditLogEntry, ComplianceProfile, ProfileCheckResult

_BUILTIN_PROFILES = {"nys-public-sector": "nys_p24_001.yaml"}
_WORD_RE = re.compile(r"[A-Za-z]+")
_SENTENCE_END_RE = re.compile(r"[.!?]+")
_VOWEL_GROUP_RE = re.compile(r"[aeiouy]+")
_CITATION_STRIP_RE = re.compile(r"\[[a-z0-9_-]+-\d+\]")


def load_compliance_profile(profile_arg: str, profiles_dir: Path) -> ComplianceProfile:
    """Resolve a built-in profile alias or load an explicit YAML profile path."""
    if profile_arg in _BUILTIN_PROFILES:
        filename = _BUILTIN_PROFILES[profile_arg]
        target = profiles_dir / filename
        if not target.is_file():
            fallback = Path(__file__).resolve().parents[2] / "profiles" / filename
            if fallback.is_file():
                target = fallback
    else:
        target = Path(profile_arg)
    if not target.is_file():
        raise FileNotFoundError(f"Compliance profile not found: {target}")
    data = yaml.safe_load(target.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid compliance profile YAML in {target}")
    return ComplianceProfile.model_validate(data)


def _count_syllables(word: str) -> int:
    cleaned = word.lower()
    if len(cleaned) <= 3:
        return 1
    if cleaned.endswith("e") and not cleaned.endswith(("le", "ee")):
        cleaned = cleaned[:-1]
    groups = _VOWEL_GROUP_RE.findall(cleaned)
    return max(1, len(groups))


def compute_flesch_kincaid_grade(text: str) -> float:
    """Compute a deterministic Flesch-Kincaid reading grade level clamped >= 0.0."""
    stripped = _CITATION_STRIP_RE.sub("", text).strip()
    words = _WORD_RE.findall(stripped)
    if not words:
        return 0.0
    sentences = max(1, len([s for s in _SENTENCE_END_RE.split(stripped) if s.strip()]))
    syllables = sum(_count_syllables(word) for word in words)
    grade = 0.39 * (len(words) / sentences) + 11.8 * (syllables / len(words)) - 15.59
    return round(max(0.0, grade), 2)


def evaluate_compliance_profile(
    profile: ComplianceProfile,
    *,
    pii_gate_active: bool,
    all_disclaimers_present: bool,
    avg_fk_grade: float,
    audit_log_enabled: bool,
    today: date | None = None,
) -> list[ProfileCheckResult]:
    """Validate NYS-P24-001, NYS-G25-002, LOADinG Act, PII gate, and readability controls."""
    ref_date = today or date.today()
    review_ok = False
    review_detail = f"Invalid periodic_review_date: {profile.periodic_review_date!r}."
    try:
        parsed_review = date.fromisoformat(profile.periodic_review_date)
        review_ok = parsed_review >= ref_date
        review_detail = (
            f"Next review {parsed_review.isoformat()} (reference date {ref_date.isoformat()})."
        )
    except ValueError:
        pass

    retention_ok = profile.audit_log_retention_days >= 90 and (
        not profile.foil_audit_log_required or audit_log_enabled
    )
    retention_detail = (
        f"Retention {profile.audit_log_retention_days} days; FOIL audit log active="
        f"{audit_log_enabled}."
    )
    return [
        ProfileCheckResult(
            control_id="NYS-P24-001-OWNER",
            label="Named information owner",
            passed=bool(profile.information_owner.strip()),
            detail=profile.information_owner or "Missing information_owner.",
        ),
        ProfileCheckResult(
            control_id="NYS-P24-001-REVIEW",
            label="Active periodic review date",
            passed=review_ok,
            detail=review_detail,
        ),
        ProfileCheckResult(
            control_id="NYS-G25-002-OVERSIGHT",
            label="Human override required (no automated final decisions)",
            passed=profile.human_override_required is True,
            detail=f"human_override_required={profile.human_override_required}",
        ),
        ProfileCheckResult(
            control_id="NYS-LOADING-ACT",
            label="LOADinG Act staff-augmentation mode",
            passed=profile.decision_mode == "human_decision_support",
            detail=f"decision_mode={profile.decision_mode!r}",
        ),
        ProfileCheckResult(
            control_id="NYS-P24-001-DISCLAIMER",
            label="Public-facing AI-generated content disclaimer",
            passed=bool(profile.public_ai_disclaimer.strip()) and all_disclaimers_present,
            detail=f"all_disclaimers_present={all_disclaimers_present}",
        ),
        ProfileCheckResult(
            control_id="NYS-P24-001-RETENTION",
            label="90-day FOIL-ready audit log schema",
            passed=retention_ok,
            detail=retention_detail,
        ),
        ProfileCheckResult(
            control_id="NYS-PII-GATE",
            label="Pre-ingestion PII/PHI redaction gate",
            passed=(not profile.pii_redaction_gate_required) or pii_gate_active,
            detail=f"pii_gate_active={pii_gate_active}",
        ),
        ProfileCheckResult(
            control_id="NYS-READABILITY",
            label="Plain-language Flesch-Kincaid grade check",
            passed=avg_fk_grade <= profile.max_flesch_kincaid_grade,
            detail=(
                f"Observed avg grade {avg_fk_grade:.2f} <= {profile.max_flesch_kincaid_grade:.1f}"
            ),
        ),
    ]


def append_foil_audit_log(entries: list[AuditLogEntry], path: Path) -> None:
    """Append one compact JSONL audit record per query to ``path``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        for entry in entries:
            handle.write(json.dumps(entry.model_dump(), sort_keys=True) + "\n")
