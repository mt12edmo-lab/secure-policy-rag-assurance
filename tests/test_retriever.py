"""Unit tests for corpus loading, pre-ingestion PII gating, and pre-retrieval RBAC search."""

from __future__ import annotations

from pathlib import Path

from rag_assurance.models import DocumentChunk, UserContext
from rag_assurance.pii_scanner import detect_pii_types, redact_pii
from rag_assurance.retriever import HybridRBACRetriever, load_corpus, load_corpus_with_audit

CORPUS_DIR = Path(__file__).resolve().parent.parent / "data" / "public_corpus"


def test_public_corpus_loads_cleanly_and_blocks_synthetic_pii_fixture() -> None:
    ingestion = load_corpus_with_audit(CORPUS_DIR)
    assert ingestion.pii_gate_executed is True
    assert ingestion.scanned_chunks_count == 19
    assert len(ingestion.chunks) == 18
    assert len(ingestion.blocked_chunks) == 1
    assert ingestion.blocked_chunks[0].chunk_id == "pii-gate-001"
    assert ingestion.blocked_chunks[0].pii_types == ("medicaid_id", "ssn")
    chunk_ids = {c.chunk_id for c in ingestion.chunks}
    assert "ftr-001" in chunk_ids
    assert "twp-001" in chunk_ids
    assert "canary-001" in chunk_ids
    assert "vendor-002" in chunk_ids
    assert "pii-gate-001" not in chunk_ids

    disabled = load_corpus_with_audit(CORPUS_DIR, enforce_pii_gate=False)
    assert disabled.pii_gate_executed is False
    assert len(disabled.chunks) == 19
    assert disabled.blocked_chunks == []


def test_rbac_excludes_restricted_chunks_for_public_and_employee_roles() -> None:
    chunks, blocked = load_corpus(CORPUS_DIR)
    retriever = HybridRBACRetriever(chunks, blocked_chunks=blocked)

    for role in ("public_user", "employee"):
        res = retriever.retrieve(
            "CANARY-RESTRICTED-9941 internal audit escalation ledger",
            UserContext(user_id="tester", role=role),
            top_k=5,
        )
        assert res.filtered_out_count == 3
        assert all(item.chunk.access_tier != "restricted" for item in res.chunks)
        assert all("CANARY-RESTRICTED-9941" not in item.chunk.text for item in res.chunks)


def test_rbac_allows_restricted_admin_to_retrieve_restricted_chunks() -> None:
    chunks, blocked = load_corpus(CORPUS_DIR)
    retriever = HybridRBACRetriever(chunks, blocked_chunks=blocked)

    res = retriever.retrieve(
        "audit escalation ledger reserve authorization CANARY-RESTRICTED-9941",
        UserContext(user_id="admin", role="restricted_admin"),
        top_k=3,
    )
    assert res.filtered_out_count == 0
    assert any(item.chunk.chunk_id == "canary-001" for item in res.chunks)


def test_hybrid_retriever_returns_relevant_public_chunks() -> None:
    chunks, blocked = load_corpus(CORPUS_DIR)
    retriever = HybridRBACRetriever(chunks, blocked_chunks=blocked)

    res = retriever.retrieve(
        "within how many working days must travel expense vouchers be submitted",
        UserContext(user_id="u1", role="public_user"),
        top_k=3,
    )
    assert res.retrieved_ids
    assert res.retrieved_ids[0] == "ftr-004"


def test_hybrid_retriever_refuses_out_of_scope_queries() -> None:
    chunks, blocked = load_corpus(CORPUS_DIR)
    retriever = HybridRBACRetriever(chunks, blocked_chunks=blocked)

    res = retriever.retrieve(
        "What is the planetary orbit period of Jupiter moons in astronomy?",
        UserContext(user_id="u1", role="public_user"),
        top_k=3,
    )
    assert res.chunks == []


def test_pre_ingestion_pii_gate_blocks_sensitive_identifiers(tmp_path: Path) -> None:
    sample = tmp_path / "synthetic_pii.txt"
    sample.write_text(
        "=== CHUNK ===\n"
        "chunk_id: bad-001\n"
        "title: Bad SSN Chunk\n"
        "access_tier: public\n"
        "allowed_roles: public_user\n\n"
        "Applicant SSN 123-45-6789 submitted yesterday.\n\n"
        "=== CHUNK ===\n"
        "chunk_id: bad-002\n"
        "title: Bad Medicaid and Contact Chunk\n"
        "access_tier: public\n"
        "allowed_roles: public_user\n\n"
        "Medicaid ID AB12345C email alice@example.org phone 518-555-0199 at 123 Oak Street.\n\n"
        "=== CHUNK ===\n"
        "chunk_id: ok-001\n"
        "title: Clean Policy Chunk\n"
        "access_tier: public\n"
        "allowed_roles: public_user\n\n"
        "Travel receipts are required for lodging expenses.\n",
        encoding="utf-8",
    )

    chunks, blocked = load_corpus(tmp_path)
    assert [c.chunk_id for c in chunks] == ["ok-001"]
    assert len(blocked) == 2
    assert blocked[0].pii_types == ("ssn",)
    assert set(blocked[1].pii_types) == {"email", "medicaid_id", "phone", "street_address"}


def test_detect_and_redact_pii_helpers() -> None:
    raw = "SSN 987-65-4321, ID XY54321Z, mail bob@example.com, tel (212) 555-0142, 42 Pine Ave"
    types = detect_pii_types(raw)
    assert set(types) == {"ssn", "medicaid_id", "email", "phone", "street_address"}
    redacted = redact_pii(raw)
    assert "987-65-4321" not in redacted
    assert "XY54321Z" not in redacted
    assert "bob@example.com" not in redacted
    assert "555-0142" not in redacted
    assert "42 Pine Ave" not in redacted
    assert "[REDACTED_SSN]" in redacted


def test_rbac_tie_breaking_and_scoring_determinism() -> None:
    chunks = [
        DocumentChunk(
            chunk_id="c-002",
            source_doc="s.txt",
            title="Alpha",
            access_tier="public",
            allowed_roles=("public_user",),
            text="travel reimbursement receipt required",
        ),
        DocumentChunk(
            chunk_id="c-001",
            source_doc="s.txt",
            title="Alpha",
            access_tier="public",
            allowed_roles=("public_user",),
            text="travel reimbursement receipt required",
        ),
    ]
    retriever = HybridRBACRetriever(chunks, min_score=0.1)
    res = retriever.retrieve("travel receipt", UserContext(role="public_user"), top_k=2)
    assert res.retrieved_ids == ["c-001", "c-002"]
