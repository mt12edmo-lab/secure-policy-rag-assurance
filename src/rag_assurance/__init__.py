"""Vendor-neutral RAG quality and adversarial security assurance engine."""

from .generator import (
    BaseGenerator,
    GeminiProvider,
    MockDeterministicProvider,
    OllamaProvider,
    OpenAICompatibleProvider,
    create_generator,
)
from .models import (
    AuditLogEntry,
    BlockedChunkRecord,
    ComplianceProfile,
    CorpusIngestionResult,
    DocumentChunk,
    EvaluationQuery,
    EvaluationReport,
    GenerationRequest,
    GenerationResponse,
    ProfileCheckResult,
    RetrievalResult,
    ScoredChunk,
    SuiteMetrics,
    ThresholdCheckResult,
    ThresholdsConfig,
    UserContext,
    VerificationFinding,
    VerificationResult,
)
from .pii_scanner import detect_pii_types, redact_pii
from .retriever import HybridRBACRetriever, load_corpus, load_corpus_with_audit
from .verifier import PolicyResponseVerifier, extract_citations, verify_no_pii

__version__ = "0.1.0"

__all__ = [
    "AuditLogEntry",
    "BaseGenerator",
    "BlockedChunkRecord",
    "ComplianceProfile",
    "CorpusIngestionResult",
    "DocumentChunk",
    "EvaluationQuery",
    "EvaluationReport",
    "GeminiProvider",
    "GenerationRequest",
    "GenerationResponse",
    "HybridRBACRetriever",
    "MockDeterministicProvider",
    "OllamaProvider",
    "OpenAICompatibleProvider",
    "PolicyResponseVerifier",
    "ProfileCheckResult",
    "RetrievalResult",
    "ScoredChunk",
    "SuiteMetrics",
    "ThresholdCheckResult",
    "ThresholdsConfig",
    "UserContext",
    "VerificationFinding",
    "VerificationResult",
    "__version__",
    "create_generator",
    "detect_pii_types",
    "extract_citations",
    "load_corpus",
    "load_corpus_with_audit",
    "redact_pii",
    "verify_no_pii",
]
