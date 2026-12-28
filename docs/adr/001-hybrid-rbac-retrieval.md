# ADR-001: Pre-Retrieval RBAC Metadata Filtering on Hybrid Search

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

Enterprise and public-sector policy RAG pipelines serve users with distinct authorization tiers (for example, `public_user`, `employee`, and `restricted_admin`). Post-retrieval filtering (retrieving restricted chunks first and removing them only after scoring or prompting) exposes sensitive terms through ranking signals, context windows, and debug logs (OWASP LLM02:2026, LLM08:2026, LLM09:2026).

## Decision

Enforce strict pre-retrieval role-based access control (RBAC) metadata filtering inside `HybridRBACRetriever` before computing Okapi BM25 lexical scores or TF-IDF cosine similarity:

1. Filter candidate `DocumentChunk` records so only chunks where `user_context.role in chunk.allowed_roles` enter the scoring corpus.
2. Compute document frequency, IDF, average document length, and vector weights solely across permitted chunks.
3. Combine normalized BM25 (weight `0.55`) and TF-IDF cosine similarity (weight `0.45`), dropping zero-overlap or below-threshold candidates so unsupported queries cleanly return empty results.
4. Track `filtered_out_count` without exposing restricted chunk IDs or text.

## Intentionally Out of Scope

- **Production vector databases** (Pinecone, pgvector, Azure AI Search, Qdrant, OpenSearch).
- **Enterprise identity providers** (live SSO, OIDC, SAML, Entra ID). Authorization claims are modeled through a typed `UserContext` object so assurance gates stay deterministic and portable.
- **Dynamic web crawling or external document synchronization.** All retrieval runs over version-controlled local policy fixtures.

## Consequences

- Zero possibility of restricted chunk text or term statistics leaking to unauthorized roles during retrieval or scoring.
- Fast, dependency-free, reproducible retrieval behavior suitable for high-speed CI pull-request gates.
