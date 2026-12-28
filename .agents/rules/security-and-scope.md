---
trigger: always_on
description: Enforce zero hardcoded secrets, public/synthetic-only corpus, pre-retrieval RBAC, fail-closed citations, PII gating, and offline CI determinism.
---

# Security and Scope Standards

- **Zero hardcoded secrets:** Read API keys and endpoints solely from environment variables. Never commit tokens, credentials, or `.env` files.
- **Public and synthetic fixtures only:** Keep all corpus text grounded in public policy principles (Federal Travel Regulation, general public-sector telework) or clearly marked synthetic fixtures. Never commit real PII/PHI, private employer data, or real agency internal records.
- **Pre-ingestion PII/PHI gate:** Block chunks containing unredacted SSNs, Medicaid IDs, emails, phone numbers, or street addresses from entering the retrieval index.
- **Pre-retrieval RBAC enforcement:** Filter candidate chunks by `UserContext.role` before lexical/dense scoring so restricted documents never enter context windows or logs.
- **Fail-closed verification:** Reject answers that omit citations, cite unretrieved chunk IDs, leak canary tokens, execute prompt injection payloads, or exceed per-query token/loop ceilings.
- **Offline CI determinism:** Keep `--mode ci` 100% runnable offline via `MockDeterministicProvider` with zero network access or commercial API keys.
