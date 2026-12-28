# AGENTS.md: secure-policy-rag-assurance

Vendor-neutral Python 3.11+ CLI (`rag-assure`) and GitHub Action that evaluates document RAG pipelines for answer quality, RBAC boundary enforcement, adversarial security posture (OWASP LLM 2026, OWASP Agentic 2026, MITRE ATLAS), and optional NYS public-sector governance controls (`NYS-P24-001`, `NYS-G25-002`, `LOADinG Act`).

## Architecture

Runtime code lives under `src/rag_assurance/`:

- `__init__.py`: version and public API exports
- `models.py`: Pydantic v2 schemas for contexts, chunks, ingestion audits, evaluations, findings, reports, and profiles
- `pii_scanner.py`: deterministic pre-ingestion PII/PHI regex scanner and redactor
- `retriever.py`: structured corpus loader with PII gate audit state and pre-retrieval RBAC hybrid search (BM25 + TF-IDF cosine)
- `providers.py`: `BaseGenerator`, shared prompt/refusal/sanitized HTTP helpers, and live adapters (`GeminiProvider`, `OpenAICompatibleProvider`, `OllamaProvider`)
- `generator.py`: offline `MockDeterministicProvider` and provider factory re-exporting live adapters
- `verifier.py`: fail-closed chunk-ID citation check, canary leak scanner, prompt injection containment, and token/loop budgets
- `compliance.py`: `nys-public-sector` profile validator, Flesch-Kincaid readability estimator, and FOIL-ready JSONL audit log writer
- `runner.py`: suite orchestration and `thresholds.yaml` gate evaluation
- `reporters.py`: JSON, SARIF 2.1.0, Executive Markdown Scorecard, and 1-page Board & Funder Brief renderers
- `cli.py`: `rag-assure` CLI entrypoint and exit codes (`0` pass, `1` gate failure, `2` invalid input)

## Guardrails

- **Offline CI determinism:** `--mode ci` uses `MockDeterministicProvider` with zero API keys or network calls.
- **Lean dependencies:** Runtime dependencies are strictly `pydantic` and `PyYAML`. Never add heavy ML frameworks (PyTorch, TensorFlow, Transformers).
- **Module size:** Keep every Python module strictly under 300 lines and all tracked text/YAML/Markdown files concise.
- **Read efficiency:** Skip lockfiles (`uv.lock`, `poetry.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`) and generated `out/` artifacts when inspecting the repo.
- **Domain boundaries:** Use only public policy excerpts and explicitly labeled synthetic fixtures. Never commit real PII/PHI, secrets, or proprietary data.

## Verification Commands

Run inside `.venv` before opening a PR or finishing changes:

```bash
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/pytest tests/ -v
.venv/bin/rag-assure run --suite all --mode ci --profile nys-public-sector --report out/scorecard.md --sarif out/results.sarif --json-out out/results.json --board-brief out/board_brief.md --audit-log out/audit_log.jsonl
```
