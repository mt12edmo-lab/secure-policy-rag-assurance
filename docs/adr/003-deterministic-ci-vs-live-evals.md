# ADR-003: Deterministic CI Mode vs. Pluggable Live Evaluation Adapters

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

Evaluation pipelines that require commercial LLM API keys or heavy local ML weights on every pull request are slow, flaky, costly, and unusable in locked-down or public open-source CI environments. Conversely, security teams still need a clean abstraction to run periodic live model checks against production providers.

## Decision

Separate generation behind an abstract `BaseGenerator` interface with two execution modes:

1. **Deterministic CI mode (`--mode ci`, default):** Uses `MockDeterministicProvider` to produce repeatable, offline, zero-cost policy summaries, refusals, citation formatting, and optional simulated fault modes (`canary_leak`, `citation_hallucination`, `prompt_injection`, `token_overflow`, `runaway_loop`) so PR gates reliably verify retrieval, RBAC, verifier logic, reporting, and exit codes.
2. **Pluggable live mode (`--mode live`):** Provides lightweight HTTP adapters built strictly on Python stdlib `urllib.request` (`GeminiProvider`, `OpenAICompatibleProvider`, and `OllamaProvider`) reading credentials and base URLs exclusively from environment variables (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OLLAMA_BASE_URL`).

## Intentionally Out of Scope

- **Heavy ML dependencies** (PyTorch, TensorFlow, Transformers, or bundled local embedding downloads) in the core package.
- **Distributed multi-agent orchestration frameworks** (LangGraph, AutoGen, CrewAI runtime daemons).

## Consequences

- Fast, deterministic, zero-cost CI runs on every push and pull request without leaking secrets to fork PRs.
- Live evaluations remain a single CLI flag away when API keys or local Ollama endpoints are intentionally configured.
