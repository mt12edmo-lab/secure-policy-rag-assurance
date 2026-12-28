---
trigger: glob
globs:
  - "**/*.py"
description: Enforce Python 3.11+, Pydantic v2, lean dependencies, Ruff formatting, and modular files under 300 lines.
---

# Python Standards

- Start every module with `from __future__ import annotations`.
- Use explicit Python 3.11+ type annotations and Pydantic v2 models for structured schemas.
- Keep runtime dependencies strictly minimal (`pydantic`, `PyYAML`). Implement live LLM HTTP adapters with Python stdlib `urllib.request`; never add PyTorch, TensorFlow, Transformers, or heavy SDKs.
- Keep every Python module strictly under 300 lines by extracting cohesive helpers.
- Maintain clean Ruff lint and format checks (`ruff check .` and `ruff format --check .`) with line length 100.
- Write focused offline `pytest` unit tests under `tests/` for both passing and failing security/quality paths.
