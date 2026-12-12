# ADR-0001: Technology Stack, CLI, Configuration Format, and Local Storage

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

CageBounty's MVP must be local-first, dependency-minimal, strictly typed, testable without external network access, and simple to audit. The source-of-truth documents leave several toolchain choices open: CLI library (`argparse` vs `Typer`), test-case config format (`JSON` vs `TOML` vs `YAML`), package manager, Python runtime version, static analysis tooling, local data directory convention, and mock server implementation.

## Options Considered

1. **CLI:** `argparse` (stdlib) vs `Typer` (adds `typer`/`click` dependencies).
2. **Configuration format:** `JSON` (stdlib read/write, deterministic serialization) vs `TOML` (stdlib read only) vs `YAML` (external dependency, parsing edge cases).
3. **Package manager & Python:** `uv` with pinned Python `3.13.5` (`requires-python >= 3.12`) vs system Python `3.14.10` / raw `pip`.
4. **Mock target server:** stdlib `http.server` vs `uvicorn` + ASGI framework.
5. **Local data directory:** XDG Data Directory (`$XDG_DATA_HOME/cagebounty` or `~/.local/share/cagebounty`) vs workspace-local `.cagebounty/`.

## Decision

- **Python & packaging:** Python `3.13.5` (`.python-version`, `requires-python = ">=3.12"`) managed by `uv`.
- **Runtime dependencies:** Only `pydantic` (schema validation) and `httpx` (narrow HTTP transport in Phase 2).
- **Dev dependencies:** `pytest`, `ruff`, and `mypy` (strict mode).
- **CLI:** Standard-library `argparse`.
- **Configuration format:** Standard-library `json`, validated with strict Pydantic models (`extra="forbid"`).
- **Persistence:** Standard-library `sqlite3` plus content-addressed bounded response body files under the XDG Data Directory (`$XDG_DATA_HOME/cagebounty`, defaulting to `~/.local/share/cagebounty`, overridable via `--data-dir` / env for isolated tests).
- **Mock target:** Standard-library `http.server` bound exclusively to `127.0.0.1`.

## Consequences

- Minimal supply-chain footprint (only 2 third-party runtime packages).
- No ORM, no web framework, no YAML parser edge cases, and reproducible builds via `uv.lock`.
- User evidence stays outside the Git workspace by default (XDG Data Directory), reducing risk of accidental commits.

## Security Impact

- Fewer third-party dependencies reduces attack surface and simplifies auditing.
- Strict JSON + Pydantic `extra="forbid"` rejects unexpected configuration keys (fail-closed).
- XDG storage keeps local evidence separated from source code repositories.
