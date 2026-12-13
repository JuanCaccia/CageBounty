# CageBounty

Evidence-first, local-first security research assistant focused on deterministic Broken Access Control / IDOR verification against a bundled local mock target.

> Status: Phase 5 complete (all roadmap phases 0–5 implemented: deterministic core, local `127.0.0.1` mock fixture, constrained `httpx` transport, three-control orchestrator, SQLite/content-addressed evidence store, Markdown/JSON & responsible-disclosure reports, optional contained AI advisor, multi-run comparison, enhanced test-case authoring, and read-only manual scope import).

- **Manual de uso detallado (con guía paso a paso contra VAmPI):** [docs/USER_MANUAL.md](docs/USER_MANUAL.md)
- **Architecture Decision Records (ADRs):** [docs/adr/](docs/adr/)

## Safety & Integrity Guarantees

- **Local-only MVP (`127.0.0.1` only):** No public internet targets, no hostnames (including `localhost`), no IPv6, and no DNS resolution in MVP.
- **Hard transport boundaries:** `ScopePolicy` authorizes every request pre-send; `HttpxTransport` disables proxies (`trust_env=False`), redirects (`follow_redirects=False`), cookies, automatic decompression (`iter_raw`), and retries (`retries=0`), verifies the connected peer IP is literally `127.0.0.1:<authorized_port>`, and enforces strict timeouts (`total_timeout`) and bounded streaming reads.
- **No secret persistence:** Credentials are runtime-only, redaction occurs strictly before storage/hashing, truncated bodies are never written to disk, SHA-256 hashes cover redacted evidence, and SQLite/CLI/reports never contain secrets.
- **Honest integrity model:** Local SHA-256 hashes detect accidental corruption and inconsistent edits; they do not provide cryptographic tamper-resistance against a local attacker with write access to both artifacts and SQLite, nor do they prove remote server authenticity.
- **Contained optional AI advisor:** Disabled by default (`--ai-advisor disabled`). When explicitly opted in (`--ai-advisor offline` or a custom `AiAdvisor` wrapped in `AiContainmentEngine`), the advisor receives only redacted, size-bounded data, cannot access sockets/credentials/SQLite or alter deterministic verdicts, and every proposed action passes deterministic `ScopePolicy` + explicit human approval checks.

## Safe Local Quickstart

```bash
uv sync

# 1. Generate a local-only test case template with unique synthetic markers (no secrets)
uv run cagebounty init --output /tmp/cagebounty-case.json --port 8765 --generate-markers

# 2. Supply two distinct synthetic runtime credentials via environment variables
export CAGEBOUNTY_TOKEN_A="synth-token-alpha-0001"
export CAGEBOUNTY_TOKEN_B="synth-token-bravo-0002"

# 3. Run the three-control workflow against the bundled local mock (secure -> DISPROVEN)
uv run cagebounty run --config /tmp/cagebounty-case.json --mock-mode secure

# 4. Run against the intentionally vulnerable local mock (vulnerable -> CONFIRMED)
uv run cagebounty run --config /tmp/cagebounty-case.json --mock-mode vulnerable

# 5. List, inspect, verify integrity, export reports, and purge local evidence
uv run cagebounty runs
uv run cagebounty inspect --run-id <RUN_ID>
uv run cagebounty verify --run-id <RUN_ID>
uv run cagebounty export --run-id <RUN_ID> --format markdown --output /tmp/report.md
uv run cagebounty export --run-id <RUN_ID> --format json --output /tmp/report.json
# Optional: export responsible-disclosure draft or opt-in offline AI commentary
uv run cagebounty export --run-id <RUN_ID> --format markdown --template disclosure --output /tmp/disclosure.md
uv run cagebounty export --run-id <RUN_ID> --format markdown --ai-advisor offline --output /tmp/report-ai.md

# 6. Compare two persisted runs (e.g., before vs after fix: CONFIRMED -> DISPROVEN)
uv run cagebounty compare --run-a <RUN_A_ID> --run-b <RUN_B_ID> --format markdown

# 7. Optional: import a manually supplied scope document as read-only reference (live testing remains disabled)
uv run cagebounty import-scope --file /path/to/scope.md --output /tmp/scope-ref.json

# 8. Purge local evidence (explicit target + --confirm required)
uv run cagebounty purge --run-id <RUN_ID> --confirm
```

Evidence is stored under the XDG Data Directory (`$XDG_DATA_HOME/cagebounty`, defaulting to `~/.local/share/cagebounty`), overridable via the global `--data-dir <PATH>` flag placed before the subcommand (e.g., `uv run cagebounty --data-dir /tmp/cb-data runs`).

## Development

```bash
uv sync
uv run pytest
uv run ruff check .
uv run mypy
```
