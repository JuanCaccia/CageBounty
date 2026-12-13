# CageBounty

Evidence-first, local-first security research assistant focused on deterministic Broken Access Control / IDOR verification against a bundled local mock target.

> Status: Phase 6 complete (local `127.0.0.1` deterministic core, constrained `httpx` transport, three-control orchestrator, SQLite/content-addressed evidence store, Markdown/JSON & responsible-disclosure reports, optional contained AI advisor, multi-run comparison, read-only scope import, **Phase 6 v2 contracts**: pluggable runtime-only `Bearer`/`Header`/`Cookie` auth, query templates, opt-in bounded JSON `POST` lookups, nested JSON array & `text_exact` verification, and sequential `run-suite` execution).

- **Manual de uso detallado (con guía paso a paso contra VAmPI):** [docs/USER_MANUAL.md](docs/USER_MANUAL.md)
- **Architecture Decision Records (ADRs):** [docs/adr/](docs/adr/)

## Safety & Integrity Guarantees

- **Local-only boundary (`127.0.0.1` only):** No public internet targets, no hostnames (including `localhost`), no IPv6, and no DNS resolution until Phase 8 live-target gate (`SECURITY_AND_SCOPE.md` §8).
- **Hard transport boundaries:** `ScopePolicy` authorizes every request pre-send (including exact canonical query templates and bounded opt-in JSON `POST` bodies); `HttpxTransport` disables proxies (`trust_env=False`), redirects (`follow_redirects=False`), server `Set-Cookie` replay, automatic decompression (`iter_raw`), and retries (`retries=0`), verifies the connected peer IP is literally `127.0.0.1:<authorized_port>`, and enforces strict timeouts (`total_timeout`) and bounded streaming reads.
- **No secret persistence:** Credentials (`Bearer`, custom header, or single auth `Cookie`) are runtime-only, redaction occurs strictly before storage/hashing, truncated bodies are never written to disk, SHA-256 hashes cover redacted evidence, and SQLite/CLI/reports never contain secrets.
- **Honest integrity model:** Local SHA-256 hashes detect accidental corruption and inconsistent edits; they do not provide cryptographic tamper-resistance against a local attacker with write access to both artifacts and SQLite, nor do they prove remote server authenticity.
- **Contained optional AI advisor:** Disabled by default (`--ai-advisor disabled`). When explicitly opted in (`--ai-advisor offline` or a custom `AiAdvisor` wrapped in `AiContainmentEngine`), the advisor receives only redacted, size-bounded data, cannot access sockets/credentials/SQLite or alter deterministic verdicts, and every proposed action passes deterministic `ScopePolicy` + explicit human approval checks.

## Safe Local Quickstart

```bash
uv sync

# 1. Generate a local-only test case template with unique synthetic markers (no secrets)
uv run cagebounty init --output /tmp/cagebounty-case.json --port 8765 --generate-markers

# 1b. Or generate a schema v2 case (e.g. Cookie auth, query param, or opt-in POST JSON lookup)
uv run cagebounty init --output /tmp/cagebounty-query.json --port 8765 \
  --path-template "/api/v1/resource" --query-param "id={resource_id}" \
  --auth-scheme cookie --auth-cookie-name session --generate-markers

# 2. Supply two distinct synthetic runtime credentials via environment variables
export CAGEBOUNTY_TOKEN_A="synth-token-alpha-0001"
export CAGEBOUNTY_TOKEN_B="synth-token-bravo-0002"

# 3. Run the three-control workflow against the bundled local mock (secure -> DISPROVEN)
uv run cagebounty run --config /tmp/cagebounty-case.json --mock-mode secure

# 4. Run against the intentionally vulnerable local mock (vulnerable -> CONFIRMED)
uv run cagebounty run --config /tmp/cagebounty-case.json --mock-mode vulnerable

# 4b. Or run a sequential multi-case suite manifest
uv run cagebounty run-suite --suite /tmp/suite.json --mock-mode vulnerable --format markdown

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
