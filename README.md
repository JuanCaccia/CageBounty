# CageBounty

Evidence-first, local-first security research assistant focused on deterministic Broken Access Control / IDOR verification against a bundled local mock target.

> Status: Phases 0–8 complete & verified (277 automated tests passing; **Phases 6, 7 & 8 manually verified end-to-end**, including Phase 8 **live public HTTPS** validation `CONFIRMED -> DISPROVEN` against VAmPI over Cloudflare Quick Tunnel and real-world **OWASP Juice Shop** validation: `run-suite` `DISPROVEN` on `/api/Addresss/{id}` + `CONFIRMED` on `/rest/basket/{id}` with opt-in soft-404 contracts, real browser HAR `draft-from-capture` auto-inferring `data.Products.[0].description` & `data.id`, `verify` VALID, disclosure export, and zero-secret persistence).

- **Manual de uso detallado (guías paso a paso con VAmPI y OWASP Juice Shop):** [docs/USER_MANUAL.md](docs/USER_MANUAL.md)
- **Architecture Decision Records (ADRs):** [docs/adr/](docs/adr/)

## Safety & Integrity Guarantees

- **Local-first by default (`127.0.0.1` only):** `cagebounty run` and `cagebounty run-suite` remain strictly bound to `http://127.0.0.1:<authorized_port>` (zero DNS, no hostnames, no `localhost`, no IPv6).
- **Phase 8 seven-point live-target gate (`run-live`):** Requires a `schema_version: 3` live `TestCase` (`https://` exact hostname) **and** a human-attested `AuthorizedProgramPolicy` (`in_scope_origins`, deny-wins `out_of_scope_*`, per-program rate/request limits, researcher headers). Defaults to **zero-network dry-run**; execution requires `--execute --approve-plan <PLAN_SHA256>`. `LiveScopePolicy` + `LiveHttpxTransport` enforce pre-connect DNS resolution rejecting all non-public/metadata IPs (`127.0.0.0/8`, RFC1918, `169.254.169.254`, `100.64.0.0/10`, `::1`, IPv4-mapped IPv6), IP pinning with preserved `Host` & TLS SNI + strict cert verification, emergency stop (`--kill-switch-file` / `SIGINT`), and a SHA-256 hash-chained `audit.jsonl` (`audit-verify`).
- **No secret persistence:** Credentials (`Bearer`, custom header, or single auth `Cookie`) are runtime-only, redaction occurs strictly before storage/hashing, truncated bodies are never written to disk, SHA-256 hashes cover redacted evidence, and SQLite/CLI/audit logs/reports never contain secrets.
- **Honest integrity model:** Local SHA-256 hashes detect accidental corruption and inconsistent edits; they do not provide cryptographic tamper-resistance against a local attacker with write access to both artifacts and SQLite, nor do they prove remote server authenticity.
- **Contained optional AI advisor:** Disabled by default (`--ai-advisor disabled`). Supports `--ai-advisor offline`, local `--ai-advisor ollama` (`127.0.0.1`-only), and opt-in HTTPS `--ai-advisor openai-compat` behind `AiContainmentEngine` + `HumanApprovalGate`. `src/cagebounty/ai/` has zero network/OS/SQLite imports (enforced via AST tests).

## Safe Local Quickstart

```bash
uv sync

# 1. Generate a local-only test case template with unique synthetic markers (no secrets)
uv run cagebounty init --output /tmp/cagebounty-case.json --port 8765 --generate-markers

# 1b. Or draft redacted v2 TestCases + suite.json from an offline HAR or Burp XML capture
uv run cagebounty draft-from-capture --file /path/to/capture.har --output-dir /tmp/drafts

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
# Optional: responsible-disclosure draft or opt-in AI commentary (offline / ollama / openai-compat)
uv run cagebounty export --run-id <RUN_ID> --format markdown --template disclosure --output /tmp/disclosure.md
uv run cagebounty export --run-id <RUN_ID> --format markdown --ai-advisor offline --output /tmp/report-ai.md

# 6. Compare two persisted runs (e.g., before vs after fix: CONFIRMED -> DISPROVEN)
uv run cagebounty compare --run-a <RUN_A_ID> --run-b <RUN_B_ID> --format markdown

# 7. Authorized live-target workflow (Phase 8 seven-point gate: dry-run by default)
uv run cagebounty init-program-policy --output /tmp/program-policy.json \
  --program-name "Example Program" --program-url "https://security.example.com/bounty" \
  --researcher-handle "your_handle" --in-scope-origin "https://api.example.com" \
  --in-scope-path-prefix "/api/v1/"
uv run cagebounty run-live --config /tmp/live-case-v3.json --program-policy /tmp/program-policy.json
# Re-run with --execute --approve-plan <PLAN_DIGEST> only after reviewing the dry-run output
uv run cagebounty audit-verify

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
