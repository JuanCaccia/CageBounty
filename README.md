# CageBounty

Evidence-first, local-first security research assistant focused on deterministic Broken Access Control / IDOR verification against a bundled local mock target.

> Status: Phases 0–9 (9.1–9.5) + Local Web UI complete & verified (300 automated tests passing, `ruff` + `mypy --strict` clean; **Phases 6, 7, 8 & Local UI manually verified end-to-end** against VAmPI over Cloudflare Quick Tunnel and OWASP Juice Shop; **Phase 9** adds real-world auth/contracts, value-free `UNRESOLVED` diagnostics & redacted disclosure `curl`, dual-HAR A/B diffing + `promote-to-live` + `run-live-suite`, dedicated deterministic **BFLA** engine, and first-class **GraphQL** field-level authorization).

- **Manual de uso de la Interfaz Web Local (para empezar paso a paso):** [docs/MANUAL_USUARIO_UI.md](docs/MANUAL_USUARIO_UI.md)
- **Manual técnico CLI (guías paso a paso con VAmPI, OWASP Juice Shop y Fase 9):** [docs/USER_MANUAL.md](docs/USER_MANUAL.md)
- **Architecture Decision Records (ADRs):** [docs/adr/](docs/adr/) (ADR-0001 through ADR-0017)

## Safety & Integrity Guarantees

- **Local-first by default (`127.0.0.1` only):** `cagebounty run`, `run-suite`, and `bfla-run` remain strictly bound to `http://127.0.0.1:<authorized_port>` (zero DNS, no hostnames, no `localhost`, no IPv6).
- **Phase 8 + 9.3 live-target gate (`run-live`, `run-live-suite`, `bfla-run-live`):** Requires a `schema_version: 3` live `TestCase` (`https://` exact hostname) **and** a human-attested `AuthorizedProgramPolicy` (`in_scope_origins`, deny-wins `out_of_scope_*`, per-program & per-suite shared rate/request limits, researcher headers). Defaults to **zero-network dry-run**; execution requires `--execute --approve-plan <PLAN_SHA256>`. `LiveScopePolicy` + `LiveHttpxTransport` enforce pre-connect DNS resolution rejecting all non-public/metadata IPs (`127.0.0.0/8`, RFC1918, `169.254.169.254`, `100.64.0.0/10`, `::1`, IPv4-mapped IPv6), IP pinning with preserved `Host` & TLS SNI + strict cert verification, emergency stop (`--kill-switch-file` / `SIGINT`), and a SHA-256 hash-chained `audit.jsonl` (`audit-verify`).
- **Read-only by default + double opt-in for mutations:** State-changing BFLA methods (`PUT`, `PATCH`, `DELETE`) and GraphQL `mutation` operations are rejected unless explicitly opted in (`--allow-state-changing` / `--graphql-mutation`) **and** paired with `--canary-attestation`. HAR auto-drafting always skips GraphQL mutations fail-closed.
- **No secret persistence:** Credentials (`Bearer`, custom header, multi-cookie allowlist via `--extra-cookie-ref`, runtime `--csrf-token-ref`) are runtime-only, redaction occurs strictly before storage/hashing, truncated bodies are never written to disk, SHA-256 hashes cover redacted evidence, and SQLite/CLI/audit logs/reports/diagnostics/drafts never contain secrets or raw response PII.
- **Honest integrity model:** Local SHA-256 hashes detect accidental corruption and inconsistent edits; they do not provide cryptographic tamper-resistance against a local attacker with write access to both artifacts and SQLite, nor do they prove remote server authenticity.
- **Contained optional AI advisor:** Disabled by default (`--ai-advisor disabled`). Supports `--ai-advisor offline`, local `--ai-advisor ollama` (`127.0.0.1`-only), and opt-in HTTPS `--ai-advisor openai-compat` behind `AiContainmentEngine` + `HumanApprovalGate`. `src/cagebounty/ai/` has zero network/OS/SQLite imports (enforced via AST tests).

## Safe Local Quickstart

```bash
uv sync

# 1. Generate a local-only test case template with unique synthetic markers (no secrets)
uv run cagebounty init --output /tmp/cagebounty-case.json --port 8765 --generate-markers

# 1b. Draft redacted v2 TestCases + suite.json from one HAR/Burp XML or dual A/B HAR diff
uv run cagebounty draft-from-capture --file /path/to/capture.har --output-dir /tmp/drafts --verbose
uv run cagebounty draft-from-capture --file-a /path/to/user-a.har --file-b /path/to/user-b.har --output-dir /tmp/drafts

# 2. Supply two distinct synthetic runtime credentials via environment variables
export CAGEBOUNTY_TOKEN_A="synth-token-alpha-0001"
export CAGEBOUNTY_TOKEN_B="synth-token-bravo-0002"

# 3. Run the three-control workflow against the bundled local mock (secure -> DISPROVEN / vulnerable -> CONFIRMED)
uv run cagebounty run --config /tmp/cagebounty-case.json --mock-mode secure
uv run cagebounty run --config /tmp/cagebounty-case.json --mock-mode vulnerable

# 4. Run a sequential multi-case suite manifest
uv run cagebounty run-suite --suite /tmp/suite.json --mock-mode vulnerable --format markdown

# 5. Dedicated vertical access-control (BFLA) workflow (Phase 9.4)
export CAGEBOUNTY_ADMIN_TOKEN="synth-admin-token-0001"
export CAGEBOUNTY_MEMBER_TOKEN="synth-member-token-0002"
uv run cagebounty bfla-init --output /tmp/bfla-admin.json --port 8766 --force
uv run cagebounty bfla-run --config /tmp/bfla-admin.json --mock-mode vulnerable --disclosure-output /tmp/bfla.md

# 6. First-class GraphQL BOLA/BFLA with field-level authorization (Phase 9.5)
uv run cagebounty init --output /tmp/gql-order.json --port 8767 --path-template /graphql \
  --graphql-operation-name GetOrder \
  --graphql-query 'query GetOrder($id: ID!) { order(id: $id) { id secret } }' \
  --graphql-variables '{"id": "{resource_id}"}' \
  --marker-json-path data.order.secret --resource-id-json-path data.order.id --generate-markers
uv run cagebounty run --config /tmp/gql-order.json --mock-mode secure

# 7. List, inspect (with value-free UNRESOLVED diagnostics), verify integrity, and export disclosure + redacted curl
uv run cagebounty runs
uv run cagebounty inspect --run-id <RUN_ID>
uv run cagebounty verify --run-id <RUN_ID>
uv run cagebounty export --run-id <RUN_ID> --format markdown --template disclosure --output /tmp/disclosure.md
uv run cagebounty compare --run-a <RUN_A_ID> --run-b <RUN_B_ID> --format markdown

# 8. Authorized live-target workflow (promote reviewed drafts + live single/suite dry-run by default)
uv run cagebounty init-program-policy --output /tmp/program-policy.json \
  --program-name "Example Program" --program-url "https://security.example.com/bounty" \
  --researcher-handle "your_handle" --in-scope-origin "https://api.example.com" \
  --in-scope-path-prefix "/api/v1/"
uv run cagebounty promote-to-live --draft /tmp/drafts/case.json \
  --target-origin https://api.example.com --program-policy /tmp/program-policy.json \
  --output /tmp/live-case-v3.json --acknowledge-markers-reviewed
uv run cagebounty run-live --config /tmp/live-case-v3.json --program-policy /tmp/program-policy.json
uv run cagebounty run-live-suite --suite /tmp/live-suite/suite.json --program-policy /tmp/program-policy.json
# Re-run with --execute --approve-plan <PLAN_DIGEST> only after reviewing the dry-run output
uv run cagebounty audit-verify

# 9. Launch the strictly local 5-screen web UI (127.0.0.1 only, zero external dependencies)
uv run cagebounty ui --port 8787
# Opens Dashboard, Cases (create/import HAR/edit/promote), Execute (dry-run + approve + kill-switch), Runs, and Reports

# 10. Purge local evidence (explicit target + --confirm required)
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
