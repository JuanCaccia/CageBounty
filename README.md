# CageBounty

Evidence-first, local-first security research assistant focused on deterministic Broken Access Control / IDOR verification against a bundled local mock target.

> Status: Phase 2 complete (deterministic core + local `127.0.0.1` mock fixture + constrained `httpx` transport + three-control orchestrator; Phase 3 SQLite persistence and report export upcoming).

## Safety & Integrity Guarantees

- **Local-only MVP (`127.0.0.1` only):** No public internet targets, no hostnames (including `localhost`), no IPv6, and no DNS resolution in MVP.
- **Hard transport boundaries:** `ScopePolicy` authorizes every request pre-send; `HttpxTransport` disables proxies (`trust_env=False`), redirects (`follow_redirects=False`), and retries (`retries=0`), verifies the connected peer IP is literally `127.0.0.1:<authorized_port>`, and enforces strict timeouts and bounded streaming reads.
- **No secret persistence:** Credentials are runtime-only, redaction occurs strictly before storage/hashing, SHA-256 hashes cover redacted evidence, and output/reports never contain secrets.
- **Honest integrity model:** Local SHA-256 hashes detect accidental corruption and inconsistent edits; they do not provide cryptographic tamper-resistance against a local attacker with write access to both artifacts and SQLite, nor do they prove remote server authenticity.

## Safe Local Quickstart

```bash
uv sync

# 1. Generate a local-only test case template (no secrets stored in JSON)
uv run cagebounty init --output /tmp/cagebounty-case.json --port 8765

# 2. Supply two distinct synthetic runtime credentials via environment variables
export CAGEBOUNTY_TOKEN_A="synth-token-alpha-0001"
export CAGEBOUNTY_TOKEN_B="synth-token-bravo-0002"

# 3. Run the three-control workflow against the bundled local mock (secure -> DISPROVEN)
uv run cagebounty run --config /tmp/cagebounty-case.json --mock-mode secure

# 4. Run against the intentionally vulnerable local mock (vulnerable -> CONFIRMED)
uv run cagebounty run --config /tmp/cagebounty-case.json --mock-mode vulnerable
```

## Development

```bash
uv sync
uv run pytest
uv run ruff check .
uv run mypy
```
