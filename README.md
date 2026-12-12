# CageBounty

Evidence-first, local-first security research assistant focused on deterministic Broken Access Control / IDOR verification against a bundled local mock target.

> Status: Phase 1 (deterministic core, no outbound networking code yet).

## Safety & Integrity Guarantees

- **Local-only MVP (`127.0.0.1` only):** No public internet targets, no hostnames (including `localhost`), no IPv6, and no DNS resolution in MVP.
- **No secret persistence:** Credentials are runtime-only, redaction occurs strictly before storage, SHA-256 hashes cover redacted evidence, and reports never contain secrets.
- **Honest integrity model:** Local SHA-256 hashes detect accidental corruption and inconsistent edits; they do not provide cryptographic tamper-resistance against a local attacker with write access to both artifacts and SQLite, nor do they prove remote server authenticity.

## Development

```bash
uv sync
uv run pytest
uv run ruff check .
uv run mypy
```
