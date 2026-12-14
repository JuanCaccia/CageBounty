# ADR-0011: Phase 8 Authorized Live-Target Seven-Point Security Gate

- **Status:** Accepted & Verified (Nivel 1 Gates 1–6 + Nivel 2 live public HTTPS `CONFIRMED -> DISPROVEN` via Cloudflare Edge passed 2026-12-14 + 22 automated Gate 7 tests)
- **Date:** 2026-12-12

## Context

`SECURITY_AND_SCOPE.md` §8 forbids live-target execution as a shortcut and mandates a seven-point security gate before any request may leave `127.0.0.1`:

1. A human-provided program policy and exact in-scope assets.
2. Explicit proof/attestation that the user is authorized to test the assets.
3. A reviewed scope parser and redirect/DNS-rebinding-resistant connection policy.
4. Per-program method, rate, concurrency, and data-handling constraints.
5. A visible dry-run plan and explicit human approval for each target/program session.
6. Emergency stop and audit log.
7. Security review and dedicated tests proving out-of-scope requests cannot be sent.

## Decision

- **Strict separation of local vs live modes (`config/schema.py`):**
  - `schema_version: 1` and `schema_version: 2` remain strictly local (`target_mode="local"`, `http://127.0.0.1:<port>` only).
  - `schema_version: 3` with `target_mode="live"` permits exact `https://<hostname>[:<port>]` origins (no plain HTTP, no IP literals, no `localhost`/`.local`/`.internal`, no wildcards, no userinfo).
  - Local `ScopePolicy` refuses `target_mode != "local"` fail-closed; `cagebounty run` never executes live test cases.
- **Gate 1 & Gate 2 — `AuthorizedProgramPolicy` (`policy/live_scope.py`):**
  - Strict Pydantic schema (`extra="forbid"`, `frozen=True`) requiring `program_name`, `program_url` (`https://`), `researcher_handle`, `authorization_statement`, `authorized_at` (UTC), exact `in_scope_origins` (no wildcards), `in_scope_path_prefixes`, `out_of_scope_hosts` (deny-wins), `out_of_scope_path_prefixes` (deny-wins), and `required_headers` (e.g. `User-Agent`, `X-Bug-Bounty`).
  - Structurally incompatible with Phase 5's `ProgramScopeReference` (`import-scope` remains read-only forever and is rejected by `LiveScopePolicy`).
- **Gate 3 — DNS-rebinding & SSRF resistance (`policy/live_scope.py`, `transport/live_httpx_transport.py`):**
  - `LiveScopePolicy.authorize()` resolves DNS pre-connect, verifies EVERY returned IP via `is_public_routable_ip()` (rejecting loopback, RFC1918, link-local/`169.254.169.254`, CGNAT `100.64.0.0/10`, multicast, reserved, unspecified, and IPv4-mapped IPv6), and pins a single validated `pinned_ip` into `AuthorizedRequest`.
  - `LiveHttpxTransport` connects directly to `pinned_ip` while preserving the original `Host` header and TLS SNI (`extensions={"sni_hostname": ...}`) with strict certificate verification (`verify=True`), and verifies the connected TCP peer address equals `pinned_ip` before reading response bytes. Redirects, proxies, retries, server `Set-Cookie` replay, and automatic decompression remain disabled.
- **Gate 4 — Per-program constraints:**
  - Enforces `allowed_methods`, `allow_request_body`, `max_requests_per_minute` pacing, hard `max_requests_per_run` ceiling, and `max_concurrency: Literal[1] = 1`.
- **Gate 5 — Mandatory dry-run and explicit plan approval (`workflow/live_runner.py`, `cli.py`):**
  - `cagebounty run-live` defaults to a zero-network dry-run displaying the exact 3 planned requests, program policy digest, rate limits, and a deterministic `plan_approval_digest`.
  - Live execution requires BOTH `--execute` AND `--approve-plan <PLAN_DIGEST>` matching the frozen plan digest in constant time.
- **Gate 6 — Emergency stop & hash-chained audit log (`policy/audit_log.py`):**
  - `EmergencyStopController` supports in-process abort (`SIGINT`/trigger) and a `--kill-switch-file` checked before every control request.
  - `AuditLog` writes redacted, SHA-256 hash-chained JSONL entries (`audit.jsonl`, mode `0o600`, `O_NOFOLLOW`) verified via `cagebounty audit-verify`.
- **Gate 7 — Dedicated adversarial test suite (`tests/security/test_phase8_live_gate.py`):**
  - Proves DNS rebinding, SSRF/cloud metadata, out-of-scope precedence, wildcard/plain-HTTP policies, rate ceilings, dry-run default, emergency stop, and audit-log tamper detection all fail closed.

## Consequences

- CageBounty can test explicitly authorized bug-bounty targets over HTTPS with deterministic evidence, zero credential persistence, and structural SSRF/DNS-rebinding protection.
- Local mode (`127.0.0.1`) remains the default and completely unaffected.

## Security Impact

- Satisfies every mandatory criterion of `SECURITY_AND_SCOPE.md` §8 before enabling any non-loopback traffic.
