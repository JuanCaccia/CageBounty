# ADR-0009: Phase 6 Real-World Auth Profiles, Query/POST Contracts, Flexible Verifier, and Sequential Suites

- **Status:** Accepted & Verified (manual E2E suite validation passed 2026-12-14)
- **Date:** 2026-12-12

## Context

Phases 1–5 established a fail-closed, deterministic IDOR verification core strictly bounded to `http://127.0.0.1:<port>`, HTTP `GET`, path-only `{resource_id}`, `Authorization: Bearer <token>`, and JSON object field extraction. While sufficient for the bundled mock and simple REST endpoints (e.g., VAmPI), real bug-bounty targets and realistic training labs (e.g., OWASP Juice Shop, crAPI, cookie-based apps, GraphQL/RPC lookup APIs) routinely require:

1. Runtime-only authentication beyond `Bearer` (`Cookie` or custom headers such as `X-API-Key`).
2. `{resource_id}` placement in query parameters (`?id={resource_id}`) or bounded non-destructive JSON `POST` lookup bodies.
3. Response verification across nested JSON arrays or controlled `text/plain` / `text/html` contracts.
4. Sequential execution of multi-case test suites (`cagebounty run-suite`) to amortize setup across multiple endpoints without introducing hidden concurrency.

All Phase 6 capabilities remain strictly local (`http://127.0.0.1:<authorized_port>`). Live-target capability remains blocked behind the 7-point gate in `SECURITY_AND_SCOPE.md` §8 (Phase 8).

## Decision

- **Backward-compatible schema versioning (`schema_version: Literal[1, 2]`):**
  - `schema_version: 1` retains all MVP invariants unchanged (GET-only, `{resource_id}` in `resource_path_template`, default Bearer auth, no query template, no request body).
  - `schema_version: 2` explicitly unlocks Phase 6 capabilities while remaining fail-closed (`extra="forbid"`, `frozen=True`, `hide_input_in_errors=True`).
- **Runtime-only `AuthProfile` (`config/schema.py`, `policy/redaction.py`, `workflow/request_builder.py`):**
  - `scheme: Literal["bearer", "header", "cookie"] = "bearer"`
  - `header_name: str | None = None` (required for `scheme="header"`, validated against safe header name regex and forbidden routing/smuggling headers)
  - `cookie_name: str | None = None` (required for `scheme="cookie"`, validated against RFC 6265 token characters; runtime secret validated to forbid `;`, whitespace, or control chars)
  - `Redactor` always scrubs the configured `header_name`, `Cookie`, `Set-Cookie`, and all secret variants strictly prior to hashing, SQLite storage, CLI output, and reports. `HttpxTransport` continues clearing its cookie jar before and after every send so target-supplied `Set-Cookie` headers are never replayed.
- **Deterministic query templates & opt-in read-only JSON `POST` (`policy/scope.py`, `transport/httpx_transport.py`):**
  - `query_template: dict[str, str] | None` declares exact static or `{resource_id}` query parameters. `ScopePolicy` canonicalizes and validates every key/value pair against the declared template, rejecting extra keys, duplicate keys, percent-encoding tricks, or fragments.
  - `POST` is permitted **only** when `schema_version == 2`, `allowed_methods == ("POST",)`, `allow_request_body == True`, and `request_body_template` (bounded JSON object containing `{resource_id}`) is explicitly configured. `ScopePolicy` validates rendered UTF-8 JSON bytes (`<= 16 KiB`), mints an immutable `AuthorizedRequest.body`, and `IdorOrchestrator` records `request_body_digest` (SHA-256 of the redacted body). Destructive methods (`PUT`, `PATCH`, `DELETE`) remain prohibited.
- **Flexible deterministic verifier (`verification/idor.py`):**
  - `marker_json_path` and `resource_id_json_path` support both JSON object keys (`str`) and non-negative array indices (`int`) for nested collections.
  - `FixtureContract.response_mode: Literal["json_path", "text_exact"] = "json_path"` supports non-JSON text/HTML local fixtures when explicitly configured while preserving the strict three-control matrix (`POSITIVE`, `NEGATIVE`, `CROSS_IDENTITY`) and `UNRESOLVED` on any ambiguity.
- **Sequential local suites (`workflow/suite.py`, `cli.py`):**
  - `cagebounty run-suite --suite <PATH>` loads a bounded local suite manifest (`schema_version: 1`) listing ordered `TestCase` paths, executes each case sequentially (zero hidden concurrency) using the exact same `ScopePolicy`, `HttpxTransport`, `EvidenceStore`, and `IdorOrchestrator`, and emits a sanitized summary in `text`, `json`, or `markdown`.

## Consequences

- Researchers can validate cookie-auth, custom-header auth, query-parameter IDORs, JSON `POST`/GraphQL lookup IDORs, and multi-endpoint suites locally with zero secret persistence and full SHA-256 evidence integrity.
- Existing v1 `TestCase` files and all MVP security boundaries remain completely unaffected.

## Security Impact

- Preserves literal `127.0.0.1:<authorized_port>` peer verification, zero DNS, zero proxies, zero redirects, and zero retries.
- Rejects header smuggling, query injection, unauthorized POST bodies, and oversized request bodies fail-closed before socket I/O.
- Guarantees that custom auth headers and auth cookies are redacted strictly before persistence or hashing.
