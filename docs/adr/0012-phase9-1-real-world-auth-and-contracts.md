# ADR-0012: Phase 9.1 — Real-World Auth Profiles and Flexible Fail-Closed Contracts

- **Status:** Accepted
- **Date:** 2026-12-14
- **Relates to:** ADR-0003, ADR-0004, ADR-0009, ADR-0011

## Context

Real-world validation against third-party applications (VAmPI, OWASP Juice Shop) and common production frameworks (Rails, Django, Spring, Next.js, multi-tenant SaaS) showed that the single-credential `AuthProfile` and strict JSON-object-only `FixtureContract` blocked legitimate targets:

1. Production endpoints frequently require non-secret auxiliary headers (`Origin`, `Referer`, `X-Tenant-ID`, `Accept-Version`).
2. Cookie-authenticated SPAs commonly send multiple cookies (`session` + double-submit `XSRF-TOKEN` + UI/locale cookies like `language=en`) alongside a runtime CSRF header (`X-CSRF-Token` / `X-XSRF-TOKEN`).
3. Many REST endpoints return root JSON arrays (`[{"id": ..., "marker": ...}]`) with `200 []` for nonexistent/denied records, unordered arrays where items must be located by `id`, or RFC 7807 `application/problem+json` / `text/plain` bodies on `403`/`404` error responses while returning `application/json` on `200`.

## Decision

Extend `schema_version >= 2` (and `schema_version == 3` live cases) strictly additively without relaxing confirmation criteria or breaking `schema_version == 1`:

1. **Non-secret `TestCase.extra_headers`:**
   - Up to 16 printable ASCII headers. Explicitly forbids hop-by-hop headers (`Host`, `Connection`, `Transfer-Encoding`, etc.), auth/cookie/CSRF headers, and `Bearer`/`Basic`/`Token` prefixes.
   - `Redactor` allows declared `extra_headers` in `request_headers_redacted` after scrubbing all runtime secret variants, while always giving `_sensitive_headers` precedence.
2. **Multi-cookie allowlist + runtime CSRF references in `AuthProfile`:**
   - `extra_cookie_refs: dict[str, str]` resolves additional runtime cookies exclusively from env vars (rejecting `;`, `,`, whitespace) and adds every value to `RuntimeCredentials.all_secrets`.
   - `static_cookies: dict[str, str]` permits non-secret UI/locale cookies only, rejecting sensitive cookie name hints (`session`, `token`, `jwt`, `csrf`, `auth`, etc.).
   - `csrf_header_name` + `csrf_token_ref` must be declared together; the resolved token is scrubbed by `Redactor` and `csrf_header_name` is forced into `extra_sensitive_headers` (`[REDACTED]`).
   - `ScopePolicy` and `LiveScopePolicy` enforce an explicit `allowed_cookie_names` allowlist derived from `AuthProfile.declared_cookie_names`, rejecting any undeclared or injected cookie.
3. **Root JSON arrays, order-independent lookup, and `4xx` error content-types in `FixtureContract`:**
   - `IdorVerifier` parses JSON objects **or** root arrays (`dict | list`), rejecting primitives and duplicate keys.
   - Opt-in `negative_empty_root_array` and `disproven_empty_root_array` allow `200 []` only when explicitly enabled and zero markers appear anywhere.
   - Opt-in `array_lookup_id_field` (with optional `array_lookup_path`) locates the **unique** object matching `{resource_id}` inside a list (`len(matches) == 1`, fail-closed on 0 or >1).
   - Opt-in `error_content_type_prefixes` relaxes `Content-Type` matching on HTTP `4xx` responses only (`2xx` strictly requires `expected_content_type_prefix`), while still parsing `+json` errors strictly to catch `\uXXXX` marker smuggling and scanning non-JSON UTF-8 error bodies and headers for any marker leak.

## Consequences

- Zero secrets are ever written to configs, SQLite, body artifacts, audit logs, or reports.
- `CONFIRMED` still strictly requires valid `POSITIVE` + `NEGATIVE` controls, exact `marker_b` at the contract path, and matching `resource_b_id`.
- `schema_version == 1` configs remain strictly unchanged and fail closed if Phase 9.1 fields are present.
