# ADR-0002: Scope Guard — Strict `127.0.0.1`-Only Policy in MVP

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

`SECURITY_AND_SCOPE.md` mandates that the MVP tests only the bundled local mock application and fails closed on any ambiguous or invalid destination. An earlier draft considered allowing `127.0.0.1`, `::1`, and `localhost` with DNS resolution checks. However, permitting arbitrary loopback hosts or ports can unintentionally reach unrelated local services, and allowing `localhost` introduces DNS/hosts-file resolution and TOCTOU/rebinding complexity that is unnecessary for the MVP.

## Options Considered

1. Allow `127.0.0.1`, `::1`, and `localhost` with DNS resolution + peer IP verification.
2. Restrict MVP exclusively to literal `127.0.0.1` over `http` on the exact authorized mock target port, rejecting all domain names (including `localhost`) and IPv6.

## Decision

Adopt **Option 2** for the MVP:
- Accept **only** scheme `http` and literal host `127.0.0.1`.
- Reject **all** hostnames/domain names, including `localhost` (zero DNS resolution in MVP).
- Reject IPv6 (`::1`), IPv4-mapped IPv6, decimal/octal IP representations, and any non-`127.0.0.1` IP.
- Enforce an **exact authorized port** matching the runtime-bound mock target port; test-case configuration cannot broaden host, scheme, port, redirect, or method invariants beyond what the runtime policy authorizes.
- Enforce explicit path allowlist/template matching after strict path validation (rejecting `..`, `.`, backslashes, URL userinfo, fragments, and unexpected query parameters).
- Enforce explicit HTTP method allowlist (GET-only by default in MVP).
- In Phase 2 transport, disable environment proxies (`trust_env=False`), disable redirects (`follow_redirects=False`), disable retries (`retries=0`), and verify the connected peer address is `127.0.0.1`.

IPv6 (`::1`) and DNS-verified `localhost` support are explicitly deferred to a future phase.

## Consequences

- Zero DNS attack surface and zero TOCTOU/DNS-rebinding risk in MVP.
- Prevents accidental requests to unrelated local daemons listening on other ports or IPv6 loopback.
- Slightly narrower than generic loopback, which is appropriate for a single-mock MVP.

## Security Impact

- Strictly strengthens `SECURITY_AND_SCOPE.md` §2.
- Security-boundary tests will assert that `localhost` and public domains are rejected without invoking `socket.getaddrinfo` or the transport adapter.
