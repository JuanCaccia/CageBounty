# ADR-0005: Phase 2 Constrained Transport, Local Mock Packaging, and Explicit Port Authorization

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

Phase 2 introduces the first real local HTTP execution path in CageBounty: the bundled loopback mock target, the narrow `httpx`-backed transport adapter, and the fixed three-control workflow orchestrator. Several concrete implementation decisions require documentation per `ARCHITECTURE.md` and `AGENTS.md`:

1. Where the bundled mock target package should reside so both tests and the CLI (`cagebounty run --mock-mode`) can import it cleanly under strict `mypy` and `ruff`.
2. How `HttpxTransport` enforces connected peer address verification, bounded response streaming, compression-bomb protection, and zero retries/redirects/proxies.
3. How the CLI enforces ADR-0002's invariant that a `TestCase` JSON file alone cannot broaden or self-authorize a local port.

## Options Considered

1. **Mock target placement:**
   - Top-level `fixtures/mock_target/` outside `src/cagebounty/` (requires editable path hacks or extra wheel packaging rules).
   - Bundled package `src/cagebounty/fixtures/mock_target.py` inside `cagebounty` (strictly typed, packaged cleanly, importable by CLI and tests).
2. **CLI port authorization for `cagebounty run`:**
   - Implicitly trust `target_origin`'s port from `--config` JSON (violates ADR-0002: an untrusted config file could target an unrelated local service on `127.0.0.1`).
   - Require explicit runtime authorization via `--authorized-port <PORT>` (checked against `test_case.target_port` by `ScopePolicy.from_test_case`) or `--mock-mode {secure,vulnerable}` (which binds CageBounty's own `LocalMockServer` strictly to `127.0.0.1:<port>`).

## Decision

- **Bundled mock target:** Implement `LocalMockServer` in `src/cagebounty/fixtures/mock_target.py` using stdlib `http.server.ThreadingHTTPServer` bound strictly to literal `"127.0.0.1"`, with `SECURE` and `VULNERABLE_IDOR` modes, zero hardcoded credentials, and suppressed stderr request logging.
- **Constrained `HttpxTransport`:**
  - Accepts exclusively an `AuthorizedRequest` verified against the bound `ScopePolicy` (`is_authorized_request`, including canonical URL and allowlisted path re-verification).
  - Configures both `httpx.HTTPTransport` and `httpx.Client` explicitly with `trust_env=False`, `retries=0`, `http1=True`, `http2=False`, `max_connections=1`, `max_keepalive_connections=0`, `follow_redirects=False`, `max_redirects=0`, conservative per-phase timeouts, and a finite `total_timeout` deadline against slow-drip responses.
  - Clears `self._client.cookies` before and after every request so target-supplied `Set-Cookie` headers are never replayed across controls.
  - Forbids `Accept-Encoding` overrides in `ScopePolicy`, forces `Accept-Encoding: identity`, rejects any non-`identity` response `Content-Encoding` before reading body bytes, and reads strictly via `response.iter_raw()` so `httpx` never runs automatic decompression decoders (eliminating gzip/deflate bomb amplification).
  - Rejects out-of-range HTTP status codes (`< 100` or `> 599`) fail-closed as transport errors.
  - Verifies the live TCP peer address via `response.extensions["network_stream"].get_extra_info("server_addr")` against literal `("127.0.0.1", authorized_port)` (strict `str` + `int` types) **before** reading any response body bytes (failing closed with `PolicyViolation` if missing or mismatched).
  - Streams raw response bytes in bounded chunks and truncates + aborts the stream at `max_response_bytes`, setting `truncated=True` (which forces `UNRESOLVED`).
  - Keeps `httpx.Client` strictly private (`self._client`) inside `cagebounty.transport.httpx_transport`.
- **CLI explicit port authorization:** `cagebounty run --config <path>` fails closed unless the user explicitly provides `--authorized-port <PORT>` (matching `target_origin`) or `--mock-mode {secure,vulnerable}`.

## Consequences

- Zero chance of an untrusted JSON test case silently hitting an unrelated local daemon on `127.0.0.1`.
- End-to-end local verification works out of the box with `cagebounty run --config <file> --mock-mode secure|vulnerable`.
- Strict typing (`mypy --strict`) and linting (`ruff`) cover the mock fixture automatically.

## Security Impact

- Enforces defense-in-depth at three layers: `ScopePolicy` pre-send authorization, `HttpxTransport` token + peer IP verification, and `IdorOrchestrator` pre-storage redaction.
- Prevents redirect following, proxy hijacking via environment variables, retry amplification, memory exhaustion from oversized/compressed bodies, and secret reflection into evidence digests.
