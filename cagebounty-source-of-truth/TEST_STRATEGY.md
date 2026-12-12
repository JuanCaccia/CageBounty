# Test Strategy

## 1. Required development method

Use strict TDD for core behavior:
1. Write a failing test describing one requirement.
2. Implement the smallest change that passes.
3. Refactor without changing behavior.
4. Run the focused test, then the full suite.
5. Record any changed design decision.

Do not write large implementation batches before tests exist.

## 2. Test layers

### Unit tests
- URL and path policy parsing.
- Loopback and port validation.
- Redaction of authorization headers, cookies, and configured secrets.
- Response-size limits.
- Hash creation and verification.
- Verdict rules for all combinations of control outcomes.
- Report redaction.

### Integration tests
- End-to-end positive control against local fixture.
- End-to-end negative control against local fixture.
- Cross-identity access denied fixture -> `DISPROVEN`.
- Cross-identity access allowed with B marker exposed -> `CONFIRMED`.
- Missing identity, timeout, malformed response, missing control -> `UNRESOLVED`.

### Security-boundary tests
- Any hostname (including public hostnames and `localhost`) is rejected before DNS/network access (verified zero DNS lookups in MVP).
- Non-`127.0.0.1` IPs (including public IPs, private RFC1918 IPs, IPv6 `::1`, and alternate numeric IP encodings) are rejected in MVP.
- URL userinfo rejected.
- Unexpected port (anything other than the exact authorized mock target port) rejected.
- Disallowed path, path traversal (`..`/`.`), or disallowed method rejected.
- Redirect response is not followed.
- Environment proxies (`HTTP_PROXY`/`HTTPS_PROXY`) are ignored (`trust_env=False`).
- Scope rejection prevents transport invocation.
- Secrets absent from logs, SQLite, exported reports, and AI input fixtures.
- Oversized response is safely truncated/rejected and cannot be treated as proof.
- Corrupted evidence hash forces `UNRESOLVED`.
- Marker matching fails if marker appears only outside the configured JSON field path (no substring matching).

## 3. Deterministic verdict matrix

| Positive control | Negative control | Cross-identity observation | Result |
|---|---|---|---|
| Valid | Valid | Exact B marker observed by A at configured JSON field path (e.g. `resource.marker`) | `CONFIRMED` |
| Valid | Valid | B marker absent and expected denial/baseline observed | `DISPROVEN` |
| Invalid | Any | Any | `UNRESOLVED` |
| Any | Invalid | Any | `UNRESOLVED` |
| Valid | Valid | Timeout, malformed, ambiguous, or incomplete | `UNRESOLVED` |
| Valid | Valid | Generic 200 without exact B marker | `DISPROVEN` only if fixture contract establishes the response as a valid non-disclosure; otherwise `UNRESOLVED` |
| Any | Any | Evidence hash mismatch | `UNRESOLVED` |

The implementation must document the fixture-specific conditions that distinguish `DISPROVEN` from `UNRESOLVED`.

## 4. Test fixture

Build a deliberately vulnerable local-only fixture with:
- Identity A and identity B.
- One synthetic resource owned by A and one by B.
- Unique marker values.
- A secure mode that enforces ownership.
- An intentionally vulnerable mode that omits ownership enforcement.
- A nonexistent resource response.

The fixture must bind only to loopback and must never be deployed publicly. It must not contain real credentials or data.

## 5. Quality gates

Before merging a feature:
- All tests pass.
- Lint and type checks pass.
- No secrets or generated evidence are committed.
- Security-boundary tests pass.
- Requirements and docs are updated if behavior or interfaces changed.
- QA agent reviews independently and reports evidence, not just a pass/fail assertion.
