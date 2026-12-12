# Architecture

## 1. Architectural rule

The deterministic core owns policy, network execution, evidence integrity, and verdicts. The AI layer is an optional advisor with no direct authority over those capabilities.

## 2. Logical components

### CLI
Accepts user commands and validated configuration. It does not contain security policy or HTTP logic.

### Configuration loader
Loads and validates a versioned test-case file. Rejects unknown fields where practical, malformed URLs, unsupported methods, and incomplete identity references.

### Scope Guard
A mandatory policy boundary called immediately before transport execution. In MVP it accepts **exclusively** literal `127.0.0.1` over `http` on the exact configured mock target port, plus explicitly allowed paths and HTTP methods (GET-only by default). All hostnames (including `localhost`), IPv6 addresses (`::1`), non-loopback IPs, URL userinfo, path traversal segments, and unconfigured ports are rejected prior to any DNS lookup or socket creation; arbitrary test-case configuration cannot broaden these MVP invariants. IPv6 and DNS-based loopback validation are deferred to a later phase. The transport must also disable environment proxies (`trust_env=False`) and verify the connected peer address is `127.0.0.1`.

### HTTP Transport
A narrow adapter around `httpx`. It accepts only a request object already approved by Scope Guard. It has no redirect following, no automatic retries, conservative timeouts, and bounded response sizes.

### Test Orchestrator
Runs the fixed positive / negative / cross-identity sequence. It does not invent additional requests. A test plan is explicit and immutable for the duration of a run.

### Evidence Store
Persists redacted request/response evidence, metadata, timestamps, and hashes. SQLite stores metadata; larger bounded bodies may be stored as content-addressed files under the application data directory. Evidence is append-only from the application's perspective.

### Deterministic Verifier
Consumes structured evidence and test-case expectations. Produces `CONFIRMED`, `DISPROVEN`, or `UNRESOLVED`. It has no model dependency.

### Report Generator
Exports Markdown and JSON. It distinguishes observed facts, deterministic conclusions, and optional AI commentary.

### AI Advisor (deferred)
Receives redacted evidence and may summarize or suggest hypotheses. It cannot call transport, access credentials, modify scope, write evidence, or set verdicts.

## 3. Data flow

1. User selects a local test case.
2. Configuration loader validates schema and references.
3. Orchestrator creates a run and freezes the test plan.
4. For each predefined control, request builder creates a constrained request.
5. Scope Guard validates scheme, host, resolved address, port, path, method, and policy.
6. Transport executes one request with strict timeout and response-size limit.
7. Redactor removes secrets; Evidence Store persists request and response metadata/body hash.
8. After all required controls finish, Deterministic Verifier evaluates the evidence.
9. Report Generator exports the result.
10. Optional AI Advisor may summarize the already-redacted report after the verdict is fixed.

## 4. Suggested package layout

```text
cagebounty/
  pyproject.toml
  README.md
  src/cagebounty/
    __init__.py
    cli.py
    config/
      schema.py
      loader.py
    policy/
      scope.py
      redaction.py
    transport/
      interface.py
      httpx_transport.py
    workflow/
      models.py
      orchestrator.py
      request_builder.py
    evidence/
      models.py
      store.py
      hashing.py
    verification/
      verdicts.py
      idor.py
    reporting/
      markdown.py
      json_report.py
    ai/
      interface.py  # stub only in MVP
  tests/
    unit/
    integration/
    security/
  fixtures/
    mock_target/
  docs/
```

The implementation may adjust names if it records an ADR explaining why. Keep modules small and avoid circular dependencies.

## 5. Key interfaces (conceptual)

- `ScopePolicy.authorize(request_intent, resolved_addresses) -> AuthorizedRequest | PolicyViolation`
- `Transport.send(authorized_request) -> TransportResponse`
- `EvidenceStore.append(run_id, control_type, request, response) -> EvidenceRecord`
- `EvidenceStore.verify_integrity(evidence_id) -> bool`
- `IdorVerifier.evaluate(test_case, evidence_bundle) -> VerdictResult`
- `ReportGenerator.render(run, evidence, verdict) -> Report`

Do not allow a raw `httpx.Client` to leak outside the transport module.

## 6. State machine

`CREATED -> CONFIG_VALIDATED -> RUNNING -> EVIDENCE_COMPLETE -> EVALUATED -> EXPORTED`

Failure states: `REJECTED_BY_POLICY`, `INCOMPLETE`, `FAILED`. A failed or incomplete run cannot transition to `CONFIRMED`.

## 7. Technology choices

- Python 3.13.5 (`requires-python >= 3.12`) managed via `uv`
- httpx
- Pydantic
- SQLite via standard library `sqlite3` initially (XDG Data Directory by default)
- pytest
- `argparse` (stdlib) for CLI, `json` (stdlib) for test-case configuration, `http.server` (stdlib) for the local mock target
- Ruff for linting/formatting and strict `mypy` for static type checking

Avoid adding an ORM, task queue, web dashboard, or agent framework to the MVP without a documented need.
