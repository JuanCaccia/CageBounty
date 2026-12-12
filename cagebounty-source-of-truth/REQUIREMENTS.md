# Requirements

## 1. Functional requirements

### FR-01 — Local-only default
The application MUST default to a local mock target. No public hostname or arbitrary IP may be tested in the MVP.

Acceptance:
- A fresh install has no live-target mode enabled.
- A request to a non-loopback host is rejected before DNS resolution or socket creation.
- Tests prove the transport is never invoked after a scope rejection.

### FR-02 — Explicit target configuration
A test case MUST declare its target origin, allowed path(s), HTTP method(s), and expected resource identifiers. Configuration must be validated before execution.

Acceptance:
- Missing or malformed scope configuration fails closed.
- URL userinfo, unexpected ports, ambiguous host forms, and unsupported schemes are rejected.
- Redirects are disabled in MVP unless a future reviewed requirement explicitly allows a tightly constrained redirect policy.

### FR-03 — Controlled identities
A test case MUST reference two separately configured test identities, A and B. Credentials are supplied at runtime through environment variables or a local secret mechanism and are never stored in plaintext in SQLite or logs.

Acceptance:
- No credential is embedded in source code or fixture files.
- Logs redact authorization headers, cookies, and configured secret values.
- The test refuses to run if either identity is missing.

### FR-04 — Three-control workflow
The workflow MUST run and record:
1. Positive control: A accesses A's own resource.
2. Negative control: request for a known nonexistent resource.
3. Cross-identity test: A requests B's resource.

Acceptance:
- Each control has an independent execution record.
- The positive control must demonstrate the test setup is functioning.
- The negative control establishes the expected not-found/denied baseline.
- If controls do not establish reliable baselines, final status is `UNRESOLVED`.

### FR-05 — Marker-based proof
The local fixture MUST use synthetic, unique marker values for each identity. The verifier MUST check the exact marker, not merely status code, response length, or a generic string.

Acceptance:
- `CONFIRMED` requires A's cross-identity response to contain B's exact marker, while positive and negative controls behave as configured.
- A status code of 200 alone can never confirm a finding.
- If the response cannot be parsed or the marker is absent/ambiguous, status is not `CONFIRMED`.

### FR-06 — Evidence capture
For every request, persist a redacted request record, response status, selected safe headers, response body or bounded body artifact, timestamp, duration, and cryptographic hash.

Acceptance:
- Evidence records are linked to a test run and control type.
- Body size is bounded by configuration.
- Sensitive headers and secret values are redacted before persistence.
- Hashes are calculated over the stored representation and verified on read/export.

### FR-07 — Deterministic verdicts
The verifier MUST return exactly one of:
- `CONFIRMED`
- `DISPROVEN`
- `UNRESOLVED`

Acceptance:
- `CONFIRMED` only follows the marker-based proof rule.
- `DISPROVEN` requires valid controls and evidence that the tested cross-identity access was denied or did not expose B's marker under the defined fixture contract.
- Incomplete, contradictory, timed-out, malformed, or inconclusive runs become `UNRESOLVED`.
- The AI layer cannot override this verdict.

### FR-08 — Report generation
Generate Markdown and JSON reports containing scope, test configuration (without secrets), controls, observations, evidence hashes, verdict, limitations, and reproducibility instructions.

Acceptance:
- Reports never include credentials, session cookies, or unredacted authorization headers.
- Observed facts and AI-generated interpretation are clearly separated.
- Reports include a disclaimer that the verdict is a technical result, not a guarantee of program acceptance or reward.

### FR-09 — CLI
Provide commands for initializing local configuration, running a test case, listing runs, inspecting evidence, verifying evidence hashes, and exporting a report.

Acceptance:
- `--help` exists for every command.
- Invalid configuration exits nonzero with an actionable message.
- Destructive or network-affecting commands clearly show the selected local target before execution.

### FR-10 — AI integration (later milestone)
AI may summarize evidence, suggest additional safe hypotheses within the existing test case, and draft reports. AI MUST NOT directly create arbitrary network requests, modify scope, access secrets, or change deterministic verdicts.

Acceptance:
- AI receives only redacted, size-limited evidence.
- Every proposed action is validated by deterministic policy code.
- Human approval is required before any new test action not already in the approved test plan.

## 2. Non-functional requirements

- NFR-01 Security: fail closed on invalid or missing scope.
- NFR-02 Reproducibility: same fixture and configuration produce the same verdict.
- NFR-03 Auditability: every action is attributable to a run and recorded.
- NFR-04 Maintainability: clear separation between policy, transport, evidence, verifier, CLI, and AI adapter.
- NFR-05 Testability: all core logic is testable without external network access.
- NFR-06 Portability: Linux-first, but avoid unnecessary OS-specific assumptions.
- NFR-07 Resource use: no local LLM required for MVP; low memory footprint.
- NFR-08 Privacy: secrets are runtime-only and evidence is redacted by default.

## 3. Error handling

- Never retry a request automatically in the MVP.
- Network errors, timeouts, unexpected redirects, and invalid responses produce explicit error evidence and usually `UNRESOLVED`.
- Do not silently drop failed controls.
- Error messages must not print secrets.

## 4. Deferred requirements

The following are explicitly deferred: public bug-bounty program ingestion, live-target mode, crawling, endpoint discovery, multi-agent execution, browser automation, report submission, distributed workers, and multi-user support.
