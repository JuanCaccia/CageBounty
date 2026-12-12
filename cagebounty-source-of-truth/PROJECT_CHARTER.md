# Project Charter

## 1. Product statement

CageBounty is a local-first, evidence-first assistant for security researchers. It helps investigate a narrowly defined class of authorization flaws by organizing test cases, executing bounded requests against explicitly authorized targets, preserving verbatim redacted evidence (never persisting credentials or secrets), and producing reproducible findings.

The system is not an autonomous penetration tester. AI proposes hypotheses and helps interpret evidence; deterministic code enforces scope, executes approved test plans, evaluates verifiable conditions, and controls state transitions.

## 2. Problem

Security-testing agents can hallucinate responses, confuse HTTP status codes with proof, stop too early, exceed authorized scope, or turn ambiguous observations into confident vulnerability claims. CageBounty addresses these risks through hard policy boundaries, immutable evidence records, control experiments, explicit uncertainty, and human review.

## 3. Primary user

A solo security learner/researcher who understands basic HTTP and web applications and wants a disciplined workflow for authorized bug-bounty research.

## 4. MVP objective

Given a local mock web application, two controlled identities (A and B), and a manually defined resource test case, CageBounty must:

1. Validate that the target is in the configured local scope.
2. Execute a positive control using identity A against A's own resource.
3. Execute a negative control against a known nonexistent resource.
4. Execute a cross-identity test using A against B's resource, only when explicitly configured and safe.
5. Store redacted requests, responses, timestamps, test configuration (without secrets), and SHA-256 hashes calculated over the redacted evidence representation. Credentials are never persisted; redaction happens strictly before storage; reports never contain secrets.
6. Produce one of `CONFIRMED`, `DISPROVEN`, or `UNRESOLVED` using deterministic rules.
7. Generate a report that distinguishes observed facts from interpretation.

## 5. Non-goals for MVP

- General-purpose vulnerability scanning.
- Automatic target discovery, crawling, fuzzing, or endpoint enumeration.
- Exploiting real third-party systems.
- Autonomous selection of targets or expansion of scope.
- Password guessing, credential stuffing, brute force, or MFA bypass.
- Destructive actions, denial-of-service, persistence, malware, or data exfiltration.
- Automatic submission of bug-bounty reports.
- Claims that a finding is bounty-eligible or guaranteed to receive payment.
- Multi-agent autonomy before deterministic core and tests are complete.

## 6. Product principles

- Safety before capability.
- Evidence before conclusions.
- Deterministic controls before AI orchestration.
- Least privilege for every component.
- Human approval for scope changes and any live-target capability.
- Reproducibility over cleverness.
- Explicit uncertainty is a valid result.
- No secrets in logs, reports, fixtures, or version control.

## 7. Success criteria

The MVP is successful when all of the following are true:

- It runs end-to-end against a local mock application without an AI provider.
- Scope violations are blocked before any network connection is attempted.
- A positive control, negative control, and cross-identity test are recorded separately.
- The verifier returns `CONFIRMED` only when the configured marker belonging to B is observed in A's response under valid controls.
- Missing, contradictory, malformed, or incomplete evidence produces `UNRESOLVED`, not a positive finding.
- Evidence can be exported and independently inspected.
- Unit, integration, and security-boundary tests pass.
- Documentation explains limitations and safe operation.

## 8. Working assumptions

- Python 3.12+ unless the implementation environment dictates otherwise.
- SQLite is sufficient for the single-user MVP.
- The first target is a deliberately vulnerable local fixture application.
- Test identities and marker data are synthetic and created specifically for testing.
- Any later live-target support is a separate milestone and requires a security design review.
