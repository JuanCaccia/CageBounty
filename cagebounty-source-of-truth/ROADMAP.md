# Roadmap

## Phase 0 — Discovery and design
- Read all source-of-truth documents.
- Identify ambiguities and propose ADRs.
- Confirm Python version, CLI choice, package manager, and project naming.
- Produce a dependency-minimal implementation plan.
- Do not implement network functionality yet.

Exit criteria: approved architecture and task breakdown.

## Phase 1 — Deterministic core with no network
- Package scaffold and configuration schema.
- Scope policy unit tests.
- Redaction functions.
- Evidence models and hashing.
- Pure deterministic IDOR verdict evaluator.
- CLI skeleton.

Exit criteria: unit tests pass; no outbound networking code exists.

## Phase 2 — Local fixture and constrained transport
- Local-only mock application bound to loopback.
- Secure and intentionally vulnerable fixture modes.
- Narrow HTTP transport adapter.
- Scope Guard integrated before every send.
- Three-control orchestrator.

Exit criteria: end-to-end integration tests pass; boundary tests prove public targets cannot be contacted.

## Phase 3 — Evidence and reports
- SQLite evidence store.
- Bounded response body storage.
- Integrity verification.
- Markdown and JSON report export.
- Sanitized CLI inspection commands.

Exit criteria: reproducible run can be inspected and exported without secrets.

## Phase 4 — AI advisor (optional)
- Define provider-neutral AI interface.
- Provide only redacted, bounded evidence.
- Allow summaries and structured hypothesis suggestions only.
- Human approval for any suggested test not already in the plan.
- AI cannot call transport or alter verdicts.

Exit criteria: tests demonstrate that prompt injection or model output cannot bypass policy or change deterministic findings.

## Phase 5 — Research workflow improvements
- Better test-case authoring.
- Comparison of multiple evidence runs.
- Report templates for responsible disclosure.
- Optional import of manually supplied program scope documents, without enabling live testing.

Exit criteria: usability review and security review.

## Explicitly out of roadmap unless separately approved
Live-target execution, autonomous crawling, fuzzing, endpoint discovery, browser automation, exploit chaining, automated report submission, and distributed scanning.
