# ADR-0007: Phase 4 Provider-Neutral AI Advisor Containment and Human Approval Gate

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

Phase 4 introduces optional, provider-neutral AI advisory capabilities (`FR-10`, `SECURITY_AND_SCOPE.md` §9) while preserving the core architectural invariant that the deterministic core exclusively owns policy, transport, evidence integrity, and verdicts. Model outputs and target HTTP responses must both be treated as untrusted input susceptible to prompt injection.

## Decision

- **Disabled by default & explicit opt-in:** `AiContainmentEngine` defaults to `enabled=False` and never invokes `advisor.advise()` unless the caller explicitly enables it (`enabled=True` or CLI `--ai-advisor offline`).
- **Redacted, size-bounded context (`build_advisory_request`):**
  - Accepts only already-loaded, already-redacted `StoredRunBundle` and `RunIntegrityReport` (never credentials, raw unredacted responses, or SQLite handles).
  - Applies `Redactor` (including synthetic markers and materialized `extra_secrets`) + `sanitize_untrusted_text()`, escapes `<`/`>` as `\u003c`/`\u003e` inside ASCII JSON to prevent XML delimiter breakout, wraps untrusted evidence inside `<untrusted_evidence_data>...</untrusted_evidence_data>` delimiters, and truncates only the inner payload so the preamble and both delimiters stay intact within `<= 16384` chars.
  - Uses `effective_verdict_for_run(bundle, integrity)` so corrupted evidence always passes `UNRESOLVED`; CLI `--ai-advisor offline` withholds provider invocation completely when `not integrity.all_valid`.
- **Zero-authority containment (`AiContainmentEngine`):**
  - Structurally isolated from `Transport`, `httpx`, `socket`, `subprocess`, `sqlite3`, `os`, `ctypes`, `importlib`, `RuntimeCredentials`, `EvidenceStore`, and verdict-writing APIs (verified by AST import boundary tests).
  - Strictly re-validates any provider return value against Pydantic `AdvisoryOutput` (`extra="forbid"`, `revalidate_instances="always"`, defeating `model_construct()` bypasses), sanitizes/clamps `provider_name` and all returned strings, preserves `ai_enabled=True` audit trail when enabled, and fails closed on schema or runtime errors without altering `fixed_deterministic_verdict`.
  - Validates every `ProposedHypothesis` action (`suggested_method`, `suggested_url`) through `ScopePolicy.authorize()`, binds canonical `authorized.method`/`authorized.url` directly (preventing canonicalization drift and secret-bearing URLs), and classifies it deterministically as `IN_APPROVED_PLAN`, `PENDING_HUMAN_APPROVAL`, `INFORMATIONAL_ONLY`, or `REJECTED_BY_POLICY`.
- **Explicit human approval gate (`HumanApprovalGate`):**
  - Every `ValidatedHypothesis` enforces policy/approval consistency via `@model_validator`, starting with `requires_human_approval=True` and `human_approved=False`.
  - `HumanApprovalGate.approve()` refuses unconfirmed calls (`ValueError`), refuses non-actionable `INFORMATIONAL_ONLY` notes (`ValueError`), and refuses approving any `REJECTED_BY_POLICY` hypothesis (`PolicyViolation`), ensuring humans cannot accidentally bypass MVP `ScopePolicy`.
- **Dependency-minimal offline provider:** Include `OfflineDeterministicAdvisor` (zero external dependencies, zero network calls) so users and tests can exercise `--ai-advisor offline` locally without any LLM SDK or external API key.

## Consequences

- Prompt injection in target responses or compromised model outputs cannot trigger DNS lookups, send HTTP requests, bypass `ScopePolicy`, mutate SQLite, or alter deterministic verdicts.
- Reports (`JSON` and `Markdown`) render `deterministic_conclusion` untouched and place optional `ai_commentary` in a clearly labeled, non-authoritative section.

## Security Impact

- Enforces `SECURITY_AND_SCOPE.md` §5 and §9 structurally in code and verifies containment via adversarial prompt-injection tests.
