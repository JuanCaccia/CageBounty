# ADR-0015: Dedicated Deterministic BFLA Engine (Phase 9.4)

- **Status:** Accepted
- **Date:** 2026-12-14
- **Related:** ADR-0009, ADR-0011, ADR-0012, ADR-0014

## Context

Horizontal Broken Object Level Authorization (BOLA/IDOR) tests whether User A can access User B's object by substituting `{resource_id}` on a shared endpoint. Vertical Broken Function Level Authorization (BFLA) is a structurally different vulnerability class: it tests whether a low-privilege role (or unauthenticated caller) can invoke a privileged operation (e.g., `/api/v1/admin/audit-summary`) without modifying any object identifier.

Overloading `IdorVerifier` and `TestCase` with BFLA logic would blur control semantics, risk weakening BOLA invariants, and complicate future rule evolution.

## Decision

1. **Strict Separation from BOLA (`IdorVerifier`):**
   - Introduce dedicated schema [`BflaTestCase`](../../src/cagebounty/config/bfla_schema.py) (`RoleSpec`, `BflaContract`, `BflaHttpMethod`), verifier [`BflaVerifier`](../../src/cagebounty/verification/bfla.py), and orchestrator [`BflaOrchestrator`](../../src/cagebounty/workflow/bfla_orchestrator.py).
   - Add dedicated `ControlType` variants: `PRIVILEGED_POSITIVE`, `UNAUTHENTICATED`, and `LOW_PRIVILEGE_CROSS_ROLE`.
2. **Deterministic Three-Control BFLA Matrix:**
   - Control 1 (`PRIVILEGED_POSITIVE`): authorized role must succeed with `privileged_marker` at `privileged_marker_json_path`.
   - Control 2 (`UNAUTHENTICATED`): anonymous caller; if it receives `privileged_marker` at the contract path, yield `CONFIRMED` (`BFLA-CONFIRMED-UNAUTH-001`).
   - Control 3 (`LOW_PRIVILEGE_CROSS_ROLE`): low-privilege role; if it receives `privileged_marker` at the contract path, yield `CONFIRMED` (`BFLA-CONFIRMED-001`); if denied by `denied_expected_statuses` or `denied_empty_json_path` with zero marker leakage anywhere in body or headers, yield `DISPROVEN` (`BFLA-DISPROVEN-001` / `BFLA-DISPROVEN-EMPTY-001`).
   - Any off-contract leak, baseline failure, or transport error fails closed to `UNRESOLVED`.
3. **Read-Only by Default + Double Opt-In for State-Changing Methods:**
   - Default BFLA method is `GET`. State-changing methods (`PUT`, `PATCH`, `DELETE`) are rejected unless **both** `allow_state_changing_operation=True` AND a non-empty `canary_resource_attestation` are provided.
   - `ScopePolicy` requires `allow_state_changing_methods=True` to authorize `PUT`/`PATCH`/`DELETE` locally; live BFLA transport remains restricted to `GET`/`POST` under Gate 1–7 (`bfla-run-live` dry-run + SHA-256 Plan Digest + kill-switch + `audit.jsonl`).
4. **CLI & Redacted Disclosure:**
   - Add `cagebounty bfla-init`, `cagebounty bfla-run`, and `cagebounty bfla-run-live` with optional `--disclosure-output` producing triage-ready redacted `curl` reproduction commands using `${ENV_VAR}` placeholders only.

## Consequences

- BOLA (`IdorVerifier`) and BFLA (`BflaVerifier`) remain cleanly decoupled, independently testable, and fail-closed.
- Zero credentials are ever written to BFLA configs, audit logs, or disclosure Markdown.
