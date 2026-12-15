# ADR-0016: First-Class GraphQL Support & Field-Level Authorization (Phase 9.5)

- **Status:** Accepted
- **Date:** 2026-12-14
- **Related:** ADR-0009, ADR-0010, ADR-0015

## Context

Real-world GraphQL APIs differ fundamentally from REST endpoints in ways that break naive HTTP-status-driven security verification:
1. All operations share a single endpoint (typically `POST /graphql`), so URL-based HAR deduplication collapses unrelated queries into a single candidate.
2. GraphQL servers routinely return HTTP `200 OK` for authorization failures, partial responses (`data` + `errors`), `NOT_FOUND`, and malformed query/input errors (`BAD_USER_INPUT`, `GRAPHQL_VALIDATION_FAILED`).
3. Mutations can mutate server state and must never be auto-drafted or sent without explicit human opt-in.

## Decision

1. **Strict GraphQL Schema ([`src/cagebounty/config/graphql.py`](../../src/cagebounty/config/graphql.py)):**
   - Introduce `GraphqlOperation` (`operation_type`, `operation_name`, bounded `query` allowing newlines/tabs while blocking control and BiDi characters, `variables_template`) and `GraphqlFieldAuthContract` (`denied_error_codes`, `not_found_error_codes`, `fail_closed_error_codes`, `require_matching_error_path`).
   - Mutations require explicit **double opt-in**: `operation_type="mutation"`, `allow_mutation=True`, AND non-empty `canary_resource_attestation`. Mutations disguised under `operation_type="query"` are rejected.
   - Supported cleanly on both horizontal BOLA (`TestCase` v2/v3) and vertical BFLA (`BflaTestCase`).
2. **Deterministic Field-Level Authorization Evaluator ([`src/cagebounty/verification/graphql.py`](../../src/cagebounty/verification/graphql.py)):**
   - **Partial-data `CONFIRMED`** (`GQL-IDOR-CONFIRMED-001` / `GQL-BFLA-CONFIRMED-001`): if the exact synthetic marker appears at `marker_json_path` inside `data`, confirm the vulnerability even when unrelated `errors` exist on sibling fields.
   - **Field-level `DISPROVEN`** (`GQL-IDOR-DISPROVEN-FIELD-001` / `GQL-BFLA-DISPROVEN-FIELD-001`): requires HTTP `200`, target field (or ancestor under `data`) explicitly `null`/empty, matching `errors[*].extensions.code` in `denied_error_codes` (plus optional `error.path` match), and **zero marker leakage** anywhere in `data`, `errors`, `extensions`, or headers.
   - **Fail-closed `UNRESOLVED` on query/input errors:** `GRAPHQL_PARSE_FAILED`, `GRAPHQL_VALIDATION_FAILED`, `BAD_USER_INPUT`, and `INTERNAL_SERVER_ERROR` always fail closed (`GQL-IDOR-UNRESOLVED-QUERY-ERROR` / `UNRESOLVED`) so broken queries can never masquerade as `DISPROVEN`.
3. **GraphQL-Aware HAR Drafting ([`src/cagebounty/authoring/capture_import.py`](../../src/cagebounty/authoring/capture_import.py)):**
   - Detect GraphQL POST envelopes in both single-HAR and dual-HAR A/B diffing, parameterize resource IDs inside `variables`, deduplicate by `operationName`, and skip mutations fail-closed with `graphql_mutation_requires_opt_in`.
4. **Local Mock `/graphql` Fixture & CLI:**
   - Extend `LocalMockServer` with `POST /graphql` covering BOLA field-level authorization, partial-data sibling errors, BFLA queries/mutations, and `BAD_USER_INPUT`.
   - Expose `--graphql-operation-name`, `--graphql-query`, `--graphql-variables`, `--graphql-mutation`, and `--canary-attestation` on `init` and `bfla-init`.

## Consequences

- GraphQL APIs are evaluated deterministically for both BOLA and BFLA without weakening REST verification or introducing false `DISPROVEN` results.
- All zero-secret persistence, fail-closed, and double opt-in invariants are preserved.
