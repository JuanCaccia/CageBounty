# ADR-0003: Fixture Contract and Structured JSON Marker Verification

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

`DATA_MODEL.md` originally listed `resource_a_id`, `resource_b_id`, `marker_a`, and `marker_b`, without specifying the nonexistent resource identifier for the negative control or the exact parsing contract distinguishing `DISPROVEN` from `UNRESOLVED`. Additionally, searching for a marker string anywhere in a raw HTTP response body risks false positives from accidental reflections (e.g., error echoes, headers, or unrelated fields).

## Options Considered

1. Substring search for `marker_b` anywhere in the response body.
2. Strict JSON parsing and exact string equality check against a configured JSON field path (e.g., `["resource", "marker"]`) defined in a declarative `fixture_contract`.

## Decision

Adopt **Option 2**:
- Extend `TestCase` (schema version `1`) with:
  - `negative_resource_id`: explicit nonexistent synthetic resource ID (executed as Identity A to keep authentication setup identical across all 3 controls).
  - `fixture_contract`: declarative expectations specifying:
    - `marker_json_path`: non-empty list of JSON object keys (default `["resource", "marker"]`).
    - `resource_id_json_path`: optional list of JSON object keys (default `["resource", "id"]`) checked when present.
    - `positive_expected_status`: default `200`.
    - `negative_expected_statuses`: default `[404]`.
    - `disproven_expected_statuses`: default `[403, 404]`.
    - `cross_identity_confirmed_status`: default `200`.
    - `expected_content_type_prefix`: default `"application/json"`.
- **Deterministic verdict rules (`IdorVerifier`):**
  1. Any missing/incomplete control, transport error, truncated/oversized body, redirect status, or evidence integrity failure (`integrity_valid == False`) immediately returns `UNRESOLVED`.
  2. **Positive control** is valid iff status == `positive_expected_status`, JSON parses strictly as an object, `marker_json_path` resolves to an exact `str` equal to `marker_a`, and (if `resource_id_json_path` is configured) it equals `resource_a_id`. Otherwise → `UNRESOLVED`.
  3. **Negative control** is valid iff status is in `negative_expected_statuses` and neither `marker_a` nor `marker_b` appears at `marker_json_path` (nor in the parsed JSON body). Otherwise → `UNRESOLVED`.
  4. **Cross-identity control** (only evaluated when both positive and negative controls are valid):
     - If status == `cross_identity_confirmed_status`, content-type matches, JSON parses strictly, and `marker_json_path` resolves to an exact `str` equal to `marker_b` (and `resource_id_json_path`, if configured, equals `resource_b_id`) → `CONFIRMED`.
     - Else if status is in `disproven_expected_statuses`, JSON parses strictly (valid fixture error response), and `marker_json_path` does **not** expose `marker_b` (and `marker_b` is absent from the response) → `DISPROVEN`.
     - Else (e.g., `200` without `marker_b` at `marker_json_path`, malformed JSON, `5xx`, unexpected status, or marker only in an unexpected field) → `UNRESOLVED`.
- **Identity B preflight rule (`FR-03`):** Both `identity_a_ref` and `identity_b_ref` must resolve at runtime to non-empty, distinct secrets before a run may start, even though the 3-control MVP sequence issues requests using Identity A.

## Consequences

- Eliminates false positives from raw substring matches or HTTP 200 generic responses.
- Makes the `DISPROVEN` vs `UNRESOLVED` boundary explicit, declarative, and auditable per test case.

## Security Impact

- Prevents ambiguous or reflected text from being escalated to `CONFIRMED`.
- Ensures malformed/unexpected server behavior fails safe to `UNRESOLVED`.
