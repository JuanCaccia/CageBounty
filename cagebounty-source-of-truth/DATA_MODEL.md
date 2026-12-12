# Data Model

## 1. Principles

- Store only what is required to reproduce the test.
- Credentials and secrets are **never** persisted anywhere (SQLite, body artifacts, logs, or reports).
- Redaction happens strictly **before** storage, hashing, logging, or export.
- Hashes are calculated over the canonicalized **redacted** evidence representation.
- Reports never contain secrets.
- Evidence is append-only through application APIs.
- Every evidence item belongs to exactly one run and one control.
- Hashes detect accidental corruption of stored artifacts; they do not provide cryptographic tamper-resistance against a local attacker with write access to both artifacts and SQLite, nor do they prove that a remote server is truthful.

## 2. Entities

### TestCase
- `id`: UUID
- `name`: human-readable label
- `schema_version`: integer
- `target_origin`: local fixture origin
- `allowed_paths`: explicit path list/templates
- `allowed_methods`: explicit method list
- `identity_a_ref`: runtime secret reference, not secret value
- `identity_b_ref`: runtime secret reference, not secret value
- `resource_a_id`: synthetic resource identifier
- `resource_b_id`: synthetic resource identifier
- `negative_resource_id`: known nonexistent synthetic resource identifier used for the negative control
- `marker_a`: synthetic marker expected for A
- `marker_b`: synthetic marker expected for B
- `fixture_contract`: structured response expectations (including exact JSON field path for marker extraction such as `["resource", "marker"]`, optional resource ID path, and status codes defining valid positive, negative, and non-disclosure `DISPROVEN` outcomes)
- `created_at`

### Run
- `id`: UUID
- `test_case_id`
- `state`: state-machine value
- `started_at`, `finished_at`
- `software_version`
- `config_digest`
- `final_verdict`: nullable enum
- `failure_reason`: sanitized text

### EvidenceRecord
- `id`: UUID
- `run_id`
- `control_type`: `POSITIVE`, `NEGATIVE`, `CROSS_IDENTITY`
- `sequence_number`
- `request_method`
- `request_url_redacted`
- `request_headers_redacted`
- `request_body_digest`: nullable
- `response_status`: nullable
- `response_headers_redacted`
- `response_body_location`: nullable
- `response_body_digest`: nullable
- `started_at`, `duration_ms`
- `transport_error`: sanitized nullable text
- `record_digest`

### VerdictResult
- `run_id`
- `status`: `CONFIRMED`, `DISPROVEN`, `UNRESOLVED`
- `rule_id`
- `evidence_ids`
- `reason_codes`
- `evaluated_at`
- `verifier_version`

## 3. Marker rules

Markers must be synthetic, unique per identity, and generated for the fixture. Never use real personal data as a marker. Marker comparison MUST parse JSON strictly and inspect the configured structured JSON field path (for example `resource.marker`), checking exact string equality (`extracted == expected_marker`). Never rely on raw substring searches in the response body, response length, status code, timing, or model interpretation.

## 4. Evidence integrity

- Redact all sensitive headers and runtime secret values **before** canonicalization, hashing, or persistence.
- Canonicalize the redacted evidence representation before hashing.
- Use SHA-256 (standard-library `hashlib`).
- Store the digest alongside the record.
- Verify both record digest and externalized body digest before display/export.
- A mismatch marks evidence corrupt and forces `UNRESOLVED`.
- **Threat-model boundary (MVP):** Because hashes are stored in the same local SQLite database as the evidence metadata, SHA-256 verification detects **accidental corruption** (and inconsistent single-side edits), not deliberate tampering by a local attacker who modifies both an artifact and its stored hash. Do not conflate verifiable integrity with cryptographic tamper-resistance or source authenticity.

## 5. Retention and deletion

The local user owns the evidence. Provide a documented purge operation for local test data. Purge must require an explicit run or all-data selection and confirmation. Never silently delete evidence during normal operation.
