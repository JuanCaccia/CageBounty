# ADR-0004: Evidence Redaction Before Storage and Integrity Threat Model

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

`PROJECT_CHARTER.md` previously referred to "preserving raw evidence", creating tension with `SECURITY_AND_SCOPE.md` and `DATA_MODEL.md`, which prohibit persisting credentials or secrets. Furthermore, storing SHA-256 digests in the same SQLite database as evidence metadata must not be misrepresented as tamper-proof cryptographic authenticity.

## Options Considered

1. Store unredacted evidence locally and redact on export (rejected: violates `SECURITY_AND_SCOPE.md` §4).
2. Redact strictly before persistence/hashing/logging/export, use SHA-256 over canonicalized redacted records and bounded body artifacts, and document the exact integrity threat model honestly.

## Decision

Adopt **Option 2**:
1. **Four explicit non-negotiable guarantees** (now documented across `PROJECT_CHARTER.md`, `DATA_MODEL.md`, and this ADR):
   - Credentials and secrets are **never** persisted.
   - Redaction happens strictly **before** storage, hashing, logging, or reporting.
   - Hashes are calculated over the canonicalized **redacted** evidence representation.
   - Reports never contain secrets.
2. **Defense-in-depth redaction:**
   - Explicit allowlist of safe headers preserved verbatim (e.g., `content-type`, `content-length`, `date`, `cache-control`); sensitive/non-allowlisted headers (including `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `x-api-key`, `x-auth-token`) are replaced with `"[REDACTED]"`.
   - Runtime secret values (and their URL-encoded forms) are scrubbed from URLs, query parameters, headers, bodies, and error strings before persistence or logging.
3. **Honest SHA-256 integrity boundary:**
   - Canonical JSON (`sort_keys=True`, `separators=(",", ":")`, UTF-8) + SHA-256 for `record_digest`, plus SHA-256 for bounded response body artifacts (`response_body_digest`).
   - Verification checks both digests on read/export; any mismatch marks evidence corrupt and forces `UNRESOLVED`.
   - **Documented limitation:** Because digests reside in the same local SQLite database, SHA-256 detects **accidental corruption** and inconsistent single-side edits, **not** deliberate tampering by a local attacker who modifies both the file/record and its stored hash. Integrity verification does not prove remote server authenticity or provide tamper-proof audit logging.

## Consequences

- Zero secret persistence by design across all storage layers and reports.
- Honest security claims in documentation and exported reports.

## Security Impact

- Prevents credential leakage through SQLite files, crash dumps, logs, exported reports, or future AI context.
- Prevents operators from over-relying on local SHA-256 hashes as cryptographic proof against local compromise.
