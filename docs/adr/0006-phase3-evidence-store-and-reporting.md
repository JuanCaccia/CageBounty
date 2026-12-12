# ADR-0006: Phase 3 Evidence Store, Content-Addressed Artifacts, and Sanitized Reports

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

Phase 3 adds persistent local storage for runs, redacted evidence records, bounded response bodies, deterministic verdicts, SHA-256 verification, sanitized Markdown/JSON report export, and explicit purge controls. Several security and operational choices must be recorded:

1. How `TestCase` snapshots are keyed when a user edits a config JSON file without changing its `id` UUID.
2. How truncated response bodies are handled on disk to prevent persisting partial secrets straddling the `max_response_bytes` boundary.
3. How content-addressed body files are validated on read/delete and how corruption affects inspection/export.

## Decision

- **Content-addressed `test_cases` snapshots:** Key `test_cases` by `config_digest` (SHA-256 of canonical secret-free JSON) rather than mutable `id`, so editing a test case never breaks historical run verification.
- **Append-only SQLite invariants & atomic finalization:** Enforce `BEFORE UPDATE` triggers on `test_cases`, `evidence_records`, and `verdicts` (`RAISE(ABORT, ...)`), `PRAGMA foreign_keys = ON`, `PRAGMA synchronous = FULL`, `PRAGMA secure_delete = ON`, valid state-machine transitions in `update_run()`, single-transaction `finalize_run(run, verdict)`, symlink rejection on storage directories/DB/output files, and restrictive POSIX permissions (`0o700` dirs, `0o600` DB, body files, and reports via `O_NOFOLLOW` / atomic write).
- **Content-addressed bounded body storage:** Store already-redacted, non-truncated response bodies atomically (`mkstemp` + `fsync` + `os.replace`) at `bodies/<sha256[:2]>/<sha256>.bin`. Validate every read/delete path against strict regex `^bodies/([0-9a-f]{2})/([0-9a-f]{64})\.bin$`, reject symlinks on directories and files, open with `O_NOFOLLOW` + `fstat` regular-file check, verify containment inside `bodies/`, and enforce a hard read size cap (`2 MiB`).
- **No persistence or retention of truncated bodies:** When `response.truncated` is `True` (or redaction expansion pushes bytes past `max_response_bytes`), discard the truncated body bytes unconditionally (`response_body_location=None`, `response_body_digest=None`, `response_truncated=True`). This prevents retaining or storing a secret fragment cut across the truncation boundary while deterministically forcing `RunState.INCOMPLETE` and `VerdictStatus.UNRESOLVED`.
- **Verify-before-display/export with deterministic re-evaluation:** `inspect` and `export` always execute `load_and_verify_run()` first, checking config digest + `test_case_id`, every evidence record & content-addressed body digest, `verdicts.evidence_ids` completeness, and deterministic `IdorVerifier` re-evaluation for `EVALUATED`/`EXPORTED` runs. Any mismatch forces the effective verdict to `UNRESOLVED` (`IDOR-UNRESOLVED-INTEGRITY`), exits with status `1`, and skips transitioning the run to `EXPORTED` (which only occurs **after** atomic report write succeeds).
- **Safe reference-counted purge with `VACUUM`:** `purge` requires explicit target selection (`--run-id` or `--all`) plus `--confirm`, runs `VACUUM` with `secure_delete = ON` to scrub SQLite freelist pages, and garbage-collects validated `bodies/` artifacts only when no remaining `evidence_records` row references them.
- **Sanitized reports & header bounds (FR-08):** Redaction caps stored response headers (64 headers, 256-char names, 1024-char values) to prevent amplification DoS; Markdown and CLI output strip ANSI/control/BiDi/HTML injection chars; both Markdown and JSON exports clearly separate Run & Scope, Deterministic Conclusion, Observed Facts, Evidence Integrity & Limitations (`INTEGRITY_LIMITATION_NOTE`), AI Commentary (disabled in MVP), Reproducibility steps, and the technical non-guarantee disclaimer.

## Consequences

- Zero secret persistence across SQLite, content-addressed artifacts, CLI output, and exported reports.
- Historical runs remain verifiable even if a user edits and re-runs the same test-case JSON file.
- Shared redacted response bodies (e.g., identical 404 responses across runs) are safely deduplicated without dangling references on single-run purge.

## Security Impact

- Mitigates path traversal, symlink escape, truncation-boundary secret leaks, silent evidence corruption, and accidental overwrites/deletions.
- Preserves the honest SHA-256 integrity threat model from ADR-0004 verbatim in CLI `verify` output and all exported reports.
