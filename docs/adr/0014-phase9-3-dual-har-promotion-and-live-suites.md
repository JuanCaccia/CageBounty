# ADR-0014: Phase 9.3 — Dual-HAR A/B Diffing, Controlled Live Promotion, and Audited Live Suites

- **Status:** Accepted
- **Date:** 2026-12-14
- **Relates to:** ADR-0010, ADR-0011, ADR-0012

## Context

After validating single-HAR drafting and single-case `run-live` against real targets, three workflow bottlenecks remained:

1. Single-HAR drafting cannot know Identity B's resource ID or which JSON fields differ between accounts.
2. Promoting reviewed local drafts (`schema_version=2`) to live cases (`schema_version=3`) required manual JSON editing.
3. Testing multiple endpoints against an authorized program required approving and running each endpoint one by one without a unified suite budget.

## Decision

1. **Dual-HAR A/B diffing (`import_dual_capture_drafts` / `draft-from-capture --file-a --file-b`):**
   - Matches endpoints across Identity A and Identity B captures by structural signature `(method, path_template, query_keys, param_location)`.
   - Automatically pairs distinct `resource_a_id` and `resource_b_id`, detects consistent non-secret auxiliary headers (`Origin`, `X-Tenant-ID`, etc.) and CSRF header references (`X-CSRF-Token`), and diffs JSON leaves **strictly in memory** to prioritize differing field paths as `marker_json_path`.
   - Zero captured credentials and zero raw response PII from either capture are ever persisted to drafts.
2. **Reviewed promotion to live (`promote-to-live` + `init --live`):**
   - Converts reviewed local drafts (single or batch `--draft-dir`) into `schema_version=3` live cases validated statically against `AuthorizedProgramPolicy` (zero DNS/network).
   - Fails closed if auto-generated placeholder markers remain unreviewed unless explicitly acknowledged.
3. **Audited live suites (`run-live-suite` + `LiveRateBudget`):**
   - Adds `max_requests_per_suite` (default `30`, max `300`) to `AuthorizedProgramPolicy` and a shared sequential `LiveRateBudget` enforcing both global request ceiling and global per-minute pacing across all cases (`concurrency=1`).
   - Defaults to a zero-network dry-run emitting a single **Suite Plan Digest SHA-256**; execution requires `--execute --approve-plan <DIGEST>`, shares one `EmergencyStopController` (halting remaining cases immediately if triggered), and logs all suite events into the hash-chained `audit.jsonl`.

## Consequences

- Multi-endpoint bug-bounty research workflows drop from ~15 minutes of manual JSON authoring per endpoint to seconds, while preserving every Gate 1–7 safety invariant.
