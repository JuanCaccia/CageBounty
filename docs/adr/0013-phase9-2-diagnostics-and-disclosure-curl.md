# ADR-0013: Phase 9.2 — Value-Free Diagnostics, Capture Skip Breakdown, and Redacted curl Reproduction

- **Status:** Accepted
- **Date:** 2026-12-14
- **Relates to:** ADR-0004, ADR-0006, ADR-0010, ADR-0012

## Context

Manual validation against OWASP Juice Shop surfaced two major usability bottlenecks:

1. When `draft-from-capture` skipped entries, it printed only a total count (`skipped=21`) without explaining whether entries were static assets, collection endpoints, duplicates, or redaction collisions.
2. When a run evaluated to `UNRESOLVED`, operators had to manually re-query endpoints with `curl` to inspect why a control failed (e.g., HTTP `400` vs `404`, soft-404 `200 {"data": null}`, or `application/problem+json`), and responsible-disclosure drafts lacked copy-pasteable `curl` reproduction commands expected by bug-bounty triagers.

## Decision

1. **Structured skip breakdown in `CaptureDraftReport`:**
   - Record per-category counts in `skip_reasons` (`unsupported_method`, `invalid_url`, `static_asset`, `no_resource_id_parameter`, `invalid_path_template`, `duplicate_signature`, `contract_validation_error`, `secret_redaction_collision`) and redacted `SkippedEntrySummary` entries (method + redacted path + reason only; zero headers, query values, or body data).
   - Expose per-entry details via `cagebounty draft-from-capture --verbose`.
2. **Value-free `UNRESOLVED` diagnostics:**
   - Add `summarize_json_structure()` and `diagnose_unresolved_run()` in `src/cagebounty/verification/idor.py`.
   - Summaries expose **only** JSON key names and value types (`object{data:null, status:str}`, `array(len=0)`), never raw values, PII, or credentials.
   - Display HTTP status, `Content-Type`, JSON structure, cause, and deterministic CLI flag hints automatically in `run`, `run-live`, and `inspect`.
3. **Triage-ready redacted `curl` reproduction commands:**
   - Generate shell-escaped (`shlex.quote`) `curl -i` commands for all three controls in `build_redacted_curl_commands()`, using environment-variable placeholders (`${CAGEBOUNTY_TOKEN_A}`, `${CAGEBOUNTY_CSRF_A}`, etc.) for every runtime secret while preserving declared non-secret `extra_headers`, `static_cookies`, and canonical `POST` JSON bodies.
   - Include them in JSON reports (`reproducibility.curl_commands`) and Markdown responsible-disclosure reports (`### Redacted curl Reproduction (Triage-Ready)`).

## Consequences

- Debugging contract mismatches on real targets takes seconds without sacrificing the zero-secret / zero-PII boundary.
- Exported disclosure drafts can be handed directly to bug-bounty triagers for rapid reproduction.
