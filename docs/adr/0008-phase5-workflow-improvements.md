# ADR-0008: Phase 5 Research Workflow Improvements and Read-Only Scope Reference Import

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

Phase 5 enhances solo researcher ergonomics (`ROADMAP.md` Phase 5) across four workflow capabilities while strictly preserving all MVP safety boundaries (`SECURITY_AND_SCOPE.md` §1 & §8):

1. Better local test-case authoring (`cagebounty init`).
2. Deterministic comparison of two persisted local runs (`cagebounty compare`).
3. Responsible disclosure report templates (`cagebounty export --template disclosure`).
4. Optional import of manually supplied program scope documents (`cagebounty import-scope`) without enabling live-target testing.

## Decision

- **Test-case authoring (`config/authoring.py`):** Extend `cagebounty init` with explicit flags for custom name, path template, identity env var references, resource IDs, JSON field paths (`--marker-json-path`, `--resource-id-json-path`), and `--generate-markers` (cryptographically random synthetic `SYNTH_MARKER_*` strings). All generated configs pass strict `TestCase` validation (`127.0.0.1`-only, GET-only, zero secrets).
- **Verified multi-run comparison (`reporting/compare.py`):** `cagebounty compare --run-a <ID> --run-b <ID>` loads and verifies integrity of **both** runs via `load_and_verify_run()` before comparing effective verdicts, config digests, per-control statuses, and response body digests across `text`, `json`, and `markdown` formats. Any integrity failure forces the affected run to `UNRESOLVED` and exits `1`.
- **Responsible disclosure template (`reporting/disclosure.py`):** `cagebounty export --template disclosure` produces a structured human-review draft (Executive Summary, Control Matrix & Reproduction Steps, Remediation Verification Checklist, Integrity & Threat-Model Limitations, separated AI Commentary, and explicit *No automated submission* + non-guarantee disclaimer).
- **Read-only manual program scope import (`policy/program_scope.py`):** `cagebounty import-scope --file <PATH>` parses local JSON or Markdown/text scope documents with `O_NOFOLLOW`, `256 KiB` size cap, UTF-8 validation, duplicate-key rejection, and secret/ANSI scrubbing into `ProgramScopeReference` where `live_testing_enabled: Literal[False] = False` is structurally immutable. `ScopePolicy` does not accept `ProgramScopeReference`, ensuring imported documents can never authorize live targets or alter MVP loopback invariants.

## Consequences

- Researchers can author synthetic test cases, verify `CONFIRMED -> DISPROVEN` remediation diffs, draft sanitized responsible-disclosure reports, and catalog program scope notes offline.
- Zero live-target capability is introduced; any future live-target milestone remains blocked behind the explicit 7-point gate in `SECURITY_AND_SCOPE.md` §8.

## Security Impact

- Prevents symlink/oversized-file/token-leak issues in scope imports and report exports.
- Preserves strict separation between human reference documents (`ProgramScopeReference`) and executable network authorization (`ScopePolicy`).
