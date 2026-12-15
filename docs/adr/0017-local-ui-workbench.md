# ADR-0017: Strictly Local Web Workbench (`cagebounty ui`)

- **Status:** Accepted
- **Date:** 2026-12-14
- **Related:** ADR-0001, ADR-0002, ADR-0011, ADR-0014, ADR-0015, ADR-0016

## Context

Operating CageBounty during a Vulnerability Disclosure Program (VDP) involves iterating across captures, test cases, program policies, dry-run reviews, evidence runs, comparisons, and disclosure exports. While the CLI remains the canonical automation surface, a lightweight local visual workbench makes day-to-day research significantly faster without adding any new engine features or external toolchain dependencies.

## Decision

1. **Zero New Dependencies & Strictly Local Binding (`src/cagebounty/ui/`):**
   - Launch via `uv run cagebounty ui [--port 8787] [--workspace <dir>]`.
   - Built on Python stdlib `ThreadingHTTPServer` bound strictly to `127.0.0.1` (verified at the kernel socket address) serving a self-contained vanilla HTML/CSS/JS frontend from `src/cagebounty/ui/static/`.
   - Zero Node/npm build step, zero external CDN requests, strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`).
2. **Local Browser Defense-in-Depth:**
   - Reject any request whose `Host` header does not exactly match `127.0.0.1:<port>` (mitigates DNS rebinding).
   - Reject cross-origin `POST`/`PUT`/`DELETE` requests (`Origin` mismatch).
   - Protect every `/api/*` endpoint with a per-launch cryptographic session token (`X-CageBounty-UI-Token`, verified with `hmac.compare_digest`).
   - Refuse path traversal and symlinked files inside `workspace/{cases,policies,suites}/`.
3. **Hybrid RAM-Only Runtime Credentials (`RuntimeEnvVault`):**
   - Reads shell environment variables and optionally accepts runtime credential overrides strictly in Python process RAM.
   - API endpoints only ever report variable names and status (`shell` / `ram` / `unset`); secret values are never returned to the browser, never stored in `localStorage` or disk, and are scrubbed from all JSON responses via `Redactor`.
   - One-click **Limpiar RAM** clears all in-memory overrides immediately.
4. **Five Focused Screens Wrapping Existing Engine Only:**
   - **Dashboard:** recent runs, verdict counts, audit log integrity, runtime credential status.
   - **Cases:** list/edit/validate cases (`TestCase` BOLA and `BflaTestCase`), policies (`AuthorizedProgramPolicy`), suites, single/dual-HAR import, and reviewed `promote-to-live`.
   - **Execute:** local execution (`mock_mode` / `authorized_port`) and Gate 1–7 live execution enforcing dry-run first, explicit human confirmation + SHA-256 `Plan Digest`, and an interactive **Emergency Stop (Kill-Switch)** toggle.
   - **Runs:** filterable history, 3-control inspection with value-free `Body Structure`, `UNRESOLVED` diagnostics, SHA-256 verification, purge, and side-by-side comparison.
   - **Reports:** preview, copy, and download Markdown/JSON standard and Responsible Disclosure reports (with redacted `curl` commands and optional advisory commentary).

## Consequences

- Researchers gain a fast, clean visual workflow for VDP validation while preserving 100% of CageBounty's security boundaries, Gate 1–7 live controls, and zero-secret persistence guarantees.
