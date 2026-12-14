# ADR-0010: Phase 7 Offline HAR/Burp Capture Drafting and Isolated Opt-In LLM Advisor

- **Status:** Accepted & Verified (manual Ollama `qwen2.5:3b` E2E disclosure export passed 2026-12-14)
- **Date:** 2026-12-12

## Context

Phase 6 expanded CageBounty's local contracts to real-world auth schemes (`Bearer`, custom headers, single `Cookie`), query parameters, opt-in JSON `POST` lookup bodies, array paths, and sequential suites. Two usability bottlenecks remained for bug-bounty researchers:

1. Manually translating captured browser/Burp traffic into `TestCase` v2 JSON files is tedious and error-prone (and risks accidentally copying live credentials into config files).
2. The AI layer (`OfflineDeterministicAdvisor`) had full containment (`AiContainmentEngine` + `HumanApprovalGate`), but no real LLM provider adapter to summarize redacted evidence or propose structured hypotheses.

Meanwhile, `tests/security/test_ai_containment.py` enforces an AST invariant prohibiting any file under `src/cagebounty/ai/` from importing network, shell, OS, or SQLite modules.

## Decision

- **Offline redacted capture importer (`src/cagebounty/authoring/capture_import.py`):**
  - Parses local HTTP Archive (`.har` JSON) and Burp Suite XML (`<items><item>`) exports with hard safety bounds (`O_NOFOLLOW`, regular-file check, `5 MiB` cap, strict UTF-8, duplicate-key rejection on JSON, and DTD/ENTITY rejection on XML to prevent XXE/entity expansion).
  - Extracts auth schemes (`bearer`, custom `header`, single `cookie`) and scrubs every observed credential value immediately through `Redactor` so zero secrets ever appear in generated drafts or reports.
  - Detects candidate object-ID parameters in path segments, query parameters, and JSON `POST` bodies, infers JSON/text response contracts, generates fresh synthetic markers (`SYNTH_MARKER_*`), and emits draft `TestCase` v2 configs plus an optional `suite.json` manifest via `cagebounty draft-from-capture`.
  - Never enables live testing: remote origins observed in captures are recorded as read-only metadata (`observed_origin`), while runnable local drafts remain strictly bound to `http://127.0.0.1:<target_port>` unless later authorized through the Phase 8 live gate.
- **Strict architectural split for opt-in LLM advisors:**
  - `src/cagebounty/ai/llm_protocol.py` (pure Python + Pydantic, zero network/OS imports) defines anti-prompt-injection prompt templates, strict JSON output parsing (`parse_llm_advisory_json`), and `CallbackLlmAdvisor` implementing the `AiAdvisor` protocol over an injected `LlmCompletionFn`.
  - `src/cagebounty/llm_clients/http_clients.py` (isolated outside `ai/` and outside target `transport/`) implements two explicit opt-in clients:
    - `OllamaAdvisorClient` (`--ai-advisor ollama`): strictly local `http://127.0.0.1:<port>/api/chat` with `trust_env=False`, `follow_redirects=False`, connected peer `127.0.0.1` verification, strict timeouts, and bounded response reading (`<= 256 KiB`).
    - `OpenAiCompatAdvisorClient` (`--ai-advisor openai-compat`): strict HTTPS-only endpoint (`https://...`), API key loaded solely from environment variable (`CAGEBOUNTY_AI_API_KEY` by default, never logged or persisted), `trust_env=False`, `follow_redirects=False`, strict timeouts, and bounded response reading (`<= 256 KiB`).
  - Both clients remain wrapped inside `AiContainmentEngine`: they receive only redacted, size-bounded evidence, cannot alter deterministic verdicts, and every proposed action still passes `ScopePolicy` + `HumanApprovalGate`.

## Consequences

- Researchers can convert Burp/DevTools captures into sanitized `TestCase` v2 drafts and suites in one command without copying secrets.
- Real local (Ollama) or remote HTTPS LLMs can provide non-authoritative commentary and structured hypotheses while preserving the AST zero-I/O guarantee of `src/cagebounty/ai/`.

## Security Impact

- Prevents XXE, oversized-capture DoS, symlink traversal, and credential leakage during capture import.
- Preserves zero-authority AI containment, prompt-injection resilience, and strict separation between LLM HTTP clients and target-testing HTTP transports.
