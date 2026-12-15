"""Minimal argparse CLI for CageBounty (FR-09, ADR-0001)."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sqlite3
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from uuid import UUID

from cagebounty import __version__
from cagebounty.ai.containment import AiContainmentEngine
from cagebounty.ai.interface import AiAdvisor, SafeAdvisoryReport
from cagebounty.ai.local_advisor import OfflineDeterministicAdvisor
from cagebounty.authoring.capture_import import (
    CaptureImportError,
    import_capture_drafts,
    import_dual_capture_drafts,
    render_capture_draft_json,
    render_capture_draft_text,
)
from cagebounty.config.authoring import (
    build_test_case_template,
    parse_body_template_json,
    parse_content_types,
    parse_header_entries,
    parse_json_field_path,
    parse_key_value_pairs,
    parse_query_params,
    parse_status_codes,
    promote_draft_to_live,
)
from cagebounty.config.bfla_schema import (
    BflaConfigError,
    build_bfla_test_case_template,
    load_bfla_test_case,
)
from cagebounty.config.graphql import GraphqlFieldAuthContract, GraphqlOperation
from cagebounty.config.loader import (
    ConfigError,
    compute_config_digest,
    load_test_case,
    load_test_suite,
)
from cagebounty.config.schema import TestCase
from cagebounty.evidence.hashing import INTEGRITY_LIMITATION_NOTE
from cagebounty.evidence.models import RunState
from cagebounty.evidence.store import (
    EvidenceStore,
    EvidenceStoreError,
    effective_verdict_for_run,
)
from cagebounty.fixtures.mock_target import LocalMockServer, MockMode, MockTargetConfig
from cagebounty.llm_clients.http_clients import (
    LlmClientError,
    build_ollama_advisor,
    build_openai_compat_advisor,
)
from cagebounty.policy.audit_log import AuditLogError, verify_audit_log
from cagebounty.policy.live_scope import (
    build_program_policy_template,
    compute_program_policy_digest,
    load_program_policy,
)
from cagebounty.policy.program_scope import (
    ProgramScopeError,
    import_program_scope_document,
)
from cagebounty.policy.redaction import (
    MissingCredentialError,
    Redactor,
    load_runtime_credentials,
    sanitize_untrusted_text,
)
from cagebounty.policy.scope import PolicyViolation, ScopePolicy
from cagebounty.reporting.compare import (
    compare_runs,
    render_comparison_json,
    render_comparison_markdown,
    render_comparison_text,
)
from cagebounty.reporting.disclosure import (
    render_disclosure_json_report,
    render_disclosure_markdown_report,
)
from cagebounty.reporting.json_report import render_json_report
from cagebounty.reporting.markdown import render_markdown_report
from cagebounty.transport.httpx_transport import HttpxTransport
from cagebounty.transport.interface import TransportLimits
from cagebounty.verification.idor import diagnose_unresolved_run, summarize_json_structure
from cagebounty.verification.verdicts import VerdictStatus
from cagebounty.workflow.bfla_orchestrator import (
    BflaExecutionResult,
    BflaOrchestrator,
    build_bfla_scope_policy,
    execute_bfla_live_session,
    render_bfla_disclosure_markdown,
    render_bfla_dry_run_plan,
)
from cagebounty.workflow.live_runner import (
    execute_live_session,
    exit_code_for_live_outcome,
    render_dry_run_plan,
)
from cagebounty.workflow.live_suite import (
    execute_live_suite_session,
    exit_code_for_live_suite_outcome,
    render_live_suite_dry_run,
)
from cagebounty.workflow.models import RunExecutionResult
from cagebounty.workflow.orchestrator import IdorOrchestrator
from cagebounty.workflow.request_builder import build_test_plan
from cagebounty.workflow.suite import (
    render_suite_json,
    render_suite_markdown,
    render_suite_text,
    run_local_suite,
)


def resolve_data_dir(override: Path | None = None) -> Path:
    """Resolve local CageBounty data directory using XDG Data Directory by default."""
    if override is not None:
        return override
    xdg_data_home = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data_home and Path(xdg_data_home).is_absolute():
        return Path(xdg_data_home) / "cagebounty"
    return Path.home() / ".local" / "share" / "cagebounty"


def _parse_uuid(raw: str) -> UUID | None:
    try:
        return UUID(raw)
    except ValueError:
        return None


def _atomic_write_text(
    output: Path,
    content: str,
    *,
    force: bool,
    mode: int = 0o600,
) -> None:
    """Safely write text without following symlinks and with atomic no-clobber semantics."""
    if output.is_symlink():
        raise OSError(f"Refusing to write to symlink target: {output}")
    if output.exists() and output.is_dir():
        raise OSError(f"Output path is a directory: {output}")
    if (output.exists() or output.is_symlink()) and not force:
        raise FileExistsError(f"{output} already exists. Pass --force to overwrite.")
    if output.parent.is_symlink():
        raise OSError(f"Refusing to write inside symlinked parent directory: {output.parent}")

    output.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".cagebounty_tmp_", dir=str(output.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(tmp_path, mode)
        if force:
            if output.is_symlink():
                raise OSError(f"Refusing to overwrite symlink target: {output}")
            os.replace(tmp_path, output)
        else:
            os.link(tmp_path, output)
            tmp_path.unlink(missing_ok=True)
    except OSError:
        tmp_path.unlink(missing_ok=True)
        raise


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level CLI parser with help for every subcommand."""
    parser = argparse.ArgumentParser(
        prog="cagebounty",
        description=(
            "CageBounty — local-first, evidence-first deterministic IDOR verification assistant "
            "(MVP local mock target 127.0.0.1 only)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Override local XDG data directory for SQLite and bounded evidence artifacts.",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser(
        "init",
        help="Generate a validated local-only MVP test-case JSON template (no secrets).",
    )
    p_init.add_argument("--output", type=Path, required=True, help="Output JSON file path.")
    p_init.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Exact local mock target port on 127.0.0.1 (default: 8765).",
    )
    p_init.add_argument(
        "--name",
        default="Local mock IDOR test case",
        help="Human-readable test-case name.",
    )
    p_init.add_argument(
        "--path-template",
        default="/api/v1/resources/{resource_id}",
        help="Explicit local path template containing {resource_id}.",
    )
    p_init.add_argument(
        "--identity-a-ref",
        default="CAGEBOUNTY_TOKEN_A",
        help="Environment variable name for synthetic identity A (never a raw secret).",
    )
    p_init.add_argument(
        "--identity-b-ref",
        default="CAGEBOUNTY_TOKEN_B",
        help="Environment variable name for synthetic identity B (never a raw secret).",
    )
    p_init.add_argument(
        "--resource-a-id",
        default="resource-a",
        help="Synthetic resource ID owned by identity A.",
    )
    p_init.add_argument(
        "--resource-b-id",
        default="resource-b",
        help="Synthetic resource ID owned by identity B.",
    )
    p_init.add_argument(
        "--negative-resource-id",
        default="resource-nonexistent",
        help="Known nonexistent synthetic resource ID for the negative control.",
    )
    p_init.add_argument(
        "--marker-a",
        default=None,
        help="Explicit synthetic marker for identity A.",
    )
    p_init.add_argument(
        "--marker-b",
        default=None,
        help="Explicit synthetic marker for identity B.",
    )
    p_init.add_argument(
        "--generate-markers",
        action="store_true",
        help=(
            "Generate fresh unique synthetic markers for any identity whose "
            "--marker-a/--marker-b flag is not explicitly provided."
        ),
    )
    p_init.add_argument(
        "--marker-json-path",
        default="resource.marker",
        help="Dot-separated JSON field path for marker extraction (default: resource.marker).",
    )
    p_init.add_argument(
        "--resource-id-json-path",
        default="resource.id",
        help="Dot-separated JSON field path for resource ID check, or 'none' to disable.",
    )
    p_init.add_argument(
        "--method",
        choices=("GET", "POST"),
        default="GET",
        help="HTTP method for the test case (default: GET; POST requires --body-template).",
    )
    p_init.add_argument(
        "--auth-scheme",
        choices=("bearer", "header", "cookie"),
        default="bearer",
        help="Runtime-only auth scheme (default: bearer).",
    )
    p_init.add_argument(
        "--auth-header-name",
        default=None,
        help="Custom header name when --auth-scheme header is used (e.g. X-API-Key).",
    )
    p_init.add_argument(
        "--auth-cookie-name",
        default=None,
        help="Cookie name when --auth-scheme cookie is used (e.g. session).",
    )
    p_init.add_argument(
        "--query-param",
        action="append",
        default=None,
        help="Repeatable query parameter 'key=value' (value may be '{resource_id}').",
    )
    p_init.add_argument(
        "--body-template",
        default=None,
        help=(
            "JSON object body template for opt-in POST lookup tests "
            "(must contain '{resource_id}')."
        ),
    )
    p_init.add_argument(
        "--response-mode",
        choices=("json_path", "text_exact"),
        default="json_path",
        help="Deterministic response verification mode (default: json_path).",
    )
    p_init.add_argument(
        "--expected-content-type",
        default="application/json",
        help="Expected response MIME media type prefix (default: application/json).",
    )
    p_init.add_argument(
        "--negative-statuses",
        default=None,
        help=(
            "Comma-separated 4xx HTTP status codes accepted for the negative control "
            "(default: 404; e.g. 400,404)."
        ),
    )
    p_init.add_argument(
        "--disproven-statuses",
        default=None,
        help=(
            "Comma-separated 4xx HTTP status codes accepted as cross-identity denial "
            "(default: 403,404; e.g. 400,403,404)."
        ),
    )
    p_init.add_argument(
        "--negative-empty-json-path",
        default=None,
        help=(
            "Opt-in dot-separated JSON path that must explicitly be null/[]/{} on HTTP 2xx "
            "soft-404 negative controls (e.g. data)."
        ),
    )
    p_init.add_argument(
        "--disproven-empty-json-path",
        default=None,
        help=(
            "Opt-in dot-separated JSON path that must explicitly be null/[]/{} on HTTP 2xx "
            "cross-identity denial responses (e.g. data.order)."
        ),
    )
    p_init.add_argument(
        "--extra-header",
        action="append",
        default=None,
        help=(
            "Repeatable non-secret auxiliary header 'Name: Value' "
            "(e.g. 'X-Tenant-ID: acme'; auth/CSRF/hop-by-hop headers forbidden)."
        ),
    )
    p_init.add_argument(
        "--extra-cookie-ref",
        action="append",
        default=None,
        help=(
            "Repeatable runtime-only auxiliary cookie reference 'cookie_name=ENV_VAR' "
            "(never raw values)."
        ),
    )
    p_init.add_argument(
        "--static-cookie",
        action="append",
        default=None,
        help=(
            "Repeatable non-secret UI/locale cookie 'name=value' "
            "(e.g. 'language=en'; sensitive cookie names forbidden)."
        ),
    )
    p_init.add_argument(
        "--csrf-header",
        default=None,
        help="Runtime-redacted CSRF header name (e.g. X-CSRF-Token; requires --csrf-token-ref).",
    )
    p_init.add_argument(
        "--csrf-token-ref",
        default=None,
        help="Environment variable name holding the runtime CSRF token (requires --csrf-header).",
    )
    p_init.add_argument(
        "--error-content-types",
        default=None,
        help=(
            "Comma-separated MIME prefixes accepted on HTTP 4xx negative/denial responses "
            "(e.g. 'application/problem+json,text/plain')."
        ),
    )
    p_init.add_argument(
        "--negative-empty-root-array",
        action="store_true",
        help="Opt-in: accept HTTP 2xx root JSON '[]' as a valid soft-404 negative control.",
    )
    p_init.add_argument(
        "--disproven-empty-root-array",
        action="store_true",
        help="Opt-in: accept HTTP 2xx root JSON '[]' without marker_b as DISPROVEN.",
    )
    p_init.add_argument(
        "--array-lookup-path",
        default=None,
        help=(
            "Optional dot-separated path to a JSON array for order-independent item lookup "
            "(omit for root array; requires --array-lookup-id-field)."
        ),
    )
    p_init.add_argument(
        "--array-lookup-id-field",
        default=None,
        help=(
            "Optional object field name used to locate the unique matching element by "
            "{resource_id} inside a JSON array."
        ),
    )
    p_init.add_argument(
        "--graphql-operation-name",
        default=None,
        help="GraphQL operation name (enables GraphQL POST envelope and field-level authz).",
    )
    p_init.add_argument(
        "--graphql-query",
        default=None,
        help="GraphQL query/mutation document (requires --graphql-operation-name).",
    )
    p_init.add_argument(
        "--graphql-variables",
        default=None,
        help="GraphQL variables JSON object (e.g. '{\"id\": \"{resource_id}\"}').",
    )
    p_init.add_argument(
        "--graphql-mutation",
        action="store_true",
        help="Opt-in for GraphQL mutation (requires --canary-attestation).",
    )
    p_init.add_argument(
        "--canary-attestation",
        default=None,
        help="Human attestation that target is an isolated synthetic canary (for mutations).",
    )
    p_init.add_argument(
        "--live",
        action="store_true",
        help="Generate a schema_version=3 live-target TestCase (requires --target-origin https://).",
    )
    p_init.add_argument(
        "--target-origin",
        default=None,
        help="Explicit https://<host>[:<port>] target origin when --live is passed.",
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite the output file if it already exists.",
    )

    p_validate = sub.add_parser(
        "validate",
        help="Validate a test-case JSON configuration and print its canonical digest.",
    )
    p_validate.add_argument("--config", type=Path, required=True, help="Test-case JSON path.")

    p_run = sub.add_parser(
        "run",
        help="Execute the fixed three-control IDOR workflow against the local mock target.",
    )
    p_run.add_argument("--config", type=Path, required=True, help="Test-case JSON path.")
    run_mode = p_run.add_mutually_exclusive_group(required=False)
    run_mode.add_argument(
        "--authorized-port",
        type=int,
        default=None,
        help="Explicitly authorize the running local mock port on 127.0.0.1 (must match config).",
    )
    run_mode.add_argument(
        "--mock-mode",
        choices=("secure", "vulnerable"),
        default=None,
        help="Run against a bundled local 127.0.0.1 mock target in secure or vulnerable mode.",
    )

    p_suite = sub.add_parser(
        "run-suite",
        help="Sequentially execute a local manifest of TestCase JSON files (zero concurrency).",
    )
    p_suite.add_argument("--suite", type=Path, required=True, help="Suite manifest JSON path.")
    suite_mode = p_suite.add_mutually_exclusive_group(required=False)
    suite_mode.add_argument(
        "--authorized-port",
        type=int,
        default=None,
        help="Explicitly authorize a running local 127.0.0.1 target port for all cases.",
    )
    suite_mode.add_argument(
        "--mock-mode",
        choices=("secure", "vulnerable"),
        default=None,
        help="Run each case sequentially against the bundled local 127.0.0.1 mock.",
    )
    p_suite.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Suite summary output format (default: text).",
    )
    p_suite.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output file path (prints to stdout when omitted).",
    )
    p_suite.add_argument(
        "--force",
        action="store_true",
        help="Overwrite --output if it already exists.",
    )

    sub.add_parser("runs", help="List recorded local test runs.")

    p_inspect = sub.add_parser(
        "inspect",
        help="Inspect redacted evidence records for a local run.",
    )
    p_inspect.add_argument("--run-id", required=True, help="UUID of the run to inspect.")

    p_verify = sub.add_parser(
        "verify",
        help="Verify SHA-256 digests of stored redacted evidence records and body artifacts.",
    )
    p_verify.add_argument("--run-id", required=True, help="UUID of the run to verify.")

    p_export = sub.add_parser(
        "export",
        help="Export a sanitized Markdown or JSON report for a completed run.",
    )
    p_export.add_argument("--run-id", required=True, help="UUID of the run to export.")
    p_export.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Report format (default: markdown).",
    )
    p_export.add_argument(
        "--template",
        choices=("standard", "disclosure"),
        default="standard",
        help="Report template style: standard or responsible disclosure (default: standard).",
    )
    p_export.add_argument("--output", type=Path, required=True, help="Report output path.")
    p_export.add_argument(
        "--ai-advisor",
        choices=("disabled", "offline", "ollama", "openai-compat"),
        default="disabled",
        help="Optional non-authoritative AI commentary mode (default: disabled).",
    )
    p_export.add_argument(
        "--ai-model",
        default=None,
        help="Model identifier for opt-in ollama/openai-compat advisors (default: llama3.2).",
    )
    p_export.add_argument(
        "--ai-endpoint",
        default=None,
        help=(
            "Endpoint URL for opt-in LLM advisor "
            "(ollama: http://127.0.0.1:<port>/api/chat; openai-compat: https://...)."
        ),
    )
    p_export.add_argument(
        "--ai-api-key-env",
        default="CAGEBOUNTY_AI_API_KEY",
        help="Environment variable name holding the runtime API key for openai-compat.",
    )
    p_export.add_argument(
        "--force",
        action="store_true",
        help="Overwrite the output report file if it already exists.",
    )

    p_draft = sub.add_parser(
        "draft-from-capture",
        help=(
            "Draft redacted TestCase v2 files from one or two (A/B) offline HAR/Burp XML captures "
            "(never persists secrets or enables live testing)."
        ),
    )
    p_draft.add_argument(
        "--file",
        type=Path,
        default=None,
        help="Path to a single local HAR (.har/.json) or Burp Suite XML (.xml) capture.",
    )
    p_draft.add_argument(
        "--file-a",
        type=Path,
        default=None,
        help="Identity A capture path for dual-HAR A/B diffing (requires --file-b).",
    )
    p_draft.add_argument(
        "--file-b",
        type=Path,
        default=None,
        help="Identity B capture path for dual-HAR A/B diffing (requires --file-a).",
    )
    p_draft.add_argument(
        "--target-port",
        type=int,
        default=None,
        help="Optional local 127.0.0.1 target port override for generated drafts.",
    )
    p_draft.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Optional directory to write drafted TestCase v2 JSON files and suite.json.",
    )
    p_draft.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Summary output format (default: text).",
    )
    p_draft.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional summary output file path (prints to stdout when omitted).",
    )
    p_draft.add_argument(
        "--verbose",
        action="store_true",
        help="Include per-entry redacted skip reasons in text output.",
    )
    p_draft.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing files in --output-dir or --output.",
    )

    p_promote = sub.add_parser(
        "promote-to-live",
        help=(
            "Promote a reviewed local TestCase draft (or suite directory) to policy-validated "
            "schema_version=3 live TestCase(s) without sending network traffic."
        ),
    )
    p_promote.add_argument(
        "--draft",
        type=Path,
        default=None,
        help="Path to a single reviewed local TestCase JSON draft.",
    )
    p_promote.add_argument(
        "--draft-dir",
        type=Path,
        default=None,
        help="Directory containing suite.json and local TestCase drafts for batch promotion.",
    )
    p_promote.add_argument(
        "--target-origin",
        required=True,
        help="Exact in-scope https://<host>[:<port>] origin authorized by --program-policy.",
    )
    p_promote.add_argument(
        "--program-policy",
        type=Path,
        required=True,
        help="Path to validated AuthorizedProgramPolicy JSON.",
    )
    p_promote.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output JSON path when promoting a single --draft.",
    )
    p_promote.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Output directory when promoting --draft-dir (writes live cases + suite.json).",
    )
    p_promote.add_argument(
        "--acknowledge-markers-reviewed",
        action="store_true",
        help="Explicitly confirm synthetic markers were reviewed before live promotion.",
    )
    p_promote.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing output file(s).",
    )

    p_run_live_suite = sub.add_parser(
        "run-live-suite",
        help=(
            "Execute a live suite under one AuthorizedProgramPolicy, shared rate budget, "
            "and single SHA-256 Suite Plan Digest (dry-run by default)."
        ),
    )
    p_run_live_suite.add_argument(
        "--suite",
        type=Path,
        required=True,
        help="Suite manifest JSON referencing schema_version=3 live TestCases.",
    )
    p_run_live_suite.add_argument(
        "--program-policy",
        type=Path,
        required=True,
        help="Path to human-attested AuthorizedProgramPolicy JSON.",
    )
    p_run_live_suite.add_argument(
        "--execute",
        action="store_true",
        help="Execute the live suite after reviewing dry-run output (requires --approve-plan).",
    )
    p_run_live_suite.add_argument(
        "--approve-plan",
        default=None,
        help="Exact SHA-256 Suite Plan Digest printed by the dry-run.",
    )
    p_run_live_suite.add_argument(
        "--kill-switch-file",
        type=Path,
        default=None,
        help="Optional emergency-stop file path; presence halts remaining cases immediately.",
    )
    p_run_live_suite.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Summary output format after execution (default: text).",
    )
    p_run_live_suite.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output file path for executed suite summary.",
    )
    p_run_live_suite.add_argument(
        "--force",
        action="store_true",
        help="Overwrite --output if it already exists.",
    )

    p_init_policy = sub.add_parser(
        "init-program-policy",
        help="Generate a strictly validated AuthorizedProgramPolicy JSON manifest (Phase 8).",
    )
    p_init_policy.add_argument("--output", type=Path, required=True, help="Output JSON path.")
    p_init_policy.add_argument("--program-name", required=True, help="Bug-bounty program name.")
    p_init_policy.add_argument(
        "--program-url", required=True, help="Program policy HTTPS URL (https://...)."
    )
    p_init_policy.add_argument(
        "--researcher-handle", required=True, help="Researcher identifier/handle."
    )
    p_init_policy.add_argument(
        "--in-scope-origin",
        action="append",
        required=True,
        help="Repeatable exact in-scope HTTPS origin (e.g. https://api.example.com).",
    )
    p_init_policy.add_argument(
        "--in-scope-path-prefix",
        action="append",
        default=None,
        help="Repeatable allowed path prefix (default: /api/).",
    )
    p_init_policy.add_argument(
        "--out-of-scope-host",
        action="append",
        default=None,
        help="Repeatable deny-wins out-of-scope host or .suffix.",
    )
    p_init_policy.add_argument(
        "--out-of-scope-path-prefix",
        action="append",
        default=None,
        help="Repeatable deny-wins out-of-scope path prefix.",
    )
    p_init_policy.add_argument(
        "--max-requests-per-minute",
        type=int,
        default=10,
        help="Conservative rate limit in requests per minute (1..60, default: 10).",
    )
    p_init_policy.add_argument(
        "--force",
        action="store_true",
        help="Overwrite --output if it already exists.",
    )

    p_run_live = sub.add_parser(
        "run-live",
        help=(
            "Phase 8 live-target runner behind the 7-point gate (defaults to zero-network dry-run; "
            "requires --execute --approve-plan <DIGEST> to send traffic)."
        ),
    )
    p_run_live.add_argument(
        "--config", type=Path, required=True, help="Schema v3 live TestCase JSON path."
    )
    p_run_live.add_argument(
        "--program-policy",
        type=Path,
        required=True,
        help="Human-authored AuthorizedProgramPolicy JSON path.",
    )
    p_run_live.add_argument(
        "--execute",
        action="store_true",
        help="Execute the live plan after matching --approve-plan (default: dry-run only).",
    )
    p_run_live.add_argument(
        "--approve-plan",
        default=None,
        help="Exact SHA-256 plan_approval_digest printed by dry-run.",
    )
    p_run_live.add_argument(
        "--kill-switch-file",
        type=Path,
        default=None,
        help="Optional emergency-stop file path; if present, halts immediately.",
    )

    sub.add_parser(
        "audit-verify",
        help="Verify the SHA-256 hash-chain integrity of the append-only live audit log.",
    )

    p_compare = sub.add_parser(
        "compare",
        help="Compare two persisted local evidence runs after SHA-256 integrity verification.",
    )
    p_compare.add_argument("--run-a", required=True, help="Baseline run UUID (Run A).")
    p_compare.add_argument("--run-b", required=True, help="Comparison run UUID (Run B).")
    p_compare.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Comparison output format (default: text).",
    )
    p_compare.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output file path (prints to stdout when omitted).",
    )
    p_compare.add_argument(
        "--force",
        action="store_true",
        help="Overwrite --output if it already exists.",
    )

    p_import_scope = sub.add_parser(
        "import-scope",
        help=(
            "Import a manually supplied program scope document as a read-only reference "
            "(never enables live testing)."
        ),
    )
    p_import_scope.add_argument(
        "--file",
        type=Path,
        required=True,
        help="Path to local JSON or Markdown/text scope document.",
    )
    p_import_scope.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output path to write canonical read-only reference JSON.",
    )
    p_import_scope.add_argument(
        "--force",
        action="store_true",
        help="Overwrite --output if it already exists.",
    )

    p_purge = sub.add_parser(
        "purge",
        help="Purge local test evidence (requires explicit target selection and --confirm).",
    )
    target_group = p_purge.add_mutually_exclusive_group(required=True)
    target_group.add_argument("--run-id", help="Purge a single run by UUID.")
    target_group.add_argument("--all", action="store_true", help="Purge all local evidence data.")
    p_purge.add_argument(
        "--confirm",
        action="store_true",
        help="Explicitly confirm deletion of selected local evidence.",
    )

    p_bfla_init = sub.add_parser(
        "bfla-init",
        help=(
            "Generate a strictly validated BFLA (Broken Function Level Authorization) "
            "TestCase JSON file."
        ),
    )
    p_bfla_init.add_argument("--output", type=Path, required=True, help="Output JSON path.")
    p_bfla_init.add_argument(
        "--port", type=int, default=8765, help="Local 127.0.0.1 port (default: 8765)."
    )
    p_bfla_init.add_argument(
        "--live",
        action="store_true",
        help="Create a live BFLA test case targeting --target-origin (https://...).",
    )
    p_bfla_init.add_argument(
        "--target-origin",
        default=None,
        help="Explicit https:// origin when --live is set.",
    )
    p_bfla_init.add_argument(
        "--name",
        default="Local BFLA admin operation check",
        help="Human-readable BFLA test-case name.",
    )
    p_bfla_init.add_argument(
        "--operation-path",
        default="/api/v1/admin/audit-summary",
        help="Privileged endpoint path (default: /api/v1/admin/audit-summary).",
    )
    p_bfla_init.add_argument(
        "--method",
        choices=("GET", "POST", "PUT", "PATCH", "DELETE"),
        default="GET",
        help=(
            "HTTP method (PUT/PATCH/DELETE require --allow-state-changing + --canary-attestation)."
        ),
    )
    p_bfla_init.add_argument(
        "--privileged-role", default="admin", help="Privileged role name (default: admin)."
    )
    p_bfla_init.add_argument(
        "--privileged-identity-ref",
        default="CAGEBOUNTY_ADMIN_TOKEN",
        help="Runtime env var for privileged role (default: CAGEBOUNTY_ADMIN_TOKEN).",
    )
    p_bfla_init.add_argument(
        "--low-privilege-role", default="member", help="Low-privilege role name (default: member)."
    )
    p_bfla_init.add_argument(
        "--low-privilege-identity-ref",
        default="CAGEBOUNTY_MEMBER_TOKEN",
        help="Runtime env var for low-privilege role (default: CAGEBOUNTY_MEMBER_TOKEN).",
    )
    p_bfla_init.add_argument(
        "--auth-scheme",
        choices=("bearer", "header", "cookie"),
        default="bearer",
        help="Authentication scheme for both roles (default: bearer).",
    )
    p_bfla_init.add_argument("--auth-header-name", default=None, help="Custom auth header name.")
    p_bfla_init.add_argument("--auth-cookie-name", default=None, help="Auth cookie name.")
    p_bfla_init.add_argument(
        "--privileged-marker",
        default="SYNTH_ADMIN_AUDIT_MARKER_001",
        help="Synthetic marker expected in privileged response.",
    )
    p_bfla_init.add_argument(
        "--marker-path",
        default="admin.marker",
        help="Dot-separated JSON path to privileged marker (default: admin.marker).",
    )
    p_bfla_init.add_argument(
        "--query-param",
        action="append",
        default=None,
        help="Repeatable query parameter key=value.",
    )
    p_bfla_init.add_argument(
        "--body-json",
        default=None,
        help="JSON object request body for POST/PUT/PATCH.",
    )
    p_bfla_init.add_argument(
        "--extra-header",
        action="append",
        default=None,
        help="Repeatable non-secret auxiliary header Name:Value.",
    )
    p_bfla_init.add_argument(
        "--allow-state-changing",
        action="store_true",
        help="Explicit opt-in for PUT/PATCH/DELETE (requires --canary-attestation).",
    )
    p_bfla_init.add_argument(
        "--canary-attestation",
        default=None,
        help="Human attestation that the target resource is an isolated synthetic canary.",
    )
    p_bfla_init.add_argument(
        "--denied-statuses",
        default=None,
        help="Comma-separated statuses confirming low-privilege denial (default: 401,403,404).",
    )
    p_bfla_init.add_argument(
        "--unauth-statuses",
        default=None,
        help="Comma-separated statuses confirming unauthenticated denial (default: 401,403).",
    )
    p_bfla_init.add_argument(
        "--graphql-operation-name",
        default=None,
        help="GraphQL operation name for BFLA over POST /graphql.",
    )
    p_bfla_init.add_argument(
        "--graphql-query",
        default=None,
        help="GraphQL query/mutation text (requires --graphql-operation-name).",
    )
    p_bfla_init.add_argument(
        "--graphql-variables",
        default=None,
        help="Optional GraphQL variables JSON object.",
    )
    p_bfla_init.add_argument(
        "--graphql-mutation",
        action="store_true",
        help="Opt-in for GraphQL mutation (requires --canary-attestation).",
    )
    p_bfla_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite --output if it already exists.",
    )

    p_bfla_run = sub.add_parser(
        "bfla-run",
        help="Execute a deterministic three-control local BFLA test case against 127.0.0.1.",
    )
    p_bfla_run.add_argument(
        "--config", type=Path, required=True, help="Path to BflaTestCase JSON file."
    )
    p_bfla_run.add_argument(
        "--authorized-port",
        type=int,
        default=None,
        help="Explicitly authorized local 127.0.0.1 target port.",
    )
    p_bfla_run.add_argument(
        "--mock-mode",
        choices=("vulnerable", "secure"),
        default=None,
        help="Start the bundled local mock server for this BFLA run in vulnerable or secure mode.",
    )
    p_bfla_run.add_argument(
        "--disclosure-output",
        type=Path,
        default=None,
        help="Optional Markdown file path to export a redacted BFLA disclosure report.",
    )
    p_bfla_run.add_argument(
        "--force",
        action="store_true",
        help="Overwrite --disclosure-output if it already exists.",
    )

    p_bfla_live = sub.add_parser(
        "bfla-run-live",
        help=(
            "Execute a live BFLA test case under Gate 1-7 controls "
            "(defaults to zero-network dry-run; requires --execute --approve-plan <DIGEST>)."
        ),
    )
    p_bfla_live.add_argument(
        "--config", type=Path, required=True, help="Path to live BflaTestCase JSON file."
    )
    p_bfla_live.add_argument(
        "--program-policy",
        type=Path,
        required=True,
        help="Path to human-authored AuthorizedProgramPolicy JSON.",
    )
    p_bfla_live.add_argument(
        "--execute",
        action="store_true",
        help="Execute the live BFLA plan after matching --approve-plan.",
    )
    p_bfla_live.add_argument(
        "--approve-plan",
        default=None,
        help="Exact SHA-256 Plan Digest printed by dry-run.",
    )
    p_bfla_live.add_argument(
        "--kill-switch-file",
        type=Path,
        default=None,
        help="Optional emergency-stop file path.",
    )
    p_bfla_live.add_argument(
        "--disclosure-output",
        type=Path,
        default=None,
        help="Optional Markdown path to export a redacted BFLA disclosure report.",
    )
    p_bfla_live.add_argument(
        "--force",
        action="store_true",
        help="Overwrite --disclosure-output if it already exists.",
    )

    p_ui = sub.add_parser(
        "ui",
        help=(
            "Start the strictly local (127.0.0.1) CageBounty web interface wrapping the "
            "existing engine (Dashboard, Cases, Execute, Runs, Reports)."
        ),
    )
    p_ui.add_argument(
        "--port",
        type=int,
        default=8787,
        help="Local 127.0.0.1 port to bind (default: 8787).",
    )
    p_ui.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help=(
            "Workspace directory for cases/, policies/, and suites/ "
            "(default: <data-dir>/workspace)."
        ),
    )

    return parser


def _cmd_init(args: argparse.Namespace) -> int:
    raw_id_path = str(args.resource_id_json_path)
    id_path: str | None = None if raw_id_path.strip().lower() == "none" else raw_id_path
    try:
        query_template = (
            parse_query_params(args.query_param) if args.query_param else None
        )
        body_template = (
            parse_body_template_json(args.body_template)
            if args.body_template is not None
            else None
        )
        negative_statuses = (
            parse_status_codes(args.negative_statuses)
            if args.negative_statuses is not None
            else (404,)
        )
        disproven_statuses = (
            parse_status_codes(args.disproven_statuses)
            if args.disproven_statuses is not None
            else (403, 404)
        )
        extra_headers = (
            parse_header_entries(args.extra_header) if args.extra_header else None
        )
        extra_cookie_refs = (
            parse_key_value_pairs(args.extra_cookie_ref, label="extra cookie ref")
            if args.extra_cookie_ref
            else None
        )
        static_cookies = (
            parse_key_value_pairs(args.static_cookie, label="static cookie")
            if args.static_cookie
            else None
        )
        error_content_types = (
            parse_content_types(args.error_content_types)
            if args.error_content_types is not None
            else None
        )
        gql_op: GraphqlOperation | None = None
        gql_contract: GraphqlFieldAuthContract | None = None
        if args.graphql_operation_name is not None or args.graphql_query is not None:
            if not args.graphql_operation_name or not args.graphql_query:
                raise ValueError(
                    "--graphql-operation-name and --graphql-query must be specified together"
                )
            gql_vars = (
                parse_body_template_json(args.graphql_variables)
                if args.graphql_variables is not None
                else {}
            )
            gql_op = GraphqlOperation(
                operation_type="mutation" if args.graphql_mutation else "query",
                operation_name=args.graphql_operation_name,
                query=args.graphql_query,
                variables_template=gql_vars,
                allow_mutation=args.graphql_mutation,
                canary_resource_attestation=args.canary_attestation,
            )
            gql_contract = GraphqlFieldAuthContract()

        template = build_test_case_template(
            name=args.name,
            port=args.port,
            path_template=args.path_template,
            identity_a_ref=args.identity_a_ref,
            identity_b_ref=args.identity_b_ref,
            resource_a_id=args.resource_a_id,
            resource_b_id=args.resource_b_id,
            negative_resource_id=args.negative_resource_id,
            marker_a=args.marker_a,
            marker_b=args.marker_b,
            generate_markers=args.generate_markers,
            marker_json_path=args.marker_json_path,
            resource_id_json_path=id_path,
            negative_expected_statuses=negative_statuses,
            disproven_expected_statuses=disproven_statuses,
            negative_empty_json_path=args.negative_empty_json_path,
            disproven_empty_json_path=args.disproven_empty_json_path,
            negative_empty_root_array=args.negative_empty_root_array,
            disproven_empty_root_array=args.disproven_empty_root_array,
            array_lookup_path=args.array_lookup_path,
            array_lookup_id_field=args.array_lookup_id_field,
            method="POST" if gql_op is not None else args.method,
            auth_scheme=args.auth_scheme,
            auth_header_name=args.auth_header_name,
            auth_cookie_name=args.auth_cookie_name,
            extra_cookie_refs=extra_cookie_refs,
            static_cookies=static_cookies,
            csrf_header_name=args.csrf_header,
            csrf_token_ref=args.csrf_token_ref,
            extra_headers=extra_headers,
            query_template=query_template,
            request_body_template=body_template,
            graphql_operation=gql_op,
            graphql_contract=gql_contract,
            response_mode=args.response_mode,
            expected_content_type_prefix=args.expected_content_type,
            error_content_type_prefixes=error_content_types,
            target_mode="live" if args.live else "local",
            target_origin=args.target_origin,
        )
    except ValueError as exc:
        safe_err = Redactor().redact_and_sanitize(str(exc))
        print(f"Error: invalid template parameters: {safe_err}", file=sys.stderr)
        return 2

    serialized = json.dumps(template.model_dump(mode="json"), indent=2) + "\n"
    try:
        _atomic_write_text(args.output, serialized, force=args.force, mode=0o600)
    except OSError as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    mode_label = "live" if template.target_mode == "live" else "local"
    print(
        f"Initialized {mode_label} test case (schema v{template.schema_version}) at "
        f"{sanitize_untrusted_text(args.output)} targeting {template.target_origin}"
    )
    return 0


def _cmd_validate(config_path: Path) -> int:
    try:
        test_case = load_test_case(config_path)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    digest = compute_config_digest(test_case)
    print(f"Valid TestCase: {sanitize_untrusted_text(test_case.name)}")
    print(f"Target origin : {test_case.target_origin} (MVP 127.0.0.1-only)")
    print(f"Config digest : {digest}")
    return 0


def _print_run_summary(
    result: RunExecutionResult,
    *,
    data_dir: Path,
    test_case: TestCase | None = None,
) -> None:
    print(f"Run ID        : {result.run.id}")
    print(f"State         : {result.run.state.value}")
    print(f"Verdict       : {result.verdict.status.value}")
    print(f"Rule ID       : {result.verdict.rule_id}")
    print(f"Reason codes  : {', '.join(result.verdict.reason_codes)}")
    print(f"Evidence dir  : {data_dir}")
    if result.run.failure_reason is not None:
        print(f"Failure note  : {sanitize_untrusted_text(result.run.failure_reason)}")
    for item in result.evidence_items:
        rec = item.record
        status_display = "ERROR" if rec.response_status is None else str(rec.response_status)
        print(
            f"  [{rec.sequence_number}] {rec.control_type.value:<14} "
            f"status={status_display:<5} duration={rec.duration_ms}ms "
            f"digest={rec.record_digest[:16]}..."
        )
    if test_case is not None and result.verdict.status is VerdictStatus.UNRESOLVED:
        diags = diagnose_unresolved_run(test_case, result.evidence_items, result.verdict)
        for diag in diags:
            ct_display = diag.content_type or "none"
            print(
                f"Diagnostics   : {diag.control_type} status={diag.status} "
                f"ct={ct_display} shape={sanitize_untrusted_text(diag.json_structure)}"
            )
            print(f"Cause         : {sanitize_untrusted_text(diag.cause)}")
            if diag.suggestion:
                print(f"Suggestion    : {sanitize_untrusted_text(diag.suggestion)}")


def _cmd_run(
    config_path: Path,
    *,
    authorized_port: int | None,
    mock_mode: str | None,
    data_dir: Path,
) -> int:
    try:
        test_case = load_test_case(config_path)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(f"Selected local target: {test_case.target_origin}", file=sys.stderr)

    if authorized_port is None and mock_mode is None:
        print(
            "Error: explicit local target authorization is required. "
            "Pass --authorized-port <PORT> for an already-running local mock, "
            "or --mock-mode {secure,vulnerable} to run against the bundled local fixture.",
            file=sys.stderr,
        )
        return 2

    limits = TransportLimits(max_response_bytes=test_case.fixture_contract.max_response_bytes)

    if mock_mode is not None:
        try:
            creds = load_runtime_credentials(
                test_case.identity_a_ref,
                test_case.identity_b_ref,
                auth_scheme=test_case.auth_profile.scheme,
                extra_cookie_refs=test_case.auth_profile.extra_cookie_refs,
                csrf_token_ref=test_case.auth_profile.csrf_token_ref,
            )
        except MissingCredentialError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        redactor = Redactor(creds.all_secrets)
        resolved_mode = MockMode.SECURE if mock_mode == "secure" else MockMode.VULNERABLE_IDOR
        req_cookies = tuple(
            sorted([*creds.extra_cookies, *test_case.auth_profile.static_cookies.items()])
        )
        try:
            mock_cfg = MockTargetConfig(
                mode=resolved_mode,
                token_a=creds.secret_a,
                token_b=creds.secret_b,
                resource_a_id=test_case.resource_a_id,
                resource_b_id=test_case.resource_b_id,
                marker_a=test_case.marker_a,
                marker_b=test_case.marker_b,
                port=test_case.target_port,
                auth_scheme=test_case.auth_profile.scheme,
                auth_header_name=test_case.auth_profile.header_name,
                auth_cookie_name=test_case.auth_profile.cookie_name,
                required_extra_headers=tuple(sorted(test_case.extra_headers.items())),
                required_cookies=req_cookies,
                required_csrf_header=test_case.auth_profile.csrf_header_name,
                required_csrf_token=creds.csrf_token,
            )
            with (
                EvidenceStore(data_dir) as store,
                LocalMockServer(mock_cfg) as server,
            ):
                policy = ScopePolicy.from_test_case(
                    test_case, authorized_mock_port=server.port
                )
                with HttpxTransport(scope_policy=policy, limits=limits) as transport:
                    result = IdorOrchestrator(
                        scope_policy=policy,
                        transport=transport,
                        evidence_store=store,
                    ).execute(test_case)
        except (OSError, ValueError, PolicyViolation, EvidenceStoreError, sqlite3.Error) as exc:
            safe_msg = sanitize_untrusted_text(redactor.redact_text(str(exc)))
            print(
                f"Error: unable to execute against bundled local mock: {safe_msg}",
                file=sys.stderr,
            )
            return 2
    else:
        assert authorized_port is not None
        try:
            policy = ScopePolicy.from_test_case(
                test_case, authorized_mock_port=authorized_port
            )
        except PolicyViolation as exc:
            print(f"Policy rejected: {exc}", file=sys.stderr)
            return 2

        try:
            with (
                EvidenceStore(data_dir) as store,
                HttpxTransport(scope_policy=policy, limits=limits) as transport,
            ):
                result = IdorOrchestrator(
                    scope_policy=policy,
                    transport=transport,
                    evidence_store=store,
                ).execute(test_case)
        except (OSError, EvidenceStoreError, sqlite3.Error) as exc:
            safe_msg = sanitize_untrusted_text(Redactor().redact_text(str(exc)))
            print(f"Error: unable to persist or execute run: {safe_msg}", file=sys.stderr)
            return 2

    _print_run_summary(result, data_dir=data_dir, test_case=test_case)
    if result.run.state in (RunState.FAILED, RunState.REJECTED_BY_POLICY):
        return 2
    if result.run.state is RunState.INCOMPLETE:
        return 1
    return 0


def _cmd_run_suite(
    suite_path: Path,
    *,
    authorized_port: int | None,
    mock_mode: str | None,
    fmt: str,
    output: Path | None,
    force: bool,
    data_dir: Path,
) -> int:
    if authorized_port is None and mock_mode is None:
        print(
            "Error: explicit local target authorization is required. "
            "Pass --authorized-port <PORT> or --mock-mode {secure,vulnerable}.",
            file=sys.stderr,
        )
        return 2

    if output is not None:
        if output.is_symlink():
            print(f"Error: refusing to write suite summary to symlink: {output}", file=sys.stderr)
            return 2
        if output.exists() and not force:
            print(
                f"Error: {output} already exists. Pass --force to overwrite.",
                file=sys.stderr,
            )
            return 2

    try:
        manifest, cases = load_test_suite(suite_path)
    except ConfigError as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    resolved_mock = (
        None
        if mock_mode is None
        else (MockMode.SECURE if mock_mode == "secure" else MockMode.VULNERABLE_IDOR)
    )
    try:
        suite_result = run_local_suite(
            suite_name=manifest.name,
            cases=cases,
            data_dir=data_dir,
            authorized_port=authorized_port,
            mock_mode=resolved_mock,
        )
    except (EvidenceStoreError, sqlite3.Error, OSError, ValueError) as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    if fmt == "json":
        rendered = render_suite_json(suite_result)
    elif fmt == "markdown":
        rendered = render_suite_markdown(suite_result)
    else:
        rendered = render_suite_text(suite_result)

    if output is not None:
        try:
            _atomic_write_text(output, rendered, force=force, mode=0o600)
        except OSError as exc:
            print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
            return 2
        print(f"Exported {fmt} suite summary to {sanitize_untrusted_text(output)}")
    else:
        print(rendered, end="")

    return suite_result.exit_code


def _cmd_runs(*, data_dir: Path) -> int:
    try:
        with EvidenceStore(data_dir) as store:
            summaries = store.list_runs()
    except (EvidenceStoreError, sqlite3.Error, OSError, ValueError) as exc:
        print(f"Error: {sanitize_untrusted_text(exc)}", file=sys.stderr)
        return 2

    if not summaries:
        print(f"No recorded local runs in {data_dir}.")
        return 0

    for item in summaries:
        verdict_str = "NONE" if item.run.final_verdict is None else item.run.final_verdict.value
        name_safe = sanitize_untrusted_text(item.test_case_name)
        origin_safe = sanitize_untrusted_text(item.target_origin)
        print(
            f"{item.run.id}  {item.run.state.value:<18}  {verdict_str:<10}  "
            f"{item.run.started_at.isoformat()}  {origin_safe}  {name_safe}"
        )
    return 0


def _cmd_inspect(raw_run_id: str, *, data_dir: Path) -> int:
    run_id = _parse_uuid(raw_run_id)
    if run_id is None:
        print(f"Error: invalid UUID for --run-id: {raw_run_id!r}", file=sys.stderr)
        return 2

    try:
        with EvidenceStore(data_dir) as store:
            bundle, integrity = store.load_and_verify_run(run_id)
    except (EvidenceStoreError, sqlite3.Error, OSError, ValueError) as exc:
        print(f"Error: {sanitize_untrusted_text(exc)}", file=sys.stderr)
        return 2

    redactor = Redactor()
    if bundle is None:
        print(f"Run ID        : {run_id}")
        print("Verdict       : UNRESOLVED (IDOR-UNRESOLVED-INTEGRITY)")
        print("Integrity     : CORRUPT (stored run or test-case metadata failed validation)")
        return 1

    effective = effective_verdict_for_run(bundle, integrity)
    check_by_id = {c.evidence_id: c for c in integrity.checks}

    print(f"Run ID        : {bundle.run.id}")
    print(f"Test Case     : {sanitize_untrusted_text(bundle.test_case.name)}")
    print(f"Target Origin : {bundle.test_case.target_origin}")
    print(f"State         : {bundle.run.state.value}")
    print(f"Verdict       : {effective.status.value} ({effective.rule_id})")
    print(f"Integrity     : {'VALID' if integrity.all_valid else 'CORRUPT'}")
    if not integrity.verdict_valid:
        print(f"Verdict Check : CORRUPT ({sanitize_untrusted_text(integrity.verdict_reason)})")
    print(f"Config Digest : {bundle.run.config_digest}")
    if bundle.run.failure_reason is not None:
        safe_reason = sanitize_untrusted_text(redactor.redact_text(bundle.run.failure_reason))
        print(f"Failure Note  : {safe_reason}")

    for item in bundle.evidence_items:
        rec = item.record
        check = check_by_id.get(str(rec.id))
        integ_str = "VALID" if (check is not None and check.valid) else "CORRUPT"
        status_str = "ERROR" if rec.response_status is None else str(rec.response_status)
        req_url = sanitize_untrusted_text(redactor.redact_text(rec.request_url_redacted))
        req_hdrs = redactor.redact_request_headers(rec.request_headers_redacted)
        resp_hdrs = redactor.redact_response_headers(rec.response_headers_redacted)
        req_hdrs_text = sanitize_untrusted_text(json.dumps(req_hdrs, sort_keys=True))
        resp_hdrs_text = sanitize_untrusted_text(json.dumps(resp_hdrs, sort_keys=True))
        print(
            f"\n[{rec.sequence_number}] {rec.control_type.value} "
            f"({rec.request_method} {req_url})"
        )
        print(f"  Status           : {status_str} (truncated={rec.response_truncated})")
        print(f"  Duration         : {rec.duration_ms} ms")
        print(f"  Request Headers  : {req_hdrs_text}")
        print(f"  Response Headers : {resp_hdrs_text}")
        body_shape = sanitize_untrusted_text(summarize_json_structure(item.body_bytes))
        print(f"  Body Structure   : {body_shape}")
        print(f"  Body Digest      : {rec.response_body_digest or 'None'}")
        print(f"  Record Digest    : {rec.record_digest}")
        reason_suffix = (
            "" if check is None else f" ({sanitize_untrusted_text(check.reason)})"
        )
        print(f"  Integrity        : {integ_str}{reason_suffix}")
        if rec.transport_error is not None:
            safe_err = sanitize_untrusted_text(redactor.redact_text(rec.transport_error))
            print(f"  Transport Error  : {safe_err}")

    if effective.status is VerdictStatus.UNRESOLVED:
        diags = diagnose_unresolved_run(bundle.test_case, bundle.evidence_items, effective)
        for diag in diags:
            ct_display = diag.content_type or "none"
            print(
                f"\nDiagnostics ({diag.control_type}): status={diag.status} "
                f"ct={ct_display} shape={sanitize_untrusted_text(diag.json_structure)}"
            )
            print(f"  Cause      : {sanitize_untrusted_text(diag.cause)}")
            if diag.suggestion:
                print(f"  Suggestion : {sanitize_untrusted_text(diag.suggestion)}")

    return 0 if integrity.all_valid else 1


def _cmd_verify(raw_run_id: str, *, data_dir: Path) -> int:
    run_id = _parse_uuid(raw_run_id)
    if run_id is None:
        print(f"Error: invalid UUID for --run-id: {raw_run_id!r}", file=sys.stderr)
        return 2

    try:
        with EvidenceStore(data_dir) as store:
            report = store.verify_run_integrity(run_id)
    except (EvidenceStoreError, sqlite3.Error, OSError, ValueError) as exc:
        print(f"Error: {sanitize_untrusted_text(exc)}", file=sys.stderr)
        return 2

    print(f"Run ID        : {report.run_id}")
    print(f"Config Digest : {'VALID' if report.config_digest_valid else 'CORRUPT'}")
    verdict_state = "VALID" if report.verdict_valid else "CORRUPT"
    print(f"Verdict Check : {verdict_state} ({sanitize_untrusted_text(report.verdict_reason)})")
    print(f"Overall       : {'VALID' if report.all_valid else 'CORRUPT'}")
    for check in report.checks:
        state_str = "VALID" if check.valid else "CORRUPT"
        print(
            f"  {check.control_type:<14} {check.evidence_id}  "
            f"{state_str:<7}  {sanitize_untrusted_text(check.reason)}"
        )
    print(f"Note: {INTEGRITY_LIMITATION_NOTE}")
    return 0 if report.all_valid else 1


def _build_opt_in_advisor(
    *,
    ai_advisor: str,
    ai_model: str | None,
    ai_endpoint: str | None,
    ai_api_key_env: str,
) -> AiAdvisor:
    if ai_advisor == "offline":
        return OfflineDeterministicAdvisor()
    if ai_advisor == "ollama":
        return build_ollama_advisor(
            model=ai_model or "llama3.2",
            endpoint=ai_endpoint or "http://127.0.0.1:11434/api/chat",
        )
    if ai_advisor == "openai-compat":
        if not ai_model or not ai_endpoint:
            raise LlmClientError(
                "--ai-advisor openai-compat requires both --ai-model and --ai-endpoint"
            )
        return build_openai_compat_advisor(
            model=ai_model,
            endpoint=ai_endpoint,
            api_key_env=ai_api_key_env,
        )
    raise LlmClientError(f"Unsupported AI advisor mode: {ai_advisor!r}")


def _cmd_export(
    raw_run_id: str,
    *,
    fmt: str,
    template: str,
    output: Path,
    force: bool,
    ai_advisor: str,
    ai_model: str | None = None,
    ai_endpoint: str | None = None,
    ai_api_key_env: str = "CAGEBOUNTY_AI_API_KEY",
    data_dir: Path,
) -> int:
    run_id = _parse_uuid(raw_run_id)
    if run_id is None:
        print(f"Error: invalid UUID for --run-id: {raw_run_id!r}", file=sys.stderr)
        return 2

    if output.is_symlink():
        print(f"Error: refusing to write report to symlink target: {output}", file=sys.stderr)
        return 2
    if output.exists() and not force:
        print(
            f"Error: {output} already exists. Pass --force to overwrite.",
            file=sys.stderr,
        )
        return 2

    try:
        with EvidenceStore(data_dir) as store:
            bundle, integrity = store.load_and_verify_run(run_id)
            if bundle is None:
                print(
                    f"Error: stored run or test-case metadata for {run_id} is corrupted "
                    "and cannot be rendered.",
                    file=sys.stderr,
                )
                return 1

            will_mark_exported = (
                integrity.all_valid and bundle.run.state is RunState.EVALUATED
            )
            render_bundle = (
                replace(
                    bundle,
                    run=bundle.run.model_copy(update={"state": RunState.EXPORTED}),
                )
                if will_mark_exported
                else bundle
            )

            if not integrity.all_valid:
                print(
                    "Warning: evidence integrity verification failed; "
                    "exported verdict forced to UNRESOLVED.",
                    file=sys.stderr,
                )

            advisory: SafeAdvisoryReport | None = None
            if ai_advisor != "disabled":
                if not integrity.all_valid:
                    advisory = SafeAdvisoryReport(
                        ai_enabled=True,
                        provider_name=ai_advisor,
                        fixed_deterministic_verdict=VerdictStatus.UNRESOLVED,
                        summary=(
                            "AI commentary was withheld because run integrity verification "
                            "failed; deterministic verdict is UNRESOLVED."
                        ),
                        warnings=(
                            "Run integrity check failed; AI provider was not invoked.",
                        ),
                    )
                else:
                    advisor_impl = _build_opt_in_advisor(
                        ai_advisor=ai_advisor,
                        ai_model=ai_model,
                        ai_endpoint=ai_endpoint,
                        ai_api_key_env=ai_api_key_env,
                    )
                    tc = render_bundle.test_case
                    if tc.target_mode == "live":
                        # Offline export never grants live scope authority to AI hypotheses.
                        advisory_policy = ScopePolicy(
                            authorized_port=1,
                            allowed_paths=("/__live_ai_prohibited__",),
                        )
                    else:
                        advisory_policy = ScopePolicy.from_test_case(
                            tc, authorized_mock_port=tc.target_port
                        )
                    engine = AiContainmentEngine(
                        advisor=advisor_impl,
                        scope_policy=advisory_policy,
                        test_plan=build_test_plan(tc),
                        enabled=True,
                    )
                    advisory = engine.advise_on_run(render_bundle, integrity)

            if template == "disclosure":
                rendered = (
                    render_disclosure_json_report(render_bundle, integrity, advisory=advisory)
                    if fmt == "json"
                    else render_disclosure_markdown_report(
                        render_bundle, integrity, advisory=advisory
                    )
                )
            else:
                rendered = (
                    render_json_report(render_bundle, integrity, advisory=advisory)
                    if fmt == "json"
                    else render_markdown_report(render_bundle, integrity, advisory=advisory)
                )
            _atomic_write_text(output, rendered, force=force, mode=0o600)
            if will_mark_exported:
                store.mark_exported(run_id)
    except (EvidenceStoreError, LlmClientError, sqlite3.Error, OSError, ValueError) as exc:
        print(f"Error: {sanitize_untrusted_text(exc)}", file=sys.stderr)
        return 2

    print(
        f"Exported {fmt} ({template}) report for run {run_id} "
        f"to {sanitize_untrusted_text(output)}"
    )
    return 0 if integrity.all_valid else 1


def _cmd_draft_from_capture(
    source_file: Path | None,
    *,
    file_a: Path | None = None,
    file_b: Path | None = None,
    target_port: int | None,
    output_dir: Path | None,
    fmt: str,
    output: Path | None,
    force: bool,
    verbose: bool = False,
) -> int:
    has_single = source_file is not None
    has_dual = file_a is not None or file_b is not None
    if has_single and has_dual:
        print(
            "Error: pass either --file <capture> OR both --file-a and --file-b, not both.",
            file=sys.stderr,
        )
        return 2
    if not has_single and (file_a is None or file_b is None):
        print(
            "Error: provide --file <capture>, or both --file-a <capA> and --file-b <capB>.",
            file=sys.stderr,
        )
        return 2

    if output is not None:
        if output.is_symlink():
            print(f"Error: refusing to write draft report to symlink: {output}", file=sys.stderr)
            return 2
        if output.exists() and not force:
            print(
                f"Error: {output} already exists. Pass --force to overwrite.",
                file=sys.stderr,
            )
            return 2
    if output_dir is not None and output_dir.is_symlink():
        print(f"Error: refusing symlinked output directory: {output_dir}", file=sys.stderr)
        return 2

    try:
        if source_file is not None:
            report = import_capture_drafts(source_file, target_port=target_port)
            suite_stem = source_file.stem
        else:
            assert file_a is not None and file_b is not None
            report = import_dual_capture_drafts(file_a, file_b, target_port=target_port)
            suite_stem = f"{file_a.stem}-vs-{file_b.stem}"
    except (CaptureImportError, ValueError) as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    if output_dir is not None and report.drafts:
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
            suite_entries: list[str] = []
            for draft in report.drafts:
                filename = f"{draft.draft_id}.json"
                dest = output_dir / filename
                body = json.dumps(draft.test_case.model_dump(mode="json"), indent=2) + "\n"
                _atomic_write_text(dest, body, force=force, mode=0o600)
                suite_entries.append(filename)
            suite_payload = {
                "schema_version": 1,
                "name": f"Drafted Suite ({suite_stem})",
                "test_cases": suite_entries,
            }
            _atomic_write_text(
                output_dir / "suite.json",
                json.dumps(suite_payload, indent=2) + "\n",
                force=force,
                mode=0o600,
            )
        except OSError as exc:
            print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
            return 2

    rendered = (
        render_capture_draft_json(report)
        if fmt == "json"
        else render_capture_draft_text(report, verbose=verbose)
    )
    if output is not None:
        try:
            _atomic_write_text(output, rendered, force=force, mode=0o600)
        except OSError as exc:
            print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
            return 2
        print(f"Exported {fmt} capture draft report to {sanitize_untrusted_text(output)}")
    else:
        print(rendered, end="")

    return 0


def _cmd_compare(
    raw_run_a: str,
    raw_run_b: str,
    *,
    fmt: str,
    output: Path | None,
    force: bool,
    data_dir: Path,
) -> int:
    run_a_id = _parse_uuid(raw_run_a)
    if run_a_id is None:
        print(
            f"Error: invalid UUID for --run-a: {sanitize_untrusted_text(raw_run_a)!r}",
            file=sys.stderr,
        )
        return 2
    run_b_id = _parse_uuid(raw_run_b)
    if run_b_id is None:
        print(
            f"Error: invalid UUID for --run-b: {sanitize_untrusted_text(raw_run_b)!r}",
            file=sys.stderr,
        )
        return 2

    if output is not None:
        if output.is_symlink():
            print(f"Error: refusing to write comparison to symlink: {output}", file=sys.stderr)
            return 2
        if output.exists() and not force:
            print(
                f"Error: {output} already exists. Pass --force to overwrite.",
                file=sys.stderr,
            )
            return 2

    try:
        with EvidenceStore(data_dir) as store:
            bundle_a, integ_a = store.load_and_verify_run(run_a_id)
            bundle_b, integ_b = store.load_and_verify_run(run_b_id)
    except (EvidenceStoreError, sqlite3.Error, OSError, ValueError) as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    if bundle_a is None or bundle_b is None:
        which = (
            "both --run-a and --run-b"
            if (bundle_a is None and bundle_b is None)
            else ("--run-a" if bundle_a is None else "--run-b")
        )
        print(
            f"Error: {which} has corrupted metadata and cannot be compared.",
            file=sys.stderr,
        )
        return 1

    comp = compare_runs(bundle_a, integ_a, bundle_b, integ_b)
    if not comp.both_integrity_valid:
        print(
            "Warning: integrity verification failed on one or both runs; "
            "affected verdict(s) forced to UNRESOLVED.",
            file=sys.stderr,
        )

    if fmt == "json":
        rendered = render_comparison_json(comp)
    elif fmt == "markdown":
        rendered = render_comparison_markdown(comp)
    else:
        rendered = render_comparison_text(comp)

    if output is not None:
        try:
            _atomic_write_text(output, rendered, force=force, mode=0o600)
        except OSError as exc:
            print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
            return 2
        print(f"Exported {fmt} comparison to {sanitize_untrusted_text(output)}")
    else:
        print(rendered, end="")

    return 0 if comp.both_integrity_valid else 1


def _cmd_import_scope(
    source_file: Path,
    *,
    output: Path | None,
    force: bool,
) -> int:
    if output is not None:
        if output.is_symlink():
            print(f"Error: refusing to write reference scope to symlink: {output}", file=sys.stderr)
            return 2
        if output.exists() and not force:
            print(
                f"Error: {output} already exists. Pass --force to overwrite.",
                file=sys.stderr,
            )
            return 2

    try:
        ref = import_program_scope_document(source_file)
    except ProgramScopeError as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    if ref.truncated:
        print(
            "Warning: imported scope document exceeded item limits and was truncated.",
            file=sys.stderr,
        )

    if output is not None:
        serialized = json.dumps(ref.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"
        try:
            _atomic_write_text(output, serialized, force=force, mode=0o600)
        except OSError as exc:
            print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
            return 2
        print(
            f"Imported read-only scope reference for '{ref.program_name}' "
            f"to {sanitize_untrusted_text(output)}"
        )
    else:
        print(f"Program Name         : {ref.program_name}")
        print(f"Source Format        : {ref.source_format}")
        print(f"Source Digest        : {ref.source_digest}")
        print(f"In-Scope Assets      : {len(ref.in_scope_assets)}")
        print(f"Out-of-Scope Assets  : {len(ref.out_of_scope_assets)}")
        print(f"Notes                : {len(ref.notes)}")
        print(f"Truncated            : {ref.truncated}")
        print(f"Live testing enabled : {ref.live_testing_enabled}")
        print(f"Notice               : {ref.authorization_notice}")
    return 0


def _cmd_purge(
    *,
    raw_run_id: str | None,
    purge_all: bool,
    confirm: bool,
    data_dir: Path,
) -> int:
    target_desc = "ALL local evidence" if purge_all else f"run {raw_run_id}"
    print(f"Selected purge target: {target_desc} in {data_dir}", file=sys.stderr)

    if not confirm:
        print(
            "Error: purge requires explicit --confirm to delete local evidence.",
            file=sys.stderr,
        )
        return 2

    try:
        with EvidenceStore(data_dir) as store:
            if purge_all:
                deleted = store.purge_all(confirmed=True)
                print(f"Purged all local evidence ({deleted} run(s) removed) from {data_dir}.")
                return 0

            assert raw_run_id is not None
            run_id = _parse_uuid(raw_run_id)
            if run_id is None:
                print(f"Error: invalid UUID for --run-id: {raw_run_id!r}", file=sys.stderr)
                return 2
            removed = store.purge_run(run_id, confirmed=True)
            if not removed:
                print(f"Error: run not found: {run_id}", file=sys.stderr)
                return 2
            print(f"Purged run {run_id} from {data_dir}.")
            return 0
    except (EvidenceStoreError, sqlite3.Error, OSError, ValueError) as exc:
        print(f"Error: {sanitize_untrusted_text(exc)}", file=sys.stderr)
        return 2


def _cmd_init_program_policy(args: argparse.Namespace) -> int:
    try:
        policy = build_program_policy_template(
            program_name=args.program_name,
            program_url=args.program_url,
            researcher_handle=args.researcher_handle,
            in_scope_origins=args.in_scope_origin,
            in_scope_path_prefixes=args.in_scope_path_prefix or ("/api/",),
            out_of_scope_hosts=args.out_of_scope_host or (),
            out_of_scope_path_prefixes=args.out_of_scope_path_prefix or (),
            max_requests_per_minute=args.max_requests_per_minute,
        )
    except ValueError as exc:
        print(
            f"Error: invalid program policy parameters: {sanitize_untrusted_text(exc)}",
            file=sys.stderr,
        )
        return 2

    serialized = json.dumps(policy.model_dump(mode="json"), indent=2) + "\n"
    try:
        _atomic_write_text(args.output, serialized, force=args.force, mode=0o600)
    except OSError as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    digest = compute_program_policy_digest(policy)
    print(
        f"Initialized AuthorizedProgramPolicy for '{sanitize_untrusted_text(policy.program_name)}' "
        f"at {sanitize_untrusted_text(args.output)}"
    )
    print(f"Policy digest : {digest}")
    return 0


def _cmd_run_live(
    *,
    config_path: Path,
    program_policy_path: Path,
    execute: bool,
    approve_plan: str | None,
    kill_switch_file: Path | None,
    data_dir: Path,
) -> int:
    try:
        test_case = load_test_case(config_path)
        program_policy = load_program_policy(program_policy_path)
    except (ConfigError, PolicyViolation) as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    try:
        outcome = execute_live_session(
            test_case=test_case,
            program_policy=program_policy,
            data_dir=data_dir,
            execute=execute,
            approved_plan_digest=approve_plan,
            kill_switch_file=kill_switch_file,
        )
    except (PolicyViolation, AuditLogError, EvidenceStoreError, sqlite3.Error, OSError) as exc:
        print(f"Policy/Live error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    if not outcome.executed or outcome.execution_result is None:
        print(render_dry_run_plan(outcome.dry_run_plan), end="")
        print(f"Audit Log       : {outcome.audit_log_path}")
        return 0

    _print_run_summary(outcome.execution_result, data_dir=data_dir, test_case=test_case)
    print(f"Audit Log     : {outcome.audit_log_path}")
    return exit_code_for_live_outcome(outcome)


def _cmd_promote_to_live(
    *,
    draft_path: Path | None,
    draft_dir: Path | None,
    target_origin: str,
    program_policy_path: Path,
    output: Path | None,
    output_dir: Path | None,
    acknowledge_markers_reviewed: bool,
    force: bool,
) -> int:
    if (draft_path is None) == (draft_dir is None):
        print(
            "Error: provide exactly one of --draft <file> or --draft-dir <dir>.",
            file=sys.stderr,
        )
        return 2
    try:
        program_policy = load_program_policy(program_policy_path)
    except PolicyViolation as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    if draft_path is not None:
        if output is None:
            print("Error: --output <file> is required when promoting --draft.", file=sys.stderr)
            return 2
        try:
            draft = load_test_case(draft_path)
            live_tc = promote_draft_to_live(
                draft,
                target_origin=target_origin,
                program_policy=program_policy,
                acknowledge_markers_reviewed=acknowledge_markers_reviewed,
            )
            serialized = json.dumps(live_tc.model_dump(mode="json"), indent=2) + "\n"
            _atomic_write_text(output, serialized, force=force, mode=0o600)
        except (ConfigError, PolicyViolation, ValueError, OSError) as exc:
            print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
            return 2
        print(
            f"Promoted reviewed draft to live TestCase (schema v3) at "
            f"{sanitize_untrusted_text(output)} targeting {live_tc.target_origin}"
        )
        return 0

    assert draft_dir is not None
    if output_dir is None:
        print(
            "Error: --output-dir <dir> is required when promoting --draft-dir.",
            file=sys.stderr,
        )
        return 2
    if output_dir.is_symlink():
        print(f"Error: refusing symlinked output directory: {output_dir}", file=sys.stderr)
        return 2

    suite_path = draft_dir / "suite.json"
    try:
        manifest, loaded = load_test_suite(suite_path)
        promoted_pairs: list[tuple[str, TestCase]] = []
        for case_file, draft in loaded:
            live_tc = promote_draft_to_live(
                draft,
                target_origin=target_origin,
                program_policy=program_policy,
                acknowledge_markers_reviewed=acknowledge_markers_reviewed,
            )
            promoted_pairs.append((case_file.name, live_tc))

        output_dir.mkdir(parents=True, exist_ok=True)
        suite_entries: list[str] = []
        for filename, live_tc in promoted_pairs:
            dest = output_dir / filename
            body = json.dumps(live_tc.model_dump(mode="json"), indent=2) + "\n"
            _atomic_write_text(dest, body, force=force, mode=0o600)
            suite_entries.append(filename)
        suite_payload = {
            "schema_version": 1,
            "name": f"Live Suite ({manifest.name})",
            "test_cases": suite_entries,
        }
        _atomic_write_text(
            output_dir / "suite.json",
            json.dumps(suite_payload, indent=2) + "\n",
            force=force,
            mode=0o600,
        )
    except (ConfigError, PolicyViolation, ValueError, OSError) as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    print(
        f"Promoted {len(promoted_pairs)} reviewed drafts to live suite at "
        f"{sanitize_untrusted_text(output_dir)} targeting {target_origin}"
    )
    return 0


def _cmd_run_live_suite(
    *,
    suite_path: Path,
    program_policy_path: Path,
    execute: bool,
    approve_plan: str | None,
    kill_switch_file: Path | None,
    fmt: str,
    output: Path | None,
    force: bool,
    data_dir: Path,
) -> int:
    if output is not None:
        if output.is_symlink():
            print(f"Error: refusing to write suite summary to symlink: {output}", file=sys.stderr)
            return 2
        if output.exists() and not force:
            print(
                f"Error: {output} already exists. Pass --force to overwrite.",
                file=sys.stderr,
            )
            return 2

    try:
        manifest, cases = load_test_suite(suite_path)
        program_policy = load_program_policy(program_policy_path)
    except (ConfigError, PolicyViolation) as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    try:
        outcome = execute_live_suite_session(
            suite_name=manifest.name,
            cases=cases,
            program_policy=program_policy,
            data_dir=data_dir,
            execute=execute,
            approve_plan=approve_plan,
            kill_switch_file=kill_switch_file,
        )
    except (PolicyViolation, AuditLogError, EvidenceStoreError, sqlite3.Error, OSError) as exc:
        print(f"Policy/Live error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    if not outcome.executed or outcome.suite_result is None:
        print(render_live_suite_dry_run(outcome.dry_run_plan), end="")
        print(f"Audit Log         : {outcome.audit_log_path}")
        return 0

    if fmt == "json":
        rendered = render_suite_json(outcome.suite_result)
    elif fmt == "markdown":
        rendered = render_suite_markdown(outcome.suite_result)
    else:
        rendered = render_suite_text(outcome.suite_result)

    if output is not None:
        try:
            _atomic_write_text(output, rendered, force=force, mode=0o600)
        except OSError as exc:
            print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
            return 2
        print(f"Exported {fmt} live suite summary to {sanitize_untrusted_text(output)}")
    else:
        print(rendered, end="")
    print(f"Audit Log     : {outcome.audit_log_path}")
    return exit_code_for_live_suite_outcome(outcome)


def _print_bfla_summary(result: BflaExecutionResult) -> None:
    print(f"Run ID        : {result.run.id}")
    print(f"State         : {result.run.state.value}")
    print(f"Verdict       : {result.verdict.status.value}")
    print(f"Rule ID       : {result.verdict.rule_id}")
    print(f"Reason codes  : {', '.join(result.verdict.reason_codes)}")
    if result.run.failure_reason is not None:
        safe_reason = sanitize_untrusted_text(Redactor().redact_text(result.run.failure_reason))
        print(f"Failure note  : {safe_reason}")
    for item in result.evidence_items:
        rec = item.record
        status_str = "ERROR" if rec.response_status is None else str(rec.response_status)
        shape = sanitize_untrusted_text(summarize_json_structure(item.body_bytes))
        print(
            f"  [{rec.sequence_number}] {rec.control_type.value:<24} "
            f"status={status_str:<5} duration={rec.duration_ms}ms "
            f"shape={shape} digest={rec.record_digest[:16]}..."
        )


def _bfla_exit_code(result: BflaExecutionResult) -> int:
    if result.verdict.status in (VerdictStatus.CONFIRMED, VerdictStatus.DISPROVEN):
        return 0
    return 1


def _cmd_bfla_init(args: argparse.Namespace) -> int:
    try:
        marker_path = parse_json_field_path(args.marker_path)
        query_params = parse_query_params(args.query_param) if args.query_param else None
        body_json = parse_body_template_json(args.body_json) if args.body_json else None
        extra_headers = parse_header_entries(args.extra_header) if args.extra_header else None
        denied_statuses = (
            parse_status_codes(args.denied_statuses)
            if args.denied_statuses
            else (401, 403, 404)
        )
        unauth_statuses = (
            parse_status_codes(args.unauth_statuses)
            if args.unauth_statuses
            else (401, 403)
        )
        gql_op: GraphqlOperation | None = None
        gql_contract: GraphqlFieldAuthContract | None = None
        if args.graphql_operation_name is not None or args.graphql_query is not None:
            if not args.graphql_operation_name or not args.graphql_query:
                raise ValueError(
                    "--graphql-operation-name and --graphql-query must be specified together"
                )
            gql_vars = (
                parse_body_template_json(args.graphql_variables)
                if args.graphql_variables is not None
                else {}
            )
            gql_op = GraphqlOperation(
                operation_type="mutation" if args.graphql_mutation else "query",
                operation_name=args.graphql_operation_name,
                query=args.graphql_query,
                variables_template=gql_vars,
                allow_mutation=args.graphql_mutation,
                canary_resource_attestation=args.canary_attestation,
            )
            gql_contract = GraphqlFieldAuthContract()

        tc = build_bfla_test_case_template(
            name=args.name,
            port=args.port,
            target_mode="live" if args.live else "local",
            target_origin=args.target_origin,
            operation_path=args.operation_path,
            method="POST" if gql_op is not None else args.method,
            privileged_role_name=args.privileged_role,
            privileged_identity_ref=args.privileged_identity_ref,
            low_privilege_role_name=args.low_privilege_role,
            low_privilege_identity_ref=args.low_privilege_identity_ref,
            auth_scheme=args.auth_scheme,
            auth_header_name=args.auth_header_name,
            auth_cookie_name=args.auth_cookie_name,
            privileged_marker=args.privileged_marker,
            privileged_marker_json_path=marker_path,
            query_params=query_params,
            request_body=body_json,
            allow_state_changing_operation=args.allow_state_changing,
            canary_resource_attestation=args.canary_attestation,
            extra_headers=extra_headers,
            denied_expected_statuses=denied_statuses,
            unauthenticated_expected_statuses=unauth_statuses,
            graphql_operation=gql_op,
            graphql_contract=gql_contract,
        )
    except ValueError as exc:
        print(
            f"Error: invalid BFLA parameters: {Redactor().redact_and_sanitize(str(exc))}",
            file=sys.stderr,
        )
        return 2

    serialized = json.dumps(tc.model_dump(mode="json"), indent=2) + "\n"
    try:
        _atomic_write_text(args.output, serialized, force=args.force, mode=0o600)
    except OSError as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    print(
        f"Initialized {tc.target_mode} BFLA test case ({tc.method} {tc.operation_path}) at "
        f"{sanitize_untrusted_text(args.output)} targeting {tc.target_origin}"
    )
    return 0


def _cmd_bfla_run(
    *,
    config_path: Path,
    authorized_port: int | None,
    mock_mode: str | None,
    disclosure_output: Path | None,
    force: bool,
) -> int:
    try:
        tc = load_bfla_test_case(config_path)
    except BflaConfigError as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    if tc.target_mode != "local":
        print(
            "Error: bfla-run executes only local BFLA cases; use bfla-run-live for live targets.",
            file=sys.stderr,
        )
        return 2

    if disclosure_output is not None:
        if disclosure_output.is_symlink():
            print(
                f"Error: refusing symlinked disclosure output: {disclosure_output}",
                file=sys.stderr,
            )
            return 2
        if disclosure_output.exists() and not force:
            print(
                f"Error: {disclosure_output} already exists. Pass --force to overwrite.",
                file=sys.stderr,
            )
            return 2

    if mock_mode is None and authorized_port is None:
        print(
            "Error: specify either --authorized-port <PORT> or --mock-mode <vulnerable|secure>.",
            file=sys.stderr,
        )
        return 2

    mock_ctx: contextlib.AbstractContextManager[LocalMockServer | None]
    if mock_mode is not None:
        try:
            creds = load_runtime_credentials(
                tc.privileged_role.identity_ref,
                tc.low_privilege_role.identity_ref,
                auth_scheme=tc.privileged_role.auth_profile.scheme,
            )
        except MissingCredentialError as exc:
            print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
            return 2
        mode_enum = MockMode.VULNERABLE_IDOR if mock_mode == "vulnerable" else MockMode.SECURE
        mock_cfg = MockTargetConfig(
            mode=mode_enum,
            token_a=creds.secret_a,
            token_b=creds.secret_b,
            resource_a_id="admin-res-a",
            resource_b_id="member-res-b",
            marker_a=tc.privileged_marker,
            marker_b=f"{tc.privileged_marker}-low",
            port=tc.target_port,
            auth_scheme=tc.privileged_role.auth_profile.scheme,
            auth_header_name=tc.privileged_role.auth_profile.header_name,
            auth_cookie_name=tc.privileged_role.auth_profile.cookie_name,
        )
        mock_ctx = LocalMockServer(mock_cfg)
        effective_port = tc.target_port
    else:
        assert authorized_port is not None
        mock_ctx = contextlib.nullcontext(None)
        effective_port = authorized_port

    try:
        policy = build_bfla_scope_policy(tc, authorized_mock_port=effective_port)
        with (
            mock_ctx,
            HttpxTransport(
                scope_policy=policy,
                limits=TransportLimits(max_response_bytes=tc.bfla_contract.max_response_bytes),
            ) as transport,
        ):
            result = BflaOrchestrator(scope_policy=policy, transport=transport).execute(tc)
    except (PolicyViolation, OSError, ValueError) as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    _print_bfla_summary(result)
    if disclosure_output is not None:
        md = render_bfla_disclosure_markdown(tc, result)
        try:
            _atomic_write_text(disclosure_output, md, force=force, mode=0o600)
        except OSError as exc:
            print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
            return 2
        print(f"Exported BFLA disclosure report to {sanitize_untrusted_text(disclosure_output)}")
    return _bfla_exit_code(result)


def _cmd_bfla_run_live(
    *,
    config_path: Path,
    program_policy_path: Path,
    execute: bool,
    approve_plan: str | None,
    kill_switch_file: Path | None,
    disclosure_output: Path | None,
    force: bool,
    data_dir: Path,
) -> int:
    try:
        tc = load_bfla_test_case(config_path)
        program_policy = load_program_policy(program_policy_path)
    except (BflaConfigError, PolicyViolation) as exc:
        print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    if disclosure_output is not None:
        if disclosure_output.is_symlink():
            print(
                f"Error: refusing symlinked disclosure output: {disclosure_output}",
                file=sys.stderr,
            )
            return 2
        if disclosure_output.exists() and not force:
            print(
                f"Error: {disclosure_output} already exists. Pass --force to overwrite.",
                file=sys.stderr,
            )
            return 2

    try:
        plan, result, audit_path = execute_bfla_live_session(
            test_case=tc,
            program_policy=program_policy,
            data_dir=data_dir,
            execute=execute,
            approved_plan_digest=approve_plan,
            kill_switch_file=kill_switch_file,
        )
    except (PolicyViolation, AuditLogError, OSError, ValueError) as exc:
        print(f"Policy/Live error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
        return 2

    if result is None:
        print(render_bfla_dry_run_plan(plan), end="")
        print(f"Audit Log         : {audit_path}")
        return 0

    _print_bfla_summary(result)
    print(f"Audit Log     : {audit_path}")
    if disclosure_output is not None:
        md = render_bfla_disclosure_markdown(tc, result)
        try:
            _atomic_write_text(disclosure_output, md, force=force, mode=0o600)
        except OSError as exc:
            print(f"Error: {Redactor().redact_and_sanitize(str(exc))}", file=sys.stderr)
            return 2
        print(f"Exported BFLA disclosure report to {sanitize_untrusted_text(disclosure_output)}")
    return _bfla_exit_code(result)


def _cmd_audit_verify(*, data_dir: Path) -> int:
    audit_path = data_dir / "audit.jsonl"
    result = verify_audit_log(audit_path)
    print(f"Audit Log     : {audit_path}")
    print(f"Entries       : {result.entry_count}")
    print(f"Last Digest   : {result.last_digest}")
    print(f"Integrity     : {'VALID' if result.valid else 'CORRUPT'} ({result.reason})")
    return 0 if result.valid else 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning an integer exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    data_dir = resolve_data_dir(args.data_dir)

    if args.command == "init":
        return _cmd_init(args)
    if args.command == "init-program-policy":
        return _cmd_init_program_policy(args)
    if args.command == "validate":
        return _cmd_validate(config_path=args.config)
    if args.command == "run":
        return _cmd_run(
            config_path=args.config,
            authorized_port=args.authorized_port,
            mock_mode=args.mock_mode,
            data_dir=data_dir,
        )
    if args.command == "run-live":
        return _cmd_run_live(
            config_path=args.config,
            program_policy_path=args.program_policy,
            execute=args.execute,
            approve_plan=args.approve_plan,
            kill_switch_file=args.kill_switch_file,
            data_dir=data_dir,
        )
    if args.command == "run-live-suite":
        return _cmd_run_live_suite(
            suite_path=args.suite,
            program_policy_path=args.program_policy,
            execute=args.execute,
            approve_plan=args.approve_plan,
            kill_switch_file=args.kill_switch_file,
            fmt=args.format,
            output=args.output,
            force=args.force,
            data_dir=data_dir,
        )
    if args.command == "promote-to-live":
        return _cmd_promote_to_live(
            draft_path=args.draft,
            draft_dir=args.draft_dir,
            target_origin=args.target_origin,
            program_policy_path=args.program_policy,
            output=args.output,
            output_dir=args.output_dir,
            acknowledge_markers_reviewed=args.acknowledge_markers_reviewed,
            force=args.force,
        )
    if args.command == "bfla-init":
        return _cmd_bfla_init(args)
    if args.command == "bfla-run":
        return _cmd_bfla_run(
            config_path=args.config,
            authorized_port=args.authorized_port,
            mock_mode=args.mock_mode,
            disclosure_output=args.disclosure_output,
            force=args.force,
        )
    if args.command == "bfla-run-live":
        return _cmd_bfla_run_live(
            config_path=args.config,
            program_policy_path=args.program_policy,
            execute=args.execute,
            approve_plan=args.approve_plan,
            kill_switch_file=args.kill_switch_file,
            disclosure_output=args.disclosure_output,
            force=args.force,
            data_dir=data_dir,
        )
    if args.command == "audit-verify":
        return _cmd_audit_verify(data_dir=data_dir)
    if args.command == "run-suite":
        return _cmd_run_suite(
            suite_path=args.suite,
            authorized_port=args.authorized_port,
            mock_mode=args.mock_mode,
            fmt=args.format,
            output=args.output,
            force=args.force,
            data_dir=data_dir,
        )
    if args.command == "runs":
        return _cmd_runs(data_dir=data_dir)
    if args.command == "inspect":
        return _cmd_inspect(args.run_id, data_dir=data_dir)
    if args.command == "verify":
        return _cmd_verify(args.run_id, data_dir=data_dir)
    if args.command == "export":
        return _cmd_export(
            args.run_id,
            fmt=args.format,
            template=args.template,
            output=args.output,
            force=args.force,
            ai_advisor=args.ai_advisor,
            ai_model=args.ai_model,
            ai_endpoint=args.ai_endpoint,
            ai_api_key_env=args.ai_api_key_env,
            data_dir=data_dir,
        )
    if args.command == "draft-from-capture":
        return _cmd_draft_from_capture(
            args.file,
            file_a=args.file_a,
            file_b=args.file_b,
            target_port=args.target_port,
            output_dir=args.output_dir,
            fmt=args.format,
            output=args.output,
            force=args.force,
            verbose=args.verbose,
        )
    if args.command == "compare":
        return _cmd_compare(
            args.run_a,
            args.run_b,
            fmt=args.format,
            output=args.output,
            force=args.force,
            data_dir=data_dir,
        )
    if args.command == "import-scope":
        return _cmd_import_scope(
            args.file,
            output=args.output,
            force=args.force,
        )
    if args.command == "purge":
        return _cmd_purge(
            raw_run_id=args.run_id,
            purge_all=args.all,
            confirm=args.confirm,
            data_dir=data_dir,
        )
    if args.command == "ui":
        return _cmd_ui(
            port=args.port,
            workspace=args.workspace,
            data_dir=data_dir,
        )

    return 2


def _cmd_ui(*, port: int, workspace: Path | None, data_dir: Path) -> int:
    import time

    from cagebounty.ui.server import LocalUiServer

    ws_dir = (data_dir / "workspace") if workspace is None else workspace
    try:
        server = LocalUiServer(data_dir=data_dir, workspace_dir=ws_dir, port=port)
        server.start()
    except (OSError, ValueError) as exc:
        print(f"Error starting local UI: {sanitize_untrusted_text(exc)}", file=sys.stderr)
        return 2

    print(f"CageBounty local UI listening on {server.url} (127.0.0.1 only)")
    print(f"Workspace : {ws_dir}")
    print(f"Data dir  : {data_dir}")
    print("Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nStopping CageBounty local UI.")
    finally:
        server.stop()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
