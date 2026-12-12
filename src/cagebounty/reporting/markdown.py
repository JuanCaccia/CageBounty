"""Sanitized Markdown report renderer (FR-08, ADR-0004)."""

from __future__ import annotations

import json
import re
from typing import Any

from cagebounty.evidence.store import RunIntegrityReport, StoredRunBundle
from cagebounty.reporting.json_report import build_report_payload

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
_UNSAFE_UNICODE_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u0085\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)


def sanitize_untrusted_text(value: object) -> str:
    """Strip ANSI escape codes, control chars, BiDi overrides, and line separators."""
    text = _ANSI_ESCAPE_RE.sub("", str(value))
    return _UNSAFE_UNICODE_RE.sub(" ", text)


def _md_cell(value: object) -> str:
    text = sanitize_untrusted_text(value)
    return (
        text.replace("|", "\\|")
        .replace("`", "'")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def render_markdown_report(
    bundle: StoredRunBundle,
    integrity: RunIntegrityReport,
) -> str:
    """Render a human-readable, secret-free Markdown report separating facts and verdict."""
    data: dict[str, Any] = build_report_payload(bundle, integrity)
    run = data["run"]
    scope = data["scope"]
    conclusion = data["deterministic_conclusion"]
    integrity_info = data["integrity"]
    ai_info = data["ai_commentary"]

    allowed_methods = _md_cell(", ".join(scope["allowed_methods"]))
    allowed_paths = _md_cell(", ".join(scope["allowed_paths"]))
    reason_codes = _md_cell(", ".join(conclusion["reason_codes"]))

    lines: list[str] = [
        f"# CageBounty Verification Report — `{_md_cell(scope['test_case_name'])}`",
        "",
        "## Run & Scope",
        "",
        f"- **Run ID:** `{_md_cell(run['id'])}`",
        f"- **State:** `{_md_cell(run['state'])}`",
        f"- **Software Version:** `{_md_cell(run['software_version'])}`",
        f"- **Started At:** `{_md_cell(run['started_at'])}`",
        f"- **Finished At:** `{_md_cell(run['finished_at'] or 'N/A')}`",
        f"- **Target Origin:** `{_md_cell(scope['target_origin'])}` (MVP `127.0.0.1`-only)",
        f"- **Allowed Methods:** `{allowed_methods}`",
        f"- **Allowed Paths:** `{allowed_paths}`",
        f"- **Identity Refs (runtime env only, never persisted):** "
        f"`{_md_cell(scope['identity_a_ref'])}`, `{_md_cell(scope['identity_b_ref'])}`",
        f"- **Config Digest (SHA-256):** `{_md_cell(run['config_digest'])}`",
    ]
    if run["failure_reason"] is not None:
        lines.append(f"- **Failure Note:** `{_md_cell(run['failure_reason'])}`")

    lines.extend(
        [
            "",
            "## Deterministic Conclusion",
            "",
            f"- **Verdict:** `{_md_cell(conclusion['status'])}`",
            f"- **Rule ID:** `{_md_cell(conclusion['rule_id'])}`",
            f"- **Reason Codes:** `{reason_codes}`",
            f"- **Verifier Version:** `{_md_cell(conclusion['verifier_version'])}`",
            f"- **Evaluated At:** `{_md_cell(conclusion['evaluated_at'])}`",
            "",
            "## Observed Facts",
            "",
        ]
    )

    if not data["observed_facts"]:
        lines.append("_No evidence records were captured for this run._")
        lines.append("")
    else:
        lines.extend(
            [
                "| # | Control | Method | Status | Truncated | Duration (ms) "
                "| Integrity | Record Digest |",
                "|---|---|---|---|---|---|---|---|",
            ]
        )
        for obs in data["observed_facts"]:
            status_str = "ERROR" if obs["response_status"] is None else str(obs["response_status"])
            integ_str = "VALID" if obs["integrity_valid"] else "CORRUPT"
            lines.append(
                f"| {obs['sequence_number']} | `{_md_cell(obs['control_type'])}` | "
                f"`{_md_cell(obs['request_method'])}` | `{_md_cell(status_str)}` | "
                f"`{obs['response_truncated']}` | {obs['duration_ms']} | "
                f"`{integ_str}` | `{_md_cell(obs['record_digest'])}` |"
            )

        lines.append("")
        for obs in data["observed_facts"]:
            req_hdrs = _md_cell(json.dumps(obs["request_headers_redacted"], sort_keys=True))
            resp_hdrs = _md_cell(json.dumps(obs["response_headers_redacted"], sort_keys=True))
            body_loc = _md_cell(obs["response_body_location"] or "None")
            lines.extend(
                [
                    f"### Control {obs['sequence_number']}: {_md_cell(obs['control_type'])}",
                    "",
                    f"- **Evidence ID:** `{_md_cell(obs['evidence_id'])}`",
                    f"- **Redacted URL:** `{_md_cell(obs['request_url_redacted'])}`",
                    f"- **Redacted Request Headers:** `{req_hdrs}`",
                    f"- **Redacted Response Headers:** `{resp_hdrs}`",
                    f"- **Response Body Digest:** "
                    f"`{_md_cell(obs['response_body_digest'] or 'None')}`",
                    f"- **Response Body Artifact:** `{body_loc}`",
                    f"- **Integrity Check:** `{_md_cell(obs['integrity_reason'])}`",
                ]
            )
            if obs["transport_error"] is not None:
                lines.append(f"- **Transport Error:** `{_md_cell(obs['transport_error'])}`")
            lines.append("")

    lines.extend(
        [
            "## Evidence Integrity & Limitations",
            "",
            f"- **All Evidence Verified:** `{integrity_info['all_valid']}`",
            f"- **Config Digest Verified:** `{integrity_info['config_digest_valid']}`",
            f"- **Verdict Consistency Verified:** `{integrity_info['verdict_valid']}` "
            f"(`{_md_cell(integrity_info['verdict_reason'])}`)",
            "",
            f"> {integrity_info['limitation_note']}",
            "",
            "## AI Commentary",
            "",
            f"- **Enabled:** `{ai_info['enabled']}`",
            f"- **Note:** {ai_info['note']}",
            "",
            "## Reproducibility",
            "",
            "```bash",
            *data["reproducibility"]["steps"],
            "```",
            "",
            "## Disclaimer",
            "",
            data["disclaimer"],
            "",
        ]
    )
    return "\n".join(lines)
