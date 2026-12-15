"""Responsible disclosure Markdown & JSON report templates (ROADMAP Phase 5, FR-08)."""

from __future__ import annotations

import json
from typing import Any

from cagebounty.ai.interface import SafeAdvisoryReport
from cagebounty.evidence.store import RunIntegrityReport, StoredRunBundle
from cagebounty.policy.redaction import sanitize_untrusted_text
from cagebounty.reporting.json_report import build_report_payload

REMEDIATION_CHECKLIST: tuple[str, ...] = (
    "Enforce server-side object-level ownership checks for every direct object reference "
    "before serializing any resource fields.",
    "Verify that unauthenticated requests fail closed (401) and cross-identity requests return "
    "consistent non-disclosure responses (403/404) without leaking target markers.",
    "Re-run the identical three-control test case after remediation and verify a deterministic "
    "CONFIRMED -> DISPROVEN transition using 'cagebounty compare'.",
    "Review exported reports manually before sharing; CageBounty never performs automated "
    "submission.",
)

DISCLOSURE_NOTICE = (
    "No automated submission: this document is a local draft prepared for human review prior "
    "to responsible disclosure. All testing in CageBounty MVP was executed strictly against "
    "a controlled local fixture (127.0.0.1) using synthetic identities and synthetic markers."
)


def _md_cell(value: object) -> str:
    return (
        sanitize_untrusted_text(value)
        .replace("|", "\\|")
        .replace("`", "'")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def render_disclosure_json_report(
    bundle: StoredRunBundle,
    integrity: RunIntegrityReport,
    *,
    advisory: SafeAdvisoryReport | None = None,
) -> str:
    """Render a sanitized JSON report augmented with responsible-disclosure metadata."""
    payload = build_report_payload(bundle, integrity, advisory=advisory)
    payload["template"] = "disclosure"
    payload["disclosure_notice"] = DISCLOSURE_NOTICE
    payload["remediation_checklist"] = list(REMEDIATION_CHECKLIST)
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def render_disclosure_markdown_report(
    bundle: StoredRunBundle,
    integrity: RunIntegrityReport,
    *,
    advisory: SafeAdvisoryReport | None = None,
) -> str:
    """Render a sanitized Markdown report formatted for responsible disclosure review."""
    data: dict[str, Any] = build_report_payload(bundle, integrity, advisory=advisory)
    run = data["run"]
    scope = data["scope"]
    conclusion = data["deterministic_conclusion"]
    integrity_info = data["integrity"]
    ai_info = data["ai_commentary"]

    lines: list[str] = [
        f"# Responsible Disclosure Report — `{_md_cell(scope['test_case_name'])}`",
        "",
        "## Executive Summary",
        "",
    ]

    if conclusion["status"] != "CONFIRMED" or not integrity_info["all_valid"]:
        lines.extend(
            [
                f"> **DO NOT SUBMIT:** Deterministic verdict is `{_md_cell(conclusion['status'])}` "
                f"(integrity_verified=`{integrity_info['all_valid']}`). This draft does not "
                "represent a confirmed, integrity-verified vulnerability finding.",
                "",
            ]
        )

    target_label = (
        "authorized live target"
        if bundle.test_case.target_mode == "live"
        else "controlled local fixture"
    )
    lines.extend(
        [
            "- **Vulnerability Class:** `Broken Access Control / IDOR`",
            f"- **Deterministic Verdict:** `{_md_cell(conclusion['status'])}` "
            f"(Rule: `{_md_cell(conclusion['rule_id'])}`)",
            f"- **Reason Codes:** `{_md_cell(', '.join(conclusion['reason_codes']))}`",
            f"- **Target Origin:** `{_md_cell(scope['target_origin'])}` ({target_label})",
            f"- **Run ID:** `{_md_cell(run['id'])}` (State: `{_md_cell(run['state'])}`)",
            f"- **Config Digest (SHA-256):** `{_md_cell(run['config_digest'])}`",
            f"- **Identity References (runtime-only, never persisted):** "
            f"`{_md_cell(scope['identity_a_ref'])}`, `{_md_cell(scope['identity_b_ref'])}`",
        ]
    )
    if run["failure_reason"] is not None:
        lines.append(f"- **Failure Note:** `{_md_cell(run['failure_reason'])}`")

    lines.extend(
        [
            "",
            "## Control Matrix & Reproduction Steps",
            "",
        ]
    )

    if not data["observed_facts"]:
        lines.append("_No control evidence records were captured for this run._")
        lines.append("")
    else:
        lines.extend(
            [
                "| # | Control | Method | Redacted URL | Status | Truncated "
                "| Integrity | Body Digest | Record Digest |",
                "|---|---|---|---|---|---|---|---|---|",
            ]
        )
        for obs in data["observed_facts"]:
            st = "ERROR" if obs["response_status"] is None else str(obs["response_status"])
            integ = "VALID" if obs["integrity_valid"] else "CORRUPT"
            url_cell = _md_cell(obs["request_url_redacted"])
            body_dig = _md_cell(obs["response_body_digest"] or "None")
            lines.append(
                f"| {obs['sequence_number']} | `{_md_cell(obs['control_type'])}` | "
                f"`{_md_cell(obs['request_method'])}` | `{url_cell}` | "
                f"`{_md_cell(st)}` | `{obs['response_truncated']}` | "
                f"`{integ}` | `{body_dig}` | `{_md_cell(obs['record_digest'])}` |"
            )
        lines.append("")
        for obs in data["observed_facts"]:
            if not obs["integrity_valid"] or obs["transport_error"] is not None:
                lines.append(
                    f"- **Control {obs['sequence_number']} ({_md_cell(obs['control_type'])}) "
                    f"Diagnostics:** integrity=`{_md_cell(obs['integrity_reason'])}`"
                    + (
                        ""
                        if obs["transport_error"] is None
                        else f", transport_error=`{_md_cell(obs['transport_error'])}`"
                    )
                )
        lines.append("")

    curl_commands = data["reproducibility"].get("curl_commands", [])
    if curl_commands:
        lines.extend(
            [
                "### Redacted `curl` Reproduction (Triage-Ready)",
                "",
                "```bash",
                f"export {scope['identity_a_ref']}=<token-for-identity-a>",
            ]
        )
        if bundle.test_case.auth_profile.csrf_token_ref is not None:
            lines.append(
                f"export {bundle.test_case.auth_profile.csrf_token_ref}=<csrf-token-for-identity-a>"
            )
        for c_env in sorted(set(bundle.test_case.auth_profile.extra_cookie_refs.values())):
            if c_env != bundle.test_case.auth_profile.csrf_token_ref:
                lines.append(f"export {c_env}=<auxiliary-cookie-value>")
        lines.append("")
        for entry in curl_commands:
            lines.append(f"# {entry['control']}")
            lines.append(entry["command"])
        lines.extend(["```", ""])

    lines.extend(
        [
            "### Local Reproduction Commands",
            "",
            "```bash",
            *data["reproducibility"]["steps"],
            "```",
            "",
            "## Remediation Verification Checklist",
            "",
        ]
    )
    for step in REMEDIATION_CHECKLIST:
        lines.append(f"- [ ] {step}")

    lines.extend(
        [
            "",
            "## Evidence Integrity & Threat-Model Limitations",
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
        ]
    )
    if not ai_info["enabled"]:
        lines.append(f"- **Note:** {ai_info['note']}")
    else:
        lines.extend(
            [
                f"- **Provider:** `{_md_cell(ai_info['provider'])}`",
                f"- **Notice:** {ai_info['non_authoritative_notice']}",
                f"- **Summary:** `{_md_cell(ai_info['summary'])}`",
                f"- **Rejected Hypotheses:** `{ai_info['rejected_hypothesis_count']}`",
                f"- **Pending Human Approval:** `{ai_info['approval_required_count']}`",
            ]
        )
        for warning in ai_info["warnings"]:
            lines.append(f"- **Warning:** `{_md_cell(warning)}`")
        if ai_info["validated_hypotheses"]:
            lines.append("")
            for idx, hyp in enumerate(ai_info["validated_hypotheses"], start=1):
                lines.append(
                    f"{idx}. **`{_md_cell(hyp['title'])}`** "
                    f"(`{_md_cell(hyp['disposition'])}`, "
                    f"policy_valid=`{hyp['policy_valid']}`, "
                    f"requires_human_approval=`{hyp['requires_human_approval']}`, "
                    f"human_approved=`{hyp['human_approved']}`): "
                    f"`{_md_cell(hyp['rationale'])}`"
                )
                if hyp["suggested_method"] is not None or hyp["suggested_url"] is not None:
                    method_str = _md_cell(hyp["suggested_method"] or "<none>")
                    url_str = _md_cell(hyp["suggested_url"] or "<none>")
                    lines.append(f"   - Proposed Action: `{method_str} {url_str}`")
                if hyp["rejection_reason"] is not None:
                    lines.append(f"   - Rejected: `{_md_cell(hyp['rejection_reason'])}`")

    lines.extend(
        [
            "",
            "## Responsible Disclosure Notice & Disclaimer",
            "",
            DISCLOSURE_NOTICE,
            "",
            data["disclaimer"],
            "",
        ]
    )
    return "\n".join(lines)
