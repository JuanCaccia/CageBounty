"""Sanitized JSON report builder and renderer (FR-08, ADR-0004)."""

from __future__ import annotations

import json
import shlex
from typing import Any

from cagebounty.ai.interface import SafeAdvisoryReport
from cagebounty.config.schema import (
    TestCase,
    render_canonical_url,
    render_request_body_bytes,
)
from cagebounty.evidence.hashing import INTEGRITY_LIMITATION_NOTE
from cagebounty.evidence.models import ControlType
from cagebounty.evidence.store import (
    RunIntegrityReport,
    StoredRunBundle,
    effective_verdict_for_run,
)
from cagebounty.policy.redaction import Redactor

REPORT_SCHEMA_VERSION = 1
REPORT_DISCLAIMER = (
    "This verdict is a deterministic technical result against a controlled local fixture "
    "with synthetic test identities. It is not a guarantee of bug-bounty program eligibility, "
    "acceptance, severity rating, or financial reward."
)


def build_report_payload(
    bundle: StoredRunBundle,
    integrity: RunIntegrityReport,
    *,
    advisory: SafeAdvisoryReport | None = None,
) -> dict[str, Any]:
    """Assemble a sanitized, secret-free report structure separating facts, verdict, and AI."""
    redactor = Redactor()
    effective_verdict = effective_verdict_for_run(bundle, integrity)
    if (
        advisory is not None
        and advisory.fixed_deterministic_verdict is not effective_verdict.status
    ):
        raise ValueError(
            "Advisory report fixed_deterministic_verdict does not match deterministic verdict"
        )
    check_by_id = {c.evidence_id: c for c in integrity.checks}
    tc = bundle.test_case
    run = bundle.run

    observed_facts: list[dict[str, Any]] = []
    for item in bundle.evidence_items:
        rec = item.record
        check = check_by_id.get(str(rec.id))
        observed_facts.append(
            {
                "evidence_id": str(rec.id),
                "sequence_number": rec.sequence_number,
                "control_type": rec.control_type.value,
                "request_method": rec.request_method,
                "request_url_redacted": redactor.redact_text(rec.request_url_redacted),
                "request_headers_redacted": redactor.redact_request_headers(
                    rec.request_headers_redacted
                ),
                "response_status": rec.response_status,
                "response_headers_redacted": redactor.redact_response_headers(
                    rec.response_headers_redacted
                ),
                "response_body_location": rec.response_body_location,
                "response_body_digest": rec.response_body_digest,
                "response_truncated": rec.response_truncated,
                "started_at": rec.started_at.isoformat(),
                "duration_ms": rec.duration_ms,
                "transport_error": (
                    None
                    if rec.transport_error is None
                    else redactor.redact_text(rec.transport_error)
                ),
                "record_digest": rec.record_digest,
                "integrity_valid": False if check is None else check.valid,
                "integrity_reason": (
                    "Not checked" if check is None else redactor.redact_text(check.reason)
                ),
            }
        )

    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "run": {
            "id": str(run.id),
            "test_case_id": str(run.test_case_id),
            "state": run.state.value,
            "started_at": run.started_at.isoformat(),
            "finished_at": None if run.finished_at is None else run.finished_at.isoformat(),
            "software_version": run.software_version,
            "config_digest": run.config_digest,
            "failure_reason": (
                None if run.failure_reason is None else redactor.redact_text(run.failure_reason)
            ),
        },
        "scope": {
            "test_case_name": tc.name,
            "schema_version": tc.schema_version,
            "target_origin": tc.target_origin,
            "allowed_paths": list(tc.allowed_paths),
            "resource_path_template": tc.resource_path_template,
            "allowed_methods": list(tc.allowed_methods),
            "identity_a_ref": tc.identity_a_ref,
            "identity_b_ref": tc.identity_b_ref,
            "resource_a_id": tc.resource_a_id,
            "resource_b_id": tc.resource_b_id,
            "negative_resource_id": tc.negative_resource_id,
            "fixture_contract": tc.fixture_contract.model_dump(mode="json"),
        },
        "deterministic_conclusion": {
            "status": effective_verdict.status.value,
            "rule_id": effective_verdict.rule_id,
            "reason_codes": list(effective_verdict.reason_codes),
            "evidence_ids": [str(e) for e in effective_verdict.evidence_ids],
            "evaluated_at": effective_verdict.evaluated_at.isoformat(),
            "verifier_version": effective_verdict.verifier_version,
        },
        "observed_facts": observed_facts,
        "integrity": {
            "all_valid": integrity.all_valid,
            "config_digest_valid": integrity.config_digest_valid,
            "verdict_valid": integrity.verdict_valid,
            "verdict_reason": redactor.redact_text(integrity.verdict_reason),
            "checks": [
                {
                    "evidence_id": c.evidence_id,
                    "control_type": c.control_type,
                    "valid": c.valid,
                    "reason": redactor.redact_text(c.reason),
                }
                for c in integrity.checks
            ],
            "limitation_note": INTEGRITY_LIMITATION_NOTE,
        },
        "ai_commentary": (
            {
                "enabled": False,
                "note": (
                    "AI advisory layer is disabled in MVP; all conclusions above were produced "
                    "exclusively by the deterministic verifier."
                ),
            }
            if advisory is None or not advisory.ai_enabled
            else {
                "enabled": True,
                "provider": redactor.redact_and_sanitize(advisory.provider_name),
                "non_authoritative_notice": (
                    "AI commentary is advisory only and cannot alter the deterministic verdict "
                    "or execute requests without ScopePolicy validation and human approval."
                ),
                "summary": redactor.redact_and_sanitize(advisory.summary),
                "rejected_hypothesis_count": advisory.rejected_hypothesis_count,
                "approval_required_count": advisory.approval_required_count,
                "warnings": [redactor.redact_and_sanitize(w) for w in advisory.warnings],
                "validated_hypotheses": [
                    {
                        "title": redactor.redact_and_sanitize(vh.hypothesis.title),
                        "rationale": redactor.redact_and_sanitize(vh.hypothesis.rationale),
                        "suggested_method": (
                            None
                            if vh.hypothesis.suggested_method is None
                            else redactor.redact_and_sanitize(vh.hypothesis.suggested_method)
                        ),
                        "suggested_url": (
                            None
                            if vh.hypothesis.suggested_url is None
                            else redactor.redact_and_sanitize(vh.hypothesis.suggested_url)
                        ),
                        "disposition": vh.disposition.value,
                        "policy_valid": vh.policy_valid,
                        "requires_human_approval": vh.requires_human_approval,
                        "human_approved": vh.human_approved,
                        "rejection_reason": (
                            None
                            if vh.rejection_reason is None
                            else redactor.redact_and_sanitize(vh.rejection_reason)
                        ),
                    }
                    for vh in advisory.validated_hypotheses
                ],
            }
        ),
        "reproducibility": {
            "steps": [
                f"export {tc.identity_a_ref}=<synthetic-token-a>",
                f"export {tc.identity_b_ref}=<synthetic-token-b>",
                "cagebounty validate --config <test-case.json>",
                (
                    "cagebounty run-live --config <test-case.json> "
                    "--program-policy <policy.json>"
                    if tc.target_mode == "live"
                    else (
                        "cagebounty run --config <test-case.json> "
                        f"--authorized-port {tc.target_port}"
                    )
                ),
                f"cagebounty verify --run-id {run.id}",
            ],
            "curl_commands": build_redacted_curl_commands(tc),
        },
        "disclaimer": REPORT_DISCLAIMER,
    }


def build_redacted_curl_commands(test_case: TestCase) -> list[dict[str, str]]:
    """Build shell-safe, secret-free curl reproduction commands for all three controls."""
    method = test_case.allowed_methods[0]
    profile = test_case.auth_profile
    control_specs = (
        (ControlType.POSITIVE.value, test_case.resource_a_id),
        (ControlType.NEGATIVE.value, test_case.negative_resource_id),
        (ControlType.CROSS_IDENTITY.value, test_case.resource_b_id),
    )

    header_flags: list[str] = [
        f"-H {shlex.quote(f'Accept: {test_case.fixture_contract.expected_content_type_prefix}')}"
    ]
    for h_name, h_val in sorted(test_case.extra_headers.items()):
        header_flags.append(f"-H {shlex.quote(f'{h_name}: {h_val}')}")

    if profile.scheme == "bearer":
        header_flags.append(f'-H "Authorization: Bearer ${{{test_case.identity_a_ref}}}"')
    elif profile.scheme == "header" and profile.header_name is not None:
        header_flags.append(f'-H "{profile.header_name}: ${{{test_case.identity_a_ref}}}"')

    cookie_parts: list[str] = []
    if profile.scheme == "cookie" and profile.cookie_name is not None:
        cookie_parts.append(f"{profile.cookie_name}=${{{test_case.identity_a_ref}}}")
    for c_name, env_ref in sorted(profile.extra_cookie_refs.items()):
        cookie_parts.append(f"{c_name}=${{{env_ref}}}")
    for c_name, c_val in sorted(profile.static_cookies.items()):
        cookie_parts.append(f"{c_name}={c_val}")
    if cookie_parts:
        cookie_parts.sort()
        header_flags.append(f'-H "Cookie: {"; ".join(cookie_parts)}"')

    if profile.csrf_header_name is not None and profile.csrf_token_ref is not None:
        header_flags.append(
            f'-H "{profile.csrf_header_name}: ${{{profile.csrf_token_ref}}}"'
        )

    commands: list[dict[str, str]] = []
    for control_name, rid in control_specs:
        url = render_canonical_url(
            test_case.target_origin,
            test_case.resource_path_template,
            test_case.query_template,
            rid,
        )
        parts = ["curl", "-i", "-X", method, *header_flags]
        if test_case.request_body_template is not None:
            body_str = render_request_body_bytes(
                test_case.request_body_template, rid
            ).decode("utf-8")
            parts.append("-H 'Content-Type: application/json'")
            parts.append(f"--data-raw {shlex.quote(body_str)}")
        parts.append(shlex.quote(url))
        commands.append({"control": control_name, "command": " ".join(parts)})
    return commands


def render_json_report(
    bundle: StoredRunBundle,
    integrity: RunIntegrityReport,
    *,
    advisory: SafeAdvisoryReport | None = None,
) -> str:
    """Render a deterministic, indented, secret-free JSON report."""
    payload = build_report_payload(bundle, integrity, advisory=advisory)
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
