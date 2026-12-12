"""Sanitized JSON report builder and renderer (FR-08, ADR-0004)."""

from __future__ import annotations

import json
from typing import Any

from cagebounty.ai.interface import SafeAdvisoryReport
from cagebounty.evidence.hashing import INTEGRITY_LIMITATION_NOTE
from cagebounty.evidence.store import (
    RunIntegrityReport,
    StoredRunBundle,
    effective_verdict_for_run,
)
from cagebounty.policy.redaction import Redactor, sanitize_untrusted_text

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
                "provider": sanitize_untrusted_text(redactor.redact_text(advisory.provider_name)),
                "non_authoritative_notice": (
                    "AI commentary is advisory only and cannot alter the deterministic verdict "
                    "or execute requests without ScopePolicy validation and human approval."
                ),
                "summary": sanitize_untrusted_text(redactor.redact_text(advisory.summary)),
                "rejected_hypothesis_count": advisory.rejected_hypothesis_count,
                "approval_required_count": advisory.approval_required_count,
                "warnings": [
                    sanitize_untrusted_text(redactor.redact_text(w)) for w in advisory.warnings
                ],
                "validated_hypotheses": [
                    {
                        "title": sanitize_untrusted_text(
                            redactor.redact_text(vh.hypothesis.title)
                        ),
                        "rationale": sanitize_untrusted_text(
                            redactor.redact_text(vh.hypothesis.rationale)
                        ),
                        "suggested_method": (
                            None
                            if vh.hypothesis.suggested_method is None
                            else sanitize_untrusted_text(
                                redactor.redact_text(vh.hypothesis.suggested_method)
                            )
                        ),
                        "suggested_url": (
                            None
                            if vh.hypothesis.suggested_url is None
                            else sanitize_untrusted_text(
                                redactor.redact_text(vh.hypothesis.suggested_url)
                            )
                        ),
                        "disposition": vh.disposition.value,
                        "policy_valid": vh.policy_valid,
                        "requires_human_approval": vh.requires_human_approval,
                        "human_approved": vh.human_approved,
                        "rejection_reason": (
                            None
                            if vh.rejection_reason is None
                            else sanitize_untrusted_text(
                                redactor.redact_text(vh.rejection_reason)
                            )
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
                f"cagebounty run --config <test-case.json> --authorized-port {tc.target_port}",
                f"cagebounty verify --run-id {run.id}",
            ]
        },
        "disclaimer": REPORT_DISCLAIMER,
    }


def render_json_report(
    bundle: StoredRunBundle,
    integrity: RunIntegrityReport,
    *,
    advisory: SafeAdvisoryReport | None = None,
) -> str:
    """Render a deterministic, indented, secret-free JSON report."""
    payload = build_report_payload(bundle, integrity, advisory=advisory)
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
