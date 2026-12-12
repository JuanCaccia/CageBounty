"""Unit and security tests for Markdown and JSON report exporters (FR-08, ADR-0004)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cagebounty.config.schema import TestCase
from cagebounty.evidence.hashing import INTEGRITY_LIMITATION_NOTE
from cagebounty.evidence.store import EvidenceStore
from cagebounty.fixtures.mock_target import (
    FaultMode,
    LocalMockServer,
    MockMode,
    MockTargetConfig,
)
from cagebounty.policy.scope import ScopePolicy
from cagebounty.reporting.json_report import render_json_report
from cagebounty.reporting.markdown import render_markdown_report
from cagebounty.transport.httpx_transport import HttpxTransport
from cagebounty.verification.verdicts import VerdictStatus
from cagebounty.workflow.orchestrator import IdorOrchestrator

_TOK_A = "synth-report-secret-alpha-001"
_TOK_B = "synth-report-secret-bravo-002"
_MARK_A = "SYNTH_REPORT_MARKER_ALPHA_001"
_MARK_B = "SYNTH_REPORT_MARKER_BRAVO_002"


def _run_persisted_test(
    tmp_path: Path,
    *,
    mode: MockMode,
    fault_mode: FaultMode = FaultMode.NONE,
) -> tuple[Path, str]:
    data_dir = tmp_path / "data"
    mock_cfg = MockTargetConfig(
        mode=mode,
        token_a=_TOK_A,
        token_b=_TOK_B,
        resource_a_id="resource-a",
        resource_b_id="resource-b",
        marker_a=_MARK_A,
        marker_b=_MARK_B,
        port=0,
        fault_mode=fault_mode,
    )
    with LocalMockServer(mock_cfg) as server:
        tc = TestCase.model_validate(
            {
                "schema_version": 1,
                "name": "Report export test case",
                "target_origin": server.origin,
                "allowed_paths": ["/api/v1/resources/{resource_id}"],
                "resource_path_template": "/api/v1/resources/{resource_id}",
                "allowed_methods": ["GET"],
                "identity_a_ref": "CB_RPT_TOKEN_A",
                "identity_b_ref": "CB_RPT_TOKEN_B",
                "resource_a_id": "resource-a",
                "resource_b_id": "resource-b",
                "negative_resource_id": "resource-nonexistent",
                "marker_a": _MARK_A,
                "marker_b": _MARK_B,
            }
        )
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with EvidenceStore(data_dir) as store, HttpxTransport(scope_policy=policy) as transport:
            result = IdorOrchestrator(
                scope_policy=policy,
                transport=transport,
                evidence_store=store,
            ).execute(tc, env={"CB_RPT_TOKEN_A": _TOK_A, "CB_RPT_TOKEN_B": _TOK_B})
            return data_dir, str(result.run.id)


def test_json_and_markdown_reports_contain_required_sections_and_zero_secrets(
    tmp_path: Path,
) -> None:
    from uuid import UUID

    data_dir, run_id_str = _run_persisted_test(
        tmp_path, mode=MockMode.SECURE, fault_mode=FaultMode.REFLECT_CREDENTIAL
    )
    run_id = UUID(run_id_str)

    with EvidenceStore(data_dir) as store:
        bundle = store.get_run_bundle(run_id)
        assert bundle is not None
        integrity = store.verify_run_integrity(run_id)

    json_text = render_json_report(bundle, integrity)
    md_text = render_markdown_report(bundle, integrity)

    # Zero secrets anywhere in either export
    for output in (json_text, md_text):
        assert _TOK_A not in output
        assert _TOK_B not in output
        assert INTEGRITY_LIMITATION_NOTE in output
        assert "not a guarantee" in output.lower() or "no guarantee" in output.lower()

    parsed = json.loads(json_text)
    assert parsed["deterministic_conclusion"]["status"] == VerdictStatus.DISPROVEN.value
    assert parsed["integrity"]["all_valid"] is True
    assert parsed["ai_commentary"]["enabled"] is False
    assert len(parsed["observed_facts"]) == 3
    assert parsed["scope"]["identity_a_ref"] == "CB_RPT_TOKEN_A"
    assert parsed["scope"]["identity_b_ref"] == "CB_RPT_TOKEN_B"
    for obs in parsed["observed_facts"]:
        assert obs["request_headers_redacted"]["authorization"] == "[REDACTED]"

    assert "## Deterministic Conclusion" in md_text
    assert "## Observed Facts" in md_text
    assert "## Evidence Integrity & Limitations" in md_text
    assert "## AI Commentary" in md_text
    assert "## Reproducibility" in md_text
    assert "## Disclaimer" in md_text
    assert "DISPROVEN" in md_text


def test_reports_force_unresolved_when_stored_evidence_is_corrupted(tmp_path: Path) -> None:
    from uuid import UUID

    data_dir, run_id_str = _run_persisted_test(tmp_path, mode=MockMode.VULNERABLE_IDOR)
    run_id = UUID(run_id_str)

    # Corrupt the cross-identity response body artifact on disk after a CONFIRMED run
    with EvidenceStore(data_dir) as store:
        bundle_before = store.get_run_bundle(run_id)
        assert bundle_before is not None
        assert bundle_before.verdict is not None
        assert bundle_before.verdict.status is VerdictStatus.CONFIRMED
        cross_loc = bundle_before.evidence_items[2].record.response_body_location
        assert cross_loc is not None
        (data_dir / cross_loc).write_bytes(b'{"corrupted":true}')

        bundle = store.get_run_bundle(run_id)
        assert bundle is not None
        integrity = store.verify_run_integrity(run_id)

    assert integrity.all_valid is False
    parsed = json.loads(render_json_report(bundle, integrity))
    assert parsed["deterministic_conclusion"]["status"] == VerdictStatus.UNRESOLVED.value
    assert parsed["deterministic_conclusion"]["rule_id"] == "IDOR-UNRESOLVED-INTEGRITY"
    assert parsed["integrity"]["all_valid"] is False

    md_text = render_markdown_report(bundle, integrity)
    assert "UNRESOLVED" in md_text
    assert "IDOR-UNRESOLVED-INTEGRITY" in md_text


def test_reports_sanitize_markdown_ansi_injection_and_handle_empty_evidence(
    tmp_path: Path,
) -> None:
    from datetime import UTC, datetime
    from uuid import uuid4

    from cagebounty.config.loader import compute_config_digest
    from cagebounty.evidence.models import RunRecord, RunState
    from cagebounty.policy.redaction import MAX_STORED_HEADERS, Redactor
    from cagebounty.verification.verdicts import VerdictResult

    # Header amplification cap in Redactor
    redactor = Redactor(secrets=(_TOK_A,))
    huge_headers = [(f"X-Noise-{i}", f"val-{i}") for i in range(150)]
    huge_headers.append(("Content-Type", "application/json"))
    capped = redactor.redact_response_headers(huge_headers)
    assert capped["content-type"] == "application/json"
    assert capped["_headers_truncated"] == "[TRUNCATED]"
    assert len(capped) <= MAX_STORED_HEADERS + 1

    # Control chars rejected in TestCase.name
    with pytest.raises(ValueError):
        TestCase.model_validate(
            {
                "schema_version": 1,
                "name": "Bad\nName\x1b[31m",
                "target_origin": "http://127.0.0.1:8765",
                "allowed_paths": ["/api/v1/resources/{resource_id}"],
                "resource_path_template": "/api/v1/resources/{resource_id}",
                "allowed_methods": ["GET"],
                "identity_a_ref": "CB_RPT_TOKEN_A",
                "identity_b_ref": "CB_RPT_TOKEN_B",
                "resource_a_id": "resource-a",
                "resource_b_id": "resource-b",
                "negative_resource_id": "resource-nonexistent",
                "marker_a": _MARK_A,
                "marker_b": _MARK_B,
            }
        )

    # Empty FAILED run with ANSI/HTML/BiDi in failure_reason renders cleanly and safely
    data_dir = tmp_path / "empty_failed"
    tc = TestCase.model_validate(
        {
            "schema_version": 1,
            "name": "Safe Name",
            "target_origin": "http://127.0.0.1:8765",
            "allowed_paths": ["/api/v1/resources/{resource_id}"],
            "resource_path_template": "/api/v1/resources/{resource_id}",
            "allowed_methods": ["GET"],
            "identity_a_ref": "CB_RPT_TOKEN_A",
            "identity_b_ref": "CB_RPT_TOKEN_B",
            "resource_a_id": "resource-a",
            "resource_b_id": "resource-b",
            "negative_resource_id": "resource-nonexistent",
            "marker_a": _MARK_A,
            "marker_b": _MARK_B,
        }
    )
    run_id = uuid4()
    now = datetime.now(UTC)
    with EvidenceStore(data_dir) as store:
        store.save_test_case(tc)
        run = RunRecord(
            id=run_id,
            test_case_id=tc.id,
            state=RunState.CONFIG_VALIDATED,
            started_at=now,
            software_version="0.1.0",
            config_digest=compute_config_digest(tc),
        )
        store.create_run(run)
        verdict = VerdictResult(
            run_id=run_id,
            status=VerdictStatus.UNRESOLVED,
            rule_id="IDOR-UNRESOLVED-MISSING-CREDENTIALS",
            evidence_ids=(),
            reason_codes=("MISSING_OR_INVALID_CREDENTIALS",),
            verifier_version="0.1.0",
        )
        store.finalize_run(
            run.model_copy(
                update={
                    "state": RunState.FAILED,
                    "finished_at": now,
                    "final_verdict": VerdictStatus.UNRESOLVED,
                    "failure_reason": "Injected \x1b[31m<script>alert(1)</script>\u202eevil",
                }
            ),
            verdict,
        )
        bundle, integrity = store.load_and_verify_run(run_id)
        assert bundle is not None
        assert integrity.all_valid is True

    md = render_markdown_report(bundle, integrity)
    assert "_No evidence records were captured for this run._" in md
    assert "\x1b" not in md
    assert "<script>" not in md
    assert "\u202e" not in md
