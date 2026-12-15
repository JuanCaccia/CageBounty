"""Unit and security tests for Phase 9.2 (capture skip breakdown, UNRESOLVED diagnostics, curl)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from cagebounty.authoring.capture_import import (
    import_capture_drafts,
    render_capture_draft_text,
)
from cagebounty.cli import main as cli_main
from cagebounty.config.authoring import build_test_case_template
from cagebounty.evidence.hashing import create_evidence_record
from cagebounty.evidence.models import ControlType
from cagebounty.evidence.store import EvidenceStore
from cagebounty.fixtures.mock_target import LocalMockServer, MockMode, MockTargetConfig
from cagebounty.policy.scope import ScopePolicy
from cagebounty.reporting.disclosure import render_disclosure_markdown_report
from cagebounty.reporting.json_report import build_redacted_curl_commands, build_report_payload
from cagebounty.transport.httpx_transport import HttpxTransport
from cagebounty.verification.idor import (
    EvidenceItem,
    IdorVerifier,
    diagnose_unresolved_run,
    summarize_json_structure,
)
from cagebounty.verification.verdicts import VerdictStatus
from cagebounty.workflow.orchestrator import IdorOrchestrator


def test_capture_import_skip_breakdown_and_verbose_output(tmp_path: Path) -> None:
    secret_jwt = "eyJhbGciOiJIUzI1NiJ9.super_secret_captured_token_9201"
    har = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {"method": "OPTIONS", "url": "http://127.0.0.1:3000/api/x"},
                    "response": {"status": 204, "headers": [], "content": {}},
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:3000/assets/logo.avif",
                        "headers": [],
                    },
                    "response": {"status": 200, "headers": [], "content": {}},
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:3000/api/Addresss",
                        "headers": [{"name": "Authorization", "value": f"Bearer {secret_jwt}"}],
                    },
                    "response": {"status": 200, "headers": [], "content": {"text": "{}"}},
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:3000/rest/basket/6",
                        "headers": [{"name": "Authorization", "value": f"Bearer {secret_jwt}"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {"text": '{"status":"success","data":{"id":6,"bio":"secret"}}'},
                    },
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:3000/rest/basket/7",
                        "headers": [{"name": "Authorization", "value": f"Bearer {secret_jwt}"}],
                    },
                    "response": {"status": 200, "headers": [], "content": {"text": "{}"}},
                },
            ],
        }
    }
    har_path = tmp_path / "sample.har"
    har_path.write_text(json.dumps(har), encoding="utf-8")

    report = import_capture_drafts(har_path, target_port=3000)
    assert report.entries_inspected == 5
    assert len(report.drafts) == 1
    assert report.skip_reasons == {
        "duplicate_signature": 1,
        "no_resource_id_parameter": 1,
        "static_asset": 1,
        "unsupported_method": 1,
    }
    assert len(report.skipped_entries) == 4

    summary = render_capture_draft_text(report, verbose=False)
    assert "Skip Breakdown" in summary
    assert "static_asset=1" in summary
    assert "Skipped Entries:" not in summary

    verbose = render_capture_draft_text(report, verbose=True)
    assert "Skipped Entries:" in verbose
    assert "/assets/logo.avif -> static_asset" in verbose
    assert secret_jwt not in verbose


def test_unresolved_diagnostics_never_expose_raw_values_or_pii() -> None:
    secret_pii = "PRIVATE_SSN_999_88_7777"
    body = json.dumps(
        {"status": "success", "data": None, "user_secret": secret_pii}
    ).encode("utf-8")
    shape = summarize_json_structure(body)
    assert "status:str" in shape
    assert "data:null" in shape
    assert "user_secret:str" in shape
    assert secret_pii not in shape

    run_id = uuid4()
    now = datetime.now(UTC)
    tc = build_test_case_template(
        port=3000,
        path_template="/rest/basket/{resource_id}",
        resource_a_id="6",
        resource_b_id="7",
        negative_resource_id="999",
        marker_a="SYNTH_P92_A_001",
        marker_b="SYNTH_P92_B_002",
        marker_json_path="data.secret",
        resource_id_json_path="data.id",
    )

    def _mk(ctrl: ControlType, seq: int, url: str, status: int, raw: bytes) -> EvidenceItem:
        rec = create_evidence_record(
            run_id=run_id,
            control_type=ctrl,
            sequence_number=seq,
            request_method="GET",
            request_url_redacted=url,
            request_headers_redacted={"accept": "application/json"},
            request_body_digest=None,
            response_status=status,
            response_headers_redacted={"content-type": "application/json"},
            response_body_location=None,
            response_body_bytes=raw,
            started_at=now,
            duration_ms=2,
        )
        return EvidenceItem(record=rec, body_bytes=raw)

    pos = _mk(
        ControlType.POSITIVE,
        1,
        "http://127.0.0.1:3000/rest/basket/6",
        200,
        b'{"data":{"id":6,"secret":"SYNTH_P92_A_001"}}',
    )
    neg_soft404 = _mk(
        ControlType.NEGATIVE,
        2,
        "http://127.0.0.1:3000/rest/basket/999",
        200,
        body,
    )
    cross = _mk(
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:3000/rest/basket/7",
        200,
        b'{"data":{"id":7,"secret":"SYNTH_P92_B_002"}}',
    )
    verdict = IdorVerifier().evaluate(run_id, tc, (pos, neg_soft404, cross))
    assert verdict.status is VerdictStatus.UNRESOLVED
    diags = diagnose_unresolved_run(tc, (pos, neg_soft404, cross), verdict)
    assert len(diags) == 1
    assert diags[0].control_type == "NEGATIVE"
    assert diags[0].status == 200
    assert diags[0].suggestion == "consider --negative-empty-json-path data"
    assert secret_pii not in diags[0].json_structure
    assert secret_pii not in diags[0].cause


def test_disclosure_report_includes_redacted_curl_with_zero_secrets(tmp_path: Path) -> None:
    tok_a = "synth-curl-alpha-secret-9201"
    tok_b = "synth-curl-bravo-secret-9202"
    csrf_a = "synth-curl-csrf-secret-9203"
    env = {
        "CAGEBOUNTY_TOKEN_A": tok_a,
        "CAGEBOUNTY_TOKEN_B": tok_b,
        "CAGEBOUNTY_CSRF_A": csrf_a,
    }
    data_dir = tmp_path / "curl-data"

    mock_cfg = MockTargetConfig(
        mode=MockMode.VULNERABLE_IDOR,
        token_a=tok_a,
        token_b=tok_b,
        resource_a_id="res-a",
        resource_b_id="res-b",
        marker_a="SYNTH_CURL_MARK_A",
        marker_b="SYNTH_CURL_MARK_B",
        auth_scheme="cookie",
        auth_cookie_name="session",
        required_extra_headers=(("X-Tenant-ID", "acme"),),
        required_cookies=(("language", "en"), ("xsrf_cookie", csrf_a)),
        required_csrf_header="X-XSRF-TOKEN",
        required_csrf_token=csrf_a,
    )
    with LocalMockServer(mock_cfg) as server:
        tc = build_test_case_template(
            port=server.port,
            path_template="/api/v1/resources/lookup",
            method="POST",
            request_body_template={"resource_id": "{resource_id}"},
            resource_a_id="res-a",
            resource_b_id="res-b",
            negative_resource_id="res-missing",
            marker_a="SYNTH_CURL_MARK_A",
            marker_b="SYNTH_CURL_MARK_B",
            auth_scheme="cookie",
            auth_cookie_name="session",
            extra_cookie_refs={"xsrf_cookie": "CAGEBOUNTY_CSRF_A"},
            static_cookies={"language": "en"},
            csrf_header_name="X-XSRF-TOKEN",
            csrf_token_ref="CAGEBOUNTY_CSRF_A",
            extra_headers={"X-Tenant-ID": "acme"},
        )
        cmds = build_redacted_curl_commands(tc)
        assert len(cmds) == 3
        assert "X-Tenant-ID: acme" in cmds[0]["command"]
        assert "X-XSRF-TOKEN: ${CAGEBOUNTY_CSRF_A}" in cmds[0]["command"]
        assert "session=${CAGEBOUNTY_TOKEN_A}" in cmds[0]["command"]
        assert "xsrf_cookie=${CAGEBOUNTY_CSRF_A}" in cmds[0]["command"]
        assert "language=en" in cmds[0]["command"]
        assert "--data-raw" in cmds[0]["command"]

        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with EvidenceStore(data_dir) as store, HttpxTransport(scope_policy=policy) as transport:
            result = IdorOrchestrator(
                scope_policy=policy, transport=transport, evidence_store=store
            ).execute(tc, env=env)
            assert result.verdict.status is VerdictStatus.CONFIRMED
            bundle, integrity = store.load_and_verify_run(result.run.id)
            assert bundle is not None

            payload = build_report_payload(bundle, integrity)
            assert len(payload["reproducibility"]["curl_commands"]) == 3

            md = render_disclosure_markdown_report(bundle, integrity)
            assert "### Redacted `curl` Reproduction (Triage-Ready)" in md
            assert "export CAGEBOUNTY_TOKEN_A=" in md
            assert "export CAGEBOUNTY_CSRF_A=" in md
            assert "curl -i -X POST" in md
            for secret in (tok_a, tok_b, csrf_a):
                assert secret not in md
                assert secret not in json.dumps(payload)


def test_cli_draft_verbose_flag(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    har_path = tmp_path / "mini.har"
    har_path.write_text(
        json.dumps(
            {
                "log": {
                    "version": "1.2",
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "http://127.0.0.1:3000/static/app.js",
                                "headers": [],
                            },
                            "response": {"status": 200, "headers": [], "content": {}},
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )
    rc = cli_main(["draft-from-capture", "--file", str(har_path), "--verbose"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Skip Breakdown" in out
    assert "static_asset=1" in out
    assert "/static/app.js -> static_asset" in out
