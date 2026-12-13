"""Adversarial security-boundary tests for Phase 6 query/POST/auth contracts (ADR-0009)."""

from __future__ import annotations

from pathlib import Path

import pytest

from cagebounty.config.authoring import build_test_case_template
from cagebounty.evidence.store import EvidenceStore
from cagebounty.fixtures.mock_target import (
    FaultMode,
    LocalMockServer,
    MockMode,
    MockTargetConfig,
)
from cagebounty.policy.redaction import MissingCredentialError, load_runtime_credentials
from cagebounty.policy.scope import PolicyViolation, RequestIntent, ScopePolicy
from cagebounty.reporting.disclosure import render_disclosure_markdown_report
from cagebounty.reporting.json_report import render_json_report
from cagebounty.transport.httpx_transport import HttpxTransport
from cagebounty.verification.verdicts import VerdictStatus
from cagebounty.workflow.orchestrator import IdorOrchestrator


def test_query_smuggling_and_extra_params_rejected_by_scope_policy() -> None:
    policy = ScopePolicy(
        authorized_port=8765,
        allowed_paths=("/api/v1/resource",),
        allowed_query_template={"id": "{resource_id}", "view": "basic"},
    )
    # Exact canonical query succeeds
    ok = policy.authorize(
        RequestIntent(
            method="GET",
            url="http://127.0.0.1:8765/api/v1/resource?id=res-a&view=basic",
        )
    )
    assert ok.query == "id=res-a&view=basic"

    bad_urls = [
        "http://127.0.0.1:8765/api/v1/resource",  # missing required query
        "http://127.0.0.1:8765/api/v1/resource?id=res-a",  # missing static param
        "http://127.0.0.1:8765/api/v1/resource?id=res-a&view=basic&admin=1",  # extra param
        "http://127.0.0.1:8765/api/v1/resource?view=basic&id=res-a",  # non-canonical order
        "http://127.0.0.1:8765/api/v1/resource?id=res-a%26admin=1&view=basic",  # pct-encoded
        "http://127.0.0.1:8765/api/v1/resource?id=../admin&view=basic",  # bad resource_id
        "http://127.0.0.1:8765/api/v1/resource?id=res-a&view=admin",  # static mismatch
        "http://127.0.0.1:8765/api/v1/resource?id=res-a&view=basic#frag",  # fragment
    ]
    for bad_url in bad_urls:
        with pytest.raises(PolicyViolation):
            policy.authorize(RequestIntent(method="GET", url=bad_url))


def test_post_body_and_method_boundaries_enforced_fail_closed() -> None:
    # Cannot enable POST without allow_request_body=True
    with pytest.raises(PolicyViolation):
        ScopePolicy(
            authorized_port=8765,
            allowed_paths=("/api/v1/resources/lookup",),
            allowed_methods=("POST",),
            allow_request_body=False,
        )

    # Destructive methods remain permanently blocked
    for forbidden in ("PUT", "PATCH", "DELETE", "HEAD"):
        with pytest.raises(PolicyViolation):
            ScopePolicy(
                authorized_port=8765,
                allowed_paths=("/api/v1/resources/lookup",),
                allowed_methods=(forbidden,),  # type: ignore[arg-type]
                allow_request_body=True,
            )

    policy = ScopePolicy(
        authorized_port=8765,
        allowed_paths=("/api/v1/resources/lookup",),
        allowed_methods=("POST",),
        allow_request_body=True,
    )
    url = "http://127.0.0.1:8765/api/v1/resources/lookup"
    json_hdr = {"Content-Type": "application/json"}

    # Valid bounded JSON object succeeds
    auth = policy.authorize(
        RequestIntent(method="POST", url=url, headers=json_hdr, body=b'{"resource_id":"res-a"}')
    )
    assert auth.body == b'{"resource_id":"res-a"}'

    # Missing Content-Type: application/json rejected
    with pytest.raises(PolicyViolation):
        policy.authorize(
            RequestIntent(method="POST", url=url, headers={}, body=b'{"resource_id":"res-a"}')
        )
    with pytest.raises(PolicyViolation):
        policy.authorize(
            RequestIntent(
                method="POST",
                url=url,
                headers={"Content-Type": "text/plain"},
                body=b'{"resource_id":"res-a"}',
            )
        )

    # Invalid / empty / duplicate-key / NaN / array-root / oversized bodies rejected
    for bad_body in (
        None,
        b"",
        b"not json",
        b"[1, 2, 3]",
        b'{"a": 1, "a": 2}',
        b'{"x": NaN}',
        b'{"pad":"' + b"A" * (17 * 1024) + b'"}',
    ):
        with pytest.raises(PolicyViolation):
            policy.authorize(
                RequestIntent(method="POST", url=url, headers=json_hdr, body=bad_body)
            )


def test_cookie_injection_and_multi_cookie_headers_rejected() -> None:
    with pytest.raises(MissingCredentialError):
        load_runtime_credentials(
            "TOK_A",
            "TOK_B",
            env={"TOK_A": "goodcookie; admin=true", "TOK_B": "other_valid_cookie"},
            auth_scheme="cookie",
        )

    policy = ScopePolicy(
        authorized_port=8765,
        allowed_paths=("/api/v1/resources/{resource_id}",),
    )
    with pytest.raises(PolicyViolation):
        policy.authorize(
            RequestIntent(
                method="GET",
                url="http://127.0.0.1:8765/api/v1/resources/res-a",
                headers={"Cookie": "session=abc123; injected=evil"},
            )
        )


def test_reflected_custom_header_and_cookie_secrets_are_redacted_everywhere(
    tmp_path: Path,
) -> None:
    secret_a = "synth-custom-hdr-secret-alpha-999"
    secret_b = "synth-custom-hdr-secret-bravo-888"
    data_dir = tmp_path / "redaction_data"
    mock_cfg = MockTargetConfig(
        mode=MockMode.SECURE,
        token_a=secret_a,
        token_b=secret_b,
        resource_a_id="resource-a",
        resource_b_id="resource-b",
        marker_a="SYNTH_P6_REDACT_A",
        marker_b="SYNTH_P6_REDACT_B",
        port=0,
        fault_mode=FaultMode.REFLECT_CREDENTIAL,
        auth_scheme="header",
        auth_header_name="X-Custom-Auth",
    )
    with LocalMockServer(mock_cfg) as server:
        tc = build_test_case_template(
            port=server.port,
            marker_a="SYNTH_P6_REDACT_A",
            marker_b="SYNTH_P6_REDACT_B",
            auth_scheme="header",
            auth_header_name="X-Custom-Auth",
        )
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with EvidenceStore(data_dir) as store, HttpxTransport(scope_policy=policy) as transport:
            result = IdorOrchestrator(
                scope_policy=policy,
                transport=transport,
                evidence_store=store,
            ).execute(tc, env={"CAGEBOUNTY_TOKEN_A": secret_a, "CAGEBOUNTY_TOKEN_B": secret_b})
            assert result.verdict.status is VerdictStatus.DISPROVEN
            bundle, integrity = store.load_and_verify_run(result.run.id)
            assert bundle is not None and integrity.all_valid is True

            # Verify custom auth header is redacted in stored evidence & exported reports
            for item in bundle.evidence_items:
                assert item.record.request_headers_redacted["x-custom-auth"] == "[REDACTED]"

            json_rep = render_json_report(bundle, integrity)
            disc_rep = render_disclosure_markdown_report(bundle, integrity)
            assert secret_a not in json_rep and secret_b not in json_rep
            assert secret_a not in disc_rep and secret_b not in disc_rep

    for path in data_dir.rglob("*"):
        if path.is_file():
            raw = path.read_bytes()
            assert secret_a.encode("utf-8") not in raw
            assert secret_b.encode("utf-8") not in raw


def test_cookie_auth_still_never_replays_server_set_cookie(tmp_path: Path) -> None:
    secret_a = "synth-cookie-alpha-001"
    secret_b = "synth-cookie-bravo-002"
    mock_cfg = MockTargetConfig(
        mode=MockMode.VULNERABLE_IDOR,
        token_a=secret_a,
        token_b=secret_b,
        resource_a_id="resource-a",
        resource_b_id="resource-b",
        marker_a="SYNTH_COOKIE_A",
        marker_b="SYNTH_COOKIE_B",
        port=0,
        fault_mode=FaultMode.SET_COOKIE,
        auth_scheme="cookie",
        auth_cookie_name="session",
    )
    with LocalMockServer(mock_cfg) as server:
        tc = build_test_case_template(
            port=server.port,
            marker_a="SYNTH_COOKIE_A",
            marker_b="SYNTH_COOKIE_B",
            auth_scheme="cookie",
            auth_cookie_name="session",
        )
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with (
            EvidenceStore(tmp_path / "cookie_data") as store,
            HttpxTransport(scope_policy=policy) as transport,
        ):
            res = IdorOrchestrator(
                scope_policy=policy,
                transport=transport,
                evidence_store=store,
            ).execute(tc, env={"CAGEBOUNTY_TOKEN_A": secret_a, "CAGEBOUNTY_TOKEN_B": secret_b})
            assert res.verdict.status is VerdictStatus.CONFIRMED
            # Transport cookie jar remains completely empty (Set-Cookie never retained)
            assert len(transport._client.cookies) == 0
            # Stored headers redact both Cookie and Set-Cookie
            pos_rec = res.evidence_items[0].record
            assert pos_rec.request_headers_redacted["cookie"] == "[REDACTED]"
            assert pos_rec.response_headers_redacted["set-cookie"] == "[REDACTED]"
