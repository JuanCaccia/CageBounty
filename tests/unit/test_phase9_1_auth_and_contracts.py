"""Unit, security, and E2E tests for Phase 9.1 (extra headers, multi-cookie, CSRF, root arrays)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from cagebounty.cli import main as cli_main
from cagebounty.config.authoring import (
    build_test_case_template,
    parse_content_types,
    parse_header_entries,
    parse_key_value_pairs,
)
from cagebounty.config.loader import load_test_case
from cagebounty.config.schema import AuthProfile, FixtureContract, TestCase
from cagebounty.evidence.hashing import create_evidence_record
from cagebounty.evidence.models import ControlType
from cagebounty.evidence.store import EvidenceStore
from cagebounty.fixtures.mock_target import LocalMockServer, MockMode, MockTargetConfig
from cagebounty.policy.live_scope import LiveScopePolicy, build_program_policy_template
from cagebounty.policy.redaction import (
    MissingCredentialError,
    load_runtime_credentials,
)
from cagebounty.policy.scope import PolicyViolation, RequestIntent, ScopePolicy
from cagebounty.transport.httpx_transport import HttpxTransport
from cagebounty.verification.idor import EvidenceItem, IdorVerifier
from cagebounty.verification.verdicts import VerdictStatus
from cagebounty.workflow.orchestrator import IdorOrchestrator


def _v2_base() -> dict[str, Any]:
    return {
        "schema_version": 2,
        "name": "Phase 9.1 Test Case",
        "target_origin": "http://127.0.0.1:8765",
        "allowed_paths": ["/api/v1/resources/{resource_id}"],
        "resource_path_template": "/api/v1/resources/{resource_id}",
        "allowed_methods": ["GET"],
        "identity_a_ref": "CAGEBOUNTY_TOKEN_A",
        "identity_b_ref": "CAGEBOUNTY_TOKEN_B",
        "resource_a_id": "res-a-001",
        "resource_b_id": "res-b-002",
        "negative_resource_id": "res-missing-999",
        "marker_a": "SYNTH_P91_MARKER_A_001",
        "marker_b": "SYNTH_P91_MARKER_B_002",
    }


def _mk_evidence(
    run_id: Any,
    control: ControlType,
    seq: int,
    url: str,
    status: int,
    body: bytes,
    content_type: str = "application/json; charset=utf-8",
) -> EvidenceItem:
    rec = create_evidence_record(
        run_id=run_id,
        control_type=control,
        sequence_number=seq,
        request_method="GET",
        request_url_redacted=url,
        request_headers_redacted={"accept": "application/json"},
        request_body_digest=None,
        response_status=status,
        response_headers_redacted={"content-type": content_type},
        response_body_location=None,
        response_body_bytes=body,
        started_at=datetime.now(UTC),
        duration_ms=2,
    )
    return EvidenceItem(record=rec, body_bytes=body)


def test_extra_headers_and_multi_cookie_csrf_schema_validation() -> None:
    # Valid combined config (double-submit CSRF cookie + header + static UI cookie + extra_headers)
    tc = TestCase.model_validate(
        {
            **_v2_base(),
            "auth_profile": {
                "scheme": "cookie",
                "cookie_name": "session_id",
                "extra_cookie_refs": {"XSRF-TOKEN": "CAGEBOUNTY_CSRF_A"},
                "static_cookies": {"language": "en", "theme": "dark"},
                "csrf_header_name": "X-XSRF-TOKEN",
                "csrf_token_ref": "CAGEBOUNTY_CSRF_A",
            },
            "extra_headers": {
                "X-Tenant-ID": "tenant-acme",
                "Origin": "https://app.example.local",
                "Accept-Version": "2026-01",
            },
        }
    )
    assert tc.auth_profile.declared_cookie_names == (
        "XSRF-TOKEN",
        "language",
        "session_id",
        "theme",
    )
    assert tc.extra_headers["X-Tenant-ID"] == "tenant-acme"

    # Forbidden auth/CSRF/hop-by-hop headers in extra_headers must fail closed
    for forbidden_hdr in (
        {"Authorization": "Bearer secret"},
        {"Cookie": "a=b"},
        {"X-API-Key": "secret"},
        {"X-CSRF-Token": "tok"},
        {"Host": "evil.example"},
        {"Transfer-Encoding": "chunked"},
        {"X-Tenant": "Bearer leaked"},
        {"X-Bad": "line1\r\nInjected: yes"},
    ):
        with pytest.raises(ValueError):
            TestCase.model_validate({**_v2_base(), "extra_headers": forbidden_hdr})

    # Sensitive cookie names in static_cookies must fail closed
    for bad_static in (
        {"session_id": "abc12345"},
        {"jwt_cookie": "eyJabc"},
        {"csrf_token": "tok123"},
        {"auth_cookie": "val123"},
        {"language": "en; admin=true"},
    ):
        with pytest.raises(ValueError):
            AuthProfile(static_cookies=bad_static)

    # Raw secret instead of env var ref in extra_cookie_refs or csrf_token_ref rejected
    with pytest.raises(ValueError):
        AuthProfile(extra_cookie_refs={"xsrf": "raw-secret-value"})
    with pytest.raises(ValueError):
        AuthProfile(csrf_header_name="X-CSRF-Token", csrf_token_ref="raw-csrf-value")
    with pytest.raises(ValueError):
        AuthProfile(csrf_header_name="X-CSRF-Token")
    with pytest.raises(ValueError):
        AuthProfile(csrf_token_ref="CAGEBOUNTY_CSRF_A")

    # Cookie collisions and primary identity ref reuse rejected
    with pytest.raises(ValueError):
        AuthProfile(
            scheme="cookie",
            cookie_name="session",
            extra_cookie_refs={"session": "CAGEBOUNTY_EXTRA"},
        )
    with pytest.raises(ValueError):
        AuthProfile(
            extra_cookie_refs={"region": "CAGEBOUNTY_EXTRA"},
            static_cookies={"region": "ar"},
        )
    with pytest.raises(ValueError, match="distinct from identity_a_ref"):
        TestCase.model_validate(
            {
                **_v2_base(),
                "auth_profile": {
                    "scheme": "bearer",
                    "csrf_header_name": "X-CSRF-Token",
                    "csrf_token_ref": "CAGEBOUNTY_TOKEN_A",
                },
            }
        )

    # schema_version=1 rejects all Phase 9.1 features
    v1 = {**_v2_base(), "schema_version": 1}
    with pytest.raises(ValueError, match="schema_version=2"):
        TestCase.model_validate({**v1, "extra_headers": {"X-Tenant-ID": "acme"}})
    with pytest.raises(ValueError, match="schema_version=2"):
        TestCase.model_validate({**v1, "fixture_contract": {"negative_empty_root_array": True}})
    with pytest.raises(ValueError, match="schema_version=2"):
        TestCase.model_validate(
            {
                **v1,
                "fixture_contract": {
                    "error_content_type_prefixes": ["application/problem+json"]
                },
            }
        )
    with pytest.raises(ValueError, match="schema_version=2"):
        TestCase.model_validate({**v1, "fixture_contract": {"array_lookup_id_field": "id"}})

    # FixtureContract cross-checks
    with pytest.raises(ValueError, match="array_lookup_id_field"):
        FixtureContract.model_validate({"array_lookup_path": ["data", "items"]})
    with pytest.raises(ValueError, match="response_mode='json_path'"):
        FixtureContract.model_validate(
            {"response_mode": "text_exact", "negative_empty_root_array": True}
        )


def test_scope_policy_and_live_scope_enforce_declared_cookie_allowlist() -> None:
    tc_local = TestCase.model_validate(
        {
            **_v2_base(),
            "auth_profile": {
                "scheme": "cookie",
                "cookie_name": "session",
                "extra_cookie_refs": {"xsrf": "CAGEBOUNTY_XSRF"},
                "static_cookies": {"language": "en"},
            },
        }
    )
    policy = ScopePolicy.from_test_case(tc_local, authorized_mock_port=8765)

    # Exact declared cookies pass
    auth_req = policy.authorize(
        RequestIntent(
            method="GET",
            url="http://127.0.0.1:8765/api/v1/resources/res-a-001",
            headers={
                "Accept": "application/json",
                "Cookie": "language=en; session=synth-sess-1234; xsrf=synth-xsrf-5678",
            },
        )
    )
    assert any(k == "Cookie" for k, _ in auth_req.headers)

    # Undeclared / injected cookie MUST be rejected
    with pytest.raises(PolicyViolation, match="Undeclared cookie"):
        policy.authorize(
            RequestIntent(
                method="GET",
                url="http://127.0.0.1:8765/api/v1/resources/res-a-001",
                headers={
                    "Accept": "application/json",
                    "Cookie": "language=en; session=synth-sess-1234; injected=evil",
                },
            )
        )

    # Runtime cookie injection via ';' in extra_cookie_refs env var MUST fail closed
    with pytest.raises(MissingCredentialError):
        load_runtime_credentials(
            "TOK_A",
            "TOK_B",
            env={
                "TOK_A": "synth-a-1234",
                "TOK_B": "synth-b-5678",
                "XSRF_A": "goodval; admin=true",
            },
            auth_scheme="cookie",
            extra_cookie_refs={"xsrf": "XSRF_A"},
        )

    # LiveScopePolicy enforces the exact same declared cookie allowlist
    tc_live = TestCase.model_validate(
        {
            **_v2_base(),
            "schema_version": 3,
            "target_mode": "live",
            "target_origin": "https://api.example.com",
            "auth_profile": {
                "scheme": "cookie",
                "cookie_name": "session",
                "static_cookies": {"language": "en"},
            },
        }
    )
    program_policy = build_program_policy_template(
        program_name="Cookie Scope Test",
        program_url="https://security.example.com/bounty",
        researcher_handle="tester",
        in_scope_origins=("https://api.example.com",),
        in_scope_path_prefixes=("/api/v1/",),
    )
    live_policy = LiveScopePolicy(
        program_policy=program_policy,
        test_case=tc_live,
        dns_resolver=lambda _h, _p: ("93.184.216.34",),
    )
    live_req = live_policy.authorize(
        RequestIntent(
            method="GET",
            url="https://api.example.com/api/v1/resources/res-a-001",
            headers={
                "Accept": "application/json",
                "Cookie": "language=en; session=synth-sess-1234",
            },
        )
    )
    assert live_req.pinned_ip == "93.184.216.34"

    with pytest.raises(PolicyViolation, match="Undeclared cookie"):
        live_policy.authorize(
            RequestIntent(
                method="GET",
                url="https://api.example.com/api/v1/resources/res-a-001",
                headers={
                    "Accept": "application/json",
                    "Cookie": "language=en; session=synth-sess-1234; rogue=1234",
                },
            )
        )


def test_verifier_root_array_order_independent_lookup_and_error_content_types() -> None:
    run_id = uuid4()

    # 1. Root JSON array with [0] indexing + opt-in empty root array []
    tc_root = build_test_case_template(
        port=8765,
        path_template="/api/v1/root-array/{resource_id}",
        resource_a_id="101",
        resource_b_id="202",
        negative_resource_id="999",
        marker_a="SYNTH_ROOT_ARR_A",
        marker_b="SYNTH_ROOT_ARR_B",
        marker_json_path="[0].marker",
        resource_id_json_path="[0].id",
        negative_empty_root_array=True,
        disproven_empty_root_array=True,
    )
    pos = _mk_evidence(
        run_id,
        ControlType.POSITIVE,
        1,
        "http://127.0.0.1:8765/api/v1/root-array/101",
        200,
        b'[{"id":101,"marker":"SYNTH_ROOT_ARR_A"}]',
    )
    neg = _mk_evidence(
        run_id,
        ControlType.NEGATIVE,
        2,
        "http://127.0.0.1:8765/api/v1/root-array/999",
        200,
        b"[]",
    )
    cross_vuln = _mk_evidence(
        run_id,
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:8765/api/v1/root-array/202",
        200,
        b'[{"id":202,"marker":"SYNTH_ROOT_ARR_B"}]',
    )
    cross_safe = _mk_evidence(
        run_id,
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:8765/api/v1/root-array/202",
        200,
        b"[]",
    )
    assert IdorVerifier().evaluate(run_id, tc_root, (pos, neg, cross_vuln)).status is (
        VerdictStatus.CONFIRMED
    )
    v_disp = IdorVerifier().evaluate(run_id, tc_root, (pos, neg, cross_safe))
    assert v_disp.status is VerdictStatus.DISPROVEN
    assert v_disp.rule_id == "IDOR-DISPROVEN-EMPTY-001"

    # Without negative_empty_root_array opt-in, 200 [] fails closed
    tc_root_strict = build_test_case_template(
        port=8765,
        path_template="/api/v1/root-array/{resource_id}",
        resource_a_id="101",
        resource_b_id="202",
        negative_resource_id="999",
        marker_a="SYNTH_ROOT_ARR_A",
        marker_b="SYNTH_ROOT_ARR_B",
        marker_json_path="[0].marker",
        resource_id_json_path="[0].id",
    )
    assert IdorVerifier().evaluate(run_id, tc_root_strict, (pos, neg, cross_vuln)).status is (
        VerdictStatus.UNRESOLVED
    )

    # 2. Order-independent array_lookup_id_field (root array with decoy element first)
    tc_lookup = build_test_case_template(
        port=8765,
        path_template="/api/v1/root-array/{resource_id}",
        resource_a_id="101",
        resource_b_id="202",
        negative_resource_id="999",
        marker_a="SYNTH_LOOKUP_A",
        marker_b="SYNTH_LOOKUP_B",
        marker_json_path="marker",
        resource_id_json_path="id",
        array_lookup_id_field="id",
        negative_empty_root_array=True,
    )
    pos_unordered = _mk_evidence(
        run_id,
        ControlType.POSITIVE,
        1,
        "http://127.0.0.1:8765/api/v1/root-array/101",
        200,
        b'[{"id":55,"marker":"other"},{"id":101,"marker":"SYNTH_LOOKUP_A"}]',
    )
    cross_unordered = _mk_evidence(
        run_id,
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:8765/api/v1/root-array/202",
        200,
        b'[{"id":99,"marker":"noise"},{"id":202,"marker":"SYNTH_LOOKUP_B"}]',
    )
    assert IdorVerifier().evaluate(
        run_id, tc_lookup, (pos_unordered, neg, cross_unordered)
    ).status is VerdictStatus.CONFIRMED

    # Duplicate matching IDs in array MUST fail closed (ambiguous lookup)
    cross_dup = _mk_evidence(
        run_id,
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:8765/api/v1/root-array/202",
        200,
        b'[{"id":202,"marker":"SYNTH_LOOKUP_B"},{"id":202,"marker":"other"}]',
    )
    assert IdorVerifier().evaluate(
        run_id, tc_lookup, (pos_unordered, neg, cross_dup)
    ).status is VerdictStatus.UNRESOLVED

    # 3. error_content_type_prefixes: RFC 7807 problem+json and text/plain on 403/404
    tc_err_ct = build_test_case_template(
        port=8765,
        marker_a="SYNTH_ERRCT_A",
        marker_b="SYNTH_ERRCT_B",
        error_content_type_prefixes=("application/problem+json", "text/plain"),
    )
    pos_std = _mk_evidence(
        run_id,
        ControlType.POSITIVE,
        1,
        "http://127.0.0.1:8765/api/v1/resources/resource-a",
        200,
        b'{"resource":{"id":"resource-a","marker":"SYNTH_ERRCT_A"}}',
    )
    neg_problem = _mk_evidence(
        run_id,
        ControlType.NEGATIVE,
        2,
        "http://127.0.0.1:8765/api/v1/resources/resource-nonexistent",
        404,
        b'{"title":"Not Found","status":404}',
        content_type="application/problem+json",
    )
    cross_text_403 = _mk_evidence(
        run_id,
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:8765/api/v1/resources/resource-b",
        403,
        b"Forbidden",
        content_type="text/plain; charset=utf-8",
    )
    assert IdorVerifier().evaluate(
        run_id, tc_err_ct, (pos_std, neg_problem, cross_text_403)
    ).status is VerdictStatus.DISPROVEN

    # Leaking marker_b in text/plain 403 or unicode-escaped problem+json forces UNRESOLVED
    cross_text_leak = _mk_evidence(
        run_id,
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:8765/api/v1/resources/resource-b",
        403,
        b"Forbidden for SYNTH_ERRCT_B",
        content_type="text/plain",
    )
    assert IdorVerifier().evaluate(
        run_id, tc_err_ct, (pos_std, neg_problem, cross_text_leak)
    ).status is VerdictStatus.UNRESOLVED

    cross_problem_unicode_leak = _mk_evidence(
        run_id,
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:8765/api/v1/resources/resource-b",
        403,
        b'{"detail":"\\u0053YNTH_ERRCT_B"}',
        content_type="application/problem+json",
    )
    v_uni = IdorVerifier().evaluate(
        run_id, tc_err_ct, (pos_std, neg_problem, cross_problem_unicode_leak)
    )
    assert v_uni.status is VerdictStatus.UNRESOLVED
    assert v_uni.rule_id == "IDOR-UNRESOLVED-OFF-CONTRACT-MARKER"


def test_e2e_multi_cookie_csrf_extra_headers_and_zero_secret_persistence(
    tmp_path: Path,
) -> None:
    tok_a = "synth-sess-alpha-9101"
    tok_b = "synth-sess-bravo-9102"
    xsrf_val = "synth-xsrf-double-submit-9103"
    env = {
        "CAGEBOUNTY_TOKEN_A": tok_a,
        "CAGEBOUNTY_TOKEN_B": tok_b,
        "CAGEBOUNTY_CSRF_A": xsrf_val,
    }
    data_dir = tmp_path / "p91-data"

    mock_cfg = MockTargetConfig(
        mode=MockMode.SECURE,
        token_a=tok_a,
        token_b=tok_b,
        resource_a_id="res-a",
        resource_b_id="res-b",
        marker_a="SYNTH_E2E_P91_A",
        marker_b="SYNTH_E2E_P91_B",
        auth_scheme="cookie",
        auth_cookie_name="session",
        required_extra_headers=(("X-Tenant-ID", "acme-corp"),),
        required_cookies=(("language", "en"), ("xsrf_cookie", xsrf_val)),
        required_csrf_header="X-XSRF-TOKEN",
        required_csrf_token=xsrf_val,
        problem_json_errors=True,
    )
    with LocalMockServer(mock_cfg) as server:
        tc = build_test_case_template(
            port=server.port,
            resource_a_id="res-a",
            resource_b_id="res-b",
            negative_resource_id="res-missing",
            marker_a="SYNTH_E2E_P91_A",
            marker_b="SYNTH_E2E_P91_B",
            auth_scheme="cookie",
            auth_cookie_name="session",
            extra_cookie_refs={"xsrf_cookie": "CAGEBOUNTY_CSRF_A"},
            static_cookies={"language": "en"},
            csrf_header_name="X-XSRF-TOKEN",
            csrf_token_ref="CAGEBOUNTY_CSRF_A",
            extra_headers={"X-Tenant-ID": "acme-corp"},
            error_content_type_prefixes=("application/problem+json",),
        )
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with EvidenceStore(data_dir) as store, HttpxTransport(scope_policy=policy) as transport:
            result = IdorOrchestrator(
                scope_policy=policy, transport=transport, evidence_store=store
            ).execute(tc, env=env)
            assert result.verdict.status is VerdictStatus.DISPROVEN
            pos_hdrs = result.evidence_items[0].record.request_headers_redacted
            assert pos_hdrs["x-tenant-id"] == "acme-corp"
            assert pos_hdrs["cookie"] == "[REDACTED]"
            assert pos_hdrs["x-xsrf-token"] == "[REDACTED]"

            integrity = store.verify_run_integrity(result.run.id)
            assert integrity.all_valid is True

    # Zero secrets on disk (SQLite DB + bodies)
    for file_path in data_dir.rglob("*"):
        if file_path.is_file():
            raw = file_path.read_bytes()
            for secret in (tok_a, tok_b, xsrf_val):
                assert secret.encode("utf-8") not in raw


def test_cli_init_and_run_root_array_and_parsers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert parse_header_entries(["X-Tenant-ID: acme", "Origin: https://a.test"]) == {
        "X-Tenant-ID": "acme",
        "Origin": "https://a.test",
    }
    assert parse_key_value_pairs(["xsrf=CSRF_ENV"], label="cookie") == {"xsrf": "CSRF_ENV"}
    assert parse_content_types("application/problem+json, text/plain") == (
        "application/problem+json",
        "text/plain",
    )

    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", "synth-cli-p91-alpha")
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", "synth-cli-p91-bravo")
    monkeypatch.setenv("CAGEBOUNTY_CSRF_A", "synth-cli-p91-csrf")

    cfg_path = tmp_path / "root-array.json"
    data_dir = tmp_path / "cli-data"

    rc_init = cli_main(
        [
            "init",
            "--output",
            str(cfg_path),
            "--port",
            "19871",
            "--path-template",
            "/api/v1/root-array/{resource_id}",
            "--marker-json-path",
            "[0].marker",
            "--resource-id-json-path",
            "[0].id",
            "--negative-empty-root-array",
            "--disproven-empty-root-array",
            "--extra-header",
            "X-Tenant-ID: acme",
            "--extra-cookie-ref",
            "xsrf_cookie=CAGEBOUNTY_CSRF_A",
            "--static-cookie",
            "language=en",
            "--csrf-header",
            "X-XSRF-TOKEN",
            "--csrf-token-ref",
            "CAGEBOUNTY_CSRF_A",
            "--error-content-types",
            "application/problem+json,text/plain",
            "--generate-markers",
        ]
    )
    assert rc_init == 0
    loaded = load_test_case(cfg_path)
    assert loaded.schema_version == 2
    assert loaded.extra_headers == {"X-Tenant-ID": "acme"}
    assert loaded.fixture_contract.negative_empty_root_array is True

    rc_vuln = cli_main(
        ["--data-dir", str(data_dir), "run", "--config", str(cfg_path), "--mock-mode", "vulnerable"]
    )
    assert rc_vuln == 0
    rc_safe = cli_main(
        ["--data-dir", str(data_dir), "run", "--config", str(cfg_path), "--mock-mode", "secure"]
    )
    assert rc_safe == 0

    with EvidenceStore(data_dir) as store:
        runs = store.list_runs()
        assert len(runs) == 2
        verdicts = {r.run.final_verdict for r in runs}
        assert verdicts == {VerdictStatus.CONFIRMED, VerdictStatus.DISPROVEN}
        for r in runs:
            assert store.verify_run_integrity(r.run.id).all_valid is True
