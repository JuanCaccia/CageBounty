"""Unit tests for Phase 6 schema v2, AuthProfile, flexible verifier, and suite loader (ADR-0009)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from cagebounty.config.authoring import (
    build_test_case_template,
    parse_body_template_json,
    parse_json_field_path,
    parse_query_params,
)
from cagebounty.config.loader import ConfigError, load_test_suite
from cagebounty.config.schema import (
    AuthProfile,
    FixtureContract,
    TestCase,
    render_canonical_url,
    render_request_body_bytes,
)
from cagebounty.evidence.hashing import create_evidence_record, sha256_bytes
from cagebounty.evidence.models import ControlType
from cagebounty.verification.idor import EvidenceItem, IdorVerifier
from cagebounty.verification.verdicts import VerdictStatus


def _v2_base_payload() -> dict[str, Any]:
    return {
        "schema_version": 2,
        "name": "Phase 6 v2 IDOR case",
        "target_origin": "http://127.0.0.1:8765",
        "allowed_paths": ["/api/v1/resources/{resource_id}"],
        "resource_path_template": "/api/v1/resources/{resource_id}",
        "allowed_methods": ["GET"],
        "identity_a_ref": "CAGEBOUNTY_TOKEN_A",
        "identity_b_ref": "CAGEBOUNTY_TOKEN_B",
        "resource_a_id": "res-a-001",
        "resource_b_id": "res-b-002",
        "negative_resource_id": "res-missing-999",
        "marker_a": "SYNTH_MARKER_P6_A_001",
        "marker_b": "SYNTH_MARKER_P6_B_002",
    }


def test_auth_profile_schemes_and_rejections() -> None:
    assert AuthProfile().scheme == "bearer"
    assert AuthProfile(scheme="header", header_name="X-API-Key").header_name == "X-API-Key"
    assert AuthProfile(scheme="cookie", cookie_name="session_id").cookie_name == "session_id"

    with pytest.raises(ValueError):
        AuthProfile(scheme="bearer", header_name="X-API-Key")
    with pytest.raises(ValueError):
        AuthProfile(scheme="header")
    with pytest.raises(ValueError):
        AuthProfile(scheme="header", header_name="Host")
    with pytest.raises(ValueError):
        AuthProfile(scheme="header", header_name="Content-Type")
    with pytest.raises(ValueError):
        AuthProfile(scheme="header", header_name="Cookie")
    with pytest.raises(ValueError):
        AuthProfile(scheme="cookie")
    with pytest.raises(ValueError):
        AuthProfile(scheme="cookie", cookie_name="bad;name")


def test_v1_rejects_v2_only_features() -> None:
    v1 = _v2_base_payload()
    v1["schema_version"] = 1

    # Cookie auth requires schema_version=2
    bad_auth = dict(v1, auth_profile={"scheme": "cookie", "cookie_name": "sid"})
    with pytest.raises(ValueError, match="schema_version=2"):
        TestCase.model_validate(bad_auth)

    # Query template requires schema_version=2
    bad_query = dict(v1, query_template={"id": "{resource_id}"})
    with pytest.raises(ValueError, match="schema_version=2"):
        TestCase.model_validate(bad_query)

    # text_exact mode requires schema_version=2
    bad_mode = dict(v1, fixture_contract={"response_mode": "text_exact"})
    with pytest.raises(ValueError, match="schema_version=2"):
        TestCase.model_validate(bad_mode)

    # Integer array indices require schema_version=2
    bad_idx = dict(v1, fixture_contract={"marker_json_path": ["data", 0, "marker"]})
    with pytest.raises(ValueError, match="schema_version=2"):
        TestCase.model_validate(bad_idx)


def test_v2_query_and_post_body_contracts() -> None:
    query_tc = TestCase.model_validate(
        {
            **_v2_base_payload(),
            "allowed_paths": ["/api/v1/resource"],
            "resource_path_template": "/api/v1/resource",
            "query_template": {"id": "{resource_id}", "view": "full"},
            "auth_profile": {"scheme": "header", "header_name": "X-API-Key"},
        }
    )
    assert render_canonical_url(
        query_tc.target_origin,
        query_tc.resource_path_template,
        query_tc.query_template,
        "res-a-001",
    ) == "http://127.0.0.1:8765/api/v1/resource?id=res-a-001&view=full"

    post_tc = TestCase.model_validate(
        {
            **_v2_base_payload(),
            "allowed_paths": ["/api/v1/resources/lookup"],
            "resource_path_template": "/api/v1/resources/lookup",
            "allowed_methods": ["POST"],
            "allow_request_body": True,
            "request_body_template": {
                "operation": "GetResource",
                "variables": {"id": "{resource_id}"},
            },
        }
    )
    assert post_tc.request_body_template is not None
    rendered = render_request_body_bytes(post_tc.request_body_template, "res-b-002")
    assert json.loads(rendered.decode("utf-8")) == {
        "operation": "GetResource",
        "variables": {"id": "res-b-002"},
    }

    # POST without allow_request_body=True must fail closed
    with pytest.raises(ValueError):
        TestCase.model_validate(
            {
                **_v2_base_payload(),
                "allowed_paths": ["/api/v1/resources/lookup"],
                "resource_path_template": "/api/v1/resources/lookup",
                "allowed_methods": ["POST"],
                "allow_request_body": False,
                "request_body_template": {"resource_id": "{resource_id}"},
            }
        )

    # Missing {resource_id} placeholder everywhere must fail closed
    with pytest.raises(ValueError, match="placeholder"):
        TestCase.model_validate(
            {
                **_v2_base_payload(),
                "allowed_paths": ["/api/v1/static"],
                "resource_path_template": "/api/v1/static",
                "query_template": {"view": "summary"},
            }
        )


def test_parse_json_field_path_supports_explicit_array_indices() -> None:
    assert parse_json_field_path("data.items.[0].marker") == ("data", "items", 0, "marker")
    assert parse_json_field_path("data.items.0.marker") == ("data", "items", "0", "marker")
    assert parse_query_params(["id={resource_id}", "view=full"]) == {
        "id": "{resource_id}",
        "view": "full",
    }
    assert parse_body_template_json('{"resource_id": "{resource_id}"}') == {
        "resource_id": "{resource_id}"
    }
    with pytest.raises(ValueError):
        FixtureContract.model_validate({"marker_json_path": ["data", True, "marker"]})
    with pytest.raises(ValueError):
        FixtureContract.model_validate({"marker_json_path": ["data", -1, "marker"]})


def test_verifier_array_index_int_id_and_text_exact_modes() -> None:
    run_id = uuid4()
    now = datetime.now(UTC)

    # 1. Nested JSON array path + numeric resource ID coercion
    tc_arr = build_test_case_template(
        port=8765,
        path_template="/api/v1/resources-list/{resource_id}",
        resource_a_id="101",
        resource_b_id="202",
        negative_resource_id="999",
        marker_a="SYNTH_ARR_MARKER_A",
        marker_b="SYNTH_ARR_MARKER_B",
        marker_json_path="data.items.[0].marker",
        resource_id_json_path="data.items.[0].id",
    )
    assert tc_arr.schema_version == 2

    def _mk_item(
        control: ControlType,
        seq: int,
        url: str,
        status: int,
        body: bytes,
        content_type: str = "application/json",
        method: str = "GET",
        req_body_digest: str | None = None,
    ) -> EvidenceItem:
        rec = create_evidence_record(
            run_id=run_id,
            control_type=control,
            sequence_number=seq,
            request_method=method,
            request_url_redacted=url,
            request_headers_redacted={"accept": content_type},
            request_body_digest=req_body_digest,
            response_status=status,
            response_headers_redacted={"content-type": content_type},
            response_body_location=None,
            response_body_bytes=body,
            started_at=now,
            duration_ms=2,
        )
        return EvidenceItem(record=rec, body_bytes=body)

    arr_items = (
        _mk_item(
            ControlType.POSITIVE,
            1,
            "http://127.0.0.1:8765/api/v1/resources-list/101",
            200,
            json.dumps({"data": {"items": [{"id": 101, "marker": "SYNTH_ARR_MARKER_A"}]}}).encode(),
        ),
        _mk_item(
            ControlType.NEGATIVE,
            2,
            "http://127.0.0.1:8765/api/v1/resources-list/999",
            404,
            b'{"error":"not_found"}',
        ),
        _mk_item(
            ControlType.CROSS_IDENTITY,
            3,
            "http://127.0.0.1:8765/api/v1/resources-list/202",
            200,
            json.dumps({"data": {"items": [{"id": 202, "marker": "SYNTH_ARR_MARKER_B"}]}}).encode(),
        ),
    )
    verdict = IdorVerifier().evaluate(run_id, tc_arr, arr_items)
    assert verdict.status is VerdictStatus.CONFIRMED

    # 2. text_exact mode: CONFIRMED, DISPROVEN, and UNRESOLVED on 403 marker leak
    tc_text = build_test_case_template(
        port=8765,
        path_template="/api/v1/text-resources/{resource_id}",
        marker_a="SYNTH_TXT_MARKER_A",
        marker_b="SYNTH_TXT_MARKER_B",
        response_mode="text_exact",
        expected_content_type_prefix="text/plain",
    )
    pos_txt = _mk_item(
        ControlType.POSITIVE,
        1,
        "http://127.0.0.1:8765/api/v1/text-resources/resource-a",
        200,
        b"owner=a marker=SYNTH_TXT_MARKER_A",
        content_type="text/plain",
    )
    neg_txt = _mk_item(
        ControlType.NEGATIVE,
        2,
        "http://127.0.0.1:8765/api/v1/text-resources/resource-nonexistent",
        404,
        b"not_found",
        content_type="text/plain",
    )
    cross_conf = _mk_item(
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:8765/api/v1/text-resources/resource-b",
        200,
        b"owner=b marker=SYNTH_TXT_MARKER_B",
        content_type="text/plain",
    )
    assert IdorVerifier().evaluate(run_id, tc_text, (pos_txt, neg_txt, cross_conf)).status is (
        VerdictStatus.CONFIRMED
    )

    cross_disp = _mk_item(
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:8765/api/v1/text-resources/resource-b",
        403,
        b"forbidden",
        content_type="text/plain",
    )
    assert IdorVerifier().evaluate(run_id, tc_text, (pos_txt, neg_txt, cross_disp)).status is (
        VerdictStatus.DISPROVEN
    )

    cross_leak_403 = _mk_item(
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:8765/api/v1/text-resources/resource-b",
        403,
        b"forbidden: debug SYNTH_TXT_MARKER_B",
        content_type="text/plain",
    )
    assert IdorVerifier().evaluate(run_id, tc_text, (pos_txt, neg_txt, cross_leak_403)).status is (
        VerdictStatus.UNRESOLVED
    )

    # 3. POST request_body_digest mismatch must force UNRESOLVED
    tc_post = build_test_case_template(
        port=8765,
        path_template="/api/v1/resources/lookup",
        method="POST",
        request_body_template={"resource_id": "{resource_id}"},
        marker_a="SYNTH_POST_MARKER_A",
        marker_b="SYNTH_POST_MARKER_B",
    )
    assert tc_post.request_body_template is not None
    bad_digest_items = (
        _mk_item(
            ControlType.POSITIVE,
            1,
            "http://127.0.0.1:8765/api/v1/resources/lookup",
            200,
            b'{"resource":{"id":"resource-a","marker":"SYNTH_POST_MARKER_A"}}',
            method="POST",
            req_body_digest=sha256_bytes(b'{"resource_id":"tampered"}'),
        ),
        _mk_item(
            ControlType.NEGATIVE,
            2,
            "http://127.0.0.1:8765/api/v1/resources/lookup",
            404,
            b'{"error":"not_found"}',
            method="POST",
            req_body_digest=sha256_bytes(
                render_request_body_bytes(tc_post.request_body_template, "resource-nonexistent")
            ),
        ),
        _mk_item(
            ControlType.CROSS_IDENTITY,
            3,
            "http://127.0.0.1:8765/api/v1/resources/lookup",
            200,
            b'{"resource":{"id":"resource-b","marker":"SYNTH_POST_MARKER_B"}}',
            method="POST",
            req_body_digest=sha256_bytes(
                render_request_body_bytes(tc_post.request_body_template, "resource-b")
            ),
        ),
    )
    res_bad_body = IdorVerifier().evaluate(run_id, tc_post, bad_digest_items)
    assert res_bad_body.status is VerdictStatus.UNRESOLVED
    assert "UNEXPECTED_REQUEST_BODY_POSITIVE" in res_bad_body.reason_codes


def test_load_test_suite_rejects_symlinks_and_loads_valid_cases(tmp_path: Path) -> None:
    case_path = tmp_path / "case1.json"
    tc = build_test_case_template(port=8765, generate_markers=True)
    case_path.write_text(json.dumps(tc.model_dump(mode="json")), encoding="utf-8")

    suite_path = tmp_path / "suite.json"
    suite_path.write_text(
        json.dumps({"schema_version": 1, "name": "Local Suite", "test_cases": ["case1.json"]}),
        encoding="utf-8",
    )
    manifest, loaded = load_test_suite(suite_path)
    assert manifest.name == "Local Suite"
    assert len(loaded) == 1
    assert loaded[0][1].name == tc.name

    link_case = tmp_path / "link.json"
    link_case.symlink_to(case_path)
    bad_suite = tmp_path / "bad_suite.json"
    bad_suite.write_text(
        json.dumps({"schema_version": 1, "name": "Symlink Suite", "test_cases": ["link.json"]}),
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="symlinked"):
        load_test_suite(bad_suite)
