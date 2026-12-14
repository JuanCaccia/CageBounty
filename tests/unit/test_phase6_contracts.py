"""Unit tests for Phase 6 schema v2, AuthProfile, flexible verifier, and suite loader (ADR-0009)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from cagebounty.cli import main as cli_main
from cagebounty.config.authoring import (
    build_test_case_template,
    parse_body_template_json,
    parse_json_field_path,
    parse_query_params,
    parse_status_codes,
)
from cagebounty.config.loader import ConfigError, load_test_case, load_test_suite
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


def test_empty_json_path_schema_guards_and_status_parser() -> None:
    assert parse_status_codes("400, 404") == (400, 404)
    assert parse_status_codes("403") == (403,)
    for bad in ("", "   ", "400,,404", "abc", "400,400", "99", "600", "404\u202e"):
        with pytest.raises(ValueError):
            parse_status_codes(bad)

    # schema_version=1 rejects negative_empty_json_path and disproven_empty_json_path
    v1 = _v2_base_payload()
    v1["schema_version"] = 1
    with pytest.raises(ValueError, match="schema_version=2"):
        TestCase.model_validate(dict(v1, fixture_contract={"negative_empty_json_path": ["data"]}))
    with pytest.raises(ValueError, match="schema_version=2"):
        TestCase.model_validate(
            dict(v1, fixture_contract={"disproven_empty_json_path": ["data", "order"]})
        )

    # response_mode='text_exact' rejects empty JSON paths
    with pytest.raises(ValueError, match="response_mode='json_path'"):
        FixtureContract.model_validate(
            {"response_mode": "text_exact", "negative_empty_json_path": ["data"]}
        )
    with pytest.raises(ValueError, match="response_mode='json_path'"):
        FixtureContract.model_validate(
            {"response_mode": "text_exact", "disproven_empty_json_path": ["data"]}
        )


def test_verifier_soft_404_negative_and_empty_disproven_fail_closed() -> None:
    run_id = uuid4()
    now = datetime.now(UTC)

    def _mk(control: ControlType, seq: int, url: str, status: int, body: bytes) -> EvidenceItem:
        rec = create_evidence_record(
            run_id=run_id,
            control_type=control,
            sequence_number=seq,
            request_method="GET",
            request_url_redacted=url,
            request_headers_redacted={"accept": "application/json"},
            request_body_digest=None,
            response_status=status,
            response_headers_redacted={"content-type": "application/json; charset=utf-8"},
            response_body_location=None,
            response_body_bytes=body,
            started_at=now,
            duration_ms=2,
        )
        return EvidenceItem(record=rec, body_bytes=body)

    # Mirrors OWASP Juice Shop /rest/basket/{id}: 200 {"status":"success","data":null} on 999999
    tc_soft = build_test_case_template(
        port=3000,
        path_template="/rest/basket/{resource_id}",
        resource_a_id="6",
        resource_b_id="7",
        negative_resource_id="999999",
        marker_a="Apple Juice (1000ml)",
        marker_b="Orange Juice (1000ml)",
        marker_json_path="data.Products.[0].name",
        resource_id_json_path="data.id",
        negative_empty_json_path="data",
    )
    assert tc_soft.schema_version == 2

    pos = _mk(
        ControlType.POSITIVE,
        1,
        "http://127.0.0.1:3000/rest/basket/6",
        200,
        b'{"status":"success","data":{"id":6,"Products":[{"name":"Apple Juice (1000ml)"}]}}',
    )
    neg_null = _mk(
        ControlType.NEGATIVE,
        2,
        "http://127.0.0.1:3000/rest/basket/999999",
        200,
        b'{"status":"success","data":null}',
    )
    cross_leak = _mk(
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:3000/rest/basket/7",
        200,
        b'{"status":"success","data":{"id":7,"Products":[{"name":"Orange Juice (1000ml)"}]}}',
    )

    v_conf = IdorVerifier().evaluate(run_id, tc_soft, (pos, neg_null, cross_leak))
    assert v_conf.status is VerdictStatus.CONFIRMED
    assert v_conf.rule_id == "IDOR-CONFIRMED-001"

    # Explicit [] and {} are also accepted as empty values at negative_empty_json_path
    for empty_body in (b'{"status":"success","data":[]}', b'{"status":"success","data":{}}'):
        neg_empty = _mk(
            ControlType.NEGATIVE, 2, "http://127.0.0.1:3000/rest/basket/999999", 200, empty_body
        )
        assert IdorVerifier().evaluate(run_id, tc_soft, (pos, neg_empty, cross_leak)).status is (
            VerdictStatus.CONFIRMED
        )

    # Missing key, non-empty value, or leaked marker in negative control MUST fail closed
    for bad_neg_body in (
        b'{"status":"success"}',
        b'{"status":"success","data":{"id":999999}}',
        b'{"status":"success","data":null,"debug":"Apple Juice (1000ml)"}',
        b'{"status":"success","data":null,"debug":"Orange Juice (1000ml)"}',
    ):
        neg_bad = _mk(
            ControlType.NEGATIVE, 2, "http://127.0.0.1:3000/rest/basket/999999", 200, bad_neg_body
        )
        v_bad = IdorVerifier().evaluate(run_id, tc_soft, (pos, neg_bad, cross_leak))
        assert v_bad.status is VerdictStatus.UNRESOLVED
        assert v_bad.rule_id == "IDOR-UNRESOLVED-NEGATIVE-CONTROL"

    # Without negative_empty_json_path configured, 200 {"data":null} MUST fail closed
    tc_strict = build_test_case_template(
        port=3000,
        path_template="/rest/basket/{resource_id}",
        resource_a_id="6",
        resource_b_id="7",
        negative_resource_id="999999",
        marker_a="Apple Juice (1000ml)",
        marker_b="Orange Juice (1000ml)",
        marker_json_path="data.Products.[0].name",
        resource_id_json_path="data.id",
    )
    v_strict = IdorVerifier().evaluate(run_id, tc_strict, (pos, neg_null, cross_leak))
    assert v_strict.status is VerdictStatus.UNRESOLVED
    assert v_strict.rule_id == "IDOR-UNRESOLVED-NEGATIVE-CONTROL"

    # Empty-JSON cross-identity denial (e.g. GraphQL 200 {"data":{"order":null}})
    tc_gql = build_test_case_template(
        port=3000,
        path_template="/api/orders/{resource_id}",
        resource_a_id="10",
        resource_b_id="20",
        negative_resource_id="999",
        marker_a="SYNTH_ORD_A",
        marker_b="SYNTH_ORD_B",
        marker_json_path="data.order.secret",
        resource_id_json_path="data.order.id",
        negative_empty_json_path="data.order",
        disproven_empty_json_path="data.order",
    )
    pos_ord = _mk(
        ControlType.POSITIVE,
        1,
        "http://127.0.0.1:3000/api/orders/10",
        200,
        b'{"data":{"order":{"id":10,"secret":"SYNTH_ORD_A"}}}',
    )
    neg_ord = _mk(
        ControlType.NEGATIVE,
        2,
        "http://127.0.0.1:3000/api/orders/999",
        200,
        b'{"data":{"order":null}}',
    )
    cross_null = _mk(
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:3000/api/orders/20",
        200,
        b'{"data":{"order":null}}',
    )
    v_disp = IdorVerifier().evaluate(run_id, tc_gql, (pos_ord, neg_ord, cross_null))
    assert v_disp.status is VerdictStatus.DISPROVEN
    assert v_disp.rule_id == "IDOR-DISPROVEN-EMPTY-001"
    assert "CROSS_IDENTITY_EMPTY_AT_CONTRACT_PATH" in v_disp.reason_codes

    # Leaking marker_b elsewhere still forces UNRESOLVED even if data.order is null
    cross_null_leak = _mk(
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:3000/api/orders/20",
        200,
        b'{"data":{"order":null},"errors":[{"message":"denied SYNTH_ORD_B"}]}',
    )
    v_leak = IdorVerifier().evaluate(run_id, tc_gql, (pos_ord, neg_ord, cross_null_leak))
    assert v_leak.status is VerdictStatus.UNRESOLVED
    assert v_leak.rule_id == "IDOR-UNRESOLVED-OFF-CONTRACT-MARKER"

    # Missing key at disproven_empty_json_path must NOT produce DISPROVEN
    cross_missing = _mk(
        ControlType.CROSS_IDENTITY,
        3,
        "http://127.0.0.1:3000/api/orders/20",
        200,
        b'{"data":{}}',
    )
    v_missing = IdorVerifier().evaluate(run_id, tc_gql, (pos_ord, neg_ord, cross_missing))
    assert v_missing.status is VerdictStatus.UNRESOLVED


def test_cli_init_supports_status_lists_and_empty_json_paths(tmp_path: Path) -> None:
    addr_out = tmp_path / "address.json"
    rc1 = cli_main(
        [
            "init",
            "--output",
            str(addr_out),
            "--port",
            "3000",
            "--path-template",
            "/api/Addresss/{resource_id}",
            "--marker-json-path",
            "data.streetAddress",
            "--resource-id-json-path",
            "data.id",
            "--negative-statuses",
            "400,404",
            "--disproven-statuses",
            "400,403,404",
            "--generate-markers",
        ]
    )
    assert rc1 == 0
    tc_addr = load_test_case(addr_out)
    assert tc_addr.fixture_contract.negative_expected_statuses == (400, 404)
    assert tc_addr.fixture_contract.disproven_expected_statuses == (400, 403, 404)
    assert tc_addr.fixture_contract.negative_empty_json_path is None

    basket_out = tmp_path / "basket.json"
    rc2 = cli_main(
        [
            "init",
            "--output",
            str(basket_out),
            "--port",
            "3000",
            "--path-template",
            "/rest/basket/{resource_id}",
            "--marker-json-path",
            "data.Products.[0].name",
            "--resource-id-json-path",
            "data.id",
            "--negative-empty-json-path",
            "data",
            "--disproven-empty-json-path",
            "data",
            "--generate-markers",
        ]
    )
    assert rc2 == 0
    tc_basket = load_test_case(basket_out)
    assert tc_basket.schema_version == 2
    assert tc_basket.fixture_contract.negative_empty_json_path == ("data",)
    assert tc_basket.fixture_contract.disproven_empty_json_path == ("data",)

    # Non-4xx status code in --negative-statuses must fail closed (exit 2)
    bad_out = tmp_path / "bad.json"
    rc_bad = cli_main(
        [
            "init",
            "--output",
            str(bad_out),
            "--negative-statuses",
            "200",
        ]
    )
    assert rc_bad == 2
    assert not bad_out.exists()

