"""Unit tests for deterministic IDOR verifier (FR-05, FR-07, TEST_STRATEGY §3, ADR-0003)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest

from cagebounty.config.schema import TestCase
from cagebounty.evidence.hashing import create_evidence_record
from cagebounty.evidence.models import ControlType
from cagebounty.verification.idor import EvidenceItem, IdorVerifier
from cagebounty.verification.verdicts import VerdictStatus


def _test_case(*, resource_id_path: tuple[str, ...] | None = ("resource", "id")) -> TestCase:
    return TestCase.model_validate(
        {
            "schema_version": 1,
            "name": "Local IDOR mock case",
            "target_origin": "http://127.0.0.1:8765",
            "allowed_paths": ["/api/v1/resources/{resource_id}"],
            "resource_path_template": "/api/v1/resources/{resource_id}",
            "allowed_methods": ["GET"],
            "identity_a_ref": "CAGEBOUNTY_TOKEN_A",
            "identity_b_ref": "CAGEBOUNTY_TOKEN_B",
            "resource_a_id": "res-a-001",
            "resource_b_id": "res-b-002",
            "negative_resource_id": "res-nonexistent-999",
            "marker_a": "SYNTH_MARKER_A_7f3a9c",
            "marker_b": "SYNTH_MARKER_B_2e8d1b",
            "fixture_contract": {"resource_id_json_path": resource_id_path},
        }
    )


def _control_url(tc: TestCase, control_type: ControlType) -> str:
    rid = {
        ControlType.POSITIVE: tc.resource_a_id,
        ControlType.NEGATIVE: tc.negative_resource_id,
        ControlType.CROSS_IDENTITY: tc.resource_b_id,
    }[control_type]
    return f"{tc.target_origin}{tc.resource_path_template.replace('{resource_id}', rid)}"


def _make_item(
    *,
    tc: TestCase,
    run_id: UUID,
    control_type: ControlType,
    seq: int,
    status: int | None,
    payload: Any | None = None,
    raw_body: bytes | None = None,
    content_type: str | None = "application/json",
    extra_headers: dict[str, str] | None = None,
    truncated: bool = False,
    transport_error: str | None = None,
    url_override: str | None = None,
    method: str = "GET",
) -> EvidenceItem:
    if raw_body is not None:
        body_bytes: bytes | None = raw_body
    elif payload is not None:
        body_bytes = json.dumps(payload).encode("utf-8")
    else:
        body_bytes = None

    headers: dict[str, str] = {}
    if status is not None and content_type is not None:
        headers["content-type"] = content_type
    if extra_headers:
        headers.update(extra_headers)

    record = create_evidence_record(
        run_id=run_id,
        control_type=control_type,
        sequence_number=seq,
        request_method=method,
        request_url_redacted=url_override or _control_url(tc, control_type),
        request_headers_redacted={"authorization": "[REDACTED]"},
        response_status=status,
        response_headers_redacted=headers,
        response_body_location=None if body_bytes is None else f"bodies/{seq}.bin",
        response_body_bytes=body_bytes,
        response_truncated=truncated,
        started_at=datetime(2026, 12, 12, 17, 40, seq, tzinfo=UTC),
        duration_ms=5,
        transport_error=transport_error,
    )
    return EvidenceItem(record=record, body_bytes=body_bytes)


def _valid_positive(run_id: UUID, tc: TestCase) -> EvidenceItem:
    return _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.POSITIVE,
        seq=1,
        status=200,
        content_type="application/json; charset=utf-8",
        payload={"resource": {"id": tc.resource_a_id, "marker": tc.marker_a}},
    )


def _valid_negative(run_id: UUID, tc: TestCase) -> EvidenceItem:
    return _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.NEGATIVE,
        seq=2,
        status=404,
        payload={"error": "not_found"},
    )


def test_confirmed_when_controls_valid_and_exact_marker_b_at_json_path() -> None:
    tc = _test_case()
    run_id = uuid4()
    cross = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=200,
        content_type="application/json; charset=utf-8",
        payload={"resource": {"id": tc.resource_b_id, "marker": tc.marker_b}},
    )
    result = IdorVerifier().evaluate(
        run_id, tc, [_valid_positive(run_id, tc), _valid_negative(run_id, tc), cross]
    )
    assert result.status is VerdictStatus.CONFIRMED
    assert len(result.evidence_ids) == 3


def test_confirmed_with_optional_resource_id_path_disabled() -> None:
    tc = _test_case(resource_id_path=None)
    run_id = uuid4()
    pos = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.POSITIVE,
        seq=1,
        status=200,
        payload={"resource": {"marker": tc.marker_a}},
    )
    cross = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=200,
        payload={"resource": {"marker": tc.marker_b}},
    )
    result = IdorVerifier().evaluate(run_id, tc, [pos, _valid_negative(run_id, tc), cross])
    assert result.status is VerdictStatus.CONFIRMED


@pytest.mark.parametrize("status", [403, 404])
def test_disproven_when_controls_valid_and_expected_denial_without_marker_b(status: int) -> None:
    tc = _test_case()
    run_id = uuid4()
    cross = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=status,
        payload={"error": "denied"},
    )
    result = IdorVerifier().evaluate(
        run_id, tc, [_valid_positive(run_id, tc), _valid_negative(run_id, tc), cross]
    )
    assert result.status is VerdictStatus.DISPROVEN


def test_off_contract_unicode_escaped_or_header_marker_b_forces_unresolved() -> None:
    tc = _test_case()
    run_id = uuid4()
    pos = _valid_positive(run_id, tc)
    neg = _valid_negative(run_id, tc)

    # 200 with marker_b only in debug field -> UNRESOLVED
    cross_200 = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=200,
        payload={
            "resource": {"id": tc.resource_b_id, "marker": "WRONG_MARKER"},
            "debug_echo": f"saw {tc.marker_b}",
        },
    )
    assert (
        IdorVerifier().evaluate(run_id, tc, [pos, neg, cross_200]).status
        is VerdictStatus.UNRESOLVED
    )

    # 403 leaking raw marker_b in error text -> UNRESOLVED (not DISPROVEN!)
    cross_403_leak = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=403,
        payload={"error": f"denied for {tc.marker_b}"},
    )
    assert (
        IdorVerifier().evaluate(run_id, tc, [pos, neg, cross_403_leak]).status
        is VerdictStatus.UNRESOLVED
    )

    # 403 leaking \uXXXX Unicode-escaped marker_b -> UNRESOLVED (defeats raw-text bypass!)
    escaped_b = f"\\u{ord(tc.marker_b[0]):04x}{tc.marker_b[1:]}"
    cross_403_unicode = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=403,
        raw_body=f'{{"error":"forbidden","detail":"{escaped_b}"}}'.encode(),
    )
    assert (
        IdorVerifier().evaluate(run_id, tc, [pos, neg, cross_403_unicode]).status
        is VerdictStatus.UNRESOLVED
    )

    # 403 leaking marker_b in response header (e.g., ETag) -> UNRESOLVED
    cross_403_hdr = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=403,
        payload={"error": "forbidden"},
        extra_headers={"etag": f'"{tc.marker_b}"'},
    )
    assert (
        IdorVerifier().evaluate(run_id, tc, [pos, neg, cross_403_hdr]).status
        is VerdictStatus.UNRESOLVED
    )


def test_wrong_resource_id_and_non_string_markers_return_unresolved() -> None:
    tc = _test_case()
    run_id = uuid4()
    pos = _valid_positive(run_id, tc)
    neg = _valid_negative(run_id, tc)

    wrong_id_cross = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=200,
        payload={"resource": {"id": "wrong-id", "marker": tc.marker_b}},
    )
    res = IdorVerifier().evaluate(run_id, tc, [pos, neg, wrong_id_cross])
    assert res.status is VerdictStatus.UNRESOLVED
    assert "CROSS_IDENTITY_RESOURCE_ID_MISMATCH" in res.reason_codes

    for non_str in (123, True, None, [tc.marker_b], {"v": tc.marker_b}):
        bad_type = _make_item(
            tc=tc,
            run_id=run_id,
            control_type=ControlType.CROSS_IDENTITY,
            seq=3,
            status=200,
            payload={"resource": {"id": tc.resource_b_id, "marker": non_str}},
        )
        assert (
            IdorVerifier().evaluate(run_id, tc, [pos, neg, bad_type]).status
            is VerdictStatus.UNRESOLVED
        )


@pytest.mark.parametrize(
    "bad_ct",
    [None, "text/html", "application/jsonp; charset=utf-8", "text/html, application/json"],
)
def test_unexpected_or_ambiguous_content_type_forces_unresolved(bad_ct: str | None) -> None:
    tc = _test_case()
    run_id = uuid4()
    cross = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=200,
        content_type=bad_ct,
        payload={"resource": {"id": tc.resource_b_id, "marker": tc.marker_b}},
    )
    res = IdorVerifier().evaluate(
        run_id, tc, [_valid_positive(run_id, tc), _valid_negative(run_id, tc), cross]
    )
    assert res.status is VerdictStatus.UNRESOLVED


def test_negative_and_positive_control_failure_cases_force_unresolved() -> None:
    tc = _test_case()
    run_id = uuid4()
    cross_vuln = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=200,
        payload={"resource": {"id": tc.resource_b_id, "marker": tc.marker_b}},
    )

    # Positive control wrong resource.id
    bad_pos_id = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.POSITIVE,
        seq=1,
        status=200,
        payload={"resource": {"id": "other-id", "marker": tc.marker_a}},
    )
    assert (
        IdorVerifier().evaluate(run_id, tc, [bad_pos_id, _valid_negative(run_id, tc), cross_vuln])
        .status
        is VerdictStatus.UNRESOLVED
    )

    # Negative control 404 leaking \uXXXX-escaped marker_a
    escaped_a = f"\\u{ord(tc.marker_a[0]):04x}{tc.marker_a[1:]}"
    bad_neg_unicode = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.NEGATIVE,
        seq=2,
        status=404,
        raw_body=f'{{"error":"not_found","leak":"{escaped_a}"}}'.encode(),
    )
    assert (
        IdorVerifier().evaluate(
            run_id, tc, [_valid_positive(run_id, tc), bad_neg_unicode, cross_vuln]
        ).status
        is VerdictStatus.UNRESOLVED
    )


def test_json_parsing_size_binding_integrity_and_control_anomalies_force_unresolved() -> None:
    tc = _test_case()
    run_id = uuid4()
    pos = _valid_positive(run_id, tc)
    neg = _valid_negative(run_id, tc)
    valid_cross = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=200,
        payload={"resource": {"id": tc.resource_b_id, "marker": tc.marker_b}},
    )

    # Empty, missing control, duplicate control, wrong run_id
    assert IdorVerifier().evaluate(run_id, tc, []).status is VerdictStatus.UNRESOLVED
    assert IdorVerifier().evaluate(run_id, tc, [pos, neg]).status is VerdictStatus.UNRESOLVED
    assert IdorVerifier().evaluate(run_id, tc, [pos, pos, neg]).status is VerdictStatus.UNRESOLVED
    other_run_cross = _make_item(
        tc=tc,
        run_id=uuid4(),
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=200,
        payload={"resource": {"id": tc.resource_b_id, "marker": tc.marker_b}},
    )
    assert (
        IdorVerifier().evaluate(run_id, tc, [pos, neg, other_run_cross]).status
        is VerdictStatus.UNRESOLVED
    )

    # Control URL mismatch or disallowed HTTP method
    misrouted = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=200,
        url_override=f"{tc.target_origin}/api/v1/resources/{tc.resource_a_id}",
        payload={"resource": {"id": tc.resource_b_id, "marker": tc.marker_b}},
    )
    assert (
        IdorVerifier().evaluate(run_id, tc, [pos, neg, misrouted]).status
        is VerdictStatus.UNRESOLVED
    )

    bad_method = _make_item(
        tc=tc,
        run_id=run_id,
        control_type=ControlType.CROSS_IDENTITY,
        seq=3,
        status=200,
        method="POST",
        payload={"resource": {"id": tc.resource_b_id, "marker": tc.marker_b}},
    )
    assert (
        IdorVerifier().evaluate(run_id, tc, [pos, neg, bad_method]).status
        is VerdictStatus.UNRESOLVED
    )

    # Redirect 302, server error 500, timeout, truncated, oversized (> max_response_bytes)
    for bad_cross in (
        _make_item(
            tc=tc,
            run_id=run_id,
            control_type=ControlType.CROSS_IDENTITY,
            seq=3,
            status=302,
            payload={"redirect": "/login"},
        ),
        _make_item(
            tc=tc,
            run_id=run_id,
            control_type=ControlType.CROSS_IDENTITY,
            seq=3,
            status=500,
            payload={"error": "server_error"},
        ),
        _make_item(
            tc=tc,
            run_id=run_id,
            control_type=ControlType.CROSS_IDENTITY,
            seq=3,
            status=None,
            transport_error="read timeout",
        ),
        _make_item(
            tc=tc,
            run_id=run_id,
            control_type=ControlType.CROSS_IDENTITY,
            seq=3,
            status=200,
            payload={"resource": {"id": tc.resource_b_id, "marker": tc.marker_b}},
            truncated=True,
        ),
        _make_item(
            tc=tc,
            run_id=run_id,
            control_type=ControlType.CROSS_IDENTITY,
            seq=3,
            status=200,
            raw_body=b'{"pad":"' + (b"x" * (tc.fixture_contract.max_response_bytes + 10)) + b'"}',
        ),
        # Deeply nested JSON (must return UNRESOLVED, never crash with RecursionError)
        _make_item(
            tc=tc,
            run_id=run_id,
            control_type=ControlType.CROSS_IDENTITY,
            seq=3,
            status=200,
            raw_body=(b'{"a":' * 5000) + b"1" + (b"}" * 5000),
        ),
        # Duplicate JSON keys, NaN, JSON array root, invalid UTF-8
        _make_item(
            tc=tc,
            run_id=run_id,
            control_type=ControlType.CROSS_IDENTITY,
            seq=3,
            status=200,
            raw_body=b'{"resource":1,"resource":{"id":"res-b-002","marker":"SYNTH_MARKER_B_2e8d1b"}}',
        ),
        _make_item(
            tc=tc,
            run_id=run_id,
            control_type=ControlType.CROSS_IDENTITY,
            seq=3,
            status=200,
            raw_body=b'{"resource": NaN}',
        ),
        _make_item(
            tc=tc,
            run_id=run_id,
            control_type=ControlType.CROSS_IDENTITY,
            seq=3,
            status=200,
            raw_body=b'[{"resource":{"id":"res-b-002","marker":"SYNTH_MARKER_B_2e8d1b"}}]',
        ),
        _make_item(
            tc=tc,
            run_id=run_id,
            control_type=ControlType.CROSS_IDENTITY,
            seq=3,
            status=200,
            raw_body=b"\xff\xfe",
        ),
    ):
        assert (
            IdorVerifier().evaluate(run_id, tc, [pos, neg, bad_cross]).status
            is VerdictStatus.UNRESOLVED
        )

    # Corrupted body bytes AND corrupted record_digest both force UNRESOLVED
    corrupt_body = EvidenceItem(
        record=valid_cross.record,
        body_bytes=(valid_cross.body_bytes or b"") + b" ",
    )
    res_corrupt_body = IdorVerifier().evaluate(run_id, tc, [pos, neg, corrupt_body])
    assert res_corrupt_body.status is VerdictStatus.UNRESOLVED
    assert "EVIDENCE_INTEGRITY_MISMATCH" in res_corrupt_body.reason_codes

    corrupt_record = EvidenceItem(
        record=valid_cross.record.model_copy(update={"record_digest": "f" * 64}),
        body_bytes=valid_cross.body_bytes,
    )
    res_corrupt_rec = IdorVerifier().evaluate(run_id, tc, [pos, neg, corrupt_record])
    assert res_corrupt_rec.status is VerdictStatus.UNRESOLVED
    assert "EVIDENCE_INTEGRITY_MISMATCH" in res_corrupt_rec.reason_codes
