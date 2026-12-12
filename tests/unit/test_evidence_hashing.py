"""Unit tests for evidence models and SHA-256 integrity hashing (FR-06, ADR-0004)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from cagebounty.evidence.hashing import (
    INTEGRITY_LIMITATION_NOTE,
    create_evidence_record,
    sha256_bytes,
    verify_evidence_record,
)
from cagebounty.evidence.models import ControlType, EvidenceRecord, RunRecord, RunState
from cagebounty.verification.verdicts import VerdictStatus


def _sample_record(body: bytes = b'{"resource":{"id":"res-a","marker":"MARKER_A_1234"}}') -> tuple[
    EvidenceRecord, bytes
]:
    record = create_evidence_record(
        run_id=uuid4(),
        control_type=ControlType.POSITIVE,
        sequence_number=1,
        request_method="GET",
        request_url_redacted="http://127.0.0.1:8765/api/v1/resources/res-a",
        request_headers_redacted={"authorization": "[REDACTED]", "accept": "application/json"},
        response_status=200,
        response_headers_redacted={"content-type": "application/json"},
        response_body_location="bodies/sample.bin",
        response_body_bytes=body,
        started_at=datetime(2026, 12, 12, 17, 30, 0, tzinfo=UTC),
        duration_ms=12,
    )
    return record, body


def test_evidence_record_hash_is_deterministic_across_header_key_order() -> None:
    run_id = uuid4()
    rec_id = uuid4()
    ts = datetime(2026, 12, 12, 17, 30, 0, tzinfo=UTC)
    body = b'{"resource":{"id":"res-a","marker":"MARKER_A_1234"}}'

    r1 = create_evidence_record(
        record_id=rec_id,
        run_id=run_id,
        control_type=ControlType.POSITIVE,
        sequence_number=1,
        request_method="GET",
        request_url_redacted="http://127.0.0.1:8765/api/v1/resources/res-a",
        request_headers_redacted={"authorization": "[REDACTED]", "accept": "application/json"},
        response_status=200,
        response_headers_redacted={"content-type": "application/json", "date": "Sat"},
        response_body_location="bodies/sample.bin",
        response_body_bytes=body,
        started_at=ts,
        duration_ms=12,
    )
    r2 = create_evidence_record(
        record_id=rec_id,
        run_id=run_id,
        control_type=ControlType.POSITIVE,
        sequence_number=1,
        request_method="GET",
        request_url_redacted="http://127.0.0.1:8765/api/v1/resources/res-a",
        request_headers_redacted={"accept": "application/json", "authorization": "[REDACTED]"},
        response_status=200,
        response_headers_redacted={"date": "Sat", "content-type": "application/json"},
        response_body_location="bodies/sample.bin",
        response_body_bytes=body,
        started_at=ts,
        duration_ms=12,
    )
    assert r1.record_digest == r2.record_digest
    assert len(r1.record_digest) == 64
    assert r1.response_body_digest == sha256_bytes(body)
    assert verify_evidence_record(r1, body_bytes=body) is True


def test_tampered_record_field_fails_verification() -> None:
    record, body = _sample_record()
    tampered = record.model_copy(update={"response_status": 403})
    assert verify_evidence_record(tampered, body_bytes=body) is False


def test_tampered_body_bytes_or_missing_body_fails_verification() -> None:
    record, body = _sample_record()
    assert verify_evidence_record(record, body_bytes=body + b" ") is False
    assert verify_evidence_record(record, body_bytes=None) is False


def test_record_without_body_verifies_only_when_no_body_supplied() -> None:
    record = create_evidence_record(
        run_id=uuid4(),
        control_type=ControlType.NEGATIVE,
        sequence_number=2,
        request_method="GET",
        request_url_redacted="http://127.0.0.1:8765/api/v1/resources/missing",
        request_headers_redacted={"authorization": "[REDACTED]"},
        response_status=None,
        response_headers_redacted={},
        response_body_location=None,
        response_body_bytes=None,
        started_at=datetime(2026, 12, 12, 17, 30, 1, tzinfo=UTC),
        duration_ms=5000,
        transport_error="timeout",
    )
    assert record.response_body_digest is None
    assert verify_evidence_record(record, body_bytes=None) is True
    assert verify_evidence_record(record, body_bytes=b"unexpected") is False


def test_evidence_and_run_models_enforce_redaction_aware_timestamps_and_digests() -> None:
    # Unredacted sensitive header rejected by EvidenceRecord defense-in-depth
    with pytest.raises(ValueError):
        create_evidence_record(
            run_id=uuid4(),
            control_type=ControlType.POSITIVE,
            sequence_number=1,
            request_method="GET",
            request_url_redacted="http://127.0.0.1:8765/api/v1/resources/res-a",
            request_headers_redacted={"authorization": "Bearer leaked"},
            response_status=200,
            response_headers_redacted={},
            response_body_location=None,
            response_body_bytes=None,
            started_at=datetime(2026, 12, 12, 17, 30, 0, tzinfo=UTC),
            duration_ms=1,
        )

    # Naive timestamp rejected
    with pytest.raises(ValueError):
        create_evidence_record(
            run_id=uuid4(),
            control_type=ControlType.POSITIVE,
            sequence_number=1,
            request_method="GET",
            request_url_redacted="http://127.0.0.1:8765/api/v1/resources/res-a",
            request_headers_redacted={},
            response_status=200,
            response_headers_redacted={},
            response_body_location=None,
            response_body_bytes=None,
            started_at=datetime(2026, 12, 12, 17, 30, 0),
            duration_ms=1,
        )

    # response_body_location without body bytes/digest rejected
    with pytest.raises(ValueError):
        create_evidence_record(
            run_id=uuid4(),
            control_type=ControlType.POSITIVE,
            sequence_number=1,
            request_method="GET",
            request_url_redacted="http://127.0.0.1:8765/api/v1/resources/res-a",
            request_headers_redacted={},
            response_status=200,
            response_headers_redacted={},
            response_body_location="bodies/orphan.bin",
            response_body_bytes=None,
            started_at=datetime(2026, 12, 12, 17, 30, 0, tzinfo=UTC),
            duration_ms=1,
        )

    valid_run = RunRecord(
        test_case_id=uuid4(),
        state=RunState.EVALUATED,
        started_at=datetime(2026, 12, 12, 17, 30, 0, tzinfo=UTC),
        software_version="0.1.0",
        config_digest="a" * 64,
        final_verdict=VerdictStatus.DISPROVEN,
    )
    assert valid_run.final_verdict is VerdictStatus.DISPROVEN

    with pytest.raises(ValueError):
        RunRecord(
            test_case_id=uuid4(),
            started_at=datetime(2026, 12, 12, 17, 30, 0, tzinfo=UTC),
            software_version="0.1.0",
            config_digest="not-hex" + "a" * 57,
        )


def test_integrity_limitation_note_states_non_authenticity() -> None:
    note = INTEGRITY_LIMITATION_NOTE.lower()
    assert "accidental corruption" in note
    assert "authenticity" in note
