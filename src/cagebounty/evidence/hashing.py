"""Canonical SHA-256 hashing and integrity verification for redacted evidence (ADR-0004)."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from cagebounty.evidence.models import ControlType, EvidenceRecord

INTEGRITY_LIMITATION_NOTE = (
    "SHA-256 digests are calculated over redacted evidence to detect accidental corruption "
    "and inconsistent edits between records and stored body artifacts. Because digests are "
    "stored alongside metadata in the same local SQLite database in MVP, they do not provide "
    "cryptographic tamper-resistance against a local attacker with write access to both, nor "
    "do they prove remote server authenticity."
)


def sha256_bytes(data: bytes) -> str:
    """Compute a lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize a JSON-compatible mapping deterministically as UTF-8 bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def compute_evidence_record_digest(record_payload_without_digest: Mapping[str, Any]) -> str:
    """Compute SHA-256 digest over canonical JSON of a redacted EvidenceRecord."""
    sanitized = {k: v for k, v in record_payload_without_digest.items() if k != "record_digest"}
    return sha256_bytes(canonical_json_bytes(sanitized))


def create_evidence_record(
    *,
    run_id: UUID,
    control_type: ControlType,
    sequence_number: int,
    request_method: str,
    request_url_redacted: str,
    request_headers_redacted: Mapping[str, str],
    response_status: int | None,
    response_headers_redacted: Mapping[str, str],
    response_body_location: str | None,
    response_body_bytes: bytes | None,
    started_at: datetime,
    duration_ms: int,
    request_body_digest: str | None = None,
    response_truncated: bool = False,
    transport_error: str | None = None,
    record_id: UUID | None = None,
) -> EvidenceRecord:
    """Construct an immutable redacted EvidenceRecord with verified SHA-256 digests."""
    effective_id = uuid4() if record_id is None else record_id
    body_digest = None if response_body_bytes is None else sha256_bytes(response_body_bytes)

    # Validate field constraints first via a placeholder digest, then compute the canonical digest.
    placeholder = "0" * 64
    draft = EvidenceRecord(
        id=effective_id,
        run_id=run_id,
        control_type=control_type,
        sequence_number=sequence_number,
        request_method=request_method,
        request_url_redacted=request_url_redacted,
        request_headers_redacted=dict(request_headers_redacted),
        request_body_digest=request_body_digest,
        response_status=response_status,
        response_headers_redacted=dict(response_headers_redacted),
        response_body_location=response_body_location,
        response_body_digest=body_digest,
        response_truncated=response_truncated,
        started_at=started_at,
        duration_ms=duration_ms,
        transport_error=transport_error,
        record_digest=placeholder,
    )
    canonical_payload = draft.model_dump(mode="json", exclude={"record_digest"})
    digest = compute_evidence_record_digest(canonical_payload)
    return draft.model_copy(update={"record_digest": digest})


def verify_evidence_record(
    record: EvidenceRecord,
    *,
    body_bytes: bytes | None = None,
) -> bool:
    """Verify both the canonical record digest and (when present) the stored body digest."""
    canonical_payload = record.model_dump(mode="json", exclude={"record_digest"})
    expected_record_digest = compute_evidence_record_digest(canonical_payload)
    if not hmac.compare_digest(record.record_digest, expected_record_digest):
        return False

    if record.response_body_digest is None:
        return body_bytes is None

    if body_bytes is None:
        return False

    expected_body_digest = sha256_bytes(body_bytes)
    return hmac.compare_digest(record.response_body_digest, expected_body_digest)
