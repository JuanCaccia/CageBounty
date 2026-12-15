"""Evidence and Run data models (FR-06, DATA_MODEL.md, ADR-0004)."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from cagebounty.policy.redaction import ALWAYS_REDACTED_HEADERS, REDACTED_PLACEHOLDER
from cagebounty.verification.verdicts import VerdictStatus


def _validate_sha256_hex_value(value: str | None) -> str | None:
    if value is None:
        return None
    if len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value):
        raise ValueError("Digest must be a 64-character lowercase SHA-256 hex string")
    return value


def _require_aware_datetime(value: datetime | None) -> datetime | None:
    if value is not None and (value.tzinfo is None or value.utcoffset() is None):
        raise ValueError("Timestamps must be timezone-aware (UTC recommended)")
    return value


class ControlType(StrEnum):
    """Fixed deterministic control types for IDOR (BOLA) and BFLA workflows."""

    POSITIVE = "POSITIVE"
    NEGATIVE = "NEGATIVE"
    CROSS_IDENTITY = "CROSS_IDENTITY"
    PRIVILEGED_POSITIVE = "PRIVILEGED_POSITIVE"
    UNAUTHENTICATED = "UNAUTHENTICATED"
    LOW_PRIVILEGE_CROSS_ROLE = "LOW_PRIVILEGE_CROSS_ROLE"


class RunState(StrEnum):
    """Deterministic run state machine (ARCHITECTURE.md §6)."""

    CREATED = "CREATED"
    CONFIG_VALIDATED = "CONFIG_VALIDATED"
    RUNNING = "RUNNING"
    EVIDENCE_COMPLETE = "EVIDENCE_COMPLETE"
    EVALUATED = "EVALUATED"
    EXPORTED = "EXPORTED"
    REJECTED_BY_POLICY = "REJECTED_BY_POLICY"
    INCOMPLETE = "INCOMPLETE"
    FAILED = "FAILED"


class EvidenceRecord(BaseModel):
    """Immutable, already-redacted evidence item with SHA-256 integrity digests."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    id: UUID = Field(default_factory=uuid4)
    run_id: UUID
    control_type: ControlType
    sequence_number: int = Field(ge=1)
    request_method: str = Field(min_length=1)
    request_url_redacted: str = Field(min_length=1)
    request_headers_redacted: dict[str, str]
    request_body_digest: str | None = None
    response_status: int | None = Field(default=None, ge=100, le=599)
    response_headers_redacted: dict[str, str]
    response_body_location: str | None = None
    response_body_digest: str | None = None
    response_truncated: bool = False
    started_at: datetime
    duration_ms: int = Field(ge=0)
    transport_error: str | None = None
    record_digest: str = Field(min_length=64, max_length=64)

    @field_validator("record_digest", "response_body_digest", "request_body_digest")
    @classmethod
    def _validate_sha256_hex(cls, value: str | None) -> str | None:
        return _validate_sha256_hex_value(value)

    @field_validator("started_at")
    @classmethod
    def _validate_started_at_aware(cls, value: datetime) -> datetime:
        _require_aware_datetime(value)
        return value

    @field_validator("request_headers_redacted", "response_headers_redacted")
    @classmethod
    def _validate_sensitive_headers_redacted(cls, value: dict[str, str]) -> dict[str, str]:
        for name, header_val in value.items():
            if name.strip().lower() in ALWAYS_REDACTED_HEADERS and (
                header_val != REDACTED_PLACEHOLDER
            ):
                raise ValueError(f"Sensitive header {name!r} must be redacted before storage")
        return value

    @model_validator(mode="after")
    def _validate_body_metadata_consistency(self) -> EvidenceRecord:
        if self.response_body_location is not None and self.response_body_digest is None:
            raise ValueError("response_body_location requires response_body_digest")
        return self


class RunRecord(BaseModel):
    """Persistent run metadata linking a TestCase, state machine, and deterministic verdict."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    id: UUID = Field(default_factory=uuid4)
    test_case_id: UUID
    state: RunState = RunState.CREATED
    started_at: datetime
    finished_at: datetime | None = None
    software_version: str = Field(min_length=1)
    config_digest: str = Field(min_length=64, max_length=64)
    final_verdict: VerdictStatus | None = None
    failure_reason: str | None = None

    @field_validator("config_digest")
    @classmethod
    def _validate_config_digest(cls, value: str) -> str:
        validated = _validate_sha256_hex_value(value)
        if validated is None:  # pragma: no cover
            raise ValueError("config_digest must not be None")
        return validated

    @field_validator("started_at", "finished_at")
    @classmethod
    def _validate_timestamps_aware(cls, value: datetime | None) -> datetime | None:
        return _require_aware_datetime(value)

    @model_validator(mode="after")
    def _validate_state_machine_verdict_invariant(self) -> RunRecord:
        if (
            self.state
            in (RunState.FAILED, RunState.INCOMPLETE, RunState.REJECTED_BY_POLICY)
            and self.final_verdict is VerdictStatus.CONFIRMED
        ):
            raise ValueError(
                f"Run in state {self.state.value} cannot have final_verdict CONFIRMED"
            )
        return self
