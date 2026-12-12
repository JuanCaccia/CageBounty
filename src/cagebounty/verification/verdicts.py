"""Deterministic verdict models (FR-07, DATA_MODEL.md)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class VerdictStatus(StrEnum):
    """Only deterministic verdicts permitted in CageBounty."""

    CONFIRMED = "CONFIRMED"
    DISPROVEN = "DISPROVEN"
    UNRESOLVED = "UNRESOLVED"


class VerdictResult(BaseModel):
    """Immutable result emitted exclusively by the deterministic verifier."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: UUID
    status: VerdictStatus
    rule_id: str = Field(min_length=1)
    evidence_ids: tuple[UUID, ...]
    reason_codes: tuple[str, ...] = Field(min_length=1)
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    verifier_version: str = Field(min_length=1)
