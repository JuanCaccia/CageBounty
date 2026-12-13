"""Immutable workflow models for frozen test plans and run execution results."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from cagebounty.config.schema import HttpMethod
from cagebounty.evidence.models import ControlType, RunRecord
from cagebounty.verification.idor import EvidenceItem
from cagebounty.verification.verdicts import VerdictResult


@dataclass(frozen=True, slots=True)
class PlannedControl:
    """Single immutable step in the fixed three-control IDOR test plan."""

    control_type: ControlType
    sequence_number: int
    method: HttpMethod
    url: str
    resource_id: str
    body: bytes | None = None


@dataclass(frozen=True, slots=True)
class TestPlan:
    """Explicit, immutable plan frozen prior to execution (ARCHITECTURE.md §2)."""

    test_case_id: UUID
    config_digest: str
    target_origin: str
    controls: tuple[PlannedControl, ...]

    def __post_init__(self) -> None:
        expected_order = (
            ControlType.POSITIVE,
            ControlType.NEGATIVE,
            ControlType.CROSS_IDENTITY,
        )
        actual_order = tuple(c.control_type for c in self.controls)
        if actual_order != expected_order:
            raise ValueError(
                "TestPlan must contain exactly POSITIVE, NEGATIVE, and CROSS_IDENTITY in order"
            )


@dataclass(frozen=True, slots=True)
class RunExecutionResult:
    """Complete redacted result of executing a frozen TestPlan."""

    run: RunRecord
    test_plan: TestPlan
    evidence_items: tuple[EvidenceItem, ...]
    verdict: VerdictResult
