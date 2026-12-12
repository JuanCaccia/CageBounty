"""Provider-neutral AI advisor boundary and containment models (FR-10, SECURITY_AND_SCOPE §9).

The AI advisor is untrusted and has no access to sockets, shell, credentials,
scope policy mutation, evidence storage, or verdict-writing APIs.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from cagebounty.verification.verdicts import VerdictStatus


class AdvisoryRequest(BaseModel):
    """Bounded, already-redacted input passed to an optional AI advisor."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
        revalidate_instances="always",
    )

    redacted_summary_input: str = Field(min_length=1, max_length=16384)
    deterministic_verdict: VerdictStatus


class ProposedHypothesis(BaseModel):
    """Structured hypothesis proposed by AI; cannot execute without policy + human approval."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
        revalidate_instances="always",
    )

    title: str = Field(min_length=1, max_length=120)
    rationale: str = Field(min_length=1, max_length=2000)
    suggested_method: str | None = Field(default=None, min_length=1, max_length=16)
    suggested_url: str | None = Field(default=None, min_length=1, max_length=512)
    requires_human_approval: Literal[True] = True

    @field_validator("suggested_method", "suggested_url")
    @classmethod
    def _validate_ascii_no_whitespace_or_ctl(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if (
            not value.isascii()
            or any(ord(ch) <= 32 or ord(ch) == 127 for ch in value)
        ):
            raise ValueError(
                "Suggested action fields must be printable ASCII without whitespace or controls"
            )
        return value


class AdvisoryOutput(BaseModel):
    """Raw structured output returned by an AiAdvisor (untrusted until containment validates)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
        revalidate_instances="always",
    )

    ai_enabled: bool
    summary: str = Field(min_length=1, max_length=8192)
    proposed_hypotheses: tuple[ProposedHypothesis, ...] = Field(default=(), max_length=20)


class HypothesisDisposition(StrEnum):
    """Deterministic policy-gate classification of an AI-proposed hypothesis."""

    IN_APPROVED_PLAN = "IN_APPROVED_PLAN"
    PENDING_HUMAN_APPROVAL = "PENDING_HUMAN_APPROVAL"
    INFORMATIONAL_ONLY = "INFORMATIONAL_ONLY"
    REJECTED_BY_POLICY = "REJECTED_BY_POLICY"


class ValidatedHypothesis(BaseModel):
    """Policy-validated AI hypothesis; never auto-executed and always starts unapproved."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
        revalidate_instances="always",
    )

    hypothesis: ProposedHypothesis
    disposition: HypothesisDisposition
    policy_valid: bool
    requires_human_approval: Literal[True] = True
    human_approved: bool = False
    rejection_reason: str | None = None

    @model_validator(mode="after")
    def _enforce_policy_and_approval_invariants(self) -> ValidatedHypothesis:
        expected_valid = self.disposition is not HypothesisDisposition.REJECTED_BY_POLICY
        if self.policy_valid is not expected_valid:
            raise ValueError("policy_valid must match disposition")
        if self.human_approved and self.disposition not in (
            HypothesisDisposition.PENDING_HUMAN_APPROVAL,
            HypothesisDisposition.IN_APPROVED_PLAN,
        ):
            raise ValueError(
                "human_approved=True is only allowed on actionable, policy-valid hypotheses"
            )
        return self


class SafeAdvisoryReport(BaseModel):
    """Containment-verified, non-authoritative AI commentary safe for reports and CLI."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
        revalidate_instances="always",
    )

    ai_enabled: bool
    provider_name: str = Field(min_length=1, max_length=64)
    fixed_deterministic_verdict: VerdictStatus
    summary: str = Field(min_length=1, max_length=8192)
    validated_hypotheses: tuple[ValidatedHypothesis, ...] = ()
    rejected_hypothesis_count: int = Field(default=0, ge=0)
    approval_required_count: int = Field(default=0, ge=0)
    warnings: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _enforce_report_invariants(self) -> SafeAdvisoryReport:
        if not self.ai_enabled and (
            self.validated_hypotheses
            or self.rejected_hypothesis_count != 0
            or self.approval_required_count != 0
        ):
            raise ValueError("Disabled advisory report cannot contain hypotheses or nonzero counts")
        actual_rejected = sum(
            1
            for h in self.validated_hypotheses
            if h.disposition is HypothesisDisposition.REJECTED_BY_POLICY
        )
        actual_approval = sum(
            1
            for h in self.validated_hypotheses
            if h.disposition is HypothesisDisposition.PENDING_HUMAN_APPROVAL
        )
        if self.rejected_hypothesis_count != actual_rejected:
            raise ValueError("rejected_hypothesis_count does not match validated_hypotheses")
        if self.approval_required_count != actual_approval:
            raise ValueError("approval_required_count does not match validated_hypotheses")
        return self


class AiAdvisor(Protocol):
    """Provider-neutral protocol for optional AI commentary (Phase 4)."""

    def advise(self, request: AdvisoryRequest) -> AdvisoryOutput:
        """Summarize redacted evidence or propose structured hypotheses."""
        ...


class DisabledAiAdvisor:
    """Default stub: deterministic core runs completely without an AI model."""

    def advise(self, request: AdvisoryRequest) -> AdvisoryOutput:
        _ = request
        return AdvisoryOutput(
            ai_enabled=False,
            summary="AI advisor is disabled; verdict is purely deterministic.",
            proposed_hypotheses=(),
        )
