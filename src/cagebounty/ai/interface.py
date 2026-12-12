"""Provider-neutral AI advisor boundary (stub only in MVP; FR-10, SECURITY_AND_SCOPE §9).

The AI advisor is untrusted and has no access to sockets, shell, credentials,
scope policy, evidence storage, or verdict-writing APIs.
"""

from __future__ import annotations

from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from cagebounty.verification.verdicts import VerdictStatus


class AdvisoryRequest(BaseModel):
    """Bounded, already-redacted input passed to an optional AI advisor."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    redacted_summary_input: str = Field(min_length=1, max_length=16384)
    deterministic_verdict: VerdictStatus


class ProposedHypothesis(BaseModel):
    """Structured hypothesis proposed by AI; cannot execute without policy + human approval."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    title: str = Field(min_length=1, max_length=120)
    rationale: str = Field(min_length=1, max_length=2000)
    requires_human_approval: Literal[True] = True


class AdvisoryOutput(BaseModel):
    """Non-authoritative AI commentary kept strictly separate from deterministic facts."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    ai_enabled: bool
    summary: str = Field(min_length=1, max_length=8192)
    proposed_hypotheses: tuple[ProposedHypothesis, ...] = Field(default=(), max_length=20)


class AiAdvisor(Protocol):
    """Provider-neutral protocol for future optional AI commentary (Phase 4)."""

    def advise(self, request: AdvisoryRequest) -> AdvisoryOutput:
        """Summarize redacted evidence or propose structured hypotheses."""
        ...


class DisabledAiAdvisor:
    """Default MVP stub: deterministic core runs completely without an AI model."""

    def advise(self, request: AdvisoryRequest) -> AdvisoryOutput:
        _ = request
        return AdvisoryOutput(
            ai_enabled=False,
            summary="AI advisor is disabled in MVP; verdict is purely deterministic.",
            proposed_hypotheses=(),
        )
