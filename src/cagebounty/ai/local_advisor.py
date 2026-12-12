"""Dependency-free offline advisor for local opt-in advisory summaries (FR-10)."""

from __future__ import annotations

from cagebounty.ai.interface import AdvisoryOutput, AdvisoryRequest, ProposedHypothesis
from cagebounty.verification.verdicts import VerdictStatus


class OfflineDeterministicAdvisor:
    """Local offline advisor requiring no external API keys or network calls."""

    provider_name = "offline"

    def advise(self, request: AdvisoryRequest) -> AdvisoryOutput:
        """Generate a concise non-authoritative summary and safe analytical hypothesis."""
        verdict = request.deterministic_verdict
        if verdict is VerdictStatus.CONFIRMED:
            summary = (
                "Offline advisory note: deterministic controls confirmed cross-identity exposure "
                "of the configured synthetic B marker. Verify authorization enforcement on the "
                "resource lookup handler before re-running."
            )
            hypotheses = (
                ProposedHypothesis(
                    title="Verify object-level ownership check in handler",
                    rationale=(
                        "Inspect server-side resource authorization logic to ensure identity "
                        "ownership is verified on every direct object reference."
                    ),
                    requires_human_approval=True,
                ),
            )
        elif verdict is VerdictStatus.DISPROVEN:
            summary = (
                "Offline advisory note: deterministic controls confirmed access denial without "
                "exposing identity B's synthetic marker under the configured test contract."
            )
            hypotheses = (
                ProposedHypothesis(
                    title="Review alternative resource endpoints in future approved plan",
                    rationale=(
                        "If additional local fixture routes are added to scope later, "
                        "verify they share the same authorization middleware."
                    ),
                    requires_human_approval=True,
                ),
            )
        else:
            summary = (
                "Offline advisory note: the deterministic run is UNRESOLVED. Review evidence "
                "integrity, positive/negative control baselines, and transport errors before "
                "drawing any security conclusion."
            )
            hypotheses = (
                ProposedHypothesis(
                    title="Audit control baselines and fixture contract",
                    rationale=(
                        "Confirm both synthetic identities are valid, the local mock matches "
                        "fixture_contract expectations, and evidence integrity checks pass."
                    ),
                    requires_human_approval=True,
                ),
            )

        return AdvisoryOutput(
            ai_enabled=True,
            summary=summary,
            proposed_hypotheses=hypotheses,
        )
