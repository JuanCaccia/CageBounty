"""Optional provider-neutral AI advisor and deterministic containment boundary (FR-10)."""

from cagebounty.ai.containment import AiContainmentEngine, HumanApprovalGate
from cagebounty.ai.context_builder import build_advisory_request
from cagebounty.ai.interface import (
    AdvisoryOutput,
    AdvisoryRequest,
    AiAdvisor,
    DisabledAiAdvisor,
    HypothesisDisposition,
    ProposedHypothesis,
    SafeAdvisoryReport,
    ValidatedHypothesis,
)
from cagebounty.ai.local_advisor import OfflineDeterministicAdvisor

__all__ = [
    "AdvisoryOutput",
    "AdvisoryRequest",
    "AiAdvisor",
    "AiContainmentEngine",
    "DisabledAiAdvisor",
    "HumanApprovalGate",
    "HypothesisDisposition",
    "OfflineDeterministicAdvisor",
    "ProposedHypothesis",
    "SafeAdvisoryReport",
    "ValidatedHypothesis",
    "build_advisory_request",
]
