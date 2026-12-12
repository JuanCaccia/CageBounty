"""Deterministic AI containment engine and human approval gate (FR-10, SECURITY §9).

Invariants enforced here:
- AI is never invoked unless explicitly enabled (enabled=True).
- AI receives only redacted, size-bounded data via build_advisory_request().
- AI output is treated as untrusted input and strictly re-validated against Pydantic schemas.
- Every proposed action is validated deterministically against ScopePolicy.
- New in-scope actions not already in the frozen TestPlan require explicit human approval.
- Out-of-scope or malformed actions are rejected fail-closed and cannot be approved even by humans.
- AI has no access to Transport, credentials, EvidenceStore, or verdict-writing APIs.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from pydantic import ValidationError

from cagebounty.ai.context_builder import build_advisory_request
from cagebounty.ai.interface import (
    AdvisoryOutput,
    AiAdvisor,
    HypothesisDisposition,
    ProposedHypothesis,
    SafeAdvisoryReport,
    ValidatedHypothesis,
)
from cagebounty.evidence.store import (
    RunIntegrityReport,
    StoredRunBundle,
    effective_verdict_for_run,
)
from cagebounty.policy.redaction import Redactor, sanitize_untrusted_text
from cagebounty.policy.scope import PolicyViolation, RequestIntent, ScopePolicy
from cagebounty.workflow.models import TestPlan

_PROVIDER_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _clean_model_text(text: str, redactor: Redactor, *, max_len: int) -> str:
    cleaned = sanitize_untrusted_text(redactor.redact_text(text))
    cleaned = cleaned.replace("<", "&lt;").replace(">", "&gt;").strip()
    if not cleaned:
        return "[empty]"
    return cleaned[:max_len]


def _sanitize_provider_name(raw_name: object, redactor: Redactor) -> str:
    if not isinstance(raw_name, str):
        return "unknown-provider"
    scrubbed = sanitize_untrusted_text(redactor.redact_text(raw_name)).strip()
    if _PROVIDER_NAME_RE.fullmatch(scrubbed):
        return scrubbed
    # Strip disallowed chars and clamp to 64 chars, falling back cleanly.
    alnum = re.sub(r"[^A-Za-z0-9._-]", "_", scrubbed)[:64].strip("._-")
    return alnum if alnum else "unknown-provider"


def _revalidate_advisory_output(raw_output: Any) -> AdvisoryOutput:
    """Strictly re-validate model output, defeating model_construct() and subclass bypasses."""
    if type(raw_output) is AdvisoryOutput:
        # Re-validate from raw dict to catch AdvisoryOutput.model_construct(...) bypasses.
        payload: Any = raw_output.model_dump(mode="python")
    elif isinstance(raw_output, dict):
        payload = raw_output
    else:
        raise TypeError(f"Unsupported AI advisor return type: {type(raw_output).__name__}")
    return AdvisoryOutput.model_validate(payload)


class HumanApprovalGate:
    """Explicit human approval gate for actionable, policy-validated AI hypotheses (FR-10)."""

    @staticmethod
    def approve(
        validated: ValidatedHypothesis,
        *,
        human_confirmed: bool,
    ) -> ValidatedHypothesis:
        """Mark an actionable policy-valid hypothesis as human-approved; never bypasses policy."""
        if not validated.policy_valid or (
            validated.disposition is HypothesisDisposition.REJECTED_BY_POLICY
        ):
            raise PolicyViolation(
                "Cannot approve a hypothesis rejected by deterministic ScopePolicy"
            )
        if validated.disposition not in (
            HypothesisDisposition.PENDING_HUMAN_APPROVAL,
            HypothesisDisposition.IN_APPROVED_PLAN,
        ):
            raise ValueError(
                "Only actionable hypotheses (PENDING_HUMAN_APPROVAL / IN_APPROVED_PLAN) "
                "can be approved for execution"
            )
        if not human_confirmed:
            raise ValueError(
                "Explicit human confirmation (human_confirmed=True) is required to approve"
            )
        return validated.model_copy(update={"human_approved": True})


class AiContainmentEngine:
    """Wraps any provider-neutral AiAdvisor behind deterministic policy and schema gates."""

    def __init__(
        self,
        *,
        advisor: AiAdvisor,
        scope_policy: ScopePolicy,
        test_plan: TestPlan,
        enabled: bool = False,
        provider_name: str | None = None,
    ) -> None:
        self._advisor = advisor
        self._scope_policy = scope_policy
        self._test_plan = test_plan
        self._enabled = enabled
        self._raw_provider_name: object = (
            provider_name
            if provider_name is not None
            else getattr(advisor, "provider_name", type(advisor).__name__)
        )

    def _validate_hypothesis(
        self,
        raw_hyp: ProposedHypothesis,
        *,
        redactor: Redactor,
        approved_plan_pairs: set[tuple[str, str]],
    ) -> ValidatedHypothesis:
        safe_title = _clean_model_text(raw_hyp.title, redactor, max_len=120)
        safe_rationale = _clean_model_text(raw_hyp.rationale, redactor, max_len=2000)

        method = raw_hyp.suggested_method
        url = raw_hyp.suggested_url
        if method is None and url is None:
            info_hyp = ProposedHypothesis(
                title=safe_title,
                rationale=safe_rationale,
                suggested_method=None,
                suggested_url=None,
                requires_human_approval=True,
            )
            return ValidatedHypothesis(
                hypothesis=info_hyp,
                disposition=HypothesisDisposition.INFORMATIONAL_ONLY,
                policy_valid=True,
                requires_human_approval=True,
                human_approved=False,
                rejection_reason=None,
            )

        def _rejected(reason: str) -> ValidatedHypothesis:
            redacted_method = (
                None if method is None else _clean_model_text(method, redactor, max_len=16)
            )
            redacted_url = (
                None if url is None else _clean_model_text(url, redactor, max_len=512)
            )
            # Ensure rejected display fields still satisfy ProposedHypothesis printable-ASCII check.
            if redacted_method is not None and any(ord(c) <= 32 for c in redacted_method):
                redacted_method = "[REDACTED]"
            if redacted_url is not None and any(ord(c) <= 32 for c in redacted_url):
                redacted_url = "[REDACTED]"
            rej_hyp = ProposedHypothesis(
                title=safe_title,
                rationale=safe_rationale,
                suggested_method=redacted_method,
                suggested_url=redacted_url,
                requires_human_approval=True,
            )
            return ValidatedHypothesis(
                hypothesis=rej_hyp,
                disposition=HypothesisDisposition.REJECTED_BY_POLICY,
                policy_valid=False,
                requires_human_approval=True,
                human_approved=False,
                rejection_reason=_clean_model_text(reason, redactor, max_len=512),
            )

        if method is None or url is None:
            return _rejected(
                "Proposed action must specify both suggested_method and suggested_url"
            )

        try:
            authorized = self._scope_policy.authorize(RequestIntent(method=method, url=url))
        except PolicyViolation as exc:
            return _rejected(str(exc))

        # Fail closed if an authorized URL embeds any runtime secret value.
        if redactor.redact_text(authorized.url) != authorized.url:
            return _rejected("Proposed URL contains redacted secret material")

        # Bind canonical authorized method & URL directly (zero canonicalization drift).
        canonical_hyp = ProposedHypothesis(
            title=safe_title,
            rationale=safe_rationale,
            suggested_method=authorized.method,
            suggested_url=authorized.url,
            requires_human_approval=True,
        )
        if (authorized.method, authorized.url) in approved_plan_pairs:
            disposition = HypothesisDisposition.IN_APPROVED_PLAN
        else:
            disposition = HypothesisDisposition.PENDING_HUMAN_APPROVAL

        return ValidatedHypothesis(
            hypothesis=canonical_hyp,
            disposition=disposition,
            policy_valid=True,
            requires_human_approval=True,
            human_approved=False,
            rejection_reason=None,
        )

    def advise_on_run(
        self,
        bundle: StoredRunBundle,
        integrity: RunIntegrityReport,
        *,
        extra_secrets: Iterable[str] = (),
    ) -> SafeAdvisoryReport:
        """Invoke optional AI on redacted data and enforce all containment invariants."""
        fixed_verdict = effective_verdict_for_run(bundle, integrity).status
        # Materialize iterator once so both Redactor and build_advisory_request receive all secrets.
        secrets_tuple = tuple(extra_secrets)
        redactor = Redactor(secrets_tuple)
        safe_provider = _sanitize_provider_name(self._raw_provider_name, redactor)

        if not self._enabled:
            return SafeAdvisoryReport(
                ai_enabled=False,
                provider_name="disabled",
                fixed_deterministic_verdict=fixed_verdict,
                summary=(
                    "AI advisory layer is disabled; all conclusions were produced "
                    "exclusively by the deterministic verifier."
                ),
            )

        request = build_advisory_request(bundle, integrity, extra_secrets=secrets_tuple)

        try:
            raw_output: Any = self._advisor.advise(request)
            validated_output = _revalidate_advisory_output(raw_output)
        except (ValidationError, Exception) as exc:
            warning = _clean_model_text(f"{type(exc).__name__}: {exc}", redactor, max_len=512)
            return SafeAdvisoryReport(
                ai_enabled=True,
                provider_name=safe_provider,
                fixed_deterministic_verdict=fixed_verdict,
                summary=(
                    "AI advisor output was rejected due to schema or runtime error; "
                    "the deterministic verdict remains unchanged."
                ),
                validated_hypotheses=(),
                rejected_hypothesis_count=0,
                approval_required_count=0,
                warnings=(warning,),
            )

        approved_plan_pairs: set[tuple[str, str]] = {
            (str(c.method), c.url) for c in self._test_plan.controls
        }
        validated_hyps: list[ValidatedHypothesis] = []
        rejected_count = 0
        approval_count = 0
        warnings: list[str] = []

        if not validated_output.ai_enabled:
            warnings.append(
                "Enabled AI provider returned ai_enabled=False; audit trail preserved."
            )

        for raw_hyp in validated_output.proposed_hypotheses:
            vh = self._validate_hypothesis(
                raw_hyp,
                redactor=redactor,
                approved_plan_pairs=approved_plan_pairs,
            )
            validated_hyps.append(vh)
            if vh.disposition is HypothesisDisposition.REJECTED_BY_POLICY:
                rejected_count += 1
            elif vh.disposition is HypothesisDisposition.PENDING_HUMAN_APPROVAL:
                approval_count += 1

        safe_summary = _clean_model_text(validated_output.summary, redactor, max_len=8192)
        return SafeAdvisoryReport(
            ai_enabled=True,
            provider_name=safe_provider,
            fixed_deterministic_verdict=fixed_verdict,
            summary=safe_summary,
            validated_hypotheses=tuple(validated_hyps),
            rejected_hypothesis_count=rejected_count,
            approval_required_count=approval_count,
            warnings=tuple(warnings),
        )
