"""Three-control IDOR workflow orchestrator (FR-03..FR-07, ARCHITECTURE.md §2, §6)."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from uuid import uuid4

from cagebounty import __version__
from cagebounty.config.schema import TestCase
from cagebounty.evidence.hashing import create_evidence_record
from cagebounty.evidence.models import RunRecord, RunState
from cagebounty.policy.redaction import (
    MissingCredentialError,
    Redactor,
    load_runtime_credentials,
)
from cagebounty.policy.scope import PolicyViolation, ScopePolicy
from cagebounty.transport.interface import Transport
from cagebounty.verification.idor import VERIFIER_VERSION, EvidenceItem, IdorVerifier
from cagebounty.verification.verdicts import VerdictResult, VerdictStatus
from cagebounty.workflow.models import RunExecutionResult
from cagebounty.workflow.request_builder import build_request_intent, build_test_plan


class IdorOrchestrator:
    """Executes the fixed POSITIVE -> NEGATIVE -> CROSS_IDENTITY plan sequentially.

    Invariants:
    - Freezes the plan before execution and never invents additional requests.
    - Requires both identity_a_ref and identity_b_ref at runtime before any request.
    - Authorizes every request through ScopePolicy immediately before Transport.send().
    - Redacts all secrets strictly before EvidenceRecord creation and SHA-256 hashing.
    - Never allows a failed, incomplete, or policy-rejected run to become CONFIRMED.
    """

    def __init__(
        self,
        *,
        scope_policy: ScopePolicy,
        transport: Transport,
        verifier: IdorVerifier | None = None,
    ) -> None:
        self._scope_policy = scope_policy
        self._transport = transport
        self._verifier = IdorVerifier() if verifier is None else verifier

    def execute(
        self,
        test_case: TestCase,
        *,
        env: Mapping[str, str] | None = None,
    ) -> RunExecutionResult:
        """Run the fixed three-control sequence and return redacted evidence and verdict."""
        run_id = uuid4()
        started_at = datetime.now(UTC)
        test_plan = build_test_plan(test_case)

        # Preflight 1: resolve both runtime identities (FR-03, ADR-0003).
        try:
            credentials = load_runtime_credentials(
                test_case.identity_a_ref,
                test_case.identity_b_ref,
                env=env,
            )
        except MissingCredentialError as exc:
            verdict = VerdictResult(
                run_id=run_id,
                status=VerdictStatus.UNRESOLVED,
                rule_id="IDOR-UNRESOLVED-MISSING-CREDENTIALS",
                evidence_ids=(),
                reason_codes=("MISSING_OR_INVALID_CREDENTIALS",),
                verifier_version=VERIFIER_VERSION,
            )
            run = RunRecord(
                id=run_id,
                test_case_id=test_case.id,
                state=RunState.FAILED,
                started_at=started_at,
                finished_at=datetime.now(UTC),
                software_version=__version__,
                config_digest=test_plan.config_digest,
                final_verdict=VerdictStatus.UNRESOLVED,
                failure_reason=str(exc),
            )
            return RunExecutionResult(
                run=run,
                test_plan=test_plan,
                evidence_items=(),
                verdict=verdict,
            )

        redactor = Redactor(credentials.all_secrets)
        collected: list[EvidenceItem] = []

        # Execute each planned control sequentially (1 request per control, zero retries).
        for control in test_plan.controls:
            intent = build_request_intent(control, credentials)
            try:
                authorized = self._scope_policy.authorize(intent)
                response = self._transport.send(authorized)
            except PolicyViolation as exc:
                sanitized_reason = redactor.redact_text(str(exc))
                evidence_tuple = tuple(collected)
                verdict = VerdictResult(
                    run_id=run_id,
                    status=VerdictStatus.UNRESOLVED,
                    rule_id="IDOR-UNRESOLVED-POLICY-REJECTED",
                    evidence_ids=tuple(item.record.id for item in evidence_tuple),
                    reason_codes=("POLICY_VIOLATION",),
                    verifier_version=VERIFIER_VERSION,
                )
                run = RunRecord(
                    id=run_id,
                    test_case_id=test_case.id,
                    state=RunState.REJECTED_BY_POLICY,
                    started_at=started_at,
                    finished_at=datetime.now(UTC),
                    software_version=__version__,
                    config_digest=test_plan.config_digest,
                    final_verdict=VerdictStatus.UNRESOLVED,
                    failure_reason=sanitized_reason,
                )
                return RunExecutionResult(
                    run=run,
                    test_plan=test_plan,
                    evidence_items=evidence_tuple,
                    verdict=verdict,
                )

            # Strictly redact BEFORE evidence construction and SHA-256 hashing (ADR-0004).
            request_url_redacted = redactor.redact_text(authorized.url)
            request_headers_redacted = redactor.redact_request_headers(authorized.headers)
            response_headers_redacted = redactor.redact_response_headers(response.headers)
            redacted_body = (
                None if response.body is None else redactor.redact_bytes(response.body)
            )
            sanitized_error = (
                None if response.error is None else redactor.redact_text(response.error)
            )

            record = create_evidence_record(
                run_id=run_id,
                control_type=control.control_type,
                sequence_number=control.sequence_number,
                request_method=authorized.method,
                request_url_redacted=request_url_redacted,
                request_headers_redacted=request_headers_redacted,
                response_status=response.status_code,
                response_headers_redacted=response_headers_redacted,
                response_body_location=None,
                response_body_bytes=redacted_body,
                started_at=response.started_at,
                duration_ms=response.duration_ms,
                response_truncated=response.truncated,
                transport_error=sanitized_error,
            )
            collected.append(EvidenceItem(record=record, body_bytes=redacted_body))

        evidence_tuple = tuple(collected)
        verdict = self._verifier.evaluate(run_id, test_case, evidence_tuple)

        has_transport_failure = any(
            item.record.transport_error is not None
            or item.record.response_truncated
            or item.record.response_status is None
            for item in evidence_tuple
        )
        if has_transport_failure:
            final_state = RunState.INCOMPLETE
            failure_reason: str | None = "; ".join(
                reason
                for reason in (
                    *(
                        f"{item.record.control_type.value}: {item.record.transport_error}"
                        for item in evidence_tuple
                        if item.record.transport_error is not None
                    ),
                    *(
                        f"{item.record.control_type.value}: response truncated"
                        for item in evidence_tuple
                        if item.record.response_truncated
                    ),
                    *(
                        f"{item.record.control_type.value}: missing response status"
                        for item in evidence_tuple
                        if item.record.response_status is None
                        and item.record.transport_error is None
                    ),
                )
            )
            # State-machine invariant (ARCHITECTURE.md §6): incomplete run must be UNRESOLVED.
            if verdict.status is not VerdictStatus.UNRESOLVED:  # pragma: no cover
                verdict = VerdictResult(
                    run_id=run_id,
                    status=VerdictStatus.UNRESOLVED,
                    rule_id="IDOR-UNRESOLVED-INCOMPLETE-RUN",
                    evidence_ids=verdict.evidence_ids,
                    reason_codes=("INCOMPLETE_RUN_MUST_BE_UNRESOLVED",),
                    verifier_version=VERIFIER_VERSION,
                )
        else:
            final_state = RunState.EVALUATED
            failure_reason = None

        run = RunRecord(
            id=run_id,
            test_case_id=test_case.id,
            state=final_state,
            started_at=started_at,
            finished_at=datetime.now(UTC),
            software_version=__version__,
            config_digest=test_plan.config_digest,
            final_verdict=verdict.status,
            failure_reason=failure_reason,
        )
        return RunExecutionResult(
            run=run,
            test_plan=test_plan,
            evidence_items=evidence_tuple,
            verdict=verdict,
        )
