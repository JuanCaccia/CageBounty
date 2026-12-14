"""Three-control IDOR workflow orchestrator (FR-03..FR-07, ARCHITECTURE.md §2, §6)."""

from __future__ import annotations

import contextlib
import sqlite3
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Protocol
from uuid import uuid4

from cagebounty import __version__
from cagebounty.config.schema import AuthProfile, TestCase
from cagebounty.evidence.hashing import create_evidence_record, sha256_bytes
from cagebounty.evidence.models import RunRecord, RunState
from cagebounty.evidence.store import EvidenceStore, EvidenceStoreError
from cagebounty.policy.audit_log import (
    AuditLog,
    EmergencyStopController,
    EmergencyStopError,
)
from cagebounty.policy.redaction import (
    MissingCredentialError,
    Redactor,
    load_runtime_credentials,
)
from cagebounty.policy.scope import AuthorizedRequest, PolicyViolation, RequestIntent
from cagebounty.transport.interface import Transport
from cagebounty.verification.idor import VERIFIER_VERSION, EvidenceItem, IdorVerifier
from cagebounty.verification.verdicts import VerdictResult, VerdictStatus
from cagebounty.workflow.models import RunExecutionResult
from cagebounty.workflow.request_builder import build_request_intent, build_test_plan


class ScopeAuthorizer(Protocol):
    """Protocol implemented by both local ScopePolicy and Phase 8 LiveScopePolicy."""

    def authorize(self, intent: RequestIntent) -> AuthorizedRequest: ...


class IdorOrchestrator:
    """Executes the fixed POSITIVE -> NEGATIVE -> CROSS_IDENTITY plan sequentially.

    Invariants:
    - Freezes the plan before execution and never invents additional requests.
    - Requires both identity_a_ref and identity_b_ref at runtime before any request.
    - Authorizes every request through ScopePolicy/LiveScopePolicy immediately before send().
    - Checks EmergencyStopController before every control when configured.
    - Redacts all secrets strictly before EvidenceRecord creation, hashing, or persistence.
    - Discards truncated bodies (prevents partial-secret leakage across truncation boundary).
    - Atomically persists terminal RunRecord + VerdictResult even on unexpected failures.
    - Never allows a failed, incomplete, or policy-rejected run to become CONFIRMED.
    """

    def __init__(
        self,
        *,
        scope_policy: ScopeAuthorizer,
        transport: Transport,
        verifier: IdorVerifier | None = None,
        evidence_store: EvidenceStore | None = None,
        emergency_stop: EmergencyStopController | None = None,
        audit_log: AuditLog | None = None,
        session_id: str | None = None,
    ) -> None:
        self._scope_policy = scope_policy
        self._transport = transport
        self._verifier = IdorVerifier() if verifier is None else verifier
        self._evidence_store = evidence_store
        self._emergency_stop = emergency_stop
        self._audit_log = audit_log
        self._session_id = session_id

    def _persist_final(self, run: RunRecord, verdict: VerdictResult) -> None:
        if self._evidence_store is None:
            return
        self._evidence_store.finalize_run(run, verdict)

    def _record_audit(
        self,
        *,
        run_id_str: str,
        event: str,
        outcome: str,
        details: Mapping[str, object] | None = None,
    ) -> None:
        if self._audit_log is None:
            return
        self._audit_log.record(
            event=event,
            outcome=outcome,
            session_id=self._session_id or run_id_str,
            details=details,
        )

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

        initial_run = RunRecord(
            id=run_id,
            test_case_id=test_case.id,
            state=RunState.CONFIG_VALIDATED,
            started_at=started_at,
            software_version=__version__,
            config_digest=test_plan.config_digest,
        )
        if self._evidence_store is not None:
            self._evidence_store.save_test_case(test_case)
            self._evidence_store.create_run(initial_run)

        # Preflight 1: resolve both runtime identities (FR-03, ADR-0003, ADR-0009).
        auth_profile = (
            test_case.auth_profile
            if isinstance(test_case.auth_profile, AuthProfile)
            else AuthProfile.model_validate(test_case.auth_profile)
        )
        try:
            credentials = load_runtime_credentials(
                test_case.identity_a_ref,
                test_case.identity_b_ref,
                env=env,
                auth_scheme=auth_profile.scheme,
                extra_cookie_refs=auth_profile.extra_cookie_refs,
                csrf_token_ref=auth_profile.csrf_token_ref,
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
            run = initial_run.model_copy(
                update={
                    "state": RunState.FAILED,
                    "finished_at": datetime.now(UTC),
                    "final_verdict": VerdictStatus.UNRESOLVED,
                    "failure_reason": str(exc),
                }
            )
            self._persist_final(run, verdict)
            return RunExecutionResult(
                run=run,
                test_plan=test_plan,
                evidence_items=(),
                verdict=verdict,
            )

        if self._evidence_store is not None:
            self._evidence_store.update_run(
                initial_run.model_copy(update={"state": RunState.RUNNING})
            )

        extra_sensitive_headers: list[str] = []
        if auth_profile.header_name is not None:
            extra_sensitive_headers.append(auth_profile.header_name)
        if auth_profile.csrf_header_name is not None:
            extra_sensitive_headers.append(auth_profile.csrf_header_name)
        redactor = Redactor(
            credentials.all_secrets,
            extra_sensitive_headers=extra_sensitive_headers,
            extra_safe_request_headers=test_case.extra_headers.keys(),
        )
        collected: list[EvidenceItem] = []
        max_body_bytes = test_case.fixture_contract.max_response_bytes

        try:
            # Execute each planned control sequentially (1 request per control, zero retries).
            for control in test_plan.controls:
                if self._emergency_stop is not None:
                    try:
                        self._emergency_stop.check_or_raise()
                    except EmergencyStopError as exc:
                        sanitized_stop = redactor.redact_text(str(exc))
                        self._record_audit(
                            run_id_str=str(run_id),
                            event="emergency_stop",
                            outcome="halted",
                            details={
                                "control": control.control_type.value,
                                "reason": sanitized_stop,
                            },
                        )
                        evidence_tuple = tuple(collected)
                        verdict = VerdictResult(
                            run_id=run_id,
                            status=VerdictStatus.UNRESOLVED,
                            rule_id="IDOR-UNRESOLVED-EMERGENCY-STOP",
                            evidence_ids=tuple(item.record.id for item in evidence_tuple),
                            reason_codes=("EMERGENCY_STOP_TRIGGERED",),
                            verifier_version=VERIFIER_VERSION,
                        )
                        run = initial_run.model_copy(
                            update={
                                "state": RunState.FAILED,
                                "finished_at": datetime.now(UTC),
                                "final_verdict": VerdictStatus.UNRESOLVED,
                                "failure_reason": sanitized_stop,
                            }
                        )
                        self._persist_final(run, verdict)
                        return RunExecutionResult(
                            run=run,
                            test_plan=test_plan,
                            evidence_items=evidence_tuple,
                            verdict=verdict,
                        )

                intent = build_request_intent(
                    control,
                    credentials,
                    auth_profile=auth_profile,
                    extra_headers=test_case.extra_headers,
                    accept=test_case.fixture_contract.expected_content_type_prefix,
                )
                try:
                    authorized = self._scope_policy.authorize(intent)
                    self._record_audit(
                        run_id_str=str(run_id),
                        event="scope_authorize",
                        outcome="allowed",
                        details={
                            "control": control.control_type.value,
                            "method": authorized.method,
                            "url": redactor.redact_text(authorized.url),
                            "pinned_ip": authorized.pinned_ip,
                        },
                    )
                    response = self._transport.send(authorized)
                except PolicyViolation as exc:
                    sanitized_reason = redactor.redact_text(str(exc))
                    self._record_audit(
                        run_id_str=str(run_id),
                        event="scope_authorize",
                        outcome="rejected",
                        details={
                            "control": control.control_type.value,
                            "reason": sanitized_reason,
                        },
                    )
                    evidence_tuple = tuple(collected)
                    verdict = VerdictResult(
                        run_id=run_id,
                        status=VerdictStatus.UNRESOLVED,
                        rule_id="IDOR-UNRESOLVED-POLICY-REJECTED",
                        evidence_ids=tuple(item.record.id for item in evidence_tuple),
                        reason_codes=("POLICY_VIOLATION",),
                        verifier_version=VERIFIER_VERSION,
                    )
                    run = initial_run.model_copy(
                        update={
                            "state": RunState.REJECTED_BY_POLICY,
                            "finished_at": datetime.now(UTC),
                            "final_verdict": VerdictStatus.UNRESOLVED,
                            "failure_reason": sanitized_reason,
                        }
                    )
                    self._persist_final(run, verdict)
                    return RunExecutionResult(
                        run=run,
                        test_plan=test_plan,
                        evidence_items=evidence_tuple,
                        verdict=verdict,
                    )

                # Strictly redact BEFORE evidence construction, hashing, or storage (ADR-0004).
                request_url_redacted = redactor.redact_text(authorized.url)
                request_headers_redacted = redactor.redact_request_headers(authorized.headers)
                request_body_digest = (
                    None
                    if authorized.body is None
                    else sha256_bytes(redactor.redact_bytes(authorized.body))
                )
                response_headers_redacted = redactor.redact_response_headers(response.headers)
                redacted_body = (
                    None if response.body is None else redactor.redact_bytes(response.body)
                )
                sanitized_error = (
                    None if response.error is None else redactor.redact_text(response.error)
                )

                # Discard truncated or post-redaction oversized bodies unconditionally so a secret
                # straddling the truncation boundary is never retained or persisted.
                effective_truncated = response.truncated or (
                    redacted_body is not None and len(redacted_body) > max_body_bytes
                )
                body_location: str | None = None
                stored_body: bytes | None = None if effective_truncated else redacted_body

                if self._evidence_store is not None and stored_body is not None:
                    body_location = self._evidence_store.store_body_artifact(
                        stored_body, max_bytes=max_body_bytes
                    )

                record = create_evidence_record(
                    run_id=run_id,
                    control_type=control.control_type,
                    sequence_number=control.sequence_number,
                    request_method=authorized.method,
                    request_url_redacted=request_url_redacted,
                    request_headers_redacted=request_headers_redacted,
                    request_body_digest=request_body_digest,
                    response_status=response.status_code,
                    response_headers_redacted=response_headers_redacted,
                    response_body_location=body_location,
                    response_body_bytes=stored_body,
                    started_at=response.started_at,
                    duration_ms=response.duration_ms,
                    response_truncated=effective_truncated,
                    transport_error=sanitized_error,
                )
                if self._evidence_store is not None:
                    self._evidence_store.append_evidence(record)
                collected.append(EvidenceItem(record=record, body_bytes=stored_body))

            if self._evidence_store is not None:
                self._evidence_store.update_run(
                    initial_run.model_copy(update={"state": RunState.EVIDENCE_COMPLETE})
                )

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

            run = initial_run.model_copy(
                update={
                    "state": final_state,
                    "finished_at": datetime.now(UTC),
                    "final_verdict": verdict.status,
                    "failure_reason": failure_reason,
                }
            )
            self._persist_final(run, verdict)
            return RunExecutionResult(
                run=run,
                test_plan=test_plan,
                evidence_items=evidence_tuple,
                verdict=verdict,
            )
        except Exception as exc:
            # Fail closed on any unexpected mid-run error: redact, finalize as FAILED/UNRESOLVED.
            sanitized_exc = redactor.redact_text(f"{type(exc).__name__}: {exc}")
            evidence_tuple = tuple(collected)
            verdict = VerdictResult(
                run_id=run_id,
                status=VerdictStatus.UNRESOLVED,
                rule_id="IDOR-UNRESOLVED-RUNTIME-ERROR",
                evidence_ids=tuple(item.record.id for item in evidence_tuple),
                reason_codes=("UNEXPECTED_RUNTIME_ERROR",),
                verifier_version=VERIFIER_VERSION,
            )
            run = initial_run.model_copy(
                update={
                    "state": RunState.FAILED,
                    "finished_at": datetime.now(UTC),
                    "final_verdict": VerdictStatus.UNRESOLVED,
                    "failure_reason": sanitized_exc,
                }
            )
            with contextlib.suppress(EvidenceStoreError, sqlite3.Error, OSError):
                self._persist_final(run, verdict)
            return RunExecutionResult(
                run=run,
                test_plan=test_plan,
                evidence_items=evidence_tuple,
                verdict=verdict,
            )
