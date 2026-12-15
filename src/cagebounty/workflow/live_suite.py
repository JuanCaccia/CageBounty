"""Phase 9.3 live-target suite runner with global budget, single approval digest, and audit log."""

from __future__ import annotations

import hashlib
import hmac
import json
import ssl
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from cagebounty.config.schema import TestCase
from cagebounty.evidence.models import RunState
from cagebounty.evidence.store import EvidenceStore
from cagebounty.policy.audit_log import AuditLog, EmergencyStopController, EmergencyStopError
from cagebounty.policy.live_scope import (
    AuthorizedProgramPolicy,
    DnsResolver,
    LiveRateBudget,
    LiveScopePolicy,
    compute_program_policy_digest,
)
from cagebounty.policy.redaction import sanitize_untrusted_text
from cagebounty.policy.scope import PolicyViolation
from cagebounty.transport.interface import TransportLimits
from cagebounty.transport.live_httpx_transport import LiveHttpxTransport
from cagebounty.verification.verdicts import VerdictStatus
from cagebounty.workflow.live_runner import DryRunPlan, build_dry_run_plan
from cagebounty.workflow.orchestrator import IdorOrchestrator
from cagebounty.workflow.suite import (
    SuiteCaseResult,
    SuiteExecutionResult,
    render_suite_json,
    render_suite_markdown,
    render_suite_text,
)


@dataclass(frozen=True, slots=True)
class LiveSuiteDryRunPlan:
    """Global dry-run plan bound to one SHA-256 digest covering policy and all live cases."""

    suite_name: str
    program_name: str
    program_url: str
    researcher_handle: str
    policy_digest: str
    total_cases: int
    total_planned_requests: int
    max_requests_per_suite: int
    max_requests_per_minute: int
    case_plans: tuple[tuple[str, DryRunPlan], ...]
    suite_approval_digest: str


@dataclass(frozen=True, slots=True)
class LiveSuiteSessionOutcome:
    """Outcome of a dry-run or approved live suite session."""

    session_id: str
    executed: bool
    dry_run_plan: LiveSuiteDryRunPlan
    suite_result: SuiteExecutionResult | None
    audit_log_path: Path
    requests_used: int = 0
    halted_by_emergency_stop: bool = False


def build_live_suite_dry_run_plan(
    *,
    suite_name: str,
    cases: Sequence[tuple[Path, TestCase]],
    program_policy: AuthorizedProgramPolicy,
) -> LiveSuiteDryRunPlan:
    """Pre-validate every case in a live suite (zero DNS/network) and compute one approval hash."""
    if not isinstance(program_policy, AuthorizedProgramPolicy):
        raise PolicyViolation("Live suite requires a validated AuthorizedProgramPolicy")
    if not cases:
        raise PolicyViolation("Live suite must contain at least one TestCase")

    policy_digest = compute_program_policy_digest(program_policy)
    case_plans: list[tuple[str, DryRunPlan]] = []
    total_requests = 0

    for case_path, tc in cases:
        plan, _ = build_dry_run_plan(tc, program_policy)
        total_requests += len(plan.controls)
        case_plans.append((str(case_path), plan))

    if total_requests > program_policy.max_requests_per_suite:
        raise PolicyViolation(
            f"Live suite plans {total_requests} requests, exceeding program "
            f"max_requests_per_suite ({program_policy.max_requests_per_suite})"
        )

    approval_payload = {
        "policy_digest": policy_digest,
        "suite_name": suite_name,
        "cases": [
            {
                "name": plan.test_case_name,
                "target_origin": plan.target_origin,
                "plan_approval_digest": plan.plan_approval_digest,
            }
            for _, plan in case_plans
        ],
    }
    suite_digest = hashlib.sha256(
        json.dumps(
            approval_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    ).hexdigest()

    return LiveSuiteDryRunPlan(
        suite_name=suite_name,
        program_name=program_policy.program_name,
        program_url=program_policy.program_url,
        researcher_handle=program_policy.researcher_handle,
        policy_digest=policy_digest,
        total_cases=len(case_plans),
        total_planned_requests=total_requests,
        max_requests_per_suite=program_policy.max_requests_per_suite,
        max_requests_per_minute=program_policy.max_requests_per_minute,
        case_plans=tuple(case_plans),
        suite_approval_digest=suite_digest,
    )


def render_live_suite_dry_run(plan: LiveSuiteDryRunPlan) -> str:
    """Format a clear human-review dry-run plan for an entire live suite."""
    lines = [
        "=== LIVE SUITE DRY-RUN PLAN (ZERO NETWORK REQUESTS SENT) ===",
        f"Suite             : {sanitize_untrusted_text(plan.suite_name)}",
        f"Program           : {sanitize_untrusted_text(plan.program_name)} ({plan.program_url})",
        f"Researcher        : {sanitize_untrusted_text(plan.researcher_handle)}",
        f"Policy Digest     : {plan.policy_digest}",
        f"Total Cases       : {plan.total_cases}",
        f"Planned Requests  : {plan.total_planned_requests} / {plan.max_requests_per_suite} "
        f"(<= {plan.max_requests_per_minute} req/min, concurrency=1)",
        f"Suite Plan Digest : {plan.suite_approval_digest}",
        "Planned Cases:",
    ]
    for idx, (_, case_plan) in enumerate(plan.case_plans, start=1):
        lines.append(
            f"  [{idx}] {sanitize_untrusted_text(case_plan.test_case_name)} "
            f"({case_plan.target_origin}, auth={case_plan.auth_scheme})"
        )
        for ctrl in case_plan.controls:
            lines.append(
                f"      ({ctrl.sequence_number}) {ctrl.control_type:<14} {ctrl.method} {ctrl.url}"
            )
    lines.append(
        "To execute this exact live suite, re-run with: "
        f"--execute --approve-plan {plan.suite_approval_digest}"
    )
    return "\n".join(lines) + "\n"


def execute_live_suite_session(
    *,
    suite_name: str,
    cases: Sequence[tuple[Path, TestCase]],
    program_policy: AuthorizedProgramPolicy,
    data_dir: Path,
    execute: bool = False,
    approve_plan: str | None = None,
    kill_switch_file: Path | None = None,
    env: Mapping[str, str] | None = None,
    dns_resolver: DnsResolver | None = None,
    ip_validator: Callable[[str], bool] | None = None,
    clock: Callable[[], float] | None = None,
    sleeper: Callable[[float], None] | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> LiveSuiteSessionOutcome:
    """Run dry-run (default) or execute an approved live suite with shared budget and audit."""
    session_id = str(uuid4())
    audit_path = data_dir / "audit.jsonl"
    audit_log = AuditLog(audit_path)

    suite_plan = build_live_suite_dry_run_plan(
        suite_name=suite_name,
        cases=cases,
        program_policy=program_policy,
    )
    audit_log.record(
        event="live_suite_dry_run",
        outcome="planned",
        session_id=session_id,
        details={
            "suite_name": suite_name,
            "program_name": program_policy.program_name,
            "policy_digest": suite_plan.policy_digest,
            "suite_approval_digest": suite_plan.suite_approval_digest,
            "total_cases": suite_plan.total_cases,
            "total_planned_requests": suite_plan.total_planned_requests,
        },
    )

    if not execute:
        return LiveSuiteSessionOutcome(
            session_id=session_id,
            executed=False,
            dry_run_plan=suite_plan,
            suite_result=None,
            audit_log_path=audit_path,
        )

    if not approve_plan or not hmac.compare_digest(
        approve_plan.strip().lower(), suite_plan.suite_approval_digest
    ):
        audit_log.record(
            event="live_suite_approval_check",
            outcome="rejected",
            session_id=session_id,
            details={"expected_suite_digest": suite_plan.suite_approval_digest},
        )
        raise PolicyViolation(
            "Live suite execution requires explicit --approve-plan matching the dry-run "
            f"Suite Plan Digest ({suite_plan.suite_approval_digest})"
        )

    audit_log.record(
        event="live_suite_approval_check",
        outcome="approved",
        session_id=session_id,
        details={"suite_approval_digest": suite_plan.suite_approval_digest},
    )

    emergency = EmergencyStopController(kill_switch_file=kill_switch_file)
    budget = LiveRateBudget(
        max_requests=program_policy.max_requests_per_suite,
        max_requests_per_minute=program_policy.max_requests_per_minute,
        clock=clock,
        sleeper=sleeper,
    )

    case_results: list[SuiteCaseResult] = []
    confirmed = 0
    disproven = 0
    unresolved = 0
    failed = 0
    incomplete = 0
    halted = False

    with emergency, EvidenceStore(data_dir) as store:
        for case_path, tc in cases:
            method = tc.allowed_methods[0]
            auth_scheme = tc.auth_profile.scheme
            if halted:
                failed += 1
                unresolved += 1
                case_results.append(
                    SuiteCaseResult(
                        case_path=str(case_path),
                        test_case_name=tc.name,
                        target_origin=tc.target_origin,
                        method=method,
                        auth_scheme=auth_scheme,
                        run_id=None,
                        state=RunState.FAILED,
                        verdict=VerdictStatus.UNRESOLVED,
                        rule_id="IDOR-UNRESOLVED-EMERGENCY-STOP",
                        failure_reason="halted_after_previous_emergency_stop",
                    )
                )
                continue

            try:
                emergency.check_or_raise()
            except EmergencyStopError as exc:
                halted = True
                failed += 1
                unresolved += 1
                audit_log.record(
                    event="live_suite_emergency_stop",
                    outcome="halted",
                    session_id=session_id,
                    details={"case": tc.name, "reason": str(exc)},
                )
                case_results.append(
                    SuiteCaseResult(
                        case_path=str(case_path),
                        test_case_name=tc.name,
                        target_origin=tc.target_origin,
                        method=method,
                        auth_scheme=auth_scheme,
                        run_id=None,
                        state=RunState.FAILED,
                        verdict=VerdictStatus.UNRESOLVED,
                        rule_id="IDOR-UNRESOLVED-EMERGENCY-STOP",
                        failure_reason=sanitize_untrusted_text(str(exc)),
                    )
                )
                continue

            live_policy = LiveScopePolicy(
                program_policy=program_policy,
                test_case=tc,
                dns_resolver=dns_resolver,
                ip_validator=ip_validator,
                clock=clock,
                sleeper=sleeper,
                shared_budget=budget,
            )
            limits = TransportLimits(max_response_bytes=tc.fixture_contract.max_response_bytes)
            with LiveHttpxTransport(
                scope_policy=live_policy,
                limits=limits,
                ssl_context=True if ssl_context is None else ssl_context,
            ) as transport:
                exec_result = IdorOrchestrator(
                    scope_policy=live_policy,
                    transport=transport,
                    evidence_store=store,
                    emergency_stop=emergency,
                    audit_log=audit_log,
                    session_id=session_id,
                ).execute(tc, env=env)

            verdict = exec_result.verdict.status
            if verdict is VerdictStatus.CONFIRMED:
                confirmed += 1
            elif verdict is VerdictStatus.DISPROVEN:
                disproven += 1
            else:
                unresolved += 1
            if exec_result.run.state in (RunState.FAILED, RunState.REJECTED_BY_POLICY):
                failed += 1
            elif exec_result.run.state is RunState.INCOMPLETE:
                incomplete += 1
            if exec_result.verdict.rule_id == "IDOR-UNRESOLVED-EMERGENCY-STOP":
                halted = True

            case_results.append(
                SuiteCaseResult(
                    case_path=str(case_path),
                    test_case_name=tc.name,
                    target_origin=tc.target_origin,
                    method=method,
                    auth_scheme=auth_scheme,
                    run_id=str(exec_result.run.id),
                    state=exec_result.run.state,
                    verdict=verdict,
                    rule_id=exec_result.verdict.rule_id,
                    failure_reason=exec_result.run.failure_reason,
                )
            )

    suite_result = SuiteExecutionResult(
        suite_name=suite_name,
        total_cases=len(case_results),
        confirmed_count=confirmed,
        disproven_count=disproven,
        unresolved_count=unresolved,
        failed_count=failed,
        incomplete_count=incomplete,
        results=tuple(case_results),
    )
    audit_log.record(
        event="live_suite_finished",
        outcome="halted" if halted else "completed",
        session_id=session_id,
        details={
            "total_cases": suite_result.total_cases,
            "confirmed": suite_result.confirmed_count,
            "disproven": suite_result.disproven_count,
            "unresolved": suite_result.unresolved_count,
            "requests_used": budget.used,
        },
    )
    return LiveSuiteSessionOutcome(
        session_id=session_id,
        executed=True,
        dry_run_plan=suite_plan,
        suite_result=suite_result,
        audit_log_path=audit_path,
        requests_used=budget.used,
        halted_by_emergency_stop=halted,
    )


def exit_code_for_live_suite_outcome(outcome: LiveSuiteSessionOutcome) -> int:
    if not outcome.executed or outcome.suite_result is None:
        return 0
    return outcome.suite_result.exit_code


__all__ = [
    "LiveSuiteDryRunPlan",
    "LiveSuiteSessionOutcome",
    "build_live_suite_dry_run_plan",
    "execute_live_suite_session",
    "exit_code_for_live_suite_outcome",
    "render_live_suite_dry_run",
    "render_suite_json",
    "render_suite_markdown",
    "render_suite_text",
]
