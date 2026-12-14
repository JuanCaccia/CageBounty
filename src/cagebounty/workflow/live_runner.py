"""Phase 8 live-target dry-run planner, explicit approval gate, and audited session runner."""

from __future__ import annotations

import hashlib
import hmac
import json
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from cagebounty.config.schema import TestCase
from cagebounty.evidence.hashing import sha256_bytes
from cagebounty.evidence.models import RunState
from cagebounty.evidence.store import EvidenceStore
from cagebounty.policy.audit_log import AuditLog, EmergencyStopController
from cagebounty.policy.live_scope import (
    AuthorizedProgramPolicy,
    DnsResolver,
    LiveScopePolicy,
    compute_program_policy_digest,
)
from cagebounty.policy.redaction import sanitize_untrusted_text
from cagebounty.policy.scope import PolicyViolation
from cagebounty.transport.interface import TransportLimits
from cagebounty.transport.live_httpx_transport import LiveHttpxTransport
from cagebounty.workflow.models import RunExecutionResult, TestPlan
from cagebounty.workflow.orchestrator import IdorOrchestrator
from cagebounty.workflow.request_builder import build_test_plan


@dataclass(frozen=True, slots=True)
class DryRunControlPreview:
    """Redacted preview of one planned control request prior to human approval."""

    sequence_number: int
    control_type: str
    method: str
    url: str
    request_body_digest: str | None


@dataclass(frozen=True, slots=True)
class DryRunPlan:
    """Visible, deterministic dry-run plan bound to an exact SHA-256 approval digest (Gate 5)."""

    program_name: str
    program_url: str
    researcher_handle: str
    policy_digest: str
    test_case_name: str
    config_digest: str
    target_origin: str
    auth_scheme: str
    max_requests_per_minute: int
    max_requests_per_run: int
    required_headers: tuple[tuple[str, str], ...]
    controls: tuple[DryRunControlPreview, ...]
    plan_approval_digest: str


@dataclass(frozen=True, slots=True)
class LiveSessionOutcome:
    """Outcome of a dry-run or explicitly approved live session."""

    session_id: str
    executed: bool
    dry_run_plan: DryRunPlan
    execution_result: RunExecutionResult | None
    audit_log_path: Path


def build_dry_run_plan(
    test_case: TestCase,
    program_policy: AuthorizedProgramPolicy,
) -> tuple[DryRunPlan, TestPlan]:
    """Validate live compatibility without touching DNS/network and compute approval digest."""
    if not isinstance(program_policy, AuthorizedProgramPolicy):
        raise PolicyViolation("Dry-run requires a validated AuthorizedProgramPolicy")
    if test_case.target_mode != "live":
        raise PolicyViolation("Live dry-run requires a schema_version=3 live TestCase")

    # Pre-validate static scope/method compatibility (zero DNS lookups here).
    LiveScopePolicy(program_policy=program_policy, test_case=test_case)

    test_plan = build_test_plan(test_case)
    policy_digest = compute_program_policy_digest(program_policy)
    previews = tuple(
        DryRunControlPreview(
            sequence_number=c.sequence_number,
            control_type=c.control_type.value,
            method=c.method,
            url=c.url,
            request_body_digest=None if c.body is None else sha256_bytes(c.body),
        )
        for c in test_plan.controls
    )
    semantic_config_digest = hashlib.sha256(
        json.dumps(
            test_case.model_dump(mode="json", exclude={"id", "created_at"}),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    ).hexdigest()
    approval_payload = {
        "policy_digest": policy_digest,
        "semantic_config_digest": semantic_config_digest,
        "target_origin": test_case.target_origin,
        "controls": [
            {
                "seq": p.sequence_number,
                "control": p.control_type,
                "method": p.method,
                "url": p.url,
                "body_digest": p.request_body_digest,
            }
            for p in previews
        ],
    }
    approval_digest = hashlib.sha256(
        json.dumps(
            approval_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    ).hexdigest()

    plan = DryRunPlan(
        program_name=program_policy.program_name,
        program_url=program_policy.program_url,
        researcher_handle=program_policy.researcher_handle,
        policy_digest=policy_digest,
        test_case_name=test_case.name,
        config_digest=test_plan.config_digest,
        target_origin=test_case.target_origin,
        auth_scheme=test_case.auth_profile.scheme,
        max_requests_per_minute=program_policy.max_requests_per_minute,
        max_requests_per_run=program_policy.max_requests_per_run,
        required_headers=tuple(sorted(program_policy.required_headers.items())),
        controls=previews,
        plan_approval_digest=approval_digest,
    )
    return plan, test_plan


def render_dry_run_plan(plan: DryRunPlan) -> str:
    """Format a clear human-review dry-run summary prior to live approval."""
    lines = [
        "=== LIVE TARGET DRY-RUN PLAN (ZERO NETWORK REQUESTS SENT) ===",
        f"Program         : {sanitize_untrusted_text(plan.program_name)} ({plan.program_url})",
        f"Researcher      : {sanitize_untrusted_text(plan.researcher_handle)}",
        f"Policy Digest   : {plan.policy_digest}",
        f"Test Case       : {sanitize_untrusted_text(plan.test_case_name)}",
        f"Config Digest   : {plan.config_digest}",
        f"Target Origin   : {plan.target_origin}",
        f"Auth Scheme     : {plan.auth_scheme} (runtime env vars only, never persisted)",
        (
            f"Rate / Ceiling  : <= {plan.max_requests_per_minute} req/min, "
            f"max {plan.max_requests_per_run} req/run, concurrency=1"
        ),
        f"Plan Digest     : {plan.plan_approval_digest}",
        "Planned Controls:",
    ]
    for ctrl in plan.controls:
        body_note = (
            f" body_sha256={ctrl.request_body_digest[:16]}..."
            if ctrl.request_body_digest is not None
            else ""
        )
        lines.append(
            f"  [{ctrl.sequence_number}] {ctrl.control_type:<14} "
            f"{ctrl.method} {ctrl.url}{body_note}"
        )
    if plan.required_headers:
        hdrs = ", ".join(f"{k}={v}" for k, v in plan.required_headers)
        lines.append(f"Program Headers : {sanitize_untrusted_text(hdrs)}")
    lines.append(
        "To execute this exact plan, re-run with: "
        f"--execute --approve-plan {plan.plan_approval_digest}"
    )
    return "\n".join(lines) + "\n"


def execute_live_session(
    *,
    test_case: TestCase,
    program_policy: AuthorizedProgramPolicy,
    data_dir: Path,
    execute: bool = False,
    approved_plan_digest: str | None = None,
    kill_switch_file: Path | None = None,
    emergency_stop: EmergencyStopController | None = None,
    env: Mapping[str, str] | None = None,
    dns_resolver: DnsResolver | None = None,
    clock: Callable[[], float] | None = None,
    sleeper: Callable[[float], None] | None = None,
    ip_validator: Callable[[str], bool] | None = None,
    ssl_context: ssl.SSLContext | bool = True,
) -> LiveSessionOutcome:
    """Enforce Gate 5 dry-run + approval and Gate 6 emergency-stop + audit log for live runs."""
    session_id = str(uuid4())
    audit_path = data_dir / "audit.jsonl"
    audit_log = AuditLog(audit_path)

    dry_plan, _ = build_dry_run_plan(test_case, program_policy)
    audit_log.record(
        event="live_dry_run",
        outcome="planned",
        session_id=session_id,
        details={
            "program_name": program_policy.program_name,
            "policy_digest": dry_plan.policy_digest,
            "config_digest": dry_plan.config_digest,
            "plan_approval_digest": dry_plan.plan_approval_digest,
            "target_origin": dry_plan.target_origin,
            "execute_requested": execute,
        },
    )

    if not execute:
        return LiveSessionOutcome(
            session_id=session_id,
            executed=False,
            dry_run_plan=dry_plan,
            execution_result=None,
            audit_log_path=audit_path,
        )

    if not approved_plan_digest or not hmac.compare_digest(
        approved_plan_digest.strip().lower(), dry_plan.plan_approval_digest
    ):
        audit_log.record(
            event="live_approval",
            outcome="rejected",
            session_id=session_id,
            details={
                "expected_plan_digest": dry_plan.plan_approval_digest,
                "reason": "missing_or_mismatched_plan_approval_digest",
            },
        )
        raise PolicyViolation(
            "Live execution requires explicit --approve-plan matching the dry-run plan digest "
            f"({dry_plan.plan_approval_digest})"
        )

    audit_log.record(
        event="live_approval",
        outcome="approved",
        session_id=session_id,
        details={
            "plan_approval_digest": dry_plan.plan_approval_digest,
            "researcher_handle": program_policy.researcher_handle,
        },
    )

    live_policy = LiveScopePolicy(
        program_policy=program_policy,
        test_case=test_case,
        dns_resolver=dns_resolver,
        clock=clock,
        sleeper=sleeper,
        ip_validator=ip_validator,
    )
    limits = TransportLimits(max_response_bytes=test_case.fixture_contract.max_response_bytes)
    stop_ctrl = (
        emergency_stop
        if emergency_stop is not None
        else EmergencyStopController(
            kill_switch_file=kill_switch_file,
            install_sigint_handler=True,
        )
    )

    with (
        stop_ctrl,
        EvidenceStore(data_dir) as store,
        LiveHttpxTransport(
            scope_policy=live_policy,
            limits=limits,
            ssl_context=ssl_context,
        ) as transport,
    ):
        exec_result = IdorOrchestrator(
            scope_policy=live_policy,
            transport=transport,
            evidence_store=store,
            emergency_stop=stop_ctrl,
            audit_log=audit_log,
            session_id=session_id,
        ).execute(test_case, env=env)

    audit_log.record(
        event="live_session_completed",
        outcome=exec_result.run.state.value,
        session_id=session_id,
        details={
            "run_id": str(exec_result.run.id),
            "verdict": exec_result.verdict.status.value,
            "rule_id": exec_result.verdict.rule_id,
        },
    )
    return LiveSessionOutcome(
        session_id=session_id,
        executed=True,
        dry_run_plan=dry_plan,
        execution_result=exec_result,
        audit_log_path=audit_path,
    )


def exit_code_for_live_outcome(outcome: LiveSessionOutcome) -> int:
    if not outcome.executed or outcome.execution_result is None:
        return 0
    state = outcome.execution_result.run.state
    if state in (RunState.FAILED, RunState.REJECTED_BY_POLICY):
        return 2
    if state is RunState.INCOMPLETE:
        return 1
    return 0
