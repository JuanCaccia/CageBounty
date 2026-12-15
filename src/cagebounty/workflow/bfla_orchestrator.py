"""Dedicated three-control BFLA workflow orchestrator, live dry-run, and disclosure renderer."""

from __future__ import annotations

import hashlib
import hmac
import json
import shlex
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from cagebounty import __version__
from cagebounty.config.bfla_schema import (
    BflaTestCase,
    RoleSpec,
    compute_bfla_config_digest,
    render_bfla_body_bytes,
    render_bfla_url,
)
from cagebounty.config.schema import AuthProfile
from cagebounty.evidence.hashing import create_evidence_record, sha256_bytes
from cagebounty.evidence.models import ControlType, RunRecord, RunState
from cagebounty.policy.audit_log import AuditLog, EmergencyStopController, EmergencyStopError
from cagebounty.policy.live_scope import (
    AuthorizedProgramPolicy,
    DnsResolver,
    compute_program_policy_digest,
)
from cagebounty.policy.redaction import (
    MissingCredentialError,
    Redactor,
    RuntimeCredentials,
    load_runtime_credentials,
    sanitize_untrusted_text,
)
from cagebounty.policy.scope import PolicyViolation, RequestIntent, ScopePolicy
from cagebounty.transport.interface import Transport
from cagebounty.verification.bfla import BFLA_VERIFIER_VERSION, BflaVerifier
from cagebounty.verification.idor import EvidenceItem, summarize_json_structure
from cagebounty.verification.verdicts import VerdictResult, VerdictStatus
from cagebounty.workflow.orchestrator import ScopeAuthorizer


@dataclass(frozen=True, slots=True)
class BflaExecutionResult:
    """Complete result of a deterministic three-control BFLA run."""

    run: RunRecord
    evidence_items: tuple[EvidenceItem, ...]
    verdict: VerdictResult


@dataclass(frozen=True, slots=True)
class BflaDryRunPlan:
    """Visible dry-run plan bound to an exact SHA-256 approval digest for live BFLA."""

    program_name: str
    program_url: str
    researcher_handle: str
    policy_digest: str
    test_case_name: str
    config_digest: str
    target_origin: str
    method: str
    url: str
    privileged_role: str
    low_privilege_role: str
    state_changing: bool
    canary_attestation: str | None
    plan_approval_digest: str


def _build_bfla_headers_for_role(
    *,
    role: RoleSpec | None,
    token: str | None,
    extra_cookies: tuple[tuple[str, str], ...],
    csrf_token: str | None,
    extra_headers: Mapping[str, str],
    accept: str,
    has_body: bool,
) -> dict[str, str]:
    headers: dict[str, str] = {"Accept": accept}
    for k, v in sorted(extra_headers.items()):
        headers[k] = v
    if has_body:
        headers["Content-Type"] = "application/json"
    if role is None:
        return headers

    profile = role.auth_profile
    if profile.scheme == "bearer" and token is not None:
        headers["Authorization"] = f"Bearer {token}"
    elif profile.scheme == "header" and profile.header_name is not None and token is not None:
        headers[profile.header_name] = token

    cookies: dict[str, str] = {}
    if profile.scheme == "cookie" and profile.cookie_name is not None and token is not None:
        cookies[profile.cookie_name] = token
    for c_name, c_val in extra_cookies:
        cookies[c_name] = c_val
    for c_name, c_val in profile.static_cookies.items():
        cookies[c_name] = c_val
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in sorted(cookies.items()))

    if profile.csrf_header_name is not None and csrf_token is not None:
        headers[profile.csrf_header_name] = csrf_token
    return headers


def build_bfla_scope_policy(
    test_case: BflaTestCase,
    *,
    authorized_mock_port: int,
) -> ScopePolicy:
    """Bind a local ScopePolicy to a validated local BflaTestCase."""
    if test_case.target_mode != "local":
        raise PolicyViolation("Local BFLA ScopePolicy refuses target_mode='live'")
    if test_case.target_port != authorized_mock_port:
        raise PolicyViolation(
            f"BflaTestCase port {test_case.target_port} != authorized port {authorized_mock_port}"
        )
    all_cookies = sorted(
        set(test_case.privileged_role.auth_profile.declared_cookie_names)
        | set(test_case.low_privilege_role.auth_profile.declared_cookie_names)
    )
    return ScopePolicy(
        authorized_port=authorized_mock_port,
        allowed_paths=(test_case.operation_path,),
        allowed_methods=(test_case.method,),
        allowed_query_template=test_case.query_params,
        allow_request_body=test_case.allow_request_body,
        allow_state_changing_methods=test_case.allow_state_changing_operation,
        allowed_cookie_names=tuple(all_cookies) or None,
    )


class BflaOrchestrator:
    """Executes PRIVILEGED_POSITIVE -> UNAUTHENTICATED -> LOW_PRIVILEGE_CROSS_ROLE sequentially."""

    def __init__(
        self,
        *,
        scope_policy: ScopeAuthorizer,
        transport: Transport,
        verifier: BflaVerifier | None = None,
        emergency_stop: EmergencyStopController | None = None,
        audit_log: AuditLog | None = None,
        session_id: str | None = None,
    ) -> None:
        self._scope_policy = scope_policy
        self._transport = transport
        self._verifier = BflaVerifier() if verifier is None else verifier
        self._emergency_stop = emergency_stop
        self._audit_log = audit_log
        self._session_id = session_id

    def execute(
        self,
        test_case: BflaTestCase,
        *,
        env: Mapping[str, str] | None = None,
    ) -> BflaExecutionResult:
        run_id: UUID = uuid4()
        started_at = datetime.now(UTC)
        config_digest = compute_bfla_config_digest(test_case)
        initial_run = RunRecord(
            id=run_id,
            test_case_id=test_case.id,
            state=RunState.CONFIG_VALIDATED,
            started_at=started_at,
            software_version=__version__,
            config_digest=config_digest,
        )

        # Resolve privileged and low-privilege runtime credentials (fail-closed)
        try:
            priv_creds: RuntimeCredentials = load_runtime_credentials(
                test_case.privileged_role.identity_ref,
                test_case.low_privilege_role.identity_ref,
                env=env,
                auth_scheme=test_case.privileged_role.auth_profile.scheme,
                extra_cookie_refs=test_case.privileged_role.auth_profile.extra_cookie_refs,
                csrf_token_ref=test_case.privileged_role.auth_profile.csrf_token_ref,
            )
            low_creds: RuntimeCredentials = load_runtime_credentials(
                test_case.low_privilege_role.identity_ref,
                test_case.privileged_role.identity_ref,
                env=env,
                auth_scheme=test_case.low_privilege_role.auth_profile.scheme,
                extra_cookie_refs=test_case.low_privilege_role.auth_profile.extra_cookie_refs,
                csrf_token_ref=test_case.low_privilege_role.auth_profile.csrf_token_ref,
            )
        except MissingCredentialError as exc:
            verdict = VerdictResult(
                run_id=run_id,
                status=VerdictStatus.UNRESOLVED,
                rule_id="BFLA-UNRESOLVED-MISSING-CREDENTIALS",
                evidence_ids=(),
                reason_codes=("MISSING_OR_INVALID_CREDENTIALS",),
                verifier_version=BFLA_VERIFIER_VERSION,
            )
            run = initial_run.model_copy(
                update={
                    "state": RunState.FAILED,
                    "finished_at": datetime.now(UTC),
                    "final_verdict": VerdictStatus.UNRESOLVED,
                    "failure_reason": str(exc),
                }
            )
            return BflaExecutionResult(run=run, evidence_items=(), verdict=verdict)

        all_secrets = list(priv_creds.all_secrets) + list(low_creds.all_secrets)
        sensitive_hdrs: list[str] = []
        for prof in (
            test_case.privileged_role.auth_profile,
            test_case.low_privilege_role.auth_profile,
        ):
            if isinstance(prof, AuthProfile):
                if prof.header_name:
                    sensitive_hdrs.append(prof.header_name)
                if prof.csrf_header_name:
                    sensitive_hdrs.append(prof.csrf_header_name)
        redactor = Redactor(
            all_secrets,
            extra_sensitive_headers=sensitive_hdrs,
            extra_safe_request_headers=test_case.extra_headers.keys(),
        )

        url = render_bfla_url(test_case)
        body_bytes = render_bfla_body_bytes(test_case)
        req_body_digest = None if body_bytes is None else sha256_bytes(body_bytes)
        accept = test_case.bfla_contract.expected_content_type_prefix

        controls = (
            (
                1,
                ControlType.PRIVILEGED_POSITIVE,
                test_case.privileged_role,
                priv_creds.secret_a,
                priv_creds.extra_cookies,
                priv_creds.csrf_token,
            ),
            (2, ControlType.UNAUTHENTICATED, None, None, (), None),
            (
                3,
                ControlType.LOW_PRIVILEGE_CROSS_ROLE,
                test_case.low_privilege_role,
                low_creds.secret_a,
                low_creds.extra_cookies,
                low_creds.csrf_token,
            ),
        )

        collected: list[EvidenceItem] = []
        for seq, ctrl_type, role_spec, token_val, extra_c, csrf_val in controls:
            if self._emergency_stop is not None:
                try:
                    self._emergency_stop.check_or_raise()
                except EmergencyStopError as exc:
                    reason = redactor.redact_text(str(exc))
                    verdict = VerdictResult(
                        run_id=run_id,
                        status=VerdictStatus.UNRESOLVED,
                        rule_id="BFLA-UNRESOLVED-EMERGENCY-STOP",
                        evidence_ids=tuple(i.record.id for i in collected),
                        reason_codes=("EMERGENCY_STOP_TRIGGERED",),
                        verifier_version=BFLA_VERIFIER_VERSION,
                    )
                    run = initial_run.model_copy(
                        update={
                            "state": RunState.FAILED,
                            "finished_at": datetime.now(UTC),
                            "final_verdict": VerdictStatus.UNRESOLVED,
                            "failure_reason": reason,
                        }
                    )
                    return BflaExecutionResult(
                        run=run, evidence_items=tuple(collected), verdict=verdict
                    )

            headers = _build_bfla_headers_for_role(
                role=role_spec,
                token=token_val,
                extra_cookies=extra_c,
                csrf_token=csrf_val,
                extra_headers=test_case.extra_headers,
                accept=accept,
                has_body=body_bytes is not None,
            )
            intent = RequestIntent(
                method=test_case.method,
                url=url,
                headers=headers,
                body=body_bytes,
            )
            try:
                authorized = self._scope_policy.authorize(intent)
                if self._audit_log is not None:
                    self._audit_log.record(
                        event="bfla_scope_authorize",
                        outcome="allowed",
                        session_id=self._session_id or str(run_id),
                        details={
                            "control": ctrl_type.value,
                            "method": authorized.method,
                            "url": redactor.redact_text(authorized.url),
                        },
                    )
                response = self._transport.send(authorized)
            except PolicyViolation as exc:
                reason = redactor.redact_text(str(exc))
                verdict = VerdictResult(
                    run_id=run_id,
                    status=VerdictStatus.UNRESOLVED,
                    rule_id="BFLA-UNRESOLVED-POLICY-REJECTED",
                    evidence_ids=tuple(i.record.id for i in collected),
                    reason_codes=("POLICY_VIOLATION",),
                    verifier_version=BFLA_VERIFIER_VERSION,
                )
                run = initial_run.model_copy(
                    update={
                        "state": RunState.REJECTED_BY_POLICY,
                        "finished_at": datetime.now(UTC),
                        "final_verdict": VerdictStatus.UNRESOLVED,
                        "failure_reason": reason,
                    }
                )
                return BflaExecutionResult(
                    run=run, evidence_items=tuple(collected), verdict=verdict
                )

            if response.error is not None:
                err_msg = redactor.redact_text(response.error)
                rec = create_evidence_record(
                    run_id=run_id,
                    control_type=ctrl_type,
                    sequence_number=seq,
                    request_method=authorized.method,
                    request_url_redacted=redactor.redact_text(authorized.url),
                    request_headers_redacted=redactor.redact_request_headers(authorized.headers),
                    request_body_digest=req_body_digest,
                    response_status=None,
                    response_headers_redacted={},
                    response_body_location=None,
                    response_body_bytes=None,
                    started_at=response.started_at,
                    duration_ms=response.duration_ms,
                    transport_error=err_msg,
                )
                collected.append(EvidenceItem(record=rec, body_bytes=None))
                verdict = VerdictResult(
                    run_id=run_id,
                    status=VerdictStatus.UNRESOLVED,
                    rule_id="BFLA-UNRESOLVED-TRANSPORT",
                    evidence_ids=tuple(i.record.id for i in collected),
                    reason_codes=(f"TRANSPORT_ERROR_{ctrl_type.value}",),
                    verifier_version=BFLA_VERIFIER_VERSION,
                )
                run = initial_run.model_copy(
                    update={
                        "state": RunState.INCOMPLETE,
                        "finished_at": datetime.now(UTC),
                        "final_verdict": VerdictStatus.UNRESOLVED,
                        "failure_reason": err_msg,
                    }
                )
                return BflaExecutionResult(
                    run=run, evidence_items=tuple(collected), verdict=verdict
                )

            redacted_body: bytes | None = (
                None
                if (response.truncated or response.body is None)
                else redactor.redact_bytes(response.body)
            )
            rec = create_evidence_record(
                run_id=run_id,
                control_type=ctrl_type,
                sequence_number=seq,
                request_method=authorized.method,
                request_url_redacted=redactor.redact_text(authorized.url),
                request_headers_redacted=redactor.redact_request_headers(authorized.headers),
                request_body_digest=req_body_digest,
                response_status=response.status_code,
                response_headers_redacted=redactor.redact_response_headers(response.headers),
                response_body_location=None,
                response_body_bytes=redacted_body,
                response_truncated=response.truncated,
                started_at=response.started_at,
                duration_ms=response.duration_ms,
                transport_error=None,
            )
            collected.append(EvidenceItem(record=rec, body_bytes=redacted_body))

        evidence_tuple = tuple(collected)
        verdict = self._verifier.evaluate(run_id, test_case, evidence_tuple)
        run = initial_run.model_copy(
            update={
                "state": RunState.EVALUATED,
                "finished_at": datetime.now(UTC),
                "final_verdict": verdict.status,
            }
        )
        return BflaExecutionResult(run=run, evidence_items=evidence_tuple, verdict=verdict)


def build_bfla_dry_run_plan(
    test_case: BflaTestCase,
    program_policy: AuthorizedProgramPolicy,
) -> BflaDryRunPlan:
    """Validate live BFLA compatibility without DNS/network and compute SHA-256 approval digest."""
    if test_case.target_mode != "live":
        raise PolicyViolation("Live BFLA dry-run requires target_mode='live'")
    if test_case.target_origin not in program_policy.in_scope_origins:
        raise PolicyViolation(
            f"Target origin {test_case.target_origin!r} is not in program in_scope_origins"
        )
    if test_case.method not in program_policy.allowed_methods and not (
        test_case.allow_state_changing_operation and test_case.canary_resource_attestation
    ):
        raise PolicyViolation(f"Method {test_case.method!r} not allowed by program policy")

    policy_digest = compute_program_policy_digest(program_policy)
    url = render_bfla_url(test_case)
    body = render_bfla_body_bytes(test_case)
    body_digest = None if body is None else sha256_bytes(body)
    semantic_digest = hashlib.sha256(
        json.dumps(
            test_case.model_dump(mode="json", exclude={"id", "created_at"}),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    ).hexdigest()
    approval_digest = hashlib.sha256(
        json.dumps(
            {
                "kind": "bfla",
                "policy_digest": policy_digest,
                "semantic_digest": semantic_digest,
                "method": test_case.method,
                "url": url,
                "body_digest": body_digest,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    ).hexdigest()
    return BflaDryRunPlan(
        program_name=program_policy.program_name,
        program_url=program_policy.program_url,
        researcher_handle=program_policy.researcher_handle,
        policy_digest=policy_digest,
        test_case_name=test_case.name,
        config_digest=compute_bfla_config_digest(test_case),
        target_origin=test_case.target_origin,
        method=test_case.method,
        url=url,
        privileged_role=test_case.privileged_role.role_name,
        low_privilege_role=test_case.low_privilege_role.role_name,
        state_changing=test_case.allow_state_changing_operation,
        canary_attestation=test_case.canary_resource_attestation,
        plan_approval_digest=approval_digest,
    )


def render_bfla_dry_run_plan(plan: BflaDryRunPlan) -> str:
    lines = [
        "=== LIVE BFLA DRY-RUN PLAN (ZERO NETWORK REQUESTS SENT) ===",
        f"Program           : {sanitize_untrusted_text(plan.program_name)} ({plan.program_url})",
        f"Researcher        : {sanitize_untrusted_text(plan.researcher_handle)}",
        f"Policy Digest     : {plan.policy_digest}",
        f"BFLA Case         : {sanitize_untrusted_text(plan.test_case_name)}",
        f"Operation         : {plan.method} {plan.url}",
        f"Roles             : privileged={plan.privileged_role} vs low={plan.low_privilege_role}",
        f"State-Changing    : {plan.state_changing}",
    ]
    if plan.canary_attestation:
        lines.append(
            f"Canary Attestation: {sanitize_untrusted_text(plan.canary_attestation)}"
        )
    lines.extend(
        [
            f"Plan Digest       : {plan.plan_approval_digest}",
            "Planned Controls:",
            f"  [1] PRIVILEGED_POSITIVE      ({plan.privileged_role}) {plan.method} {plan.url}",
            f"  [2] UNAUTHENTICATED          (anonymous) {plan.method} {plan.url}",
            f"  [3] LOW_PRIVILEGE_CROSS_ROLE ({plan.low_privilege_role}) {plan.method} {plan.url}",
            f"To execute: --execute --approve-plan {plan.plan_approval_digest}",
        ]
    )
    return "\n".join(lines) + "\n"


def render_bfla_disclosure_markdown(
    test_case: BflaTestCase,
    result: BflaExecutionResult,
) -> str:
    """Render a triage-ready redacted Markdown report with curl commands for a BFLA run."""
    url = render_bfla_url(test_case)
    body = render_bfla_body_bytes(test_case)
    lines = [
        f"# Responsible Disclosure Report (BFLA) — `{sanitize_untrusted_text(test_case.name)}`",
        "",
        "## Executive Summary",
        "",
        "- **Vulnerability Class:** `Broken Function Level Authorization (BFLA)`",
        f"- **Deterministic Verdict:** `{result.verdict.status.value}` "
        f"(Rule: `{result.verdict.rule_id}`)",
        f"- **Reason Codes:** `{', '.join(result.verdict.reason_codes)}`",
        f"- **Operation:** `{test_case.method} {url}`",
        f"- **Roles:** `{test_case.privileged_role.role_name}` (authorized) vs "
        f"`{test_case.low_privilege_role.role_name}` (unauthorized)",
        f"- **Run ID:** `{result.run.id}` (State: `{result.run.state.value}`)",
        "",
        "## Control Matrix",
        "",
        "| # | Control | Method | Status | Body Structure | Record Digest |",
        "|---|---|---|---|---|---|",
    ]
    for item in result.evidence_items:
        rec = item.record
        st = "ERROR" if rec.response_status is None else str(rec.response_status)
        shape = sanitize_untrusted_text(summarize_json_structure(item.body_bytes))
        lines.append(
            f"| {rec.sequence_number} | `{rec.control_type.value}` | `{rec.request_method}` | "
            f"`{st}` | `{shape}` | `{rec.record_digest}` |"
        )

    body_flag = (
        f" -H 'Content-Type: application/json' --data-raw {shlex.quote(body.decode('utf-8'))}"
        if body is not None
        else ""
    )
    quoted_url = shlex.quote(url)
    lines.extend(
        [
            "",
            "### Redacted `curl` Reproduction",
            "",
            "```bash",
            f"# 1. Privileged baseline ({test_case.privileged_role.role_name})",
            f"curl -i -X {test_case.method} "
            f'-H "Authorization: Bearer ${{{test_case.privileged_role.identity_ref}}}"'
            f"{body_flag} {quoted_url}",
            "# 2. Unauthenticated control",
            f"curl -i -X {test_case.method}{body_flag} {quoted_url}",
            f"# 3. Low-privilege cross-role ({test_case.low_privilege_role.role_name})",
            f"curl -i -X {test_case.method} "
            f'-H "Authorization: Bearer ${{{test_case.low_privilege_role.identity_ref}}}"'
            f"{body_flag} {quoted_url}",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def execute_bfla_live_session(
    *,
    test_case: BflaTestCase,
    program_policy: AuthorizedProgramPolicy,
    data_dir: Path,
    execute: bool = False,
    approved_plan_digest: str | None = None,
    kill_switch_file: Path | None = None,
    env: Mapping[str, str] | None = None,
    dns_resolver: DnsResolver | None = None,
    ip_validator: Callable[[str], bool] | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[BflaDryRunPlan, BflaExecutionResult | None, Path]:
    """Dry-run (default) or execute an approved live BFLA run under Gate 1-7 controls."""
    from cagebounty.config.schema import TestCase
    from cagebounty.policy.live_scope import LiveScopePolicy
    from cagebounty.transport.live_httpx_transport import LiveHttpxTransport

    session_id = str(uuid4())
    audit_path = data_dir / "audit.jsonl"
    audit_log = AuditLog(audit_path)

    plan = build_bfla_dry_run_plan(test_case, program_policy)
    audit_log.record(
        event="bfla_live_dry_run",
        outcome="planned",
        session_id=session_id,
        details={
            "program_name": program_policy.program_name,
            "plan_approval_digest": plan.plan_approval_digest,
            "method": test_case.method,
            "url": plan.url,
        },
    )
    if not execute:
        return plan, None, audit_path

    if not approved_plan_digest or not hmac.compare_digest(
        approved_plan_digest.strip().lower(), plan.plan_approval_digest
    ):
        audit_log.record(
            event="bfla_live_approval_check",
            outcome="rejected",
            session_id=session_id,
            details={"expected_plan_digest": plan.plan_approval_digest},
        )
        raise PolicyViolation(
            "Live BFLA execution requires --approve-plan matching the dry-run Plan Digest "
            f"({plan.plan_approval_digest})"
        )

    # Bind LiveScopePolicy to the exact BFLA origin/path/method
    # (reuses Gate 3 DNS anti-SSRF and Gate 4 rate limits; GET/POST only).
    if test_case.method not in ("GET", "POST"):
        raise PolicyViolation(
            f"Live BFLA transport currently restricts remote execution to GET/POST "
            f"(got {test_case.method!r})"
        )
    proxy_tc = TestCase.model_construct(
        schema_version=3,
        target_mode="live",
        name=test_case.name,
        target_origin=test_case.target_origin,
        allowed_paths=(test_case.operation_path,),
        resource_path_template=test_case.operation_path,
        allowed_methods=(test_case.method,),
        identity_a_ref=test_case.privileged_role.identity_ref,
        identity_b_ref=test_case.low_privilege_role.identity_ref,
        resource_a_id="bfla-priv",
        resource_b_id="bfla-low",
        negative_resource_id="bfla-none",
        marker_a=test_case.privileged_marker,
        marker_b=f"{test_case.privileged_marker}-b",
        auth_profile=test_case.privileged_role.auth_profile,
        query_template=test_case.query_params,
        allow_request_body=test_case.allow_request_body,
        request_body_template=test_case.request_body,
    )
    live_policy = LiveScopePolicy(
        program_policy=program_policy,
        test_case=proxy_tc,
        dns_resolver=dns_resolver,
        ip_validator=ip_validator,
    )
    emergency = EmergencyStopController(kill_switch_file=kill_switch_file)
    with (
        emergency,
        LiveHttpxTransport(
            scope_policy=live_policy,
            ssl_context=True if ssl_context is None else ssl_context,
        ) as transport,
    ):
        result = BflaOrchestrator(
            scope_policy=live_policy,
            transport=transport,
            emergency_stop=emergency,
            audit_log=audit_log,
            session_id=session_id,
        ).execute(test_case, env=env)
    return plan, result, audit_path
