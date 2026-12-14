"""Sequential multi-case local suite execution and sanitized reporting (ADR-0009)."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from cagebounty.config.schema import TestCase
from cagebounty.evidence.models import RunState
from cagebounty.evidence.store import EvidenceStore
from cagebounty.fixtures.mock_target import LocalMockServer, MockMode, MockTargetConfig
from cagebounty.policy.redaction import (
    MissingCredentialError,
    Redactor,
    load_runtime_credentials,
    sanitize_untrusted_text,
)
from cagebounty.policy.scope import PolicyViolation, ScopePolicy
from cagebounty.transport.httpx_transport import HttpxTransport
from cagebounty.transport.interface import TransportLimits
from cagebounty.verification.verdicts import VerdictStatus
from cagebounty.workflow.orchestrator import IdorOrchestrator


@dataclass(frozen=True, slots=True)
class SuiteCaseResult:
    """Sanitized outcome of a single TestCase within a sequential suite run."""

    case_path: str
    test_case_name: str
    target_origin: str
    method: str
    auth_scheme: str
    run_id: str | None
    state: RunState
    verdict: VerdictStatus
    rule_id: str
    failure_reason: str | None = None


@dataclass(frozen=True, slots=True)
class SuiteExecutionResult:
    """Aggregated deterministic summary of a sequential local test suite."""

    suite_name: str
    total_cases: int
    confirmed_count: int
    disproven_count: int
    unresolved_count: int
    failed_count: int
    incomplete_count: int
    results: tuple[SuiteCaseResult, ...]

    @property
    def exit_code(self) -> int:
        if self.failed_count > 0:
            return 2
        if self.incomplete_count > 0:
            return 1
        return 0


def run_local_suite(
    *,
    suite_name: str,
    cases: Sequence[tuple[Path, TestCase]],
    data_dir: Path,
    authorized_port: int | None = None,
    mock_mode: MockMode | None = None,
    env: Mapping[str, str] | None = None,
) -> SuiteExecutionResult:
    """Execute validated local TestCases strictly sequentially (zero concurrency)."""
    if (authorized_port is None) == (mock_mode is None):
        raise ValueError("Exactly one of authorized_port or mock_mode must be provided")

    case_results: list[SuiteCaseResult] = []
    confirmed = 0
    disproven = 0
    unresolved = 0
    failed = 0
    incomplete = 0

    with EvidenceStore(data_dir) as store:
        for case_path, test_case in cases:
            limits = TransportLimits(
                max_response_bytes=test_case.fixture_contract.max_response_bytes
            )
            method = test_case.allowed_methods[0]
            auth_scheme = test_case.auth_profile.scheme

            if mock_mode is not None:
                try:
                    creds = load_runtime_credentials(
                        test_case.identity_a_ref,
                        test_case.identity_b_ref,
                        env=env,
                        auth_scheme=auth_scheme,
                        extra_cookie_refs=test_case.auth_profile.extra_cookie_refs,
                        csrf_token_ref=test_case.auth_profile.csrf_token_ref,
                    )
                except MissingCredentialError as exc:
                    failed += 1
                    unresolved += 1
                    case_results.append(
                        SuiteCaseResult(
                            case_path=str(case_path),
                            test_case_name=test_case.name,
                            target_origin=test_case.target_origin,
                            method=method,
                            auth_scheme=auth_scheme,
                            run_id=None,
                            state=RunState.FAILED,
                            verdict=VerdictStatus.UNRESOLVED,
                            rule_id="IDOR-UNRESOLVED-MISSING-CREDENTIALS",
                            failure_reason=sanitize_untrusted_text(str(exc)),
                        )
                    )
                    continue

                redactor = Redactor(creds.all_secrets)
                req_cookies = tuple(
                    sorted(
                        [*creds.extra_cookies, *test_case.auth_profile.static_cookies.items()]
                    )
                )
                try:
                    mock_cfg = MockTargetConfig(
                        mode=mock_mode,
                        token_a=creds.secret_a,
                        token_b=creds.secret_b,
                        resource_a_id=test_case.resource_a_id,
                        resource_b_id=test_case.resource_b_id,
                        marker_a=test_case.marker_a,
                        marker_b=test_case.marker_b,
                        port=test_case.target_port,
                        auth_scheme=auth_scheme,
                        auth_header_name=test_case.auth_profile.header_name,
                        auth_cookie_name=test_case.auth_profile.cookie_name,
                        required_extra_headers=tuple(sorted(test_case.extra_headers.items())),
                        required_cookies=req_cookies,
                        required_csrf_header=test_case.auth_profile.csrf_header_name,
                        required_csrf_token=creds.csrf_token,
                    )
                    with LocalMockServer(mock_cfg) as server:
                        policy = ScopePolicy.from_test_case(
                            test_case, authorized_mock_port=server.port
                        )
                        with HttpxTransport(scope_policy=policy, limits=limits) as transport:
                            exec_result = IdorOrchestrator(
                                scope_policy=policy,
                                transport=transport,
                                evidence_store=store,
                            ).execute(test_case, env=env)
                except (OSError, ValueError, PolicyViolation) as exc:
                    failed += 1
                    unresolved += 1
                    case_results.append(
                        SuiteCaseResult(
                            case_path=str(case_path),
                            test_case_name=test_case.name,
                            target_origin=test_case.target_origin,
                            method=method,
                            auth_scheme=auth_scheme,
                            run_id=None,
                            state=RunState.FAILED,
                            verdict=VerdictStatus.UNRESOLVED,
                            rule_id="IDOR-UNRESOLVED-RUNTIME-ERROR",
                            failure_reason=sanitize_untrusted_text(redactor.redact_text(str(exc))),
                        )
                    )
                    continue
            else:
                assert authorized_port is not None
                try:
                    policy = ScopePolicy.from_test_case(
                        test_case, authorized_mock_port=authorized_port
                    )
                except PolicyViolation as exc:
                    failed += 1
                    unresolved += 1
                    case_results.append(
                        SuiteCaseResult(
                            case_path=str(case_path),
                            test_case_name=test_case.name,
                            target_origin=test_case.target_origin,
                            method=method,
                            auth_scheme=auth_scheme,
                            run_id=None,
                            state=RunState.REJECTED_BY_POLICY,
                            verdict=VerdictStatus.UNRESOLVED,
                            rule_id="IDOR-UNRESOLVED-POLICY-REJECTED",
                            failure_reason=sanitize_untrusted_text(str(exc)),
                        )
                    )
                    continue

                with HttpxTransport(scope_policy=policy, limits=limits) as transport:
                    exec_result = IdorOrchestrator(
                        scope_policy=policy,
                        transport=transport,
                        evidence_store=store,
                    ).execute(test_case, env=env)

            status = exec_result.verdict.status
            if status is VerdictStatus.CONFIRMED:
                confirmed += 1
            elif status is VerdictStatus.DISPROVEN:
                disproven += 1
            else:
                unresolved += 1

            if exec_result.run.state in (RunState.FAILED, RunState.REJECTED_BY_POLICY):
                failed += 1
            elif exec_result.run.state is RunState.INCOMPLETE:
                incomplete += 1

            case_results.append(
                SuiteCaseResult(
                    case_path=str(case_path),
                    test_case_name=test_case.name,
                    target_origin=test_case.target_origin,
                    method=method,
                    auth_scheme=auth_scheme,
                    run_id=str(exec_result.run.id),
                    state=exec_result.run.state,
                    verdict=status,
                    rule_id=exec_result.verdict.rule_id,
                    failure_reason=exec_result.run.failure_reason,
                )
            )

    return SuiteExecutionResult(
        suite_name=suite_name,
        total_cases=len(case_results),
        confirmed_count=confirmed,
        disproven_count=disproven,
        unresolved_count=unresolved,
        failed_count=failed,
        incomplete_count=incomplete,
        results=tuple(case_results),
    )


def _md_cell(value: object) -> str:
    return (
        sanitize_untrusted_text(value)
        .replace("|", "\\|")
        .replace("`", "'")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def render_suite_text(result: SuiteExecutionResult) -> str:
    lines = [
        f"Suite          : {sanitize_untrusted_text(result.suite_name)}",
        f"Total Cases    : {result.total_cases}",
        (
            f"Summary        : CONFIRMED={result.confirmed_count} "
            f"DISPROVEN={result.disproven_count} "
            f"UNRESOLVED={result.unresolved_count} "
            f"(failed={result.failed_count}, incomplete={result.incomplete_count})"
        ),
    ]
    for idx, item in enumerate(result.results, start=1):
        run_display = item.run_id or "NONE"
        lines.append(
            f"  [{idx}] {item.verdict.value:<10} {item.state.value:<18} "
            f"{item.method:<4} auth={item.auth_scheme:<6} run={run_display} "
            f"name={sanitize_untrusted_text(item.test_case_name)}"
        )
        if item.failure_reason is not None:
            lines.append(f"      note: {sanitize_untrusted_text(item.failure_reason)}")
    return "\n".join(lines) + "\n"


def render_suite_json(result: SuiteExecutionResult) -> str:
    payload = {
        "suite_name": sanitize_untrusted_text(result.suite_name),
        "total_cases": result.total_cases,
        "confirmed_count": result.confirmed_count,
        "disproven_count": result.disproven_count,
        "unresolved_count": result.unresolved_count,
        "failed_count": result.failed_count,
        "incomplete_count": result.incomplete_count,
        "results": [
            {
                "case_path": sanitize_untrusted_text(item.case_path),
                "test_case_name": sanitize_untrusted_text(item.test_case_name),
                "target_origin": item.target_origin,
                "method": item.method,
                "auth_scheme": item.auth_scheme,
                "run_id": item.run_id,
                "state": item.state.value,
                "verdict": item.verdict.value,
                "rule_id": item.rule_id,
                "failure_reason": (
                    None
                    if item.failure_reason is None
                    else sanitize_untrusted_text(item.failure_reason)
                ),
            }
            for item in result.results
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def render_suite_markdown(result: SuiteExecutionResult) -> str:
    lines = [
        f"# CageBounty Suite Summary — `{_md_cell(result.suite_name)}`",
        "",
        f"- **Total Cases:** `{result.total_cases}`",
        f"- **CONFIRMED:** `{result.confirmed_count}`",
        f"- **DISPROVEN:** `{result.disproven_count}`",
        f"- **UNRESOLVED:** `{result.unresolved_count}` "
        f"(failed=`{result.failed_count}`, incomplete=`{result.incomplete_count}`)",
        "",
        "| # | Test Case | Method | Auth | State | Verdict | Rule ID | Run ID |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for idx, item in enumerate(result.results, start=1):
        lines.append(
            f"| {idx} | `{_md_cell(item.test_case_name)}` | `{item.method}` | "
            f"`{item.auth_scheme}` | `{item.state.value}` | `{item.verdict.value}` | "
            f"`{_md_cell(item.rule_id)}` | `{item.run_id or 'NONE'}` |"
        )
    lines.append("")
    return "\n".join(lines)
