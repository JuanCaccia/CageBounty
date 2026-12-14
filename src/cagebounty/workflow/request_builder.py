"""Deterministic frozen test-plan and request-intent builders (FR-03, FR-04, ADR-0009)."""

from __future__ import annotations

from collections.abc import Mapping

from cagebounty.config.loader import compute_config_digest
from cagebounty.config.schema import (
    AuthProfile,
    TestCase,
    render_canonical_url,
    render_request_body_bytes,
)
from cagebounty.evidence.models import ControlType
from cagebounty.policy.redaction import RuntimeCredentials
from cagebounty.policy.scope import RequestIntent
from cagebounty.workflow.models import PlannedControl, TestPlan


def build_test_plan(test_case: TestCase) -> TestPlan:
    """Freeze the fixed three-control test plan from a validated TestCase."""
    method = test_case.allowed_methods[0]
    control_specs = (
        (1, ControlType.POSITIVE, test_case.resource_a_id),
        (2, ControlType.NEGATIVE, test_case.negative_resource_id),
        (3, ControlType.CROSS_IDENTITY, test_case.resource_b_id),
    )
    controls: list[PlannedControl] = []
    for seq, control_type, resource_id in control_specs:
        url = render_canonical_url(
            test_case.target_origin,
            test_case.resource_path_template,
            test_case.query_template,
            resource_id,
        )
        body = (
            render_request_body_bytes(test_case.request_body_template, resource_id)
            if test_case.request_body_template is not None
            else None
        )
        controls.append(
            PlannedControl(
                control_type=control_type,
                sequence_number=seq,
                method=method,
                url=url,
                resource_id=resource_id,
                body=body,
            )
        )
    return TestPlan(
        test_case_id=test_case.id,
        config_digest=compute_config_digest(test_case),
        target_origin=test_case.target_origin,
        controls=tuple(controls),
    )


def build_request_intent(
    control: PlannedControl,
    credentials: RuntimeCredentials,
    *,
    auth_profile: AuthProfile | None = None,
    extra_headers: Mapping[str, str] | None = None,
    accept: str = "application/json",
) -> RequestIntent:
    """Build an unverified RequestIntent for Identity A (must pass ScopePolicy before send)."""
    profile = AuthProfile() if auth_profile is None else auth_profile
    headers: dict[str, str] = {"Accept": accept}

    if extra_headers:
        for name, value in sorted(extra_headers.items()):
            headers[name] = value

    if profile.scheme == "bearer":
        headers["Authorization"] = f"Bearer {credentials.secret_a}"
    elif profile.scheme == "header":
        assert profile.header_name is not None
        headers[profile.header_name] = credentials.secret_a

    # Assemble deterministic Cookie header when primary cookie, extra runtime cookies, or
    # static UI cookies are declared.
    cookie_pairs: dict[str, str] = {}
    if profile.scheme == "cookie":
        assert profile.cookie_name is not None
        cookie_pairs[profile.cookie_name] = credentials.secret_a
    for c_name, c_val in credentials.extra_cookies:
        cookie_pairs[c_name] = c_val
    for c_name, c_val in profile.static_cookies.items():
        cookie_pairs[c_name] = c_val
    if cookie_pairs:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in sorted(cookie_pairs.items()))

    if profile.csrf_header_name is not None and credentials.csrf_token is not None:
        headers[profile.csrf_header_name] = credentials.csrf_token

    if control.body is not None:
        headers["Content-Type"] = "application/json"

    return RequestIntent(
        method=control.method,
        url=control.url,
        headers=headers,
        body=control.body,
    )
