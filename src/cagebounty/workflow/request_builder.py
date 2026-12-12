"""Deterministic frozen test-plan and request-intent builders (FR-03, FR-04)."""

from __future__ import annotations

from cagebounty.config.loader import compute_config_digest
from cagebounty.config.schema import TestCase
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
        path = test_case.resource_path_template.replace("{resource_id}", resource_id)
        url = f"{test_case.target_origin}{path}"
        controls.append(
            PlannedControl(
                control_type=control_type,
                sequence_number=seq,
                method=method,
                url=url,
                resource_id=resource_id,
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
) -> RequestIntent:
    """Build an unverified RequestIntent for Identity A (must pass ScopePolicy before send)."""
    return RequestIntent(
        method=control.method,
        url=control.url,
        headers={
            "Authorization": f"Bearer {credentials.secret_a}",
            "Accept": "application/json",
        },
        body=None,
    )
