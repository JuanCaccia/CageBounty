"""Safe local-only TestCase authoring helpers (Phase 5, FR-02, FR-09)."""

from __future__ import annotations

import secrets

from cagebounty.config.schema import FixtureContract, TestCase
from cagebounty.policy.redaction import contains_unsafe_unicode

_DEFAULT_MARKER_A = "SYNTH_MARKER_A_REPLACE_ME"
_DEFAULT_MARKER_B = "SYNTH_MARKER_B_REPLACE_ME"
_MAX_FIELD_PATH_DEPTH = 16
_MAX_FIELD_PATH_CHARS = 256


def parse_json_field_path(dotted: str) -> tuple[str, ...]:
    """Parse a dot-separated JSON object field path (e.g. 'resource.marker')."""
    if not dotted or dotted != dotted.strip() or len(dotted) > _MAX_FIELD_PATH_CHARS:
        raise ValueError(
            f"JSON field path must be 1..{_MAX_FIELD_PATH_CHARS} chars without surrounding spaces"
        )
    if contains_unsafe_unicode(dotted):
        raise ValueError("JSON field path must not contain control or BiDi characters")
    parts = dotted.split(".")
    if len(parts) > _MAX_FIELD_PATH_DEPTH:
        raise ValueError(f"JSON field path exceeds maximum depth of {_MAX_FIELD_PATH_DEPTH}")
    if any(not part or part != part.strip() for part in parts):
        raise ValueError("JSON field path segments must be non-empty without whitespace padding")
    return tuple(parts)


def generate_synthetic_marker(label: str) -> str:
    """Generate a unique, clearly synthetic marker string (never real personal data)."""
    cleaned = "".join(ch for ch in label.upper() if ch.isalnum() or ch == "_")[:16] or "ID"
    return f"SYNTH_MARKER_{cleaned}_{secrets.token_hex(6).upper()}"


def build_test_case_template(
    *,
    name: str = "Local mock IDOR test case",
    port: int = 8765,
    path_template: str = "/api/v1/resources/{resource_id}",
    identity_a_ref: str = "CAGEBOUNTY_TOKEN_A",
    identity_b_ref: str = "CAGEBOUNTY_TOKEN_B",
    resource_a_id: str = "resource-a",
    resource_b_id: str = "resource-b",
    negative_resource_id: str = "resource-nonexistent",
    marker_a: str | None = None,
    marker_b: str | None = None,
    generate_markers: bool = False,
    marker_json_path: str = "resource.marker",
    resource_id_json_path: str | None = "resource.id",
) -> TestCase:
    """Build and strictly validate a local-only (127.0.0.1) MVP TestCase template."""
    if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError("port must be an integer between 1 and 65535")

    parsed_marker_path = parse_json_field_path(marker_json_path)
    parsed_id_path = (
        None if resource_id_json_path is None else parse_json_field_path(resource_id_json_path)
    )
    contract = FixtureContract(
        marker_json_path=parsed_marker_path,
        resource_id_json_path=parsed_id_path,
    )

    resolved_marker_a = (
        marker_a
        if marker_a is not None
        else (generate_synthetic_marker("A") if generate_markers else _DEFAULT_MARKER_A)
    )
    resolved_marker_b = (
        marker_b
        if marker_b is not None
        else (generate_synthetic_marker("B") if generate_markers else _DEFAULT_MARKER_B)
    )

    return TestCase.model_validate(
        {
            "schema_version": 1,
            "name": name,
            "target_origin": f"http://127.0.0.1:{port}",
            "allowed_paths": [path_template],
            "resource_path_template": path_template,
            "allowed_methods": ["GET"],
            "identity_a_ref": identity_a_ref,
            "identity_b_ref": identity_b_ref,
            "resource_a_id": resource_a_id,
            "resource_b_id": resource_b_id,
            "negative_resource_id": negative_resource_id,
            "marker_a": resolved_marker_a,
            "marker_b": resolved_marker_b,
            "fixture_contract": contract.model_dump(),
        }
    )
