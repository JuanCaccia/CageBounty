"""Safe local-only TestCase authoring helpers (Phase 5 & Phase 6, FR-02, FR-09, ADR-0009)."""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Mapping
from typing import Any

from cagebounty.config.schema import (
    AuthProfile,
    AuthScheme,
    FixtureContract,
    HttpMethod,
    JsonPathSegment,
    ResponseMode,
    TestCase,
)
from cagebounty.policy.redaction import contains_unsafe_unicode

_DEFAULT_MARKER_A = "SYNTH_MARKER_A_REPLACE_ME"
_DEFAULT_MARKER_B = "SYNTH_MARKER_B_REPLACE_ME"
_MAX_FIELD_PATH_DEPTH = 16
_MAX_FIELD_PATH_CHARS = 256
_INDEX_SEGMENT_RE = re.compile(r"^\[([0-9]+)\]$")


def parse_json_field_path(dotted: str) -> tuple[JsonPathSegment, ...]:
    """Parse a dot-separated JSON field path with optional '[N]' array index segments.

    Examples:
    - 'resource.marker' -> ('resource', 'marker')
    - 'data.items.[0].secret' -> ('data', 'items', 0, 'secret')
    """
    if not dotted or dotted != dotted.strip() or len(dotted) > _MAX_FIELD_PATH_CHARS:
        raise ValueError(
            f"JSON field path must be 1..{_MAX_FIELD_PATH_CHARS} chars without surrounding spaces"
        )
    if contains_unsafe_unicode(dotted):
        raise ValueError("JSON field path must not contain control or BiDi characters")
    parts = dotted.split(".")
    if len(parts) > _MAX_FIELD_PATH_DEPTH:
        raise ValueError(f"JSON field path exceeds maximum depth of {_MAX_FIELD_PATH_DEPTH}")
    segments: list[JsonPathSegment] = []
    for part in parts:
        if not part or part != part.strip():
            raise ValueError(
                "JSON field path segments must be non-empty without whitespace padding"
            )
        idx_match = _INDEX_SEGMENT_RE.fullmatch(part)
        if idx_match is not None:
            segments.append(int(idx_match.group(1)))
        else:
            segments.append(part)
    return tuple(segments)


def parse_query_params(raw_entries: tuple[str, ...] | list[str]) -> dict[str, str]:
    """Parse CLI '--query-param key=value' pairs into a query_template dictionary."""
    result: dict[str, str] = {}
    for entry in raw_entries:
        if "=" not in entry:
            raise ValueError(f"Query parameter must use 'key=value' format: {entry!r}")
        key, val = entry.split("=", 1)
        if not key or not val:
            raise ValueError(f"Query parameter key and value must be non-empty: {entry!r}")
        if key in result:
            raise ValueError(f"Duplicate query parameter key: {key!r}")
        result[key] = val
    return result


def parse_body_template_json(raw_json: str) -> dict[str, Any]:
    """Parse a CLI '--body-template' JSON object string strictly."""
    try:
        parsed = json.loads(raw_json)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid JSON for body template: {exc}") from exc
    if not isinstance(parsed, dict) or not parsed:
        raise ValueError("Body template must be a non-empty JSON object")
    return parsed


def parse_status_codes(raw: str) -> tuple[int, ...]:
    """Parse a comma-separated list of HTTP status codes (e.g. '400,404')."""
    if not raw or not raw.strip():
        raise ValueError("Status code list must be non-empty (e.g. '400,404')")
    if contains_unsafe_unicode(raw):
        raise ValueError("Status code list must not contain control or BiDi characters")
    codes: list[int] = []
    seen: set[int] = set()
    for part in raw.split(","):
        token = part.strip()
        if not token or not token.isdigit():
            raise ValueError(f"Invalid HTTP status code: {part!r}")
        code = int(token)
        if code < 100 or code > 599:
            raise ValueError(f"HTTP status code out of range (100..599): {code}")
        if code in seen:
            raise ValueError(f"Duplicate HTTP status code: {code}")
        seen.add(code)
        codes.append(code)
    return tuple(codes)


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
    negative_expected_statuses: tuple[int, ...] = (404,),
    disproven_expected_statuses: tuple[int, ...] = (403, 404),
    negative_empty_json_path: str | None = None,
    disproven_empty_json_path: str | None = None,
    method: HttpMethod = "GET",
    auth_scheme: AuthScheme = "bearer",
    auth_header_name: str | None = None,
    auth_cookie_name: str | None = None,
    query_template: Mapping[str, str] | None = None,
    request_body_template: Mapping[str, Any] | None = None,
    response_mode: ResponseMode = "json_path",
    expected_content_type_prefix: str = "application/json",
    schema_version: int | None = None,
) -> TestCase:
    """Build and strictly validate a local-only (127.0.0.1) v1 or v2 TestCase template."""
    if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError("port must be an integer between 1 and 65535")

    parsed_marker_path = parse_json_field_path(marker_json_path)
    parsed_id_path = (
        None if resource_id_json_path is None else parse_json_field_path(resource_id_json_path)
    )
    parsed_neg_empty_path = (
        None
        if negative_empty_json_path is None
        else parse_json_field_path(negative_empty_json_path)
    )
    parsed_disp_empty_path = (
        None
        if disproven_empty_json_path is None
        else parse_json_field_path(disproven_empty_json_path)
    )
    contract = FixtureContract(
        response_mode=response_mode,
        marker_json_path=parsed_marker_path,
        resource_id_json_path=parsed_id_path,
        negative_expected_statuses=negative_expected_statuses,
        disproven_expected_statuses=disproven_expected_statuses,
        negative_empty_json_path=parsed_neg_empty_path,
        disproven_empty_json_path=parsed_disp_empty_path,
        expected_content_type_prefix=expected_content_type_prefix,
    )
    auth_profile = AuthProfile(
        scheme=auth_scheme,
        header_name=auth_header_name,
        cookie_name=auth_cookie_name,
    )

    uses_v2_features = (
        method != "GET"
        or auth_profile != AuthProfile()
        or query_template is not None
        or request_body_template is not None
        or response_mode != "json_path"
        or parsed_neg_empty_path is not None
        or parsed_disp_empty_path is not None
        or any(isinstance(seg, int) for seg in parsed_marker_path)
        or (parsed_id_path is not None and any(isinstance(seg, int) for seg in parsed_id_path))
        or "{resource_id}" not in path_template
    )
    effective_version = (
        schema_version if schema_version is not None else (2 if uses_v2_features else 1)
    )
    if effective_version not in (1, 2):
        raise ValueError("schema_version must be 1 or 2")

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

    payload: dict[str, Any] = {
        "schema_version": effective_version,
        "name": name,
        "target_origin": f"http://127.0.0.1:{port}",
        "allowed_paths": [path_template],
        "resource_path_template": path_template,
        "allowed_methods": [method],
        "identity_a_ref": identity_a_ref,
        "identity_b_ref": identity_b_ref,
        "resource_a_id": resource_a_id,
        "resource_b_id": resource_b_id,
        "negative_resource_id": negative_resource_id,
        "marker_a": resolved_marker_a,
        "marker_b": resolved_marker_b,
        "fixture_contract": contract.model_dump(),
    }
    if effective_version == 2:
        payload["auth_profile"] = auth_profile.model_dump()
        if query_template is not None:
            payload["query_template"] = dict(query_template)
        if request_body_template is not None:
            payload["allow_request_body"] = True
            payload["request_body_template"] = dict(request_body_template)

    return TestCase.model_validate(payload)
