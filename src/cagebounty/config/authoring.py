"""Safe local-only TestCase authoring helpers (Phase 5 & Phase 6, FR-02, FR-09, ADR-0009)."""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Mapping
from typing import Any, Literal

from cagebounty.config.graphql import (
    GraphqlFieldAuthContract,
    GraphqlOperation,
    render_graphql_body,
)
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


def parse_header_entries(raw_entries: tuple[str, ...] | list[str]) -> dict[str, str]:
    """Parse CLI '--extra-header Name: Value' pairs into a dictionary."""
    result: dict[str, str] = {}
    seen_lower: set[str] = set()
    for entry in raw_entries:
        if ":" not in entry:
            raise ValueError(f"Extra header must use 'Name: Value' format: {entry!r}")
        name, val = entry.split(":", 1)
        clean_name = name.strip()
        clean_val = val.strip()
        if not clean_name or not clean_val:
            raise ValueError(f"Extra header name and value must be non-empty: {entry!r}")
        lower = clean_name.lower()
        if lower in seen_lower:
            raise ValueError(f"Duplicate extra header: {clean_name!r}")
        seen_lower.add(lower)
        result[clean_name] = clean_val
    return result


def parse_key_value_pairs(
    raw_entries: tuple[str, ...] | list[str],
    *,
    label: str = "entry",
) -> dict[str, str]:
    """Parse repeatable CLI 'key=value' pairs into a dictionary without duplicates."""
    result: dict[str, str] = {}
    for entry in raw_entries:
        if "=" not in entry:
            raise ValueError(f"{label} must use 'name=value' format: {entry!r}")
        key, val = entry.split("=", 1)
        clean_key = key.strip()
        clean_val = val.strip()
        if not clean_key or not clean_val:
            raise ValueError(f"{label} name and value must be non-empty: {entry!r}")
        if clean_key in result:
            raise ValueError(f"Duplicate {label} name: {clean_key!r}")
        result[clean_key] = clean_val
    return result


def parse_content_types(raw: str) -> tuple[str, ...]:
    """Parse comma-separated MIME prefixes (e.g. 'application/problem+json,text/plain')."""
    if not raw or not raw.strip():
        raise ValueError("Content-type list must be non-empty")
    if contains_unsafe_unicode(raw):
        raise ValueError("Content-type list must not contain control or BiDi characters")
    items: list[str] = []
    for part in raw.split(","):
        cleaned = part.strip().lower()
        if not cleaned or "/" not in cleaned:
            raise ValueError(f"Invalid MIME content type prefix: {part!r}")
        if cleaned not in items:
            items.append(cleaned)
    return tuple(items)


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
    negative_empty_root_array: bool = False,
    disproven_empty_root_array: bool = False,
    array_lookup_path: str | None = None,
    array_lookup_id_field: str | None = None,
    method: HttpMethod = "GET",
    auth_scheme: AuthScheme = "bearer",
    auth_header_name: str | None = None,
    auth_cookie_name: str | None = None,
    extra_cookie_refs: Mapping[str, str] | None = None,
    static_cookies: Mapping[str, str] | None = None,
    csrf_header_name: str | None = None,
    csrf_token_ref: str | None = None,
    extra_headers: Mapping[str, str] | None = None,
    query_template: Mapping[str, str] | None = None,
    request_body_template: Mapping[str, Any] | None = None,
    response_mode: ResponseMode = "json_path",
    expected_content_type_prefix: str = "application/json",
    error_content_type_prefixes: tuple[str, ...] | None = None,
    graphql_operation: GraphqlOperation | None = None,
    graphql_contract: GraphqlFieldAuthContract | None = None,
    target_mode: Literal["local", "live"] = "local",
    target_origin: str | None = None,
    schema_version: int | None = None,
) -> TestCase:
    """Build and strictly validate a local (v1/v2) or live HTTPS (v3) TestCase template."""
    if target_mode == "live":
        if not target_origin:
            raise ValueError("target_mode='live' requires an explicit https:// target_origin")
        resolved_origin = target_origin
    else:
        if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
            raise ValueError("port must be an integer between 1 and 65535")
        resolved_origin = target_origin or f"http://127.0.0.1:{port}"

    effective_body = (
        render_graphql_body(graphql_operation)
        if (graphql_operation is not None and request_body_template is None)
        else request_body_template
    )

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
    parsed_array_lookup_path = (
        None if array_lookup_path is None else parse_json_field_path(array_lookup_path)
    )
    contract = FixtureContract(
        response_mode=response_mode,
        marker_json_path=parsed_marker_path,
        resource_id_json_path=parsed_id_path,
        negative_expected_statuses=negative_expected_statuses,
        disproven_expected_statuses=disproven_expected_statuses,
        negative_empty_json_path=parsed_neg_empty_path,
        disproven_empty_json_path=parsed_disp_empty_path,
        negative_empty_root_array=negative_empty_root_array,
        disproven_empty_root_array=disproven_empty_root_array,
        array_lookup_path=parsed_array_lookup_path,
        array_lookup_id_field=array_lookup_id_field,
        expected_content_type_prefix=expected_content_type_prefix,
        error_content_type_prefixes=error_content_type_prefixes,
    )
    auth_profile = AuthProfile(
        scheme=auth_scheme,
        header_name=auth_header_name,
        cookie_name=auth_cookie_name,
        extra_cookie_refs=dict(extra_cookie_refs or {}),
        static_cookies=dict(static_cookies or {}),
        csrf_header_name=csrf_header_name,
        csrf_token_ref=csrf_token_ref,
    )

    uses_v2_features = (
        method != "GET"
        or auth_profile != AuthProfile()
        or bool(extra_headers)
        or query_template is not None
        or effective_body is not None
        or graphql_operation is not None
        or graphql_contract is not None
        or response_mode != "json_path"
        or parsed_neg_empty_path is not None
        or parsed_disp_empty_path is not None
        or negative_empty_root_array
        or disproven_empty_root_array
        or error_content_type_prefixes is not None
        or array_lookup_id_field is not None
        or parsed_array_lookup_path is not None
        or any(isinstance(seg, int) for seg in parsed_marker_path)
        or (parsed_id_path is not None and any(isinstance(seg, int) for seg in parsed_id_path))
        or "{resource_id}" not in path_template
    )
    if target_mode == "live":
        effective_version = 3 if schema_version is None else schema_version
    else:
        effective_version = (
            schema_version if schema_version is not None else (2 if uses_v2_features else 1)
        )
    if effective_version not in (1, 2, 3):
        raise ValueError("schema_version must be 1, 2, or 3")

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
        "target_mode": target_mode,
        "name": name,
        "target_origin": resolved_origin,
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
    if effective_version >= 2:
        payload["auth_profile"] = auth_profile.model_dump()
        if extra_headers:
            payload["extra_headers"] = dict(extra_headers)
        if query_template is not None:
            payload["query_template"] = dict(query_template)
        if effective_body is not None:
            payload["allow_request_body"] = True
            payload["request_body_template"] = dict(effective_body)
        if graphql_operation is not None:
            payload["graphql_operation"] = graphql_operation.model_dump()
        if graphql_contract is not None:
            payload["graphql_contract"] = graphql_contract.model_dump()

    return TestCase.model_validate(payload)


def _is_unreviewed_placeholder_marker(marker: str) -> bool:
    return (
        marker in (_DEFAULT_MARKER_A, _DEFAULT_MARKER_B)
        or marker.endswith("_REPLACE_ME")
        or marker.startswith("SYNTH_MARKER_A_")
        or marker.startswith("SYNTH_MARKER_B_")
    )


def promote_draft_to_live(
    draft: TestCase,
    *,
    target_origin: str,
    program_policy: Any,
    acknowledge_markers_reviewed: bool = False,
) -> TestCase:
    """Promote a reviewed local TestCase draft to a policy-validated schema_version=3 live case."""
    from cagebounty.policy.live_scope import AuthorizedProgramPolicy, LiveScopePolicy

    if not isinstance(program_policy, AuthorizedProgramPolicy):
        raise ValueError("promote_draft_to_live requires a validated AuthorizedProgramPolicy")
    if not acknowledge_markers_reviewed and (
        _is_unreviewed_placeholder_marker(draft.marker_a)
        or _is_unreviewed_placeholder_marker(draft.marker_b)
    ):
        raise ValueError(
            "Draft still contains auto-generated/placeholder markers; review and set real "
            "synthetic test-account markers (or pass --acknowledge-markers-reviewed) before "
            "promoting to live."
        )

    raw = draft.model_dump(mode="python")
    raw["schema_version"] = 3
    raw["target_mode"] = "live"
    raw["target_origin"] = target_origin
    live_tc = TestCase.model_validate(raw)
    # Fail-closed static validation against AuthorizedProgramPolicy (zero DNS/network).
    LiveScopePolicy(program_policy=program_policy, test_case=live_tc)
    return live_tc
