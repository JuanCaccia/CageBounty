"""Deterministic GraphQL envelope and field-level authorization evaluator (Phase 9.5)."""

from __future__ import annotations

from typing import Any

from cagebounty.config.graphql import GraphqlFieldAuthContract
from cagebounty.config.schema import JsonPathSegment


def is_graphql_envelope(parsed: Any) -> bool:
    """Return True if parsed JSON resembles a GraphQL response envelope ({data?, errors?})."""
    if not isinstance(parsed, dict):
        return False
    has_data = "data" in parsed
    has_errors = "errors" in parsed and isinstance(parsed["errors"], list)
    return has_data or has_errors


def _extract_error_entries(parsed: dict[str, Any]) -> list[dict[str, Any]]:
    raw_errors = parsed.get("errors")
    if not isinstance(raw_errors, list):
        return []
    return [entry for entry in raw_errors if isinstance(entry, dict)]


def extract_graphql_error_codes(parsed: dict[str, Any]) -> tuple[str, ...]:
    """Extract normalized upper-case extensions.code values from GraphQL errors."""
    codes: list[str] = []
    for err in _extract_error_entries(parsed):
        ext = err.get("extensions")
        if isinstance(ext, dict):
            raw_code = ext.get("code")
            if isinstance(raw_code, str) and raw_code.strip():
                norm = raw_code.strip().upper()
                if norm not in codes:
                    codes.append(norm)
    return tuple(codes)


def find_fail_closed_graphql_error(
    parsed: dict[str, Any],
    contract: GraphqlFieldAuthContract,
) -> str | None:
    """Return first syntax/validation/input error code that must fail closed to UNRESOLVED."""
    fail_set = set(contract.fail_closed_error_codes)
    for code in extract_graphql_error_codes(parsed):
        if code in fail_set:
            return code
    return None


def _is_path_null_or_empty_under_data(
    parsed: dict[str, Any],
    marker_path: tuple[JsonPathSegment, ...],
) -> bool:
    """Return True if data itself or any prefix along marker_path is null/empty."""
    if "data" not in parsed:
        return True
    data_val = parsed.get("data")
    if data_val is None or data_val == {} or data_val == []:
        return True

    # Walk marker_path starting from parsed root; if any node along the path is None or empty,
    # the protected field is absent/nulled out.
    current: Any = parsed
    for seg in marker_path:
        if isinstance(seg, str):
            if not isinstance(current, dict) or seg not in current:
                return True
            current = current[seg]
        else:
            if not isinstance(current, list) or seg < 0 or seg >= len(current):
                return True
            current = current[seg]
        if current is None or current == [] or current == {}:
            return True
    return False


def _data_relative_path(marker_path: tuple[JsonPathSegment, ...]) -> tuple[JsonPathSegment, ...]:
    if marker_path and marker_path[0] == "data":
        return marker_path[1:]
    return marker_path


def _error_path_matches_target(
    err_path: Any,
    target_rel_path: tuple[JsonPathSegment, ...],
) -> bool:
    """Return True if GraphQL error.path matches target field or one of its ancestors."""
    if not isinstance(err_path, list) or not err_path or not target_rel_path:
        return False
    if len(err_path) > len(target_rel_path):
        return False
    return tuple(err_path) == target_rel_path[: len(err_path)]


def is_graphql_negative_control_valid(
    parsed: Any,
    *,
    marker_path: tuple[JsonPathSegment, ...],
    contract: GraphqlFieldAuthContract,
) -> bool:
    """Validate a GraphQL 200 negative control (nonexistent resource -> null data / NOT_FOUND)."""
    if not is_graphql_envelope(parsed):
        return False
    assert isinstance(parsed, dict)
    if find_fail_closed_graphql_error(parsed, contract) is not None:
        return False
    if not _is_path_null_or_empty_under_data(parsed, marker_path):
        return False

    # Valid if data field/parent is null/empty and either no errors or NOT_FOUND/denied errors
    error_codes = extract_graphql_error_codes(parsed)
    if not error_codes:
        return True
    allowed_codes = set(contract.not_found_error_codes) | set(contract.denied_error_codes)
    return any(code in allowed_codes for code in error_codes)


def evaluate_graphql_field_denial(
    parsed: Any,
    *,
    marker_path: tuple[JsonPathSegment, ...],
    contract: GraphqlFieldAuthContract,
) -> tuple[bool, tuple[str, ...]]:
    """Determine if a GraphQL 200 response deterministically denies access to the target field.

    Returns (denied, reason_codes). Fails closed (denied=False) on query/validation errors
    or when the target field still contains a non-empty value.
    """
    if not is_graphql_envelope(parsed):
        return False, ("GRAPHQL_INVALID_ENVELOPE",)
    assert isinstance(parsed, dict)

    fail_code = find_fail_closed_graphql_error(parsed, contract)
    if fail_code is not None:
        return False, (f"GRAPHQL_FAIL_CLOSED_ERROR_{fail_code}",)

    if not _is_path_null_or_empty_under_data(parsed, marker_path):
        return False, ("GRAPHQL_TARGET_FIELD_NON_EMPTY",)

    denied_codes = set(contract.denied_error_codes)
    rel_target = _data_relative_path(marker_path)
    matched_code = False
    matched_path = False

    for err in _extract_error_entries(parsed):
        ext = err.get("extensions")
        raw_code = ext.get("code") if isinstance(ext, dict) else None
        code = raw_code.strip().upper() if isinstance(raw_code, str) else None
        path_ok = _error_path_matches_target(err.get("path"), rel_target)
        if code in denied_codes:
            matched_code = True
            if path_ok:
                matched_path = True

    if contract.require_matching_error_path:
        if matched_code and matched_path:
            return True, (
                "GRAPHQL_FIELD_NULL_OR_EMPTY",
                "GRAPHQL_DENIED_ERROR_CODE_AND_PATH_MATCHED",
            )
        return False, ("GRAPHQL_ERROR_PATH_MISMATCH",)

    if matched_code:
        reasons = ["GRAPHQL_FIELD_NULL_OR_EMPTY", "GRAPHQL_DENIED_ERROR_CODE_MATCHED"]
        if matched_path:
            reasons.append("GRAPHQL_DENIED_ERROR_PATH_MATCHED")
        return True, tuple(reasons)

    # Without a denied error code, a silent null alone is ambiguous unless explicitly allowed
    # via disproven_empty_json_path; fail closed here.
    return False, ("GRAPHQL_NO_DENIED_ERROR_CODE",)
