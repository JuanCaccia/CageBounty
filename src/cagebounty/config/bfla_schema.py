"""Dedicated BFLA (Broken Function Level Authorization) configuration schema (Phase 9.4).

Cleanly separated from horizontal BOLA/IDOR TestCase models:
- Models roles (privileged vs low-privilege), target operation, and expected authorization.
- Read-only by default (GET / query POST); state-changing operations (PUT/PATCH/DELETE or
  mutating POST) require explicit double opt-in (allow_state_changing_operation=True plus
  canary_resource_attestation).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from cagebounty.config.graphql import (
    GraphqlFieldAuthContract,
    GraphqlOperation,
    render_graphql_body,
)
from cagebounty.config.schema import (
    MAX_REQUEST_BODY_BYTES,
    AuthProfile,
    AuthScheme,
    JsonPathSegment,
    ResponseMode,
    TargetMode,
    _validate_body_node,
    _validate_json_path_segments,
    validate_extra_headers,
    validate_live_origin,
    validate_path_template,
    validate_query_template,
)

BflaHttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
_MUTATING_METHODS = frozenset({"PUT", "PATCH", "DELETE"})
_ORIGIN_RE = re.compile(r"^http://127\.0\.0\.1:([1-9][0-9]{0,4})$")
_ENV_REF_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_ROLE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,48}$")
_MARKER_AUTH_PREFIX_RE = re.compile(r"^(?:Bearer|Basic|Token)\s+", re.IGNORECASE)
_UNSAFE_TEXT_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u0085\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]"
)
_MAX_BFLA_CONFIG_BYTES = 128 * 1024


class BflaConfigError(ValueError):
    """Raised when a BFLA configuration file cannot be safely loaded or validated."""


class RoleSpec(BaseModel):
    """Role identity declaration referencing runtime-only credentials (never raw secrets)."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    role_name: str
    identity_ref: str
    auth_profile: AuthProfile = Field(default_factory=AuthProfile)

    @field_validator("role_name")
    @classmethod
    def _check_role_name(cls, value: str) -> str:
        if not _ROLE_NAME_RE.fullmatch(value):
            raise ValueError("role_name must match [A-Za-z0-9_.-]{1,48}")
        return value

    @field_validator("identity_ref")
    @classmethod
    def _check_identity_ref(cls, value: str) -> str:
        if not _ENV_REF_RE.fullmatch(value):
            raise ValueError(
                "identity_ref must be an uppercase env var identifier, never a raw credential"
            )
        return value


class BflaContract(BaseModel):
    """Declarative response expectations for deterministic BFLA verification."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    response_mode: ResponseMode = "json_path"
    privileged_marker_json_path: tuple[JsonPathSegment, ...] = ("admin", "marker")
    privileged_expected_status: int = Field(default=200, ge=200, le=299)
    unauthenticated_expected_statuses: tuple[int, ...] = (401, 403)
    denied_expected_statuses: tuple[int, ...] = (401, 403, 404)
    denied_empty_json_path: tuple[JsonPathSegment, ...] | None = None
    denied_empty_root_array: bool = False
    expected_content_type_prefix: str = "application/json"
    error_content_type_prefixes: tuple[str, ...] | None = None
    max_response_bytes: int = Field(default=65536, ge=1024, le=1048576)

    @field_validator("privileged_marker_json_path", mode="before")
    @classmethod
    def _check_marker_path(cls, value: Any) -> Any:
        return _validate_json_path_segments(value, allow_none=False)

    @field_validator("denied_empty_json_path", mode="before")
    @classmethod
    def _check_empty_path(cls, value: Any) -> Any:
        return _validate_json_path_segments(value, allow_none=True)

    @field_validator("unauthenticated_expected_statuses", "denied_expected_statuses")
    @classmethod
    def _check_4xx(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        if not value or any(s < 400 or s > 499 for s in value):
            raise ValueError("Expected unauthenticated/denied statuses must be non-empty HTTP 4xx")
        return value

    @field_validator("expected_content_type_prefix")
    @classmethod
    def _check_ct(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not cleaned or "/" not in cleaned:
            raise ValueError("expected_content_type_prefix must be a valid MIME prefix")
        return cleaned

    @field_validator("error_content_type_prefixes")
    @classmethod
    def _check_err_cts(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if value is None:
            return None
        if not value or len(value) > 8:
            raise ValueError("error_content_type_prefixes must have 1..8 entries")
        cleaned: list[str] = []
        for item in value:
            norm = item.strip().lower()
            if not norm or "/" not in norm or _UNSAFE_TEXT_RE.search(norm) is not None:
                raise ValueError(f"Invalid MIME prefix: {item!r}")
            if norm not in cleaned:
                cleaned.append(norm)
        return tuple(cleaned)

    @model_validator(mode="after")
    def _check_mode_compat(self) -> BflaContract:
        if self.response_mode != "json_path" and (
            self.denied_empty_json_path is not None or self.denied_empty_root_array
        ):
            raise ValueError(
                "denied_empty_json_path / denied_empty_root_array require response_mode='json_path'"
            )
        return self


class BflaTestCase(BaseModel):
    """Validated, immutable vertical access-control (BFLA) test case."""

    __test__: ClassVar[bool] = False
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    test_kind: Literal["bfla"] = "bfla"
    schema_version: Literal[1] = 1
    target_mode: TargetMode = "local"
    id: UUID = Field(default_factory=uuid4)
    name: str = Field(min_length=1, max_length=120)
    target_origin: str
    operation_path: str
    query_params: dict[str, str] | None = None
    method: BflaHttpMethod = "GET"
    allow_request_body: bool = False
    request_body: dict[str, Any] | None = None
    graphql_operation: GraphqlOperation | None = None
    graphql_contract: GraphqlFieldAuthContract | None = None
    allow_state_changing_operation: bool = False
    canary_resource_attestation: str | None = Field(default=None, min_length=12, max_length=256)
    privileged_role: RoleSpec
    low_privilege_role: RoleSpec
    privileged_marker: str = Field(min_length=8, max_length=256)
    extra_headers: dict[str, str] = Field(default_factory=dict)
    bfla_contract: BflaContract = Field(default_factory=BflaContract)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def target_port(self) -> int:
        if self.target_mode == "live":
            _, port = validate_live_origin(self.target_origin)
            return port
        match = _ORIGIN_RE.fullmatch(self.target_origin)
        if match is None:  # pragma: no cover
            raise ValueError("Invalid local target_origin")
        return int(match.group(1))

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        if _UNSAFE_TEXT_RE.search(value) is not None or not value.strip():
            raise ValueError("name must be a non-blank printable string")
        return value.strip()

    @field_validator("operation_path")
    @classmethod
    def _check_op_path(cls, value: str) -> str:
        validated = validate_path_template(value)
        if "{" in validated or "}" in validated:
            raise ValueError("BFLA operation_path must be a concrete path without placeholders")
        return validated

    @field_validator("query_params")
    @classmethod
    def _check_query(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        if value is None:
            return None
        cleaned = validate_query_template(value)
        if any("{resource_id}" in v for v in cleaned.values()):
            raise ValueError("BFLA query_params must not contain '{resource_id}' placeholders")
        return cleaned

    @field_validator("extra_headers")
    @classmethod
    def _check_extra_headers(cls, value: dict[str, str]) -> dict[str, str]:
        return {} if not value else validate_extra_headers(value)

    @field_validator("request_body")
    @classmethod
    def _check_request_body(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        if not isinstance(value, dict) or not value:
            raise ValueError("request_body must be a non-empty JSON object")
        _validate_body_node(value, depth=0, counter=[0], allow_graphql_query=("query" in value))
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
            "utf-8"
        )
        if len(raw) > MAX_REQUEST_BODY_BYTES:
            raise ValueError(f"request_body exceeds {MAX_REQUEST_BODY_BYTES} bytes")
        return value

    @field_validator("privileged_marker")
    @classmethod
    def _check_marker(cls, value: str) -> str:
        if not value.strip() or _UNSAFE_TEXT_RE.search(value) is not None:
            raise ValueError("privileged_marker must be a non-blank printable string")
        if _MARKER_AUTH_PREFIX_RE.match(value.strip()) is not None:
            raise ValueError("privileged_marker must not contain authorization credentials")
        return value

    @field_validator("canary_resource_attestation")
    @classmethod
    def _check_attestation(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.strip() or _UNSAFE_TEXT_RE.search(value) is not None:
            raise ValueError("canary_resource_attestation must be printable text")
        return value.strip()

    @model_validator(mode="before")
    @classmethod
    def _populate_graphql_body(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("graphql_operation") is not None:
            copied = dict(data)
            op_raw = copied["graphql_operation"]
            op = (
                op_raw
                if isinstance(op_raw, GraphqlOperation)
                else GraphqlOperation.model_validate(op_raw)
            )
            if copied.get("request_body") is None:
                copied["request_body"] = render_graphql_body(op)
                copied["allow_request_body"] = True
            return copied
        return data

    @model_validator(mode="after")
    def _check_bfla_invariants(self) -> BflaTestCase:
        if self.target_mode == "live":
            validate_live_origin(self.target_origin)
        elif _ORIGIN_RE.fullmatch(self.target_origin) is None:
            raise ValueError("target_mode='local' requires strictly 'http://127.0.0.1:<port>'")

        if self.privileged_role.role_name.lower() == self.low_privilege_role.role_name.lower():
            raise ValueError("privileged_role and low_privilege_role names must be distinct")
        if self.privileged_role.identity_ref == self.low_privilege_role.identity_ref:
            raise ValueError("privileged_role and low_privilege_role identity_ref must be distinct")

        # Double opt-in guard for state-changing HTTP methods
        if self.method in _MUTATING_METHODS and (
            not self.allow_state_changing_operation or not self.canary_resource_attestation
        ):
            raise ValueError(
                f"State-changing HTTP {self.method} in BFLA requires explicit double opt-in: "
                "allow_state_changing_operation=True AND canary_resource_attestation"
            )
        if self.allow_state_changing_operation and not self.canary_resource_attestation:
            raise ValueError(
                "allow_state_changing_operation=True requires canary_resource_attestation"
            )

        if self.graphql_operation is not None:
            if self.method != "POST":
                raise ValueError("GraphQL BFLA operations require HTTP POST")
            expected_body = render_graphql_body(self.graphql_operation)
            if self.request_body != expected_body:
                raise ValueError(
                    "BFLA request_body must match rendered graphql_operation payload"
                )

        if self.method in ("GET", "DELETE"):
            if self.allow_request_body or self.request_body is not None:
                raise ValueError(f"HTTP {self.method} must not configure request_body")
        else:
            if not self.allow_request_body or self.request_body is None:
                raise ValueError(
                    f"HTTP {self.method} requires allow_request_body=True and request_body"
                )

        return self


def render_bfla_url(test_case: BflaTestCase) -> str:
    """Render canonical URL for a BFLA operation."""
    base = f"{test_case.target_origin}{test_case.operation_path}"
    if not test_case.query_params:
        return base
    query = "&".join(f"{k}={v}" for k, v in sorted(test_case.query_params.items()))
    return f"{base}?{query}"


def render_bfla_body_bytes(test_case: BflaTestCase) -> bytes | None:
    """Render canonical UTF-8 JSON bytes for a BFLA request body if configured."""
    if test_case.request_body is None:
        return None
    return json.dumps(
        test_case.request_body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def compute_bfla_config_digest(test_case: BflaTestCase) -> str:
    """Compute canonical SHA-256 digest over a BflaTestCase."""
    raw = json.dumps(
        test_case.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise BflaConfigError(f"Duplicate JSON key in BFLA config: {k!r}")
        obj[k] = v
    return obj


def _reject_constants(token: str) -> Any:
    raise BflaConfigError(f"Non-standard JSON constant in BFLA config: {token!r}")


def load_bfla_test_case(path: Path) -> BflaTestCase:
    """Safely load and validate a BflaTestCase JSON file (O_NOFOLLOW, bounded size)."""
    if path.is_symlink():
        raise BflaConfigError(f"Refusing symlinked BFLA config file: {path}")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), os.O_RDONLY | nofollow | nonblock)
    except FileNotFoundError as exc:
        raise BflaConfigError(f"BFLA config file not found: {path}") from exc
    except OSError as exc:
        raise BflaConfigError(f"Unable to open BFLA config safely: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BflaConfigError("BFLA config must be a regular file")
        if st.st_size > _MAX_BFLA_CONFIG_BYTES:
            raise BflaConfigError("BFLA config exceeds maximum allowed size")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(_MAX_BFLA_CONFIG_BYTES + 1)
    finally:
        if fd != -1:
            os.close(fd)

    if not data or len(data) > _MAX_BFLA_CONFIG_BYTES:
        raise BflaConfigError("BFLA config is empty or oversized")
    try:
        parsed = json.loads(
            data.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_constants,
        )
    except BflaConfigError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise BflaConfigError(f"Invalid BFLA JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise BflaConfigError("BFLA config root must be a JSON object")
    try:
        return BflaTestCase.model_validate(parsed)
    except ValidationError as exc:
        raise BflaConfigError(f"BFLA config validation failed: {exc}") from exc


def build_bfla_test_case_template(
    *,
    name: str = "Local BFLA admin operation check",
    port: int = 8765,
    target_mode: TargetMode = "local",
    target_origin: str | None = None,
    operation_path: str = "/api/v1/admin/audit-summary",
    method: BflaHttpMethod = "GET",
    privileged_role_name: str = "admin",
    privileged_identity_ref: str = "CAGEBOUNTY_ADMIN_TOKEN",
    low_privilege_role_name: str = "member",
    low_privilege_identity_ref: str = "CAGEBOUNTY_MEMBER_TOKEN",
    auth_scheme: AuthScheme = "bearer",
    auth_header_name: str | None = None,
    auth_cookie_name: str | None = None,
    privileged_marker: str = "SYNTH_ADMIN_AUDIT_MARKER_001",
    privileged_marker_json_path: tuple[JsonPathSegment, ...] = ("admin", "marker"),
    query_params: Mapping[str, str] | None = None,
    request_body: Mapping[str, Any] | None = None,
    allow_state_changing_operation: bool = False,
    canary_resource_attestation: str | None = None,
    extra_headers: Mapping[str, str] | None = None,
    denied_expected_statuses: tuple[int, ...] = (401, 403, 404),
    unauthenticated_expected_statuses: tuple[int, ...] = (401, 403),
    denied_empty_json_path: tuple[JsonPathSegment, ...] | None = None,
    error_content_type_prefixes: tuple[str, ...] | None = None,
    graphql_operation: GraphqlOperation | None = None,
    graphql_contract: GraphqlFieldAuthContract | None = None,
) -> BflaTestCase:
    """Build a strictly validated local or live BflaTestCase template."""
    resolved_origin = (
        target_origin
        if target_mode == "live"
        else (target_origin or f"http://127.0.0.1:{port}")
    )
    if not resolved_origin:
        raise ValueError("target_origin is required for live BFLA test cases")
    effective_body = (
        render_graphql_body(graphql_operation)
        if (graphql_operation is not None and request_body is None)
        else (dict(request_body) if request_body is not None else None)
    )
    profile = AuthProfile(
        scheme=auth_scheme,
        header_name=auth_header_name,
        cookie_name=auth_cookie_name,
    )
    return BflaTestCase(
        target_mode=target_mode,
        name=name,
        target_origin=resolved_origin,
        operation_path=operation_path,
        query_params=dict(query_params) if query_params else None,
        method=method,
        allow_request_body=effective_body is not None,
        request_body=effective_body,
        graphql_operation=graphql_operation,
        graphql_contract=graphql_contract,
        allow_state_changing_operation=allow_state_changing_operation,
        canary_resource_attestation=canary_resource_attestation,
        privileged_role=RoleSpec(
            role_name=privileged_role_name,
            identity_ref=privileged_identity_ref,
            auth_profile=profile,
        ),
        low_privilege_role=RoleSpec(
            role_name=low_privilege_role_name,
            identity_ref=low_privilege_identity_ref,
            auth_profile=profile,
        ),
        privileged_marker=privileged_marker,
        extra_headers=dict(extra_headers or {}),
        bfla_contract=BflaContract(
            privileged_marker_json_path=privileged_marker_json_path,
            unauthenticated_expected_statuses=unauthenticated_expected_statuses,
            denied_expected_statuses=denied_expected_statuses,
            denied_empty_json_path=denied_empty_json_path,
            error_content_type_prefixes=error_content_type_prefixes,
        ),
    )
