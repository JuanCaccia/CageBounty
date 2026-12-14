"""Versioned, strict test-case configuration schema (FR-02, ADR-0002, ADR-0003, ADR-0009)."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, ClassVar, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_ORIGIN_RE = re.compile(r"^http://127\.0\.0\.1:([1-9][0-9]{0,4})$")
_ENV_REF_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SAFE_PATH_SEGMENT_RE = re.compile(r"^(?:\{resource_id\}|[A-Za-z0-9._~-]+)$")
_SAFE_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_SAFE_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SAFE_QUERY_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SAFE_QUERY_STATIC_VALUE_RE = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")
_MARKER_AUTH_PREFIX_RE = re.compile(r"^(?:Bearer|Basic|Token)\s+", re.IGNORECASE)
_MARKER_UNSAFE_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u0085\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]"
)

MAX_REQUEST_BODY_BYTES = 16 * 1024  # 16 KiB hard bound on opt-in POST JSON bodies
_MAX_QUERY_PARAMS = 16
_MAX_BODY_DEPTH = 8
_MAX_BODY_NODES = 64

# Headers forbidden as custom auth headers (routing/smuggling + always-unredacted safe headers).
_FORBIDDEN_AUTH_HEADER_NAMES = frozenset(
    {
        "accept",
        "accept-encoding",
        "connection",
        "content-length",
        "content-type",
        "cookie",
        "forwarded",
        "host",
        "keep-alive",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "user-agent",
        "x-forwarded-host",
        "x-http-method-override",
        "x-method-override",
    }
)

HttpMethod = Literal["GET", "POST"]
AuthScheme = Literal["bearer", "header", "cookie"]
ResponseMode = Literal["json_path", "text_exact"]
JsonPathSegment = str | int


def validate_path_template(path: str) -> str:
    if not path or not path.startswith("/"):
        raise ValueError("Path must start with '/'")
    if any(ch in path for ch in ("\\", "?", "#", " ", "\t", "\r", "\n")) or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in path
    ):
        raise ValueError("Path contains forbidden characters")
    if "//" in path:
        raise ValueError("Path must not contain empty segments ('//')")
    segments = path.split("/")[1:]
    if not segments or any(seg == "" for seg in segments):
        raise ValueError("Path must not be root-only or end with a trailing slash")
    for seg in segments:
        if seg in (".", ".."):
            raise ValueError("Path traversal segments ('.', '..') are forbidden")
        if not _SAFE_PATH_SEGMENT_RE.fullmatch(seg):
            raise ValueError("Unsupported characters in path segment")
    return path


def validate_query_template(query_template: Mapping[str, str]) -> dict[str, str]:
    """Validate and canonically sort a deterministic query_template mapping."""
    if not isinstance(query_template, Mapping) or not query_template:
        raise ValueError("query_template must be a non-empty object")
    if len(query_template) > _MAX_QUERY_PARAMS:
        raise ValueError(f"query_template exceeds maximum of {_MAX_QUERY_PARAMS} parameters")
    cleaned: dict[str, str] = {}
    for raw_key, raw_val in query_template.items():
        if not isinstance(raw_key, str) or not isinstance(raw_val, str):
            raise ValueError("query_template keys and values must be strings")
        if not _SAFE_QUERY_KEY_RE.fullmatch(raw_key):
            raise ValueError(f"Invalid query_template key: {raw_key!r}")
        if raw_val != "{resource_id}" and not _SAFE_QUERY_STATIC_VALUE_RE.fullmatch(raw_val):
            raise ValueError(
                "query_template values must be '{resource_id}' or safe ASCII unreserved characters"
            )
        if _MARKER_AUTH_PREFIX_RE.match(raw_val) is not None:
            raise ValueError("query_template must not embed authorization credentials")
        cleaned[raw_key] = raw_val
    return dict(sorted(cleaned.items()))


def _validate_body_node(node: Any, *, depth: int, counter: list[int]) -> bool:
    """Validate a JSON template node recursively; return True if '{resource_id}' appears."""
    if depth > _MAX_BODY_DEPTH:
        raise ValueError(f"request_body_template exceeds maximum nesting depth ({_MAX_BODY_DEPTH})")
    counter[0] += 1
    if counter[0] > _MAX_BODY_NODES:
        raise ValueError(f"request_body_template exceeds maximum node count ({_MAX_BODY_NODES})")

    if node is None or isinstance(node, (bool, int)):
        return False
    if isinstance(node, float):
        if not math.isfinite(node):
            raise ValueError("request_body_template must not contain NaN or Infinity")
        return False
    if isinstance(node, str):
        if _MARKER_UNSAFE_RE.search(node) is not None:
            raise ValueError("request_body_template strings must not contain control/BiDi chars")
        if _MARKER_AUTH_PREFIX_RE.match(node.strip()) is not None:
            raise ValueError("request_body_template must not embed authorization credentials")
        return "{resource_id}" in node
    if isinstance(node, list):
        has_placeholder = False
        for item in node:
            if _validate_body_node(item, depth=depth + 1, counter=counter):
                has_placeholder = True
        return has_placeholder
    if isinstance(node, dict):
        has_placeholder = False
        for key, value in node.items():
            if not isinstance(key, str) or not key or len(key) > 64:
                raise ValueError("request_body_template keys must be 1..64 char strings")
            if _MARKER_UNSAFE_RE.search(key) is not None:
                raise ValueError("request_body_template keys must not contain control/BiDi chars")
            if "{resource_id}" in key:
                raise ValueError("request_body_template keys must not contain '{resource_id}'")
            if _validate_body_node(value, depth=depth + 1, counter=counter):
                has_placeholder = True
        return has_placeholder
    raise ValueError(f"Unsupported value type in request_body_template: {type(node).__name__}")


def _substitute_body_node(node: Any, resource_id: str) -> Any:
    if isinstance(node, str):
        return node.replace("{resource_id}", resource_id)
    if isinstance(node, list):
        return [_substitute_body_node(item, resource_id) for item in node]
    if isinstance(node, dict):
        return {k: _substitute_body_node(v, resource_id) for k, v in node.items()}
    return node


def render_canonical_query(
    query_template: Mapping[str, str] | None,
    resource_id: str,
) -> str:
    """Render a deterministic ASCII query string (without leading '?') for resource_id."""
    if not query_template:
        return ""
    if not _RESOURCE_ID_RE.fullmatch(resource_id):
        raise ValueError("resource_id must match [A-Za-z0-9_-]{1,64}")
    pairs = [
        f"{key}={val.replace('{resource_id}', resource_id)}"
        for key, val in sorted(query_template.items())
    ]
    return "&".join(pairs)


def render_canonical_url(
    target_origin: str,
    path_template: str,
    query_template: Mapping[str, str] | None,
    resource_id: str,
) -> str:
    """Render canonical target URL combining origin, path template, and optional query template."""
    if not _RESOURCE_ID_RE.fullmatch(resource_id):
        raise ValueError("resource_id must match [A-Za-z0-9_-]{1,64}")
    path = path_template.replace("{resource_id}", resource_id)
    query = render_canonical_query(query_template, resource_id)
    if query:
        return f"{target_origin}{path}?{query}"
    return f"{target_origin}{path}"


def render_request_body_bytes(
    body_template: Mapping[str, Any],
    resource_id: str,
) -> bytes:
    """Render canonical UTF-8 JSON bytes for a validated request_body_template."""
    if not _RESOURCE_ID_RE.fullmatch(resource_id):
        raise ValueError("resource_id must match [A-Za-z0-9_-]{1,64}")
    substituted = _substitute_body_node(dict(body_template), resource_id)
    encoded = json.dumps(
        substituted,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    if len(encoded) > MAX_REQUEST_BODY_BYTES:
        raise ValueError(
            f"Rendered request body exceeds maximum allowed size ({MAX_REQUEST_BODY_BYTES} bytes)"
        )
    return encoded


def _validate_json_path_segments(raw: Any, *, allow_none: bool) -> Any:
    if raw is None:
        if allow_none:
            return None
        raise ValueError("JSON path must not be None")
    if not isinstance(raw, (list, tuple)) or not raw:
        raise ValueError("JSON path must be a non-empty sequence of field names or array indices")
    result: list[str | int] = []
    for part in raw:
        if type(part) is bool:
            raise ValueError("JSON path segments must not be booleans")
        if type(part) is int:
            if part < 0:
                raise ValueError("JSON path array indices must be non-negative integers")
            result.append(part)
        elif type(part) is str:
            if not part or not part.strip():
                raise ValueError("JSON path field names must be non-empty strings")
            result.append(part)
        else:
            raise ValueError("JSON path segments must be strings or non-negative integers")
    return tuple(result)


class AuthProfile(BaseModel):
    """Runtime-only authentication header/cookie shape (never stores credentials)."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    scheme: AuthScheme = "bearer"
    header_name: str | None = None
    cookie_name: str | None = None

    @model_validator(mode="after")
    def _check_scheme_fields(self) -> AuthProfile:
        if self.scheme == "bearer":
            if self.header_name is not None or self.cookie_name is not None:
                raise ValueError(
                    "AuthProfile with scheme='bearer' must not set header_name or cookie_name"
                )
        elif self.scheme == "header":
            if self.header_name is None or self.cookie_name is not None:
                raise ValueError(
                    "AuthProfile with scheme='header' requires header_name and no cookie_name"
                )
            if not _SAFE_HEADER_NAME_RE.fullmatch(self.header_name):
                raise ValueError(f"Invalid auth header_name: {self.header_name!r}")
            if self.header_name.lower() in _FORBIDDEN_AUTH_HEADER_NAMES:
                raise ValueError(
                    f"Header {self.header_name!r} is forbidden as a custom auth header_name"
                )
        elif self.scheme == "cookie":
            if self.cookie_name is None or self.header_name is not None:
                raise ValueError(
                    "AuthProfile with scheme='cookie' requires cookie_name and no header_name"
                )
            if not _SAFE_COOKIE_NAME_RE.fullmatch(self.cookie_name):
                raise ValueError(f"Invalid auth cookie_name: {self.cookie_name!r}")
        return self


class FixtureContract(BaseModel):
    """Declarative response expectations distinguishing CONFIRMED, DISPROVEN, and UNRESOLVED."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    response_mode: ResponseMode = "json_path"
    marker_json_path: tuple[JsonPathSegment, ...] = ("resource", "marker")
    resource_id_json_path: tuple[JsonPathSegment, ...] | None = ("resource", "id")
    positive_expected_status: int = Field(default=200, ge=200, le=299)
    negative_expected_statuses: tuple[int, ...] = (404,)
    disproven_expected_statuses: tuple[int, ...] = (403, 404)
    negative_empty_json_path: tuple[JsonPathSegment, ...] | None = None
    disproven_empty_json_path: tuple[JsonPathSegment, ...] | None = None
    cross_identity_confirmed_status: int = Field(default=200, ge=200, le=299)
    expected_content_type_prefix: str = "application/json"
    max_response_bytes: int = Field(default=65536, ge=1024, le=1048576)

    @field_validator("marker_json_path", mode="before")
    @classmethod
    def _check_marker_path(cls, value: Any) -> Any:
        return _validate_json_path_segments(value, allow_none=False)

    @field_validator(
        "resource_id_json_path",
        "negative_empty_json_path",
        "disproven_empty_json_path",
        mode="before",
    )
    @classmethod
    def _check_optional_json_paths(cls, value: Any) -> Any:
        return _validate_json_path_segments(value, allow_none=True)

    @field_validator("negative_expected_statuses", "disproven_expected_statuses")
    @classmethod
    def _check_client_error_statuses(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        if not value:
            raise ValueError("Expected status list must not be empty")
        if any(status < 400 or status > 499 for status in value):
            raise ValueError("Expected non-disclosure/negative statuses must be HTTP 4xx")
        return value

    @field_validator("expected_content_type_prefix")
    @classmethod
    def _check_content_type(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not cleaned or "/" not in cleaned:
            raise ValueError("expected_content_type_prefix must be a valid MIME prefix")
        return cleaned

    @model_validator(mode="after")
    def _check_empty_path_mode_compatibility(self) -> FixtureContract:
        if self.response_mode != "json_path" and (
            self.negative_empty_json_path is not None
            or self.disproven_empty_json_path is not None
        ):
            raise ValueError(
                "negative_empty_json_path / disproven_empty_json_path require "
                "response_mode='json_path'"
            )
        return self


_LIVE_ORIGIN_RE = re.compile(
    r"^https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)"
    r"(?::([1-9][0-9]{0,4}))?$"
)
_FORBIDDEN_LIVE_TLDS = (".local", ".localhost", ".internal", ".home.arpa", ".localdomain")
TargetMode = Literal["local", "live"]


def validate_live_origin(origin: str) -> tuple[str, int]:
    """Validate a strict HTTPS public hostname origin (no wildcards, IPs, localhost, or HTTP)."""
    if not isinstance(origin, str) or not origin.isascii() or origin != origin.lower():
        raise ValueError(
            "Live origin must be lowercase ASCII 'https://<hostname>[:<port>]' "
            "(no wildcards, IP literals, userinfo, paths, or plain http)"
        )
    match = _LIVE_ORIGIN_RE.fullmatch(origin)
    if match is None:
        raise ValueError(
            "Live origin must be strictly 'https://<public-hostname>[:<port>]' "
            "(no wildcards, localhost, IP literals, userinfo, paths, or plain http)"
        )
    hostname = match.group(1)
    if len(hostname) > 253:
        raise ValueError("Live hostname exceeds maximum DNS length (253)")
    # Reject numeric IPv4 literals disguised as dotted labels (e.g. 127.0.0.1 or 1.2.3.4)
    if all(label.isdigit() for label in hostname.split(".")):
        raise ValueError("Live origin must use a DNS hostname, never a raw IP literal")
    if hostname == "localhost" or any(hostname.endswith(tld) for tld in _FORBIDDEN_LIVE_TLDS):
        raise ValueError(f"Forbidden local/internal hostname in live origin: {hostname!r}")
    port = int(match.group(2)) if match.group(2) is not None else 443
    if port < 1 or port > 65535:
        raise ValueError("Live origin port must be between 1 and 65535")
    return hostname, port


class TestCase(BaseModel):
    """Validated, immutable IDOR test case (v1/v2 local-only; v3 opt-in live HTTPS)."""

    __test__: ClassVar[bool] = False
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    schema_version: Literal[1, 2, 3]
    target_mode: TargetMode = "local"
    id: UUID = Field(default_factory=uuid4)
    name: str = Field(min_length=1, max_length=120)
    target_origin: str
    allowed_paths: tuple[str, ...] = Field(min_length=1)
    resource_path_template: str
    allowed_methods: tuple[HttpMethod, ...] = Field(min_length=1)
    identity_a_ref: str
    identity_b_ref: str
    resource_a_id: str
    resource_b_id: str
    negative_resource_id: str
    marker_a: str = Field(min_length=8, max_length=256)
    marker_b: str = Field(min_length=8, max_length=256)
    auth_profile: AuthProfile = Field(default_factory=AuthProfile)
    query_template: dict[str, str] | None = None
    allow_request_body: bool = False
    request_body_template: dict[str, Any] | None = None
    fixture_contract: FixtureContract = Field(default_factory=FixtureContract)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def target_port(self) -> int:
        if self.target_mode == "live":
            _, port = validate_live_origin(self.target_origin)
            return port
        match = _ORIGIN_RE.fullmatch(self.target_origin)
        if match is None:  # pragma: no cover - guarded by validator
            raise ValueError("Invalid target_origin")
        return int(match.group(1))

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("name must not contain control characters")
        stripped = value.strip()
        if not stripped:
            raise ValueError("name must not be blank")
        return stripped

    @field_validator("target_origin")
    @classmethod
    def _check_target_origin(cls, value: str) -> str:
        if _ORIGIN_RE.fullmatch(value) is not None:
            match = _ORIGIN_RE.fullmatch(value)
            assert match is not None
            port = int(match.group(1))
            if port < 1 or port > 65535:
                raise ValueError("target_origin port must be between 1 and 65535")
            return value
        # Live HTTPS origins are validated further against schema_version==3 & target_mode=='live'
        validate_live_origin(value)
        return value

    @field_validator("allowed_paths")
    @classmethod
    def _check_allowed_paths(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(validate_path_template(p) for p in value)

    @field_validator("resource_path_template")
    @classmethod
    def _check_resource_path_template(cls, value: str) -> str:
        return validate_path_template(value)

    @field_validator("query_template")
    @classmethod
    def _check_query_template(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        if value is None:
            return None
        return validate_query_template(value)

    @field_validator("request_body_template")
    @classmethod
    def _check_request_body_template(
        cls, value: dict[str, Any] | None
    ) -> dict[str, Any] | None:
        if value is None:
            return None
        if not isinstance(value, dict) or not value:
            raise ValueError("request_body_template must be a non-empty JSON object")
        _validate_body_node(value, depth=0, counter=[0])
        serialized = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
        if len(serialized) > MAX_REQUEST_BODY_BYTES:
            raise ValueError(
                f"request_body_template exceeds maximum size ({MAX_REQUEST_BODY_BYTES} bytes)"
            )
        return value

    @field_validator("identity_a_ref", "identity_b_ref")
    @classmethod
    def _check_identity_ref(cls, value: str) -> str:
        if not _ENV_REF_RE.fullmatch(value):
            raise ValueError(
                "Identity reference must be an environment variable identifier "
                "(uppercase letters, digits, underscores), never a raw credential"
            )
        return value

    @field_validator("resource_a_id", "resource_b_id", "negative_resource_id")
    @classmethod
    def _check_resource_id(cls, value: str) -> str:
        if not _RESOURCE_ID_RE.fullmatch(value):
            raise ValueError("Resource ID must match [A-Za-z0-9_-]{1,64}")
        return value

    @field_validator("marker_a", "marker_b")
    @classmethod
    def _check_marker(cls, value: str) -> str:
        if not value.strip() or _MARKER_UNSAFE_RE.search(value) is not None:
            raise ValueError("Marker must be a non-blank printable synthetic string")
        if _MARKER_AUTH_PREFIX_RE.match(value.strip()) is not None:
            raise ValueError("Marker must be a synthetic value, never an authorization credential")
        return value

    @model_validator(mode="after")
    def _check_cross_field_invariants(self) -> TestCase:
        if self.resource_path_template not in self.allowed_paths:
            raise ValueError("resource_path_template must be listed in allowed_paths")
        if self.identity_a_ref == self.identity_b_ref:
            raise ValueError("identity_a_ref and identity_b_ref must be distinct")
        resource_ids = {self.resource_a_id, self.resource_b_id, self.negative_resource_id}
        if len(resource_ids) != 3:
            raise ValueError(
                "resource_a_id, resource_b_id, and negative_resource_id must be distinct"
            )
        if self.marker_a == self.marker_b:
            raise ValueError("marker_a and marker_b must be distinct")

        unique_methods = set(self.allowed_methods)
        if len(unique_methods) != 1:
            raise ValueError("TestCase allowed_methods must declare a single deterministic method")
        method = self.allowed_methods[0]

        if self.schema_version in (1, 2):
            if self.target_mode != "local":
                raise ValueError("target_mode='live' requires schema_version=3")
            if _ORIGIN_RE.fullmatch(self.target_origin) is None:
                raise ValueError(
                    "Local target_origin must be strictly 'http://127.0.0.1:<port>' "
                    "(no hostnames, localhost, IPv6, userinfo, paths, or https)"
                )
        else:
            # schema_version == 3
            if self.target_mode == "live":
                validate_live_origin(self.target_origin)
            elif _ORIGIN_RE.fullmatch(self.target_origin) is None:
                raise ValueError(
                    "target_mode='local' requires strictly 'http://127.0.0.1:<port>'"
                )

        if self.schema_version == 1:
            if method != "GET":
                raise ValueError("schema_version=1 only permits HTTP GET")
            if "{resource_id}" not in self.resource_path_template:
                raise ValueError("resource_path_template must include '{resource_id}'")
            if self.auth_profile != AuthProfile():
                raise ValueError("auth_profile requires schema_version=2")
            if self.query_template is not None:
                raise ValueError("query_template requires schema_version=2")
            if self.allow_request_body or self.request_body_template is not None:
                raise ValueError("request_body_template requires schema_version=2")
            if self.fixture_contract.response_mode != "json_path":
                raise ValueError("response_mode='text_exact' requires schema_version=2")
            if (
                self.fixture_contract.negative_empty_json_path is not None
                or self.fixture_contract.disproven_empty_json_path is not None
            ):
                raise ValueError(
                    "negative_empty_json_path / disproven_empty_json_path require schema_version=2"
                )
            if any(isinstance(seg, int) for seg in self.fixture_contract.marker_json_path) or (
                self.fixture_contract.resource_id_json_path is not None
                and any(
                    isinstance(seg, int)
                    for seg in self.fixture_contract.resource_id_json_path
                )
            ):
                raise ValueError("Integer JSON array indices require schema_version=2")
            return self

        # schema_version in (2, 3) invariants
        if method == "POST":
            if not self.allow_request_body or self.request_body_template is None:
                raise ValueError(
                    "HTTP POST requires allow_request_body=True and a non-empty "
                    "request_body_template"
                )
        else:
            if self.allow_request_body or self.request_body_template is not None:
                raise ValueError("GET test cases must not set allow_request_body or body template")

        has_in_path = "{resource_id}" in self.resource_path_template
        has_in_query = self.query_template is not None and any(
            val == "{resource_id}" for val in self.query_template.values()
        )
        has_in_body = (
            self.request_body_template is not None
            and _validate_body_node(self.request_body_template, depth=0, counter=[0])
        )
        if not (has_in_path or has_in_query or has_in_body):
            raise ValueError(
                "'{resource_id}' placeholder must appear in resource_path_template, "
                "query_template, or request_body_template"
            )

        if self.request_body_template is not None:
            # Verify rendered bodies for all three resource IDs remain within MAX_REQUEST_BODY_BYTES
            for rid in (self.resource_a_id, self.resource_b_id, self.negative_resource_id):
                render_request_body_bytes(self.request_body_template, rid)

        return self


class TestSuiteManifest(BaseModel):
    """Validated local test-suite manifest referencing ordered TestCase JSON files."""

    __test__: ClassVar[bool] = False
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    schema_version: Literal[1] = 1
    name: str = Field(min_length=1, max_length=120)
    test_cases: tuple[str, ...] = Field(min_length=1, max_length=64)

    @field_validator("name")
    @classmethod
    def _check_suite_name(cls, value: str) -> str:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("Suite name must not contain control characters")
        stripped = value.strip()
        if not stripped:
            raise ValueError("Suite name must not be blank")
        return stripped

    @field_validator("test_cases")
    @classmethod
    def _check_case_entries(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        cleaned: list[str] = []
        for entry in value:
            if not entry or not entry.strip() or _MARKER_UNSAFE_RE.search(entry) is not None:
                raise ValueError("Each suite test_cases entry must be a safe non-empty file path")
            cleaned.append(entry.strip())
        return tuple(cleaned)
