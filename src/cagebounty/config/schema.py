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

from cagebounty.config.graphql import (
    GraphqlFieldAuthContract,
    GraphqlOperation,
    render_graphql_body,
)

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
_MAX_EXTRA_HEADERS = 16
_MAX_EXTRA_HEADER_VALUE_CHARS = 512
_MAX_EXTRA_COOKIES = 16
_MAX_ERROR_CONTENT_TYPES = 8
_SAFE_STATIC_COOKIE_VALUE_RE = re.compile(r"^[A-Za-z0-9._~:/+-]{1,128}$")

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
        "set-cookie",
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

# Headers forbidden in non-secret extra_headers (must use AuthProfile / runtime env refs).
_FORBIDDEN_EXTRA_HEADER_NAMES = _FORBIDDEN_AUTH_HEADER_NAMES | frozenset(
    {
        "api-key",
        "apikey",
        "authorization",
        "csrf-token",
        "x-access-token",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-session-id",
        "x-session-token",
        "x-xsrf-token",
    }
)

# Cookie name substrings that must never be stored in static_cookies (use runtime cookie_refs).
_SENSITIVE_COOKIE_NAME_HINTS = (
    "session",
    "sid",
    "token",
    "jwt",
    "auth",
    "csrf",
    "xsrf",
    "secret",
    "apikey",
    "api_key",
    "pass",
    "cred",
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


_MULTILINE_SAFE_UNSAFE_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u0085\u061c\u200e\u200f"
    r"\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]"
)


def _validate_body_node(
    node: Any,
    *,
    depth: int,
    counter: list[int],
    allow_graphql_query: bool = False,
) -> bool:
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
        unsafe_re = _MULTILINE_SAFE_UNSAFE_RE if allow_graphql_query else _MARKER_UNSAFE_RE
        if unsafe_re.search(node) is not None:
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
            allow_ml = allow_graphql_query and depth == 0 and key == "query"
            if _validate_body_node(
                value, depth=depth + 1, counter=counter, allow_graphql_query=allow_ml
            ):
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


def validate_extra_headers(raw_headers: Mapping[str, str]) -> dict[str, str]:
    """Validate non-secret auxiliary request headers (rejects hop-by-hop and auth headers)."""
    if not isinstance(raw_headers, Mapping):
        raise ValueError("extra_headers must be an object mapping header names to string values")
    if len(raw_headers) > _MAX_EXTRA_HEADERS:
        raise ValueError(f"extra_headers exceeds maximum of {_MAX_EXTRA_HEADERS} headers")
    cleaned: dict[str, str] = {}
    seen_lower: set[str] = set()
    for raw_name, raw_val in raw_headers.items():
        if not isinstance(raw_name, str) or not isinstance(raw_val, str):
            raise ValueError("extra_headers names and values must be strings")
        name = raw_name.strip()
        val = raw_val.strip()
        if not _SAFE_HEADER_NAME_RE.fullmatch(name):
            raise ValueError(f"Invalid extra_headers name: {raw_name!r}")
        lower = name.lower()
        if lower in seen_lower:
            raise ValueError(f"Duplicate header name in extra_headers: {name!r}")
        seen_lower.add(lower)
        if lower in _FORBIDDEN_EXTRA_HEADER_NAMES:
            raise ValueError(
                f"Header {name!r} is forbidden in non-secret extra_headers "
                "(use AuthProfile runtime references for credentials/CSRF/cookies)"
            )
        if not val or len(val) > _MAX_EXTRA_HEADER_VALUE_CHARS:
            raise ValueError(
                f"extra_headers value for {name!r} must be 1..{_MAX_EXTRA_HEADER_VALUE_CHARS} chars"
            )
        if any(ord(ch) < 32 or ord(ch) >= 127 for ch in val) or _MARKER_UNSAFE_RE.search(val):
            raise ValueError(f"extra_headers value for {name!r} contains forbidden characters")
        if _MARKER_AUTH_PREFIX_RE.match(val) is not None:
            raise ValueError(
                f"extra_headers value for {name!r} must not embed authorization credentials"
            )
        cleaned[name] = val
    return dict(sorted(cleaned.items()))


class AuthProfile(BaseModel):
    """Runtime-only authentication header/cookie/CSRF shape (never stores credentials)."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    scheme: AuthScheme = "bearer"
    header_name: str | None = None
    cookie_name: str | None = None
    extra_cookie_refs: dict[str, str] = Field(default_factory=dict)
    static_cookies: dict[str, str] = Field(default_factory=dict)
    csrf_header_name: str | None = None
    csrf_token_ref: str | None = None

    @property
    def declared_cookie_names(self) -> tuple[str, ...]:
        """Sorted unique cookie names explicitly authorized by this AuthProfile."""
        names: set[str] = set()
        if self.cookie_name is not None:
            names.add(self.cookie_name)
        names.update(self.extra_cookie_refs.keys())
        names.update(self.static_cookies.keys())
        return tuple(sorted(names))

    @field_validator("extra_cookie_refs")
    @classmethod
    def _check_extra_cookie_refs(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > _MAX_EXTRA_COOKIES:
            raise ValueError(f"extra_cookie_refs exceeds maximum of {_MAX_EXTRA_COOKIES} cookies")
        cleaned: dict[str, str] = {}
        for raw_name, raw_env in value.items():
            if not _SAFE_COOKIE_NAME_RE.fullmatch(raw_name):
                raise ValueError(f"Invalid cookie name in extra_cookie_refs: {raw_name!r}")
            if not _ENV_REF_RE.fullmatch(raw_env):
                raise ValueError(
                    f"extra_cookie_refs[{raw_name!r}] must be an uppercase env var identifier, "
                    "never a raw cookie value"
                )
            cleaned[raw_name] = raw_env
        return dict(sorted(cleaned.items()))

    @field_validator("static_cookies")
    @classmethod
    def _check_static_cookies(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > _MAX_EXTRA_COOKIES:
            raise ValueError(f"static_cookies exceeds maximum of {_MAX_EXTRA_COOKIES} cookies")
        cleaned: dict[str, str] = {}
        for raw_name, raw_val in value.items():
            if not _SAFE_COOKIE_NAME_RE.fullmatch(raw_name):
                raise ValueError(f"Invalid cookie name in static_cookies: {raw_name!r}")
            lower_name = raw_name.lower()
            if any(hint in lower_name for hint in _SENSITIVE_COOKIE_NAME_HINTS):
                raise ValueError(
                    f"Sensitive cookie {raw_name!r} must not be stored in static_cookies; "
                    "use cookie_name or extra_cookie_refs with a runtime env var"
                )
            if not _SAFE_STATIC_COOKIE_VALUE_RE.fullmatch(raw_val):
                raise ValueError(f"Invalid static_cookies value for {raw_name!r}")
            if _MARKER_AUTH_PREFIX_RE.match(raw_val) is not None:
                raise ValueError(f"static_cookies[{raw_name!r}] must not contain credentials")
            cleaned[raw_name] = raw_val
        return dict(sorted(cleaned.items()))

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

        # Cookie name collisions across primary cookie, extra_cookie_refs, and static_cookies
        if self.cookie_name is not None:
            if self.cookie_name in self.extra_cookie_refs:
                raise ValueError(
                    f"Cookie {self.cookie_name!r} must not appear in both cookie_name and "
                    "extra_cookie_refs"
                )
            if self.cookie_name in self.static_cookies:
                raise ValueError(
                    f"Cookie {self.cookie_name!r} must not appear in both cookie_name and "
                    "static_cookies"
                )
        overlap = set(self.extra_cookie_refs) & set(self.static_cookies)
        if overlap:
            raise ValueError(
                f"Cookies cannot appear in both extra_cookie_refs and static_cookies: "
                f"{sorted(overlap)!r}"
            )
        if len(self.declared_cookie_names) > _MAX_EXTRA_COOKIES:
            raise ValueError(f"Total declared cookies exceeds maximum of {_MAX_EXTRA_COOKIES}")

        # CSRF header + runtime token ref pair
        if (self.csrf_header_name is None) != (self.csrf_token_ref is None):
            raise ValueError("csrf_header_name and csrf_token_ref must be set together")
        if self.csrf_header_name is not None and self.csrf_token_ref is not None:
            if not _SAFE_HEADER_NAME_RE.fullmatch(self.csrf_header_name):
                raise ValueError(f"Invalid csrf_header_name: {self.csrf_header_name!r}")
            lower_csrf = self.csrf_header_name.lower()
            if lower_csrf in _FORBIDDEN_AUTH_HEADER_NAMES or lower_csrf == "authorization":
                raise ValueError(
                    f"Header {self.csrf_header_name!r} is forbidden as csrf_header_name"
                )
            if self.header_name is not None and lower_csrf == self.header_name.lower():
                raise ValueError("csrf_header_name must not collide with auth header_name")
            if not _ENV_REF_RE.fullmatch(self.csrf_token_ref):
                raise ValueError(
                    "csrf_token_ref must be an uppercase env var identifier, never a raw token"
                )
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
    negative_empty_root_array: bool = False
    disproven_empty_root_array: bool = False
    array_lookup_path: tuple[JsonPathSegment, ...] | None = None
    array_lookup_id_field: str | None = None
    cross_identity_confirmed_status: int = Field(default=200, ge=200, le=299)
    expected_content_type_prefix: str = "application/json"
    error_content_type_prefixes: tuple[str, ...] | None = None
    max_response_bytes: int = Field(default=65536, ge=1024, le=1048576)

    @field_validator("marker_json_path", mode="before")
    @classmethod
    def _check_marker_path(cls, value: Any) -> Any:
        return _validate_json_path_segments(value, allow_none=False)

    @field_validator(
        "resource_id_json_path",
        "negative_empty_json_path",
        "disproven_empty_json_path",
        "array_lookup_path",
        mode="before",
    )
    @classmethod
    def _check_optional_json_paths(cls, value: Any) -> Any:
        return _validate_json_path_segments(value, allow_none=True)

    @field_validator("array_lookup_id_field")
    @classmethod
    def _check_array_lookup_id_field(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if (
            not value
            or value != value.strip()
            or len(value) > 64
            or _MARKER_UNSAFE_RE.search(value) is not None
        ):
            raise ValueError("array_lookup_id_field must be a safe 1..64 char field name")
        return value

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

    @field_validator("error_content_type_prefixes")
    @classmethod
    def _check_error_content_types(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if value is None:
            return None
        if not value or len(value) > _MAX_ERROR_CONTENT_TYPES:
            raise ValueError(
                f"error_content_type_prefixes must have 1..{_MAX_ERROR_CONTENT_TYPES} MIME prefixes"
            )
        cleaned: list[str] = []
        for item in value:
            norm = item.strip().lower()
            if not norm or "/" not in norm or _MARKER_UNSAFE_RE.search(norm) is not None:
                raise ValueError(f"Invalid MIME prefix in error_content_type_prefixes: {item!r}")
            if norm not in cleaned:
                cleaned.append(norm)
        return tuple(cleaned)

    @model_validator(mode="after")
    def _check_empty_path_mode_compatibility(self) -> FixtureContract:
        if self.response_mode != "json_path" and (
            self.negative_empty_json_path is not None
            or self.disproven_empty_json_path is not None
            or self.negative_empty_root_array
            or self.disproven_empty_root_array
            or self.array_lookup_id_field is not None
            or self.array_lookup_path is not None
        ):
            raise ValueError(
                "JSON empty-path, empty-root-array, and array-lookup contract options require "
                "response_mode='json_path'"
            )
        if self.array_lookup_path is not None and self.array_lookup_id_field is None:
            raise ValueError("array_lookup_path requires array_lookup_id_field")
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
    extra_headers: dict[str, str] = Field(default_factory=dict)
    query_template: dict[str, str] | None = None
    allow_request_body: bool = False
    request_body_template: dict[str, Any] | None = None
    graphql_operation: GraphqlOperation | None = None
    graphql_contract: GraphqlFieldAuthContract | None = None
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

    @field_validator("extra_headers")
    @classmethod
    def _check_extra_headers(cls, value: dict[str, str]) -> dict[str, str]:
        if not value:
            return {}
        return validate_extra_headers(value)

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
        _validate_body_node(value, depth=0, counter=[0], allow_graphql_query=("query" in value))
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
            if copied.get("request_body_template") is None:
                copied["request_body_template"] = render_graphql_body(op)
                copied["allow_request_body"] = True
            return copied
        return data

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

        # Prevent extra_headers from colliding with auth_profile headers
        extra_lower = {k.lower() for k in self.extra_headers}
        if (
            self.auth_profile.header_name is not None
            and self.auth_profile.header_name.lower() in extra_lower
        ):
            raise ValueError("extra_headers must not collide with auth_profile.header_name")
        if (
            self.auth_profile.csrf_header_name is not None
            and self.auth_profile.csrf_header_name.lower() in extra_lower
        ):
            raise ValueError("extra_headers must not collide with auth_profile.csrf_header_name")

        # Prevent primary identity refs from being reused as CSRF or auxiliary cookie refs
        primary_refs = {self.identity_a_ref, self.identity_b_ref}
        if self.auth_profile.csrf_token_ref in primary_refs:
            raise ValueError(
                "auth_profile.csrf_token_ref must be distinct from identity_a_ref/identity_b_ref"
            )
        for c_name, c_env in self.auth_profile.extra_cookie_refs.items():
            if c_env in primary_refs:
                raise ValueError(
                    f"auth_profile.extra_cookie_refs[{c_name!r}] must be distinct from "
                    "identity_a_ref/identity_b_ref"
                )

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
            if self.extra_headers:
                raise ValueError("extra_headers requires schema_version=2")
            if self.query_template is not None:
                raise ValueError("query_template requires schema_version=2")
            if self.allow_request_body or self.request_body_template is not None:
                raise ValueError("request_body_template requires schema_version=2")
            if self.graphql_operation is not None or self.graphql_contract is not None:
                raise ValueError("GraphQL options require schema_version=2 or 3")
            if self.fixture_contract.response_mode != "json_path":
                raise ValueError("response_mode='text_exact' requires schema_version=2")
            if (
                self.fixture_contract.negative_empty_json_path is not None
                or self.fixture_contract.disproven_empty_json_path is not None
                or self.fixture_contract.negative_empty_root_array
                or self.fixture_contract.disproven_empty_root_array
                or self.fixture_contract.error_content_type_prefixes is not None
                or self.fixture_contract.array_lookup_id_field is not None
                or self.fixture_contract.array_lookup_path is not None
            ):
                raise ValueError(
                    "Extended FixtureContract options require schema_version=2"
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
        if self.graphql_operation is not None:
            if method != "POST":
                raise ValueError("GraphQL TestCases require HTTP POST")
            expected_gql_body = render_graphql_body(self.graphql_operation)
            if self.request_body_template != expected_gql_body:
                raise ValueError(
                    "request_body_template must match rendered graphql_operation payload"
                )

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
        has_in_body = self.request_body_template is not None and _validate_body_node(
            self.request_body_template,
            depth=0,
            counter=[0],
            allow_graphql_query=(self.graphql_operation is not None),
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
