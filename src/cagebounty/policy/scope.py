"""Mandatory Local Scope Guard: strictly 127.0.0.1 + exact port + zero DNS (ADR-0002, ADR-0009)."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from cagebounty.config.schema import (
    MAX_REQUEST_BODY_BYTES,
    TestCase,
    validate_path_template,
    validate_query_template,
)

_STRICT_LOCAL_URL_RE = re.compile(
    r"^http://127\.0\.0\.1:([1-9][0-9]{0,4})(/[^\s?#\\]*)(?:\?([^\s#\\]*))?$"
)
_RESOURCE_ID_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SAFE_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_SINGLE_AUTH_COOKIE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}=[^\s;,]{4,}$")
_COOKIE_PAIR_RE = re.compile(r"^([A-Za-z0-9_.-]{1,64})=([^\s;,]{1,512})$")
_MAX_COOKIE_PAIRS = 16
_FORBIDDEN_REQUEST_HEADERS = frozenset(
    {
        "host",
        "proxy-authorization",
        "x-forwarded-host",
        "forwarded",
        "content-length",
        "transfer-encoding",
        "connection",
        "upgrade",
        "te",
        "trailer",
        "keep-alive",
        "x-http-method-override",
        "x-method-override",
        "accept-encoding",
    }
)


class PolicyViolation(ValueError):  # noqa: N818 - exact name from ARCHITECTURE.md
    """Raised when a request intent violates Scope Guard invariants (fail-closed)."""


@dataclass(frozen=True, slots=True)
class RequestIntent:
    """Unverified request intent submitted to ScopePolicy.authorize().

    Headers and body are excluded from repr/str to prevent runtime credential leakage.
    """

    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict, repr=False)
    body: bytes | None = field(default=None, repr=False)

    def __str__(self) -> str:
        header_names = tuple(self.headers.keys()) if isinstance(self.headers, Mapping) else ()
        return (
            f"RequestIntent(method={self.method!r}, url={self.url!r}, "
            f"header_names={header_names!r})"
        )


@dataclass(frozen=True, slots=True)
class AuthorizedRequest:
    """Immutable request approved by ScopePolicy or LiveScopePolicy; only this may reach Transport.

    Headers and body are excluded from repr/str to prevent runtime credential leakage.
    """

    method: str
    scheme: str
    host: str
    port: int
    path: str
    url: str
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    _policy_token: object = field(repr=False, compare=False)
    query: str = ""
    body: bytes | None = field(default=None, repr=False)
    pinned_ip: str | None = None

    def __str__(self) -> str:
        header_names = tuple(name for name, _ in self.headers)
        return (
            f"AuthorizedRequest(method={self.method!r}, url={self.url!r}, "
            f"header_names={header_names!r})"
        )


def _match_path_template(template: str, path: str) -> bool:
    template_segments = template.split("/")[1:]
    path_segments = path.split("/")[1:]
    if len(template_segments) != len(path_segments):
        return False
    for t_seg, p_seg in zip(template_segments, path_segments, strict=True):
        if t_seg == "{resource_id}":
            if not _RESOURCE_ID_SEGMENT_RE.fullmatch(p_seg):
                return False
        elif t_seg != p_seg:
            return False
    return True


def _match_query_template(template: Mapping[str, str] | None, query: str) -> bool:
    if template is None:
        return query == ""
    if not query or "%" in query:
        return False
    expected_items = sorted(template.items())
    parts = query.split("&")
    if len(parts) != len(expected_items):
        return False
    for part, (exp_key, exp_val) in zip(parts, expected_items, strict=True):
        if "=" not in part:
            return False
        actual_key, actual_val = part.split("=", 1)
        if actual_key != exp_key:
            return False
        if exp_val == "{resource_id}":
            if not _RESOURCE_ID_SEGMENT_RE.fullmatch(actual_val):
                return False
        elif actual_val != exp_val:
            return False
    return True


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise PolicyViolation("Request JSON body must not contain duplicate keys")
        obj[key] = value
    return obj


def _reject_json_constants(token: str) -> Any:
    raise PolicyViolation(f"Request JSON body must not contain non-standard constant: {token!r}")


def _validate_post_json_body(body: object, *, max_bytes: int) -> bytes:
    if not isinstance(body, bytes) or not body:
        raise PolicyViolation("Authorized POST requests require a non-empty UTF-8 JSON body")
    if len(body) > max_bytes:
        raise PolicyViolation(f"Request body exceeds maximum allowed size ({max_bytes} bytes)")
    try:
        text = body.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise PolicyViolation("Request body must be valid UTF-8") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constants,
        )
    except PolicyViolation:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise PolicyViolation("Request body must be a valid JSON object") from exc
    if not isinstance(parsed, dict):
        raise PolicyViolation("Request JSON body root must be a JSON object")
    return body


def _validate_cookie_header(
    raw_value: str,
    allowed_cookie_names: frozenset[str] | None,
) -> None:
    if allowed_cookie_names is None:
        if _SINGLE_AUTH_COOKIE_RE.fullmatch(raw_value) is None:
            raise PolicyViolation("Cookie header must be a single 'name=value' auth cookie")
        return

    parts = raw_value.split("; ")
    if not parts or len(parts) > _MAX_COOKIE_PAIRS:
        raise PolicyViolation("Cookie header contains invalid number of cookie pairs")
    seen_names: set[str] = set()
    for part in parts:
        match = _COOKIE_PAIR_RE.fullmatch(part)
        if match is None:
            raise PolicyViolation("Malformed cookie pair in Cookie header")
        c_name = match.group(1)
        if c_name in seen_names:
            raise PolicyViolation(f"Duplicate cookie name in Cookie header: {c_name!r}")
        if c_name not in allowed_cookie_names:
            raise PolicyViolation(f"Undeclared cookie {c_name!r} is not permitted by policy")
        seen_names.add(c_name)


def _validate_and_freeze_headers(
    headers: Mapping[str, str],
    *,
    allowed_cookie_names: frozenset[str] | None = None,
) -> tuple[tuple[str, str], ...]:
    if not isinstance(headers, Mapping):
        raise PolicyViolation("Request headers must be a mapping")
    frozen: list[tuple[str, str]] = []
    seen_lower: set[str] = set()
    for raw_name, raw_value in headers.items():
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            raise PolicyViolation("Header names and values must be strings")
        if not _SAFE_HEADER_NAME_RE.fullmatch(raw_name):
            raise PolicyViolation(f"Invalid header name: {raw_name!r}")
        lower_name = raw_name.lower()
        if lower_name in seen_lower:
            raise PolicyViolation(f"Duplicate request header is not permitted: {raw_name!r}")
        seen_lower.add(lower_name)
        if lower_name in _FORBIDDEN_REQUEST_HEADERS:
            raise PolicyViolation(f"Header {raw_name!r} cannot be set on local requests")
        if any((ord(ch) < 32 and ch != "\t") or ord(ch) >= 127 for ch in raw_value):
            raise PolicyViolation(
                f"Forbidden control or non-ASCII characters in header {raw_name!r}"
            )
        if lower_name == "cookie":
            _validate_cookie_header(raw_value, allowed_cookie_names)
        frozen.append((raw_name, raw_value))
    return tuple(frozen)


_BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})
_BFLA_OPT_IN_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})


class ScopePolicy:
    """Fail-closed local policy authorizing exclusively http://127.0.0.1:<authorized_port>."""

    def __init__(
        self,
        *,
        authorized_port: int,
        allowed_paths: tuple[str, ...],
        allowed_methods: tuple[str, ...] = ("GET",),
        allowed_query_template: Mapping[str, str] | None = None,
        allow_request_body: bool = False,
        allow_state_changing_methods: bool = False,
        max_request_body_bytes: int = MAX_REQUEST_BODY_BYTES,
        allowed_cookie_names: tuple[str, ...] | None = None,
    ) -> None:
        if (
            isinstance(authorized_port, bool)
            or not isinstance(authorized_port, int)
            or authorized_port < 1
            or authorized_port > 65535
        ):
            raise PolicyViolation("authorized_port must be an integer between 1 and 65535")
        if not allowed_paths:
            raise PolicyViolation("allowed_paths must not be empty")
        try:
            validated_paths = tuple(validate_path_template(p) for p in allowed_paths)
        except (TypeError, ValueError) as exc:
            raise PolicyViolation(f"Invalid allowed_paths entry: {exc}") from exc
        permitted_set = _BFLA_OPT_IN_METHODS if allow_state_changing_methods else {"GET", "POST"}
        if not allowed_methods or any(m not in permitted_set for m in allowed_methods):
            raise PolicyViolation("Local ScopePolicy only permits HTTP GET or opt-in POST")
        if any(m in _BODY_METHODS for m in allowed_methods) and not allow_request_body:
            raise PolicyViolation("HTTP POST/PUT/PATCH requires explicit allow_request_body=True")
        if allow_request_body and not any(m in _BODY_METHODS for m in allowed_methods):
            raise PolicyViolation(
                "allow_request_body=True requires POST/PUT/PATCH in allowed_methods"
            )
        if (
            isinstance(max_request_body_bytes, bool)
            or not isinstance(max_request_body_bytes, int)
            or max_request_body_bytes < 2
            or max_request_body_bytes > MAX_REQUEST_BODY_BYTES
        ):
            raise PolicyViolation(
                f"max_request_body_bytes must be between 2 and {MAX_REQUEST_BODY_BYTES}"
            )

        validated_query: dict[str, str] | None = None
        if allowed_query_template is not None:
            try:
                validated_query = validate_query_template(allowed_query_template)
            except (TypeError, ValueError) as exc:
                raise PolicyViolation(f"Invalid allowed_query_template: {exc}") from exc

        self._authorized_port = authorized_port
        self._allowed_paths = validated_paths
        self._allowed_methods = tuple(allowed_methods)
        self._allowed_query_template = validated_query
        self._allow_request_body = allow_request_body
        self._max_request_body_bytes = max_request_body_bytes
        self._allowed_cookie_names: frozenset[str] | None = (
            frozenset(allowed_cookie_names) if allowed_cookie_names else None
        )
        self._token = object()

    @classmethod
    def from_test_case(
        cls,
        test_case: TestCase,
        *,
        authorized_mock_port: int,
    ) -> ScopePolicy:
        """Bind local policy to a validated local TestCase and runtime-authorized local port."""
        if test_case.target_mode != "local":
            raise PolicyViolation(
                "Local ScopePolicy refuses target_mode='live'; use LiveScopePolicy + run-live"
            )
        if (
            isinstance(authorized_mock_port, bool)
            or not isinstance(authorized_mock_port, int)
            or test_case.target_port != authorized_mock_port
        ):
            raise PolicyViolation(
                f"TestCase port {test_case.target_port} does not match "
                f"authorized mock target port {authorized_mock_port!r}"
            )
        declared_cookies = (
            test_case.auth_profile.declared_cookie_names
            if hasattr(test_case.auth_profile, "declared_cookie_names")
            else ()
        )
        return cls(
            authorized_port=authorized_mock_port,
            allowed_paths=test_case.allowed_paths,
            allowed_methods=test_case.allowed_methods,
            allowed_query_template=test_case.query_template,
            allow_request_body=test_case.allow_request_body,
            allowed_cookie_names=declared_cookies or None,
        )

    @property
    def authorized_port(self) -> int:
        return self._authorized_port

    def is_authorized_request(self, request: object) -> bool:
        """Verify token provenance and re-check all canonical invariants (defense-in-depth)."""
        if not isinstance(request, AuthorizedRequest):
            return False
        base_url = f"http://127.0.0.1:{self._authorized_port}{request.path}"
        expected_url = f"{base_url}?{request.query}" if request.query else base_url
        body_ok = (
            request.body is None
            if request.method in ("GET", "DELETE")
            else (
                self._allow_request_body
                and isinstance(request.body, bytes)
                and 0 < len(request.body) <= self._max_request_body_bytes
            )
        )
        return (
            request._policy_token is self._token
            and request.method in self._allowed_methods
            and request.scheme == "http"
            and request.host == "127.0.0.1"
            and request.port == self._authorized_port
            and request.url == expected_url
            and _STRICT_LOCAL_URL_RE.fullmatch(request.url) is not None
            and any(_match_path_template(tpl, request.path) for tpl in self._allowed_paths)
            and _match_query_template(self._allowed_query_template, request.query)
            and body_ok
        )

    def authorize(self, intent: RequestIntent) -> AuthorizedRequest:
        """Validate intent pre-DNS/pre-network and mint an AuthorizedRequest or raise."""
        if (
            intent.method not in _BFLA_OPT_IN_METHODS
            or intent.method not in self._allowed_methods
        ):
            raise PolicyViolation(f"HTTP method {intent.method!r} is not permitted by ScopePolicy")

        method: str = intent.method
        validated_body: bytes | None = None
        if method in ("GET", "DELETE"):
            if intent.body is not None:
                raise PolicyViolation(f"Request bodies are not permitted on {method} requests")
        else:
            if not self._allow_request_body:
                raise PolicyViolation("Request bodies are not enabled in this ScopePolicy")
            validated_body = _validate_post_json_body(
                intent.body, max_bytes=self._max_request_body_bytes
            )

        url = intent.url
        if (
            not isinstance(url, str)
            or not url.isascii()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in url)
        ):
            raise PolicyViolation("URL must be a printable ASCII string")

        match = _STRICT_LOCAL_URL_RE.fullmatch(url)
        if match is None:
            raise PolicyViolation(
                "Destination rejected: local mode allows only "
                "'http://127.0.0.1:<port>/<path>[?<query>]' "
                "with no hostnames, localhost, IPv6, userinfo, or fragment"
            )

        port = int(match.group(1))
        if port < 1 or port > 65535 or port != self._authorized_port:
            raise PolicyViolation(
                f"Destination port {port} does not match authorized port {self._authorized_port}"
            )

        path = match.group(2)
        raw_query = match.group(3)
        query = "" if raw_query is None else raw_query

        if raw_query is not None and self._allowed_query_template is None:
            raise PolicyViolation("Query strings are not permitted unless declared in TestCase")

        parsed = urlsplit(url)
        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or parsed.port != port
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query != query
            or parsed.fragment != ""
        ):
            raise PolicyViolation("URL failed canonical destination verification")

        if parsed.path != path:
            raise PolicyViolation("URL path canonicalization mismatch")
        if "%" in path or "//" in path or path.endswith("/"):
            raise PolicyViolation("Path contains percent-encoding, empty segments, or trailing '/'")

        segments = path.split("/")[1:]
        if any(seg in ("", ".", "..") for seg in segments):
            raise PolicyViolation("Path contains traversal or empty segments")

        if not any(_match_path_template(tpl, path) for tpl in self._allowed_paths):
            raise PolicyViolation(f"Path {path!r} is not in allowed_paths")

        if not _match_query_template(self._allowed_query_template, query):
            raise PolicyViolation(f"Query {query!r} does not match authorized query_template")

        frozen_headers = _validate_and_freeze_headers(
            intent.headers,
            allowed_cookie_names=self._allowed_cookie_names,
        )
        if method in _BODY_METHODS:
            ct_values = [val for name, val in frozen_headers if name.lower() == "content-type"]
            if len(ct_values) != 1 or ct_values[0].split(";", 1)[0].strip().lower() != (
                "application/json"
            ):
                raise PolicyViolation(
                    f"Authorized {method} requests must set Content-Type: application/json"
                )

        canonical_url = (
            f"http://127.0.0.1:{port}{path}?{query}"
            if query
            else f"http://127.0.0.1:{port}{path}"
        )

        return AuthorizedRequest(
            method=method,
            scheme="http",
            host="127.0.0.1",
            port=port,
            path=path,
            url=canonical_url,
            headers=frozen_headers,
            _policy_token=self._token,
            query=query,
            body=validated_body,
        )
