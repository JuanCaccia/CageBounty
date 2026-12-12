"""Mandatory MVP Scope Guard: strictly 127.0.0.1 + exact mock port + zero DNS (ADR-0002)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from cagebounty.config.schema import HttpMethod, TestCase, validate_path_template

_STRICT_MVP_URL_RE = re.compile(r"^http://127\.0\.0\.1:([1-9][0-9]{0,4})(/[^\s?#\\]*)$")
_RESOURCE_ID_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SAFE_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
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
    """Immutable request approved by ScopePolicy; only this type may reach Transport.

    Headers are excluded from repr/str to prevent runtime credential leakage.
    """

    method: HttpMethod
    scheme: str
    host: str
    port: int
    path: str
    url: str
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    _policy_token: object = field(repr=False, compare=False)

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


def _validate_and_freeze_headers(
    headers: Mapping[str, str],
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
            raise PolicyViolation(f"Header {raw_name!r} cannot be set on MVP requests")
        if any((ord(ch) < 32 and ch != "\t") or ord(ch) >= 127 for ch in raw_value):
            raise PolicyViolation(
                f"Forbidden control or non-ASCII characters in header {raw_name!r}"
            )
        frozen.append((raw_name, raw_value))
    return tuple(frozen)


class ScopePolicy:
    """Fail-closed MVP policy authorizing exclusively http://127.0.0.1:<authorized_port>."""

    def __init__(
        self,
        *,
        authorized_port: int,
        allowed_paths: tuple[str, ...],
        allowed_methods: tuple[HttpMethod, ...] = ("GET",),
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
        if not allowed_methods or any(m != "GET" for m in allowed_methods):
            raise PolicyViolation("MVP ScopePolicy only permits HTTP GET")

        self._authorized_port = authorized_port
        self._allowed_paths = validated_paths
        self._allowed_methods = tuple(allowed_methods)
        self._token = object()

    @classmethod
    def from_test_case(
        cls,
        test_case: TestCase,
        *,
        authorized_mock_port: int,
    ) -> ScopePolicy:
        """Bind policy to both validated TestCase and the runtime-authorized mock port."""
        if (
            isinstance(authorized_mock_port, bool)
            or not isinstance(authorized_mock_port, int)
            or test_case.target_port != authorized_mock_port
        ):
            raise PolicyViolation(
                f"TestCase port {test_case.target_port} does not match "
                f"authorized mock target port {authorized_mock_port!r}"
            )
        return cls(
            authorized_port=authorized_mock_port,
            allowed_paths=test_case.allowed_paths,
            allowed_methods=test_case.allowed_methods,
        )

    @property
    def authorized_port(self) -> int:
        return self._authorized_port

    def is_authorized_request(self, request: object) -> bool:
        """Verify token provenance and re-check all canonical MVP invariants (defense-in-depth)."""
        if not isinstance(request, AuthorizedRequest):
            return False
        expected_url = f"http://127.0.0.1:{self._authorized_port}{request.path}"
        return (
            request._policy_token is self._token
            and request.method == "GET"
            and request.scheme == "http"
            and request.host == "127.0.0.1"
            and request.port == self._authorized_port
            and request.url == expected_url
            and _STRICT_MVP_URL_RE.fullmatch(request.url) is not None
            and any(_match_path_template(tpl, request.path) for tpl in self._allowed_paths)
        )

    def authorize(self, intent: RequestIntent) -> AuthorizedRequest:
        """Validate intent pre-DNS/pre-network and mint an AuthorizedRequest or raise."""
        if intent.method != "GET" or intent.method not in self._allowed_methods:
            raise PolicyViolation(f"HTTP method {intent.method!r} is not permitted in MVP")

        if intent.body is not None:
            raise PolicyViolation("Request bodies are not permitted on MVP GET requests")

        url = intent.url
        if (
            not isinstance(url, str)
            or not url.isascii()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in url)
        ):
            raise PolicyViolation("URL must be a printable ASCII string")

        match = _STRICT_MVP_URL_RE.fullmatch(url)
        if match is None:
            raise PolicyViolation(
                "Destination rejected: MVP allows only 'http://127.0.0.1:<port>/<path>' "
                "with no hostnames, localhost, IPv6, userinfo, query, or fragment"
            )

        port = int(match.group(1))
        if port < 1 or port > 65535 or port != self._authorized_port:
            raise PolicyViolation(
                f"Destination port {port} does not match authorized port {self._authorized_port}"
            )

        parsed = urlsplit(url)
        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or parsed.port != port
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query != ""
            or parsed.fragment != ""
        ):
            raise PolicyViolation("URL failed canonical destination verification")

        path = match.group(2)
        if parsed.path != path:
            raise PolicyViolation("URL path canonicalization mismatch")
        if "%" in path or "//" in path or path.endswith("/"):
            raise PolicyViolation("Path contains percent-encoding, empty segments, or trailing '/'")

        segments = path.split("/")[1:]
        if any(seg in ("", ".", "..") for seg in segments):
            raise PolicyViolation("Path contains traversal or empty segments")

        if not any(_match_path_template(tpl, path) for tpl in self._allowed_paths):
            raise PolicyViolation(f"Path {path!r} is not in allowed_paths")

        frozen_headers = _validate_and_freeze_headers(intent.headers)

        return AuthorizedRequest(
            method="GET",
            scheme="http",
            host="127.0.0.1",
            port=port,
            path=path,
            url=f"http://127.0.0.1:{port}{path}",
            headers=frozen_headers,
            _policy_token=self._token,
        )
