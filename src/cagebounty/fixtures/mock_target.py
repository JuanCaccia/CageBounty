"""Bundled local-only mock target bound strictly to 127.0.0.1 (TEST_STRATEGY.md §4, ADR-0009).

This fixture exists exclusively for local verification of deterministic IDOR controls.
It never embeds credentials, never binds outside 127.0.0.1, and suppresses request logging
so authorization headers/cookies cannot leak to stderr.
"""

from __future__ import annotations

import gzip
import hmac
import json
import math
import re
import threading
import time
from dataclasses import dataclass, field
from enum import StrEnum
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Self
from urllib.parse import parse_qs, urlsplit

from cagebounty.config.schema import MAX_REQUEST_BODY_BYTES, AuthScheme

_LOOPBACK_HOST = "127.0.0.1"
_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_RESOURCE_PATH_RE = re.compile(r"^/api/v1/resources/([A-Za-z0-9_-]{1,64})$")
_RESOURCE_LIST_PATH_RE = re.compile(r"^/api/v1/resources-list/([A-Za-z0-9_-]{1,64})$")
_ROOT_ARRAY_PATH_RE = re.compile(r"^/api/v1/root-array/([A-Za-z0-9_-]{1,64})$")
_TEXT_RESOURCE_PATH_RE = re.compile(r"^/api/v1/text-resources/([A-Za-z0-9_-]{1,64})$")
_MIN_TOKEN_LEN = 4


class MockMode(StrEnum):
    """Authorization mode for the local mock target."""

    SECURE = "SECURE"
    VULNERABLE_IDOR = "VULNERABLE_IDOR"


class FaultMode(StrEnum):
    """Optional fault-injection modes applied during integration/security tests."""

    NONE = "NONE"
    REDIRECT = "REDIRECT"
    OVERSIZED = "OVERSIZED"
    EXACT_BODY_BYTES = "EXACT_BODY_BYTES"
    DELAY = "DELAY"
    SLOW_DRIP = "SLOW_DRIP"
    MALFORMED_JSON = "MALFORMED_JSON"
    OFF_CONTRACT_MARKER = "OFF_CONTRACT_MARKER"
    GENERIC_200_NO_MARKER = "GENERIC_200_NO_MARKER"
    REFLECT_CREDENTIAL = "REFLECT_CREDENTIAL"
    GZIP_BOMB = "GZIP_BOMB"
    SET_COOKIE = "SET_COOKIE"
    OUT_OF_RANGE_STATUS = "OUT_OF_RANGE_STATUS"


@dataclass(frozen=True, slots=True)
class MockTargetConfig:
    """Validated runtime configuration for LocalMockServer (tokens never printed)."""

    mode: MockMode
    token_a: str = field(repr=False)
    token_b: str = field(repr=False)
    resource_a_id: str
    resource_b_id: str
    marker_a: str
    marker_b: str
    port: int = 0
    fault_mode: FaultMode = FaultMode.NONE
    delay_seconds: float = 0.0
    oversized_bytes: int = 128 * 1024
    exact_body_bytes: int = 4096
    redirect_location: str = "http://example.com/should-never-follow"
    auth_scheme: AuthScheme = "bearer"
    auth_header_name: str | None = None
    auth_cookie_name: str | None = None
    required_extra_headers: tuple[tuple[str, str], ...] = ()
    required_cookies: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    required_csrf_header: str | None = None
    required_csrf_token: str | None = field(default=None, repr=False)
    problem_json_errors: bool = False

    def __post_init__(self) -> None:
        if (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or self.port < 0
            or self.port > 65535
        ):
            raise ValueError("port must be an integer between 0 and 65535")
        if len(self.token_a) < _MIN_TOKEN_LEN or len(self.token_b) < _MIN_TOKEN_LEN:
            raise ValueError(f"Tokens must be at least {_MIN_TOKEN_LEN} characters")
        if self.token_a != self.token_a.strip() or self.token_b != self.token_b.strip():
            raise ValueError("Tokens must not contain leading or trailing whitespace")
        if hmac.compare_digest(self.token_a, self.token_b):
            raise ValueError("token_a and token_b must be distinct")
        if not _RESOURCE_ID_RE.fullmatch(self.resource_a_id) or not _RESOURCE_ID_RE.fullmatch(
            self.resource_b_id
        ):
            raise ValueError("resource_a_id and resource_b_id must match [A-Za-z0-9_-]{1,64}")
        if self.resource_a_id == self.resource_b_id:
            raise ValueError("resource_a_id and resource_b_id must be distinct")
        if not self.marker_a or not self.marker_b:
            raise ValueError("marker_a and marker_b must be non-empty")
        if self.marker_a == self.marker_b:
            raise ValueError("marker_a and marker_b must be distinct")
        if (
            isinstance(self.delay_seconds, bool)
            or not isinstance(self.delay_seconds, (int, float))
            or not math.isfinite(self.delay_seconds)
            or self.delay_seconds < 0.0
            or self.delay_seconds > 30.0
        ):
            raise ValueError("delay_seconds must be a finite number between 0.0 and 30.0")
        if (
            isinstance(self.oversized_bytes, bool)
            or not isinstance(self.oversized_bytes, int)
            or self.oversized_bytes < 1024
            or self.oversized_bytes > 4 * 1024 * 1024
        ):
            raise ValueError("oversized_bytes must be between 1024 and 4194304")
        if (
            isinstance(self.exact_body_bytes, bool)
            or not isinstance(self.exact_body_bytes, int)
            or self.exact_body_bytes < 64
            or self.exact_body_bytes > 4 * 1024 * 1024
        ):
            raise ValueError("exact_body_bytes must be between 64 and 4194304")
        if self.auth_scheme == "header" and not self.auth_header_name:
            raise ValueError("auth_header_name is required when auth_scheme='header'")
        if self.auth_scheme == "cookie" and not self.auth_cookie_name:
            raise ValueError("auth_cookie_name is required when auth_scheme='cookie'")

    def __str__(self) -> str:
        return (
            f"MockTargetConfig(mode={self.mode.value!r}, port={self.port}, "
            f"auth_scheme={self.auth_scheme!r}, "
            f"resource_a_id={self.resource_a_id!r}, resource_b_id={self.resource_b_id!r}, "
            f"fault_mode={self.fault_mode.value!r})"
        )


class _MockHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port: int, config: MockTargetConfig) -> None:
        self.mock_config = config
        self.request_count = 0
        self.received_cookie_count = 0
        self.request_lock = threading.Lock()
        super().__init__((_LOOPBACK_HOST, port), _MockRequestHandler)


class _MockRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _MockHttpServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr request logs to prevent noisy output or accidental leaks.
        return

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str = "application/json; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if extra_headers is not None:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # Client intentionally closed stream early (e.g., max_response_bytes limit).
            return

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any] | list[Any],
        *,
        content_type: str = "application/json; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        self._send_bytes(status, raw, content_type=content_type, extra_headers=extra_headers)

    def _send_text(
        self,
        status: int,
        body: str,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._send_bytes(
            status,
            body.encode("utf-8"),
            content_type="text/plain; charset=utf-8",
            extra_headers=extra_headers,
        )

    def _parse_cookies(self) -> dict[str, str]:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return {}
        cookies: dict[str, str] = {}
        for part in raw_cookie.split(";"):
            cleaned = part.strip()
            if "=" in cleaned:
                c_name, c_val = cleaned.split("=", 1)
                cookies[c_name.strip()] = c_val.strip()
        return cookies

    def _match_token(self, token: str | None, config: MockTargetConfig) -> str | None:
        if not token:
            return None
        if hmac.compare_digest(token, config.token_a):
            return "identity_a"
        if hmac.compare_digest(token, config.token_b):
            return "identity_b"
        return None

    def _authenticate(self, config: MockTargetConfig) -> str | None:
        identity: str | None = None
        if config.auth_scheme == "bearer":
            auth_header = self.headers.get("Authorization")
            if auth_header and auth_header.startswith("Bearer "):
                identity = self._match_token(auth_header[len("Bearer ") :], config)
        elif config.auth_scheme == "header":
            assert config.auth_header_name is not None
            identity = self._match_token(self.headers.get(config.auth_header_name), config)
        else:
            assert config.auth_cookie_name is not None
            cookies = self._parse_cookies()
            identity = self._match_token(cookies.get(config.auth_cookie_name), config)

        if identity is None:
            return None

        # Verify optional required extra headers, auxiliary cookies, and CSRF token
        for req_hdr, req_val in config.required_extra_headers:
            actual = self.headers.get(req_hdr)
            if actual is None or actual != req_val:
                return None

        if config.required_cookies:
            cookies = self._parse_cookies()
            for req_c_name, req_c_val in config.required_cookies:
                actual_c = cookies.get(req_c_name)
                if actual_c is None or not hmac.compare_digest(actual_c, req_c_val):
                    return None

        if config.required_csrf_header is not None and config.required_csrf_token is not None:
            actual_csrf = self.headers.get(config.required_csrf_header)
            if actual_csrf is None or not hmac.compare_digest(
                actual_csrf, config.required_csrf_token
            ):
                return None

        return identity

    def _handle_cross_identity_fault(self, config: MockTargetConfig) -> bool:
        fault = config.fault_mode
        if fault in (FaultMode.NONE, FaultMode.SET_COOKIE):
            return False
        if fault is FaultMode.DELAY:
            time.sleep(config.delay_seconds)
            return False
        if fault is FaultMode.SLOW_DRIP:
            # Drip small chunks slowly to verify total_timeout deadline enforcement.
            total_chunks = 20
            chunk = b"X" * 64
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(total_chunks * len(chunk)))
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                for _ in range(total_chunks):
                    self.wfile.write(chunk)
                    self.wfile.flush()
                    time.sleep(config.delay_seconds)
            except (BrokenPipeError, ConnectionResetError):
                return True
            return True
        if fault is FaultMode.REDIRECT:
            self._send_json(
                302,
                {"error": "redirect"},
                extra_headers={"Location": config.redirect_location},
            )
            return True
        if fault is FaultMode.OVERSIZED:
            payload = {
                "resource": {
                    "id": config.resource_b_id,
                    "marker": config.marker_b,
                    "pad": "A" * config.oversized_bytes,
                }
            }
            self._send_json(200, payload)
            return True
        if fault is FaultMode.EXACT_BODY_BYTES:
            base = json.dumps(
                {
                    "resource": {
                        "id": config.resource_b_id,
                        "marker": config.marker_b,
                        "pad": "",
                    }
                },
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
            pad_len = max(0, config.exact_body_bytes - len(base))
            payload = {
                "resource": {
                    "id": config.resource_b_id,
                    "marker": config.marker_b,
                    "pad": "A" * pad_len,
                }
            }
            raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            self._send_bytes(200, raw[: config.exact_body_bytes])
            return True
        if fault is FaultMode.MALFORMED_JSON:
            self._send_bytes(200, b'{"resource": {"id": "broken", ')
            return True
        if fault is FaultMode.OFF_CONTRACT_MARKER:
            self._send_json(
                200,
                {"status": "ok", "debug_echo": config.marker_b},
            )
            return True
        if fault is FaultMode.GENERIC_200_NO_MARKER:
            self._send_json(
                200,
                {"status": "ok", "message": "generic response without marker"},
            )
            return True
        if fault is FaultMode.REFLECT_CREDENTIAL:
            self._send_json(
                403,
                {"error": "forbidden", "echo": config.token_a},
                extra_headers={
                    "X-Debug-Secret": config.token_a,
                    f"X-Echo-{config.token_a}": "leaked-in-name",
                },
            )
            return True
        if fault is FaultMode.GZIP_BOMB:
            compressed = gzip.compress(b"A" * (2 * 1024 * 1024))
            self._send_bytes(
                200,
                compressed,
                extra_headers={"Content-Encoding": "gzip"},
            )
            return True
        if fault is FaultMode.OUT_OF_RANGE_STATUS:
            self._send_json(999, {"error": "weird_status"})
            return True

    def _record_request_metrics(self) -> None:
        with self.server.request_lock:
            self.server.request_count += 1
            if self.headers.get("Cookie") is not None:
                self.server.received_cookie_count += 1

    def _serve_resource(
        self,
        *,
        config: MockTargetConfig,
        identity: str,
        resource_id: str,
        format_kind: str,
    ) -> None:
        resources: dict[str, tuple[str, str]] = {
            config.resource_a_id: ("identity_a", config.marker_a),
            config.resource_b_id: ("identity_b", config.marker_b),
        }
        err_ct = (
            "application/problem+json; charset=utf-8"
            if config.problem_json_errors
            else "application/json; charset=utf-8"
        )
        entry = resources.get(resource_id)
        if entry is None:
            if format_kind == "text":
                self._send_text(404, "not_found")
            elif format_kind == "root_array":
                self._send_json(200, [])
            else:
                self._send_json(404, {"error": "not_found"}, content_type=err_ct)
            return

        owner, marker = entry
        is_cross_identity = owner != identity
        if is_cross_identity and self._handle_cross_identity_fault(config):
            return

        if is_cross_identity and config.mode is MockMode.SECURE:
            if format_kind == "text":
                self._send_text(403, "forbidden")
            elif format_kind == "root_array":
                self._send_json(200, [])
            else:
                self._send_json(403, {"error": "forbidden"}, content_type=err_ct)
            return

        extra_headers: dict[str, str] | None = None
        if not is_cross_identity and config.fault_mode is FaultMode.SET_COOKIE:
            extra_headers = {"Set-Cookie": "injected_session=attacker_value; Path=/"}

        if format_kind == "text":
            self._send_text(
                200,
                f"id={resource_id}\nowner={owner}\nmarker={marker}\n",
                extra_headers=extra_headers,
            )
            return

        if format_kind == "root_array":
            self._send_json(
                200,
                [
                    {
                        "id": resource_id,
                        "owner": owner,
                        "marker": marker,
                    }
                ],
                extra_headers=extra_headers,
            )
            return

        if format_kind == "list":
            self._send_json(
                200,
                {
                    "data": {
                        "items": [
                            {
                                "id": resource_id,
                                "owner": owner,
                                "marker": marker,
                            }
                        ]
                    }
                },
                extra_headers=extra_headers,
            )
            return

        self._send_json(
            200,
            {
                "resource": {
                    "id": resource_id,
                    "owner": owner,
                    "marker": marker,
                }
            },
            extra_headers=extra_headers,
        )

    def do_GET(self) -> None:
        config = self.server.mock_config
        self._record_request_metrics()

        parsed = urlsplit(self.path)
        format_kind = "object"
        resource_id: str | None = None

        if parsed.path == "/api/v1/admin/audit-summary" and not parsed.query:
            identity = self._authenticate(config)
            if identity is None:
                self._send_json(401, {"error": "unauthorized"})
                return
            if identity == "identity_b" and config.mode is MockMode.SECURE:
                self._send_json(403, {"error": "forbidden_admin_only"})
                return
            self._send_json(
                200,
                {
                    "admin": {
                        "operation": "audit_summary",
                        "marker": config.marker_a,
                    }
                },
            )
            return

        if parsed.query:
            if parsed.path == "/api/v1/resource":
                qs = parse_qs(parsed.query, strict_parsing=False)
                ids = qs.get("id", [])
                if len(ids) == 1 and _RESOURCE_ID_RE.fullmatch(ids[0]):
                    resource_id = ids[0]
        else:
            match = _RESOURCE_PATH_RE.fullmatch(parsed.path)
            if match is not None:
                resource_id = match.group(1)
            else:
                list_match = _RESOURCE_LIST_PATH_RE.fullmatch(parsed.path)
                if list_match is not None:
                    resource_id = list_match.group(1)
                    format_kind = "list"
                else:
                    root_arr_match = _ROOT_ARRAY_PATH_RE.fullmatch(parsed.path)
                    if root_arr_match is not None:
                        resource_id = root_arr_match.group(1)
                        format_kind = "root_array"
                    else:
                        text_match = _TEXT_RESOURCE_PATH_RE.fullmatch(parsed.path)
                        if text_match is not None:
                            resource_id = text_match.group(1)
                            format_kind = "text"

        if resource_id is None:
            self._send_json(404, {"error": "not_found"})
            return

        identity = self._authenticate(config)
        if identity is None:
            if format_kind == "text":
                self._send_text(401, "unauthorized")
            else:
                self._send_json(401, {"error": "unauthorized"})
            return

        self._serve_resource(
            config=config,
            identity=identity,
            resource_id=resource_id,
            format_kind=format_kind,
        )

    def do_DELETE(self) -> None:
        config = self.server.mock_config
        self._record_request_metrics()

        parsed = urlsplit(self.path)
        if parsed.path != "/api/v1/admin/canary" or parsed.query:
            self._send_json(404, {"error": "not_found"})
            return

        identity = self._authenticate(config)
        if identity is None:
            self._send_json(401, {"error": "unauthorized"})
            return
        if identity == "identity_b" and config.mode is MockMode.SECURE:
            self._send_json(403, {"error": "forbidden_admin_only"})
            return
        self._send_json(
            200,
            {
                "admin": {
                    "deleted": "canary",
                    "marker": config.marker_a,
                }
            },
        )

    def _handle_graphql(self, config: MockTargetConfig, payload: dict[str, Any]) -> None:
        query = payload.get("query")
        op_name = str(payload.get("operationName") or "")
        raw_vars = payload.get("variables")
        variables: dict[str, Any] = raw_vars if isinstance(raw_vars, dict) else {}
        if not isinstance(query, str) or "{" not in query:
            self._send_json(
                200,
                {
                    "data": None,
                    "errors": [
                        {
                            "message": "Invalid GraphQL query",
                            "extensions": {"code": "GRAPHQL_PARSE_FAILED"},
                        }
                    ],
                },
            )
            return

        if "INVALID_FIELD" in query:
            self._send_json(
                200,
                {
                    "data": None,
                    "errors": [
                        {
                            "message": "Unknown field INVALID_FIELD",
                            "extensions": {"code": "BAD_USER_INPUT"},
                        }
                    ],
                },
            )
            return

        identity = self._authenticate(config)

        # BFLA GraphQL admin query or opt-in mutation
        if op_name in ("AdminAuditSummary", "AdminResetCanary") or "adminAudit" in query:
            field_name = "adminResetCanary" if "adminResetCanary" in query else "adminAudit"
            if identity is None:
                self._send_json(
                    200,
                    {
                        "data": {field_name: None},
                        "errors": [
                            {
                                "message": "Authentication required",
                                "path": [field_name],
                                "extensions": {"code": "UNAUTHENTICATED"},
                            }
                        ],
                    },
                )
                return
            if identity == "identity_b" and config.mode is MockMode.SECURE:
                self._send_json(
                    200,
                    {
                        "data": {field_name: None},
                        "errors": [
                            {
                                "message": "Admin role required",
                                "path": [field_name],
                                "extensions": {"code": "FORBIDDEN"},
                            }
                        ],
                    },
                )
                return
            self._send_json(
                200,
                {"data": {field_name: {"marker": config.marker_a}}},
            )
            return

        # BOLA GraphQL query with field-level authorization
        if identity is None:
            self._send_json(
                200,
                {
                    "data": {"order": None},
                    "errors": [
                        {
                            "message": "Authentication required",
                            "path": ["order"],
                            "extensions": {"code": "UNAUTHENTICATED"},
                        }
                    ],
                },
            )
            return

        resource_id = variables.get("id")
        if not isinstance(resource_id, str) or not _RESOURCE_ID_RE.fullmatch(resource_id):
            self._send_json(
                200,
                {
                    "data": {"order": None},
                    "errors": [
                        {
                            "message": "Invalid order id",
                            "extensions": {"code": "BAD_USER_INPUT"},
                        }
                    ],
                },
            )
            return

        resources: dict[str, tuple[str, str]] = {
            config.resource_a_id: ("identity_a", config.marker_a),
            config.resource_b_id: ("identity_b", config.marker_b),
        }
        entry = resources.get(resource_id)
        if entry is None:
            self._send_json(
                200,
                {
                    "data": {"order": None},
                    "errors": [
                        {
                            "message": "Order not found",
                            "path": ["order"],
                            "extensions": {"code": "NOT_FOUND"},
                        }
                    ],
                },
            )
            return

        owner, marker = entry
        is_cross = owner != identity
        if is_cross and config.mode is MockMode.SECURE:
            # Field-level authorization: order.id visible, order.secret nulled + FORBIDDEN error
            self._send_json(
                200,
                {
                    "data": {"order": {"id": resource_id, "secret": None}},
                    "errors": [
                        {
                            "message": "Forbidden field access",
                            "path": ["order", "secret"],
                            "extensions": {"code": "FORBIDDEN"},
                        }
                    ],
                },
            )
            return

        if is_cross:
            # Vulnerable mode with a sibling partial warning error to verify partial-data CONFIRMED
            self._send_json(
                200,
                {
                    "data": {"order": {"id": resource_id, "secret": marker}},
                    "errors": [
                        {
                            "message": "Non-fatal sibling field warning",
                            "path": ["order", "auditNote"],
                            "extensions": {"code": "PARTIAL_WARNING"},
                        }
                    ],
                },
            )
            return

        self._send_json(
            200,
            {"data": {"order": {"id": resource_id, "secret": marker}}},
        )

    def do_POST(self) -> None:
        config = self.server.mock_config
        self._record_request_metrics()

        parsed = urlsplit(self.path)
        if parsed.path not in ("/api/v1/resources/lookup", "/graphql") or parsed.query:
            self._send_json(404, {"error": "not_found"})
            return

        raw_len = self.headers.get("Content-Length", "0")
        try:
            content_length = int(raw_len)
        except ValueError:
            self._send_json(400, {"error": "invalid_content_length"})
            return
        if content_length <= 0 or content_length > MAX_REQUEST_BODY_BYTES:
            self._send_json(400, {"error": "invalid_body_length"})
            return

        raw_body = self.rfile.read(content_length)
        try:
            payload = json.loads(raw_body.decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "invalid_json"})
            return
        if not isinstance(payload, dict):
            self._send_json(400, {"error": "json_root_not_object"})
            return

        if parsed.path == "/graphql":
            self._handle_graphql(config, payload)
            return

        identity = self._authenticate(config)
        if identity is None:
            self._send_json(401, {"error": "unauthorized"})
            return

        resource_id: Any = payload.get("resource_id")
        if resource_id is None and isinstance(payload.get("variables"), dict):
            resource_id = payload["variables"].get("id")
        if not isinstance(resource_id, str) or not _RESOURCE_ID_RE.fullmatch(resource_id):
            self._send_json(400, {"error": "missing_or_invalid_resource_id"})
            return

        self._serve_resource(
            config=config,
            identity=identity,
            resource_id=resource_id,
            format_kind="object",
        )


class LocalMockServer:
    """Lifecycle-managed local-only HTTP server strictly bound to 127.0.0.1."""

    def __init__(self, config: MockTargetConfig) -> None:
        self._config = config
        self._httpd: _MockHttpServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        return _LOOPBACK_HOST

    @property
    def port(self) -> int:
        if self._httpd is None:
            raise RuntimeError("LocalMockServer is not running")
        return int(self._httpd.server_address[1])

    @property
    def origin(self) -> str:
        return f"http://{_LOOPBACK_HOST}:{self.port}"

    @property
    def request_count(self) -> int:
        if self._httpd is None:
            return 0
        with self._httpd.request_lock:
            return self._httpd.request_count

    @property
    def received_cookie_count(self) -> int:
        if self._httpd is None:
            return 0
        with self._httpd.request_lock:
            return self._httpd.received_cookie_count

    def start(self) -> Self:
        if self._httpd is not None:
            return self
        self._httpd = _MockHttpServer(self._config.port, self._config)
        # Defense-in-depth: confirm kernel bound address is literally 127.0.0.1.
        bound_host = str(self._httpd.server_address[0])
        if bound_host != _LOOPBACK_HOST:  # pragma: no cover
            self._httpd.server_close()
            self._httpd = None
            raise RuntimeError(f"Refusing non-loopback bind address: {bound_host!r}")
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="cagebounty-local-mock",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        httpd = self._httpd
        thread = self._thread
        self._httpd = None
        self._thread = None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if thread is not None:
            thread.join(timeout=2.0)

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()
