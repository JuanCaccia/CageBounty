"""Authorized live-target program policy and DNS-rebinding-resistant LiveScopePolicy (ADR-0011).

Implements Gates 1, 2, 3, and 4 of SECURITY_AND_SCOPE.md §8:
- Gate 1: Exact human-provided in_scope_origins / in_scope_path_prefixes + deny-wins out_of_scope.
- Gate 2: Explicit authorization attestation metadata (program_url, handle, statement, timestamp).
- Gate 3: Pre-connect DNS resolution rejecting ALL non-public IPs (loopback, RFC1918, metadata
  169.254.169.254, CGNAT 100.64.0.0/10, IPv6 private/link-local/mapped) and pinning one valid IP.
- Gate 4: Per-program allowed_methods, rate limiting, max_requests_per_run, max_concurrency=1,
  and required researcher identification headers.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from cagebounty.config.schema import (
    MAX_REQUEST_BODY_BYTES,
    HttpMethod,
    TestCase,
    validate_live_origin,
    validate_path_template,
    validate_query_template,
)
from cagebounty.policy.scope import (
    _FORBIDDEN_REQUEST_HEADERS,
    AuthorizedRequest,
    PolicyViolation,
    RequestIntent,
    _match_path_template,
    _match_query_template,
    _validate_and_freeze_headers,
    _validate_post_json_body,
)

DnsResolver = Callable[[str, int], Sequence[str]]

_MAX_POLICY_FILE_BYTES = 256 * 1024
_HANDLE_RE = re.compile(r"^[A-Za-z0-9._-]{2,64}$")
_SAFE_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_OUT_OF_SCOPE_HOST_RE = re.compile(
    r"^\.?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
_LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")
_STRICT_LIVE_URL_RE = re.compile(
    r"^https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)"
    r"(?::([1-9][0-9]{0,4}))?(/[^\s?#\\]*)(?:\?([^\s#\\]*))?$"
)


def is_public_routable_ip(ip_str: str) -> bool:
    """Return True ONLY if ip_str is a globally routable public unicast IP (SSRF/metadata safe)."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_public_routable_ip(str(ip.ipv4_mapped))

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return False

    return not (
        isinstance(ip, ipaddress.IPv4Address)
        and (ip in _CGNAT_NET or ip in _LINK_LOCAL_V4 or ip in _LOOPBACK_V4)
    )


def _validate_path_prefix(prefix: str) -> str:
    if not prefix or not prefix.startswith("/"):
        raise ValueError("Path prefix must start with '/'")
    if any(ch in prefix for ch in ("\\", "?", "#", " ", "\t", "\r", "\n", "%")) or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in prefix
    ):
        raise ValueError("Path prefix contains forbidden characters")
    if "//" in prefix:
        raise ValueError("Path prefix must not contain '//'")
    segments = [seg for seg in prefix.split("/") if seg]
    if any(seg in (".", "..") for seg in segments):
        raise ValueError("Path prefix must not contain '.' or '..'")
    return prefix


def _path_matches_prefix(path: str, prefix: str) -> bool:
    if prefix == "/":
        return path.startswith("/")
    norm_prefix = prefix.rstrip("/")
    return path == norm_prefix or path.startswith(norm_prefix + "/")


def _host_matches_out_of_scope(host: str, rule: str) -> bool:
    if rule.startswith("."):
        return host.endswith(rule) or host == rule[1:]
    return host == rule


class AuthorizedProgramPolicy(BaseModel):
    """Human-authored, explicitly attested bug-bounty program policy (Gates 1, 2, 4)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
        revalidate_instances="always",
    )

    schema_version: Literal[1] = 1
    program_name: str = Field(min_length=1, max_length=120)
    program_url: str = Field(min_length=10, max_length=256)
    researcher_handle: str
    authorization_statement: str = Field(min_length=20, max_length=512)
    authorized_at: datetime
    in_scope_origins: tuple[str, ...] = Field(min_length=1, max_length=64)
    in_scope_path_prefixes: tuple[str, ...] = Field(min_length=1, max_length=64)
    out_of_scope_hosts: tuple[str, ...] = Field(default=(), max_length=128)
    out_of_scope_path_prefixes: tuple[str, ...] = Field(default=(), max_length=128)
    allowed_methods: tuple[HttpMethod, ...] = ("GET",)
    allow_request_body: bool = False
    max_requests_per_minute: int = Field(default=10, ge=1, le=60)
    max_requests_per_run: int = Field(default=3, ge=1, le=12)
    max_requests_per_suite: int = Field(default=30, ge=3, le=300)
    max_concurrency: Literal[1] = 1
    required_headers: dict[str, str] = Field(default_factory=dict)

    @field_validator("program_name", "authorization_statement")
    @classmethod
    def _check_printable_text(cls, value: str) -> str:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("Policy text fields must not contain control characters")
        stripped = value.strip()
        if not stripped:
            raise ValueError("Policy text fields must not be blank")
        return stripped

    @field_validator("program_url")
    @classmethod
    def _check_program_url(cls, value: str) -> str:
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError("program_url must be a valid https:// URL without userinfo")
        return value

    @field_validator("researcher_handle")
    @classmethod
    def _check_handle(cls, value: str) -> str:
        if not _HANDLE_RE.fullmatch(value):
            raise ValueError("researcher_handle must match [A-Za-z0-9._-]{2,64}")
        return value

    @field_validator("authorized_at")
    @classmethod
    def _check_authorized_at_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("authorized_at must be timezone-aware (UTC recommended)")
        return value

    @field_validator("in_scope_origins")
    @classmethod
    def _check_in_scope_origins(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for origin in value:
            validate_live_origin(origin)
        return value

    @field_validator("in_scope_path_prefixes", "out_of_scope_path_prefixes")
    @classmethod
    def _check_prefixes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_validate_path_prefix(p) for p in value)

    @field_validator("out_of_scope_hosts")
    @classmethod
    def _check_oos_hosts(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        cleaned: list[str] = []
        for host in value:
            lower = host.strip().lower()
            if not _OUT_OF_SCOPE_HOST_RE.fullmatch(lower):
                raise ValueError(f"Invalid out_of_scope_hosts entry: {host!r}")
            cleaned.append(lower)
        return tuple(cleaned)

    @field_validator("required_headers")
    @classmethod
    def _check_required_headers(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 8:
            raise ValueError("required_headers supports at most 8 headers")
        for name, val in value.items():
            if not _SAFE_HEADER_NAME_RE.fullmatch(name):
                raise ValueError(f"Invalid required header name: {name!r}")
            lower = name.lower()
            if lower in _FORBIDDEN_REQUEST_HEADERS or lower in ("authorization", "cookie"):
                raise ValueError(
                    f"Header {name!r} cannot be configured in static program required_headers"
                )
            if not val.strip() or any(ord(ch) < 32 or ord(ch) >= 127 for ch in val):
                raise ValueError(f"Invalid required header value for {name!r}")
        return value

    @model_validator(mode="after")
    def _check_method_body_invariants(self) -> AuthorizedProgramPolicy:
        if not self.allowed_methods:
            raise ValueError("allowed_methods must not be empty")
        if "POST" in self.allowed_methods and not self.allow_request_body:
            raise ValueError("POST in program allowed_methods requires allow_request_body=True")
        return self


def compute_program_policy_digest(policy: AuthorizedProgramPolicy) -> str:
    """Compute a deterministic SHA-256 digest over an AuthorizedProgramPolicy."""
    canonical = json.dumps(
        policy.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_program_policy_template(
    *,
    program_name: str,
    program_url: str,
    researcher_handle: str,
    in_scope_origins: Sequence[str],
    in_scope_path_prefixes: Sequence[str] = ("/api/",),
    out_of_scope_hosts: Sequence[str] = (),
    out_of_scope_path_prefixes: Sequence[str] = (),
    authorization_statement: str | None = None,
    max_requests_per_minute: int = 10,
) -> AuthorizedProgramPolicy:
    """Create a validated AuthorizedProgramPolicy template with safe conservative defaults."""
    statement = authorization_statement or (
        f"I ({researcher_handle}) am explicitly authorized under {program_name} "
        "to perform bounded, non-destructive IDOR verification on the listed assets."
    )
    return AuthorizedProgramPolicy(
        program_name=program_name,
        program_url=program_url,
        researcher_handle=researcher_handle,
        authorization_statement=statement,
        authorized_at=datetime.now(UTC),
        in_scope_origins=tuple(in_scope_origins),
        in_scope_path_prefixes=tuple(in_scope_path_prefixes),
        out_of_scope_hosts=tuple(out_of_scope_hosts),
        out_of_scope_path_prefixes=tuple(out_of_scope_path_prefixes),
        max_requests_per_minute=max_requests_per_minute,
        required_headers={
            "User-Agent": f"CageBounty-Researcher/0.1 ({researcher_handle})",
            "X-Bug-Bounty": researcher_handle,
        },
    )


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise PolicyViolation(f"Duplicate JSON key in program policy: {k!r}")
        obj[k] = v
    return obj


def _reject_constants(token: str) -> Any:
    raise PolicyViolation(f"Non-standard JSON constant in program policy: {token!r}")


def load_program_policy(path: Path) -> AuthorizedProgramPolicy:
    """Safely load and validate a human-authored AuthorizedProgramPolicy JSON file."""
    if path.is_symlink():
        raise PolicyViolation(f"Refusing symlinked program policy file: {path}")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), os.O_RDONLY | nofollow | nonblock)
    except FileNotFoundError as exc:
        raise PolicyViolation(f"Program policy file not found: {path}") from exc
    except OSError as exc:
        raise PolicyViolation(f"Unable to open program policy safely: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PolicyViolation("Program policy must be a regular file")
        if st.st_size > _MAX_POLICY_FILE_BYTES:
            raise PolicyViolation("Program policy exceeds maximum allowed size")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw_bytes = handle.read(_MAX_POLICY_FILE_BYTES + 1)
    finally:
        if fd != -1:
            os.close(fd)

    if not raw_bytes or len(raw_bytes) > _MAX_POLICY_FILE_BYTES:
        raise PolicyViolation("Program policy file is empty or oversized")
    try:
        parsed = json.loads(
            raw_bytes.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_constants,
        )
    except PolicyViolation:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise PolicyViolation(f"Invalid program policy JSON: {exc}") from exc

    if not isinstance(parsed, dict):
        raise PolicyViolation("Program policy root must be a JSON object")
    try:
        return AuthorizedProgramPolicy.model_validate(parsed)
    except ValidationError as exc:
        raise PolicyViolation(f"Program policy validation failed: {exc}") from exc


def _default_dns_resolver(host: str, port: int) -> tuple[str, ...]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str) and sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    return tuple(ips)


class LiveRateBudget:
    """Shared sequential rate pacer and global request ceiling across a live suite (Gate 4)."""

    def __init__(
        self,
        *,
        max_requests: int,
        max_requests_per_minute: int,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        if max_requests < 1 or max_requests_per_minute < 1:
            raise PolicyViolation("LiveRateBudget limits must be >= 1")
        self._max_requests = max_requests
        self._min_interval = 60.0 / float(max_requests_per_minute)
        self._clock = time.monotonic if clock is None else clock
        self._sleeper = time.sleep if sleeper is None else sleeper
        self._last_request_at: float | None = None
        self._used = 0

    @property
    def used(self) -> int:
        return self._used

    @property
    def remaining(self) -> int:
        return max(0, self._max_requests - self._used)

    def check_capacity(self) -> None:
        if self._used >= self._max_requests:
            raise PolicyViolation(
                f"Global live suite request ceiling exceeded ({self._max_requests})"
            )

    def acquire(self) -> None:
        self.check_capacity()
        now = self._clock()
        if self._last_request_at is not None:
            elapsed = now - self._last_request_at
            if elapsed < self._min_interval:
                self._sleeper(self._min_interval - elapsed)
        self._last_request_at = self._clock()
        self._used += 1


class LiveScopePolicy:
    """Fail-closed live HTTPS scope policy with DNS IP pinning and per-program rate limiting."""

    def __init__(
        self,
        *,
        program_policy: AuthorizedProgramPolicy,
        test_case: TestCase,
        dns_resolver: DnsResolver | None = None,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
        ip_validator: Callable[[str], bool] | None = None,
        shared_budget: LiveRateBudget | None = None,
    ) -> None:
        if not isinstance(program_policy, AuthorizedProgramPolicy):
            raise PolicyViolation(
                "LiveScopePolicy requires a validated AuthorizedProgramPolicy "
                "(read-only ProgramScopeReference documents cannot enable live testing)"
            )
        if test_case.target_mode != "live":
            raise PolicyViolation(
                "LiveScopePolicy requires a schema_version=3 TestCase with target_mode='live'"
            )

        hostname, port = validate_live_origin(test_case.target_origin)
        if test_case.target_origin not in program_policy.in_scope_origins:
            raise PolicyViolation(
                f"Target origin {test_case.target_origin!r} is not in program in_scope_origins"
            )
        if any(
            _host_matches_out_of_scope(hostname, rule)
            for rule in program_policy.out_of_scope_hosts
        ):
            raise PolicyViolation(
                f"Target host {hostname!r} is explicitly excluded by out_of_scope_hosts"
            )

        method = test_case.allowed_methods[0]
        if method not in program_policy.allowed_methods:
            raise PolicyViolation(
                f"Method {method!r} is not allowed by program policy "
                f"{program_policy.program_name!r}"
            )
        if test_case.allow_request_body and not program_policy.allow_request_body:
            raise PolicyViolation("Request bodies are not permitted by program policy")

        validated_paths = tuple(validate_path_template(p) for p in test_case.allowed_paths)
        validated_query = (
            None
            if test_case.query_template is None
            else validate_query_template(test_case.query_template)
        )

        self._program_policy = program_policy
        self._target_origin = test_case.target_origin
        self._hostname = hostname
        self._port = port
        self._allowed_paths = validated_paths
        self._allowed_methods = test_case.allowed_methods
        self._allowed_query_template = validated_query
        self._allow_request_body = test_case.allow_request_body
        self._max_request_body_bytes = MAX_REQUEST_BODY_BYTES
        declared_cookies = (
            test_case.auth_profile.declared_cookie_names
            if hasattr(test_case.auth_profile, "declared_cookie_names")
            else ()
        )
        self._allowed_cookie_names: frozenset[str] | None = (
            frozenset(declared_cookies) if declared_cookies else None
        )
        self._dns_resolver = _default_dns_resolver if dns_resolver is None else dns_resolver
        self._clock = time.monotonic if clock is None else clock
        self._sleeper = time.sleep if sleeper is None else sleeper
        self._ip_validator = is_public_routable_ip if ip_validator is None else ip_validator
        self._shared_budget = shared_budget
        self._min_interval = 60.0 / float(program_policy.max_requests_per_minute)
        self._last_request_at: float | None = None
        self._authorized_count = 0
        self._token = object()

    @property
    def program_policy(self) -> AuthorizedProgramPolicy:
        return self._program_policy

    @property
    def target_origin(self) -> str:
        return self._target_origin

    @property
    def authorized_count(self) -> int:
        return self._authorized_count

    def _is_path_permitted_by_program(self, path: str) -> bool:
        if any(
            _path_matches_prefix(path, oos)
            for oos in self._program_policy.out_of_scope_path_prefixes
        ):
            return False
        return any(
            _path_matches_prefix(path, inc)
            for inc in self._program_policy.in_scope_path_prefixes
        )

    def is_authorized_request(self, request: object) -> bool:
        """Verify token provenance, pinned IP, and all live HTTPS invariants."""
        if not isinstance(request, AuthorizedRequest):
            return False
        if request.pinned_ip is None or not self._ip_validator(request.pinned_ip):
            return False
        port_suffix = "" if request.port == 443 else f":{request.port}"
        base_url = f"https://{request.host}{port_suffix}{request.path}"
        expected_url = f"{base_url}?{request.query}" if request.query else base_url
        body_ok = (
            request.body is None
            if request.method == "GET"
            else (
                self._allow_request_body
                and isinstance(request.body, bytes)
                and 0 < len(request.body) <= self._max_request_body_bytes
            )
        )
        return (
            request._policy_token is self._token
            and request.method in self._allowed_methods
            and request.scheme == "https"
            and request.host == self._hostname
            and request.port == self._port
            and request.url == expected_url
            and any(_match_path_template(tpl, request.path) for tpl in self._allowed_paths)
            and self._is_path_permitted_by_program(request.path)
            and _match_query_template(self._allowed_query_template, request.query)
            and body_ok
        )

    def authorize(self, intent: RequestIntent) -> AuthorizedRequest:
        """Validate live intent, resolve & validate all DNS IPs, enforce rate limit, and pin IP."""
        if self._authorized_count >= self._program_policy.max_requests_per_run:
            raise PolicyViolation(
                f"Per-run request ceiling exceeded ({self._program_policy.max_requests_per_run})"
            )

        if intent.method not in ("GET", "POST") or intent.method not in self._allowed_methods:
            raise PolicyViolation(f"HTTP method {intent.method!r} is not permitted by live policy")

        method: HttpMethod = "POST" if intent.method == "POST" else "GET"
        validated_body: bytes | None = None
        if method == "GET":
            if intent.body is not None:
                raise PolicyViolation("Request bodies are not permitted on GET requests")
        else:
            if not self._allow_request_body:
                raise PolicyViolation("Request bodies are not permitted by live policy")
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

        match = _STRICT_LIVE_URL_RE.fullmatch(url)
        if match is None:
            raise PolicyViolation(
                "Destination rejected: live mode requires strict "
                "'https://<hostname>[:<port>]/<path>[?<query>]'"
            )

        host = match.group(1)
        port = int(match.group(2)) if match.group(2) is not None else 443
        path = match.group(3)
        raw_query = match.group(4)
        query = "" if raw_query is None else raw_query

        if host != self._hostname or port != self._port:
            raise PolicyViolation(
                f"Destination {host}:{port} does not match authorized live origin "
                f"{self._target_origin!r}"
            )
        if any(
            _host_matches_out_of_scope(host, rule)
            for rule in self._program_policy.out_of_scope_hosts
        ):
            raise PolicyViolation(f"Destination host {host!r} is out of scope")
        if raw_query is not None and self._allowed_query_template is None:
            raise PolicyViolation("Query strings are not permitted unless declared in TestCase")

        parsed = urlsplit(url)
        parsed_port = 443 if parsed.port is None else parsed.port
        if (
            parsed.scheme != "https"
            or parsed.hostname != host
            or parsed_port != port
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path != path
            or parsed.query != query
            or parsed.fragment != ""
        ):
            raise PolicyViolation("URL failed canonical live destination verification")

        if "%" in path or "//" in path or path.endswith("/"):
            raise PolicyViolation("Path contains percent-encoding, empty segments, or trailing '/'")
        if any(seg in ("", ".", "..") for seg in path.split("/")[1:]):
            raise PolicyViolation("Path contains traversal or empty segments")
        if not any(_match_path_template(tpl, path) for tpl in self._allowed_paths):
            raise PolicyViolation(f"Path {path!r} is not in TestCase allowed_paths")
        if not self._is_path_permitted_by_program(path):
            raise PolicyViolation(
                f"Path {path!r} is outside program in_scope_path_prefixes or in out_of_scope"
            )
        if not _match_query_template(self._allowed_query_template, query):
            raise PolicyViolation(f"Query {query!r} does not match authorized query_template")

        # Merge program required_headers (e.g. User-Agent / X-Bug-Bounty) without clobbering auth
        merged_headers = dict(intent.headers)
        existing_lower = {k.lower() for k in merged_headers}
        for req_k, req_v in self._program_policy.required_headers.items():
            if req_k.lower() not in existing_lower:
                merged_headers[req_k] = req_v
        frozen_headers = _validate_and_freeze_headers(
            merged_headers,
            allowed_cookie_names=self._allowed_cookie_names,
        )

        if method == "POST":
            ct_values = [val for name, val in frozen_headers if name.lower() == "content-type"]
            if len(ct_values) != 1 or ct_values[0].split(";", 1)[0].strip().lower() != (
                "application/json"
            ):
                raise PolicyViolation(
                    "Authorized POST requests must set Content-Type: application/json"
                )

        # Gate 3: Pre-connect DNS resolution; EVERY resolved IP must pass public IP validation!
        if self._shared_budget is not None:
            self._shared_budget.check_capacity()
        try:
            resolved_ips = tuple(self._dns_resolver(host, port))
        except OSError as exc:
            raise PolicyViolation(f"DNS resolution failed for {host!r}: {exc}") from exc
        if not resolved_ips:
            raise PolicyViolation(f"DNS resolution returned no IP addresses for {host!r}")
        for ip_str in resolved_ips:
            if not self._ip_validator(ip_str):
                raise PolicyViolation(
                    f"DNS resolution for {host!r} returned non-public/forbidden IP {ip_str!r}"
                )
        pinned_ip = resolved_ips[0]

        # Gate 4: Conservative per-program rate pacing (shared across suite when configured)
        if self._shared_budget is not None:
            self._shared_budget.acquire()
        else:
            now = self._clock()
            if self._last_request_at is not None:
                elapsed = now - self._last_request_at
                if elapsed < self._min_interval:
                    self._sleeper(self._min_interval - elapsed)
            self._last_request_at = self._clock()
        self._authorized_count += 1

        port_suffix = "" if port == 443 else f":{port}"
        canonical_url = (
            f"https://{host}{port_suffix}{path}?{query}"
            if query
            else f"https://{host}{port_suffix}{path}"
        )

        return AuthorizedRequest(
            method=method,
            scheme="https",
            host=host,
            port=port,
            path=path,
            url=canonical_url,
            headers=frozen_headers,
            _policy_token=self._token,
            query=query,
            body=validated_body,
            pinned_ip=pinned_ip,
        )
