"""Runtime credential resolution and pre-storage redaction (FR-03, FR-06, ADR-0004)."""

from __future__ import annotations

import base64
import json
import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from urllib.parse import quote, quote_plus

REDACTED_PLACEHOLDER = "[REDACTED]"
MIN_SECRET_LENGTH = 4
MAX_STORED_HEADERS = 64
MAX_HEADER_NAME_CHARS = 256
MAX_HEADER_VALUE_CHARS = 1024

SAFE_REQUEST_HEADERS = frozenset({"accept", "content-type", "user-agent"})
SAFE_RESPONSE_HEADERS = frozenset(
    {"content-type", "content-length", "date", "cache-control", "etag"}
)
ALWAYS_REDACTED_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-session-id",
    }
)

_AUTH_SCHEME_RE = re.compile(
    r"\b(Bearer|Basic|Token)\s+[^\s\"'<>(),;\\]+",
    re.IGNORECASE,
)
_AUTH_SCHEME_BYTES_RE = re.compile(
    rb"\b(Bearer|Basic|Token)\s+[^\s\"'<>(),;\\]+",
    re.IGNORECASE,
)
_LEADING_AUTH_PREFIX_RE = re.compile(r"^(?:Bearer|Basic|Token)\s+(.+)$", re.IGNORECASE)
_PCT_HEX_RE = re.compile(r"%[0-9A-F]{2}")
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]"
)
_UNSAFE_UNICODE_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u0085\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]"
)


def sanitize_untrusted_text(value: object) -> str:
    """Strip ANSI/OSC escapes, control chars, BiDi marks/overrides, BOM, and line separators."""
    text = _ANSI_ESCAPE_RE.sub("", str(value))
    return _UNSAFE_UNICODE_RE.sub(" ", text)


def contains_unsafe_unicode(value: str) -> bool:
    """Return True if text contains control, BiDi, BOM, or Unicode line-separator chars."""
    return _UNSAFE_UNICODE_RE.search(value) is not None


class MissingCredentialError(ValueError):
    """Raised when runtime test credentials are missing, malformed, or indistinct."""


@dataclass(frozen=True, slots=True)
class RuntimeCredentials:
    """In-memory runtime credentials for synthetic identities A and B (never persisted)."""

    identity_a_ref: str
    identity_b_ref: str
    secret_a: str = field(repr=False)
    secret_b: str = field(repr=False)
    extra_cookies: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    csrf_token: str | None = field(default=None, repr=False)

    def __str__(self) -> str:
        return (
            f"RuntimeCredentials(identity_a_ref={self.identity_a_ref!r}, "
            f"identity_b_ref={self.identity_b_ref!r}, secrets={REDACTED_PLACEHOLDER})"
        )

    @property
    def all_secrets(self) -> tuple[str, ...]:
        items: list[str] = [self.secret_a, self.secret_b]
        for _, cookie_val in self.extra_cookies:
            items.append(cookie_val)
        if self.csrf_token is not None:
            items.append(self.csrf_token)
        return tuple(items)


def _validate_secret_value(
    ref_name: str,
    value: str | None,
    *,
    auth_scheme: str = "bearer",
) -> str:
    if value is None or not value.strip():
        raise MissingCredentialError(
            f"Required runtime credential environment variable {ref_name!r} is missing or empty"
        )
    if value != value.strip():
        raise MissingCredentialError(
            f"Runtime credential {ref_name!r} must not have leading or trailing whitespace"
        )
    if len(value) < MIN_SECRET_LENGTH:
        raise MissingCredentialError(
            f"Runtime credential {ref_name!r} must be at least {MIN_SECRET_LENGTH} characters"
        )
    if any(ord(ch) < 32 or ord(ch) >= 127 for ch in value):
        raise MissingCredentialError(
            f"Runtime credential {ref_name!r} contains forbidden control or non-ASCII characters"
        )
    if auth_scheme == "cookie" and any(ch in value for ch in (";", ",", " ", "\t")):
        raise MissingCredentialError(
            f"Runtime cookie credential {ref_name!r} must not contain ';', ',', or whitespace"
        )
    return value


def load_runtime_credentials(
    identity_a_ref: str,
    identity_b_ref: str,
    *,
    env: Mapping[str, str] | None = None,
    auth_scheme: str = "bearer",
    extra_cookie_refs: Mapping[str, str] | None = None,
    csrf_token_ref: str | None = None,
) -> RuntimeCredentials:
    """Resolve runtime identities, auxiliary cookie refs, and optional CSRF token (fail-closed)."""
    source = os.environ if env is None else env
    secret_a = _validate_secret_value(
        identity_a_ref, source.get(identity_a_ref), auth_scheme=auth_scheme
    )
    secret_b = _validate_secret_value(
        identity_b_ref, source.get(identity_b_ref), auth_scheme=auth_scheme
    )
    if secret_a == secret_b:
        raise MissingCredentialError(
            "Runtime credentials for identity A and identity B must be distinct"
        )

    resolved_extra_cookies: list[tuple[str, str]] = []
    if extra_cookie_refs:
        for cookie_name, env_ref in sorted(extra_cookie_refs.items()):
            cookie_val = _validate_secret_value(env_ref, source.get(env_ref), auth_scheme="cookie")
            resolved_extra_cookies.append((cookie_name, cookie_val))

    resolved_csrf: str | None = None
    if csrf_token_ref is not None:
        resolved_csrf = _validate_secret_value(
            csrf_token_ref, source.get(csrf_token_ref), auth_scheme="header"
        )

    return RuntimeCredentials(
        identity_a_ref=identity_a_ref,
        identity_b_ref=identity_b_ref,
        secret_a=secret_a,
        secret_b=secret_b,
        extra_cookies=tuple(resolved_extra_cookies),
        csrf_token=resolved_csrf,
    )


def _percent_lower(encoded: str) -> str:
    return _PCT_HEX_RE.sub(lambda m: m.group(0).lower(), encoded)


def _expand_secret_variants(secret: str) -> set[str]:
    base_values: list[str] = [secret]
    stripped_match = _LEADING_AUTH_PREFIX_RE.fullmatch(secret)
    if stripped_match is not None and len(stripped_match.group(1)) >= MIN_SECRET_LENGTH:
        base_values.append(stripped_match.group(1))

    variants: set[str] = set()
    for val in base_values:
        variants.add(val)

        # URL-encoded variants (RFC 3986 upper/lower hex and form quote_plus upper/lower hex)
        q_std = quote(val, safe="")
        variants.add(q_std)
        variants.add(_percent_lower(q_std))
        q_plus = quote_plus(val)
        variants.add(q_plus)
        variants.add(_percent_lower(q_plus))

        # JSON-escaped variants (e.g., quotes/backslashes/unicode escapes)
        variants.add(json.dumps(val, ensure_ascii=True)[1:-1])
        variants.add(json.dumps(val, ensure_ascii=False)[1:-1])

        # Base64 variants (standard, URL-safe, padded and unpadded)
        if len(val) >= MIN_SECRET_LENGTH:
            raw_bytes = val.encode("utf-8")
            b64_std = base64.b64encode(raw_bytes).decode("ascii")
            b64_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
            variants.add(b64_std)
            variants.add(b64_std.rstrip("="))
            variants.add(b64_url)
            variants.add(b64_url.rstrip("="))

    return {v for v in variants if v}


class Redactor:
    """Scrubs sensitive headers and runtime secret values before logging, storage, or export."""

    def __init__(
        self,
        secrets: Iterable[str] = (),
        *,
        extra_sensitive_headers: Iterable[str] = (),
        extra_safe_request_headers: Iterable[str] = (),
    ) -> None:
        variants: set[str] = set()
        for secret in secrets:
            if not secret:
                continue
            variants.update(_expand_secret_variants(secret))
        # Longest-first prevents partial replacement artifacts.
        self._text_patterns: tuple[str, ...] = tuple(sorted(variants, key=len, reverse=True))
        self._lower_patterns: tuple[str, ...] = tuple(
            sorted({p.lower() for p in variants}, key=len, reverse=True)
        )
        self._byte_patterns: tuple[bytes, ...] = tuple(
            p.encode("utf-8") for p in self._text_patterns
        )
        self._sensitive_headers: frozenset[str] = ALWAYS_REDACTED_HEADERS | frozenset(
            h.strip().lower() for h in extra_sensitive_headers if h and h.strip()
        )
        self._safe_request_headers: frozenset[str] = SAFE_REQUEST_HEADERS | frozenset(
            h.strip().lower()
            for h in extra_safe_request_headers
            if h and h.strip() and h.strip().lower() not in self._sensitive_headers
        )

    def redact_text(self, text: str) -> str:
        """Scrub all configured secret variants and inline auth tokens from text."""
        result = text
        for pattern in self._text_patterns:
            if pattern in result:
                result = result.replace(pattern, REDACTED_PLACEHOLDER)
        result = _AUTH_SCHEME_RE.sub(rf"\1 {REDACTED_PLACEHOLDER}", result)
        return result

    def redact_and_sanitize(self, text: str) -> str:
        """Redact secrets both before and after stripping ANSI/control/BiDi sequences."""
        first_pass = self.redact_text(text)
        sanitized = sanitize_untrusted_text(first_pass)
        return self.redact_text(sanitized)

    def redact_bytes(self, data: bytes) -> bytes:
        """Scrub configured UTF-8 secret variants and inline auth tokens from bounded bytes."""
        result = data
        placeholder_bytes = REDACTED_PLACEHOLDER.encode("utf-8")
        for pattern in self._byte_patterns:
            if pattern in result:
                result = result.replace(pattern, placeholder_bytes)
        result = _AUTH_SCHEME_BYTES_RE.sub(rb"\1 " + placeholder_bytes, result)
        return result

    def _scrub_header_name(self, lower_name: str) -> str:
        result = lower_name
        placeholder_lower = REDACTED_PLACEHOLDER.lower()
        for pattern in self._lower_patterns:
            if pattern in result:
                result = result.replace(pattern, placeholder_lower)
        return _AUTH_SCHEME_RE.sub(rf"\1 {placeholder_lower}", result)

    def _redact_headers(
        self,
        headers: Mapping[str, str] | Iterable[tuple[str, str]],
        safe_allowlist: frozenset[str],
    ) -> dict[str, str]:
        items = headers.items() if isinstance(headers, Mapping) else headers
        redacted: dict[str, str] = {}
        overflowed = False
        for name, value in items:
            raw_key = name.strip().lower()
            is_sensitive = raw_key in self._sensitive_headers
            is_safe = raw_key in safe_allowlist and not is_sensitive
            key = self._scrub_header_name(raw_key)[:MAX_HEADER_NAME_CHARS]
            if not key:
                continue
            # Always keep safe allowlisted and known sensitive headers; cap arbitrary extras.
            if key not in redacted and len(redacted) >= MAX_STORED_HEADERS:
                if not (is_safe or is_sensitive):
                    overflowed = True
                    continue
                # Evict one arbitrary non-safe/non-sensitive header if needed to preserve safe ones.
                evictable = next(
                    (
                        k
                        for k in redacted
                        if k not in safe_allowlist and k not in self._sensitive_headers
                    ),
                    None,
                )
                if evictable is not None:
                    del redacted[evictable]
                    overflowed = True
                else:
                    overflowed = True
                    continue
            if not is_safe:
                redacted[key] = REDACTED_PLACEHOLDER
            else:
                cleaned = self.redact_text(value)[:MAX_HEADER_VALUE_CHARS]
                if key in redacted:
                    combined = f"{redacted[key]}, {cleaned}"
                    redacted[key] = combined[:MAX_HEADER_VALUE_CHARS]
                else:
                    redacted[key] = cleaned
        if overflowed:
            redacted["_headers_truncated"] = "[TRUNCATED]"
        return redacted

    def redact_request_headers(
        self, headers: Mapping[str, str] | Iterable[tuple[str, str]]
    ) -> dict[str, str]:
        """Allowlist safe request headers and redact all others + scrub secret values."""
        return self._redact_headers(headers, self._safe_request_headers)

    def redact_response_headers(
        self, headers: Mapping[str, str] | Iterable[tuple[str, str]]
    ) -> dict[str, str]:
        """Allowlist safe response headers and redact all others + scrub secret values."""
        return self._redact_headers(headers, SAFE_RESPONSE_HEADERS)
