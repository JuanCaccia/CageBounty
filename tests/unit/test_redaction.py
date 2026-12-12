"""Unit and security tests for runtime credentials and redaction (FR-03, FR-06, ADR-0004)."""

from __future__ import annotations

import base64
from urllib.parse import quote, quote_plus

import pytest

from cagebounty.policy.redaction import (
    REDACTED_PLACEHOLDER,
    MissingCredentialError,
    Redactor,
    load_runtime_credentials,
)


def test_load_runtime_credentials_requires_both_and_distinct(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", "tok_a_super_secret_123")
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", "tok_b_super_secret_456")
    creds = load_runtime_credentials("CAGEBOUNTY_TOKEN_A", "CAGEBOUNTY_TOKEN_B")
    assert creds.secret_a == "tok_a_super_secret_123"
    assert creds.secret_b == "tok_b_super_secret_456"
    # Never leak secrets in repr/str
    assert "tok_a_super_secret_123" not in repr(creds)
    assert "tok_b_super_secret_456" not in str(creds)


@pytest.mark.parametrize(
    "env",
    [
        {"TOK_A": "only-a"},
        {"TOK_A": "   ", "TOK_B": "valid-b"},
        {"TOK_A": " padded ", "TOK_B": "valid-b"},
        {"TOK_A": "abc", "TOK_B": "valid-b"},
        {"TOK_A": "same-val", "TOK_B": "same-val"},
        {"TOK_A": "bad\r\nheader", "TOK_B": "valid-b"},
        {"TOK_A": "bad\x00nul", "TOK_B": "valid-b"},
    ],
)
def test_load_runtime_credentials_fails_closed(env: dict[str, str]) -> None:
    with pytest.raises(MissingCredentialError):
        load_runtime_credentials("TOK_A", "TOK_B", env=env)


def test_redactor_redacts_sensitive_non_allowlisted_and_duplicate_headers() -> None:
    secret_a = "sec_a_987654321"
    redactor = Redactor(secrets=(secret_a,))

    req_headers = redactor.redact_request_headers(
        [
            ("Authorization", f"Bearer {secret_a}"),
            ("Cookie", "session=abc123"),
            ("X-API-Key", "my-api-key"),
            ("X-Custom-Debug", "some-val"),
            ("Accept", "application/json"),
            ("User-Agent", f"CageBounty/{secret_a}"),
        ]
    )
    assert req_headers["authorization"] == REDACTED_PLACEHOLDER
    assert req_headers["cookie"] == REDACTED_PLACEHOLDER
    assert req_headers["x-api-key"] == REDACTED_PLACEHOLDER
    assert req_headers["x-custom-debug"] == REDACTED_PLACEHOLDER
    assert req_headers["accept"] == "application/json"
    assert secret_a not in req_headers["user-agent"]

    # Duplicate safe response headers are preserved via join so verifier catches ambiguity
    resp_headers = redactor.redact_response_headers(
        [
            ("Content-Type", "text/html"),
            ("Content-Type", "application/json"),
            ("Content-Length", "42"),
            ("Set-Cookie", "sid=secret_cookie; HttpOnly"),
            ("X-Internal-Token", "tok-xyz"),
        ]
    )
    assert resp_headers["content-type"] == "text/html, application/json"
    assert resp_headers["content-length"] == "42"
    assert resp_headers["set-cookie"] == REDACTED_PLACEHOLDER
    assert resp_headers["x-internal-token"] == REDACTED_PLACEHOLDER


def test_redactor_scrubs_encoded_base64_lowercase_hex_and_bytes_auth_schemes() -> None:
    secret = "tok+a/secret=value!"
    redactor = Redactor(secrets=(f"Bearer {secret}",))
    encoded_upper = quote(secret, safe="")
    encoded_lower = encoded_upper.lower()
    encoded_plus = quote_plus(secret)
    b64_std = base64.b64encode(secret.encode()).decode("ascii")
    b64_unpadded = b64_std.rstrip("=")
    b64_url = base64.urlsafe_b64encode(secret.encode()).decode("ascii").rstrip("=")

    raw_text = (
        f"raw={secret} up={encoded_upper} low={encoded_lower} plus={encoded_plus} "
        f"b64={b64_std} unpad={b64_unpadded} urlb64={b64_url} "
        f"Bearer abc%2Bdef:123 Basic dXNlcjpwYXNz"
    )
    redacted = redactor.redact_text(raw_text)
    for forbidden in (
        secret,
        encoded_upper,
        encoded_lower,
        encoded_plus,
        b64_std,
        b64_unpadded,
        b64_url,
        "abc%2Bdef:123",
        "dXNlcjpwYXNz",
    ):
        assert forbidden not in redacted

    raw_bytes = (
        f'{{"debug": "{secret}", "low": "{encoded_lower}", '
        f'"hdr": "Bearer rotated_tok%2F99", "basic": "Basic dXNlcjpwYXNz"}}'
    ).encode()
    redacted_bytes = redactor.redact_bytes(raw_bytes)
    assert secret.encode() not in redacted_bytes
    assert encoded_lower.encode() not in redacted_bytes
    assert b"rotated_tok%2F99" not in redacted_bytes
    assert b"dXNlcjpwYXNz" not in redacted_bytes
    assert REDACTED_PLACEHOLDER.encode() in redacted_bytes
