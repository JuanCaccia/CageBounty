"""Security-boundary tests for Scope Guard (FR-01, SECURITY_AND_SCOPE.md, ADR-0002)."""

from __future__ import annotations

import socket
from typing import Any

import pytest

from cagebounty.config.schema import TestCase
from cagebounty.policy.scope import (
    AuthorizedRequest,
    PolicyViolation,
    RequestIntent,
    ScopePolicy,
)


def _sample_test_case(port: int = 8765) -> TestCase:
    return TestCase.model_validate(
        {
            "schema_version": 1,
            "name": "Local IDOR mock case",
            "target_origin": f"http://127.0.0.1:{port}",
            "allowed_paths": ["/api/v1/resources/{resource_id}"],
            "resource_path_template": "/api/v1/resources/{resource_id}",
            "allowed_methods": ["GET"],
            "identity_a_ref": "CAGEBOUNTY_TOKEN_A",
            "identity_b_ref": "CAGEBOUNTY_TOKEN_B",
            "resource_a_id": "res-a-001",
            "resource_b_id": "res-b-002",
            "negative_resource_id": "res-nonexistent-999",
            "marker_a": "SYNTH_MARKER_A_7f3a9c",
            "marker_b": "SYNTH_MARKER_B_2e8d1b",
        }
    )


def test_authorizes_valid_127_0_0_1_exact_port_and_hides_secrets_in_repr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_dns(*_args: Any, **_kwargs: Any) -> Any:
        pytest.fail("DNS resolution must never be invoked in MVP Scope Guard")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_dns)

    tc = _sample_test_case(port=8765)
    policy = ScopePolicy.from_test_case(tc, authorized_mock_port=8765)
    secret = "LIVE_BEARER_SECRET_XYZ"
    intent = RequestIntent(
        method="GET",
        url="http://127.0.0.1:8765/api/v1/resources/res-a-001",
        headers={"Accept": "application/json", "Authorization": f"Bearer {secret}"},
    )
    authorized = policy.authorize(intent)
    assert isinstance(authorized, AuthorizedRequest)
    assert authorized.method == "GET"
    assert authorized.host == "127.0.0.1"
    assert authorized.port == 8765
    assert authorized.path == "/api/v1/resources/res-a-001"
    assert policy.is_authorized_request(authorized) is True
    # Security invariant: AuthorizedRequest repr/str must never leak header credentials
    assert secret not in repr(authorized)
    assert secret not in str(authorized)


def test_forged_or_other_policy_authorized_request_is_rejected() -> None:
    tc = _sample_test_case(port=8765)
    policy1 = ScopePolicy.from_test_case(tc, authorized_mock_port=8765)
    policy2 = ScopePolicy.from_test_case(tc, authorized_mock_port=8765)
    req_from_p2 = policy2.authorize(
        RequestIntent(method="GET", url="http://127.0.0.1:8765/api/v1/resources/res-a-001")
    )
    forged = AuthorizedRequest(
        method="GET",
        scheme="http",
        host="127.0.0.1",
        port=8765,
        path="/api/v1/resources/res-a-001",
        url="http://127.0.0.1:8765/api/v1/resources/res-a-001",
        headers=(),
        _policy_token=object(),
    )
    assert policy1.is_authorized_request(req_from_p2) is False
    assert policy1.is_authorized_request(forged) is False


def test_config_cannot_broaden_port_and_init_validates_strictly() -> None:
    tc = _sample_test_case(port=6379)
    with pytest.raises(PolicyViolation, match="port"):
        ScopePolicy.from_test_case(tc, authorized_mock_port=8765)

    with pytest.raises(PolicyViolation):
        ScopePolicy(authorized_port=True, allowed_paths=("/api/v1/resources/{resource_id}",))

    with pytest.raises(PolicyViolation):
        ScopePolicy(authorized_port=0, allowed_paths=("/api/v1/resources/{resource_id}",))

    with pytest.raises(PolicyViolation):
        ScopePolicy(authorized_port=8765, allowed_paths=())

    with pytest.raises(PolicyViolation):
        ScopePolicy(authorized_port=8765, allowed_paths=("/api/\x00evil",))


@pytest.mark.parametrize(
    "forbidden_url",
    [
        "http://example.com:8765/api/v1/resources/res-a-001",
        "http://localhost:8765/api/v1/resources/res-a-001",
        "http://LOCALHOST:8765/api/v1/resources/res-a-001",
        "http://[::1]:8765/api/v1/resources/res-a-001",
        "http://[::ffff:127.0.0.1]:8765/api/v1/resources/res-a-001",
        "http://127.0.0.2:8765/api/v1/resources/res-a-001",
        "http://10.0.0.1:8765/api/v1/resources/res-a-001",
        "http://172.16.0.1:8765/api/v1/resources/res-a-001",
        "http://192.168.1.1:8765/api/v1/resources/res-a-001",
        "http://0x7f000001:8765/api/v1/resources/res-a-001",
        "http://0.0.0.0:8765/api/v1/resources/res-a-001",
        "http://169.254.169.254:8765/api/v1/resources/res-a-001",
        "http://2130706433:8765/api/v1/resources/res-a-001",
        "http://0177.0.0.1:8765/api/v1/resources/res-a-001",
        "http://127.0.0.1.nip.io:8765/api/v1/resources/res-a-001",
        "http://127.0.0.1.:8765/api/v1/resources/res-a-001",
        "https://127.0.0.1:8765/api/v1/resources/res-a-001",
        "http://user:pass@127.0.0.1:8765/api/v1/resources/res-a-001",
        "http://127.0.0.1@example.com:8765/api/v1/resources/res-a-001",
        "http://127.0.0.1:9999/api/v1/resources/res-a-001",
        "http://127.0.0.1:99999/api/v1/resources/res-a-001",
        "http://127.0.0.1/api/v1/resources/res-a-001",
        "http://127.0.0.1:8765/api/v1/admin/res-a-001",
        "http://127.0.0.1:8765/api/v1/resources/../admin",
        "http://127.0.0.1:8765/api/v1/resources/./res-a-001",
        "http://127.0.0.1:8765/api/v1//resources/res-a-001",
        "http://127.0.0.1:8765/api/v1/resources/res-a-001/",
        "http://127.0.0.1:8765/api/v1/resources/%2e%2e/admin",
        "http://127.0.0.1:8765/api/v1/resources/res-a-001%2fadmin",
        "http://127.0.0.1:8765/api/v1/resources/res-a-001?extra=1",
        "http://127.0.0.1:8765/api/v1/resources/res-a-001#frag",
        "http://127.0.0.1:8765/api/v1/resources\\res-a-001",
        "http://127.0.0.1:8765/api/v1/resources/res-a-\x00",
        "http://127.0.0.1:8765/api/v1/resources/res-a-é",
    ],
)
def test_forbidden_urls_rejected_without_dns(
    forbidden_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid_dns(*_args: Any, **_kwargs: Any) -> Any:
        pytest.fail("DNS resolution must never be invoked")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_dns)

    policy = ScopePolicy.from_test_case(_sample_test_case(8765), authorized_mock_port=8765)
    with pytest.raises(PolicyViolation):
        policy.authorize(RequestIntent(method="GET", url=forbidden_url))


@pytest.mark.parametrize("bad_method", ["POST", "PUT", "DELETE", "PATCH", "HEAD", "get"])
def test_disallowed_methods_rejected(bad_method: str) -> None:
    policy = ScopePolicy.from_test_case(_sample_test_case(8765), authorized_mock_port=8765)
    with pytest.raises(PolicyViolation):
        policy.authorize(
            RequestIntent(
                method=bad_method,
                url="http://127.0.0.1:8765/api/v1/resources/res-a-001",
            )
        )


@pytest.mark.parametrize(
    "bad_headers",
    [
        {"Host": "evil.com"},
        {"Proxy-Authorization": "Basic abc"},
        {"X-Forwarded-Host": "evil.com"},
        {"Transfer-Encoding": "chunked"},
        {"Content-Length": "10"},
        {"X-HTTP-Method-Override": "DELETE"},
        {"Authorization": "Bearer a", "authorization": "Bearer b"},
        {"Bad Header": "value"},
        {"X-Test": "ok\r\nInjected: 1"},
        {"X-Test": "ok\x00bad"},
        {"X-Test": "non-ascii-é"},
    ],
)
def test_forbidden_or_malformed_headers_rejected(bad_headers: dict[str, str]) -> None:
    policy = ScopePolicy.from_test_case(_sample_test_case(8765), authorized_mock_port=8765)
    valid_url = "http://127.0.0.1:8765/api/v1/resources/res-a-001"
    with pytest.raises(PolicyViolation):
        policy.authorize(RequestIntent(method="GET", url=valid_url, headers=bad_headers))


def test_request_body_rejected_in_mvp() -> None:
    policy = ScopePolicy.from_test_case(_sample_test_case(8765), authorized_mock_port=8765)
    valid_url = "http://127.0.0.1:8765/api/v1/resources/res-a-001"
    with pytest.raises(PolicyViolation):
        policy.authorize(RequestIntent(method="GET", url=valid_url, body=b"payload"))
