"""Security-boundary and unit tests for the constrained HTTP transport (FR-01, FR-02, ADR-0002)."""

from __future__ import annotations

import dataclasses
import socket
from contextlib import contextmanager
from typing import Any

import httpx
import pytest

from cagebounty.fixtures.mock_target import (
    FaultMode,
    LocalMockServer,
    MockMode,
    MockTargetConfig,
)
from cagebounty.policy.scope import AuthorizedRequest, PolicyViolation, RequestIntent, ScopePolicy
from cagebounty.transport.httpx_transport import HttpxTransport, verify_peer_address
from cagebounty.transport.interface import TransportLimits


def _make_mock_config(
    *,
    mode: MockMode = MockMode.SECURE,
    fault_mode: FaultMode = FaultMode.NONE,
    delay_seconds: float = 0.0,
    oversized_bytes: int = 128 * 1024,
    exact_body_bytes: int = 4096,
    redirect_location: str = "http://example.com/should-never-follow",
) -> MockTargetConfig:
    return MockTargetConfig(
        mode=mode,
        token_a="synth-token-a-transport",
        token_b="synth-token-b-transport",
        resource_a_id="resource-a",
        resource_b_id="resource-b",
        marker_a="SYNTH_MARKER_A_TRANSPORT",
        marker_b="SYNTH_MARKER_B_TRANSPORT",
        port=0,
        fault_mode=fault_mode,
        delay_seconds=delay_seconds,
        oversized_bytes=oversized_bytes,
        exact_body_bytes=exact_body_bytes,
        redirect_location=redirect_location,
    )


def test_transport_rejects_forged_or_foreign_authorized_request() -> None:
    cfg = _make_mock_config()
    with LocalMockServer(cfg) as server:
        policy = ScopePolicy(
            authorized_port=server.port,
            allowed_paths=("/api/v1/resources/{resource_id}",),
        )
        other_policy = ScopePolicy(
            authorized_port=server.port,
            allowed_paths=("/api/v1/resources/{resource_id}",),
        )

        # Request authorized by a DIFFERENT ScopePolicy instance must be rejected.
        foreign_req = other_policy.authorize(
            RequestIntent(method="GET", url=f"{server.origin}/api/v1/resources/resource-a")
        )

        # Manually forged AuthorizedRequest with arbitrary token must be rejected.
        forged_req = AuthorizedRequest(
            method="GET",
            scheme="http",
            host="127.0.0.1",
            port=server.port,
            path="/api/v1/resources/resource-a",
            url=f"{server.origin}/api/v1/resources/resource-a",
            headers=(),
            _policy_token=object(),
        )

        with HttpxTransport(scope_policy=policy) as transport:
            with pytest.raises(PolicyViolation):
                transport.send(foreign_req)
            with pytest.raises(PolicyViolation):
                transport.send(forged_req)
            with pytest.raises(PolicyViolation):
                transport.send(  # type: ignore[arg-type]
                    RequestIntent(method="GET", url=f"{server.origin}/api/v1/resources/resource-a")
                )

        # Server must never have received a single connection.
        assert server.request_count == 0


def test_transport_succeeds_on_loopback_with_zero_dns_and_ignores_env_proxies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Poison environment with unreachable proxy settings; trust_env=False must ignore them.
    monkeypatch.setenv("HTTP_PROXY", "http://192.0.2.1:9999")
    monkeypatch.setenv("HTTPS_PROXY", "http://192.0.2.1:9999")
    monkeypatch.setenv("ALL_PROXY", "http://192.0.2.1:9999")
    monkeypatch.setenv("http_proxy", "http://192.0.2.1:9999")

    # Fail test if any DNS resolution is attempted for non-numeric hostnames.
    real_getaddrinfo = socket.getaddrinfo

    def _guard_getaddrinfo(
        host: Any,
        port: Any,
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> Any:
        assert host == "127.0.0.1", f"Unexpected DNS lookup for host: {host!r}"
        return real_getaddrinfo(host, port, family, type, proto, flags)

    monkeypatch.setattr(socket, "getaddrinfo", _guard_getaddrinfo)

    cfg = _make_mock_config()
    with LocalMockServer(cfg) as server:
        policy = ScopePolicy(
            authorized_port=server.port,
            allowed_paths=("/api/v1/resources/{resource_id}",),
        )
        req = policy.authorize(
            RequestIntent(
                method="GET",
                url=f"{server.origin}/api/v1/resources/resource-a",
                headers={"Authorization": f"Bearer {cfg.token_a}", "Accept": "application/json"},
            )
        )
        with HttpxTransport(scope_policy=policy) as transport:
            resp = transport.send(req)

        assert resp.error is None
        assert resp.status_code == 200
        assert resp.truncated is False
        assert resp.body is not None
        assert b"SYNTH_MARKER_A_TRANSPORT" in resp.body
        assert server.request_count == 1


def test_transport_does_not_follow_redirects_and_makes_no_dns_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_getaddrinfo = socket.getaddrinfo

    def _guard_getaddrinfo(
        host: Any,
        port: Any,
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> Any:
        assert host == "127.0.0.1", f"Redirect triggered unexpected DNS lookup: {host!r}"
        return real_getaddrinfo(host, port, family, type, proto, flags)

    monkeypatch.setattr(socket, "getaddrinfo", _guard_getaddrinfo)

    cfg = _make_mock_config(mode=MockMode.VULNERABLE_IDOR, fault_mode=FaultMode.REDIRECT)
    with LocalMockServer(cfg) as server:
        policy = ScopePolicy(
            authorized_port=server.port,
            allowed_paths=("/api/v1/resources/{resource_id}",),
        )
        req = policy.authorize(
            RequestIntent(
                method="GET",
                url=f"{server.origin}/api/v1/resources/resource-b",
                headers={"Authorization": f"Bearer {cfg.token_a}"},
            )
        )
        with HttpxTransport(scope_policy=policy) as transport:
            resp = transport.send(req)

        assert resp.error is None
        assert resp.status_code == 302
        assert server.request_count == 1


def test_transport_bounds_oversized_response_and_marks_truncated() -> None:
    cfg = _make_mock_config(
        mode=MockMode.VULNERABLE_IDOR,
        fault_mode=FaultMode.OVERSIZED,
        oversized_bytes=32 * 1024,
    )
    with LocalMockServer(cfg) as server:
        policy = ScopePolicy(
            authorized_port=server.port,
            allowed_paths=("/api/v1/resources/{resource_id}",),
        )
        req = policy.authorize(
            RequestIntent(
                method="GET",
                url=f"{server.origin}/api/v1/resources/resource-b",
                headers={"Authorization": f"Bearer {cfg.token_a}"},
            )
        )
        limits = TransportLimits(max_response_bytes=4096)
        with HttpxTransport(scope_policy=policy, limits=limits) as transport:
            resp = transport.send(req)

        assert resp.error is None
        assert resp.status_code == 200
        assert resp.truncated is True
        assert resp.body is not None
        assert len(resp.body) == 4096


def test_transport_timeout_returns_error_without_retries() -> None:
    cfg = _make_mock_config(
        mode=MockMode.VULNERABLE_IDOR,
        fault_mode=FaultMode.DELAY,
        delay_seconds=0.8,
    )
    with LocalMockServer(cfg) as server:
        policy = ScopePolicy(
            authorized_port=server.port,
            allowed_paths=("/api/v1/resources/{resource_id}",),
        )
        req = policy.authorize(
            RequestIntent(
                method="GET",
                url=f"{server.origin}/api/v1/resources/resource-b",
                headers={"Authorization": f"Bearer {cfg.token_a}"},
            )
        )
        limits = TransportLimits(read_timeout=0.15, connect_timeout=1.0)
        with HttpxTransport(scope_policy=policy, limits=limits) as transport:
            resp = transport.send(req)

        assert resp.status_code is None
        assert resp.body is None
        assert resp.error is not None
        assert "timeout" in resp.error.lower()
        assert cfg.token_a not in resp.error
        # Strictly zero automatic retries.
        assert server.request_count == 1


@pytest.mark.parametrize(
    "peer_addr",
    [
        None,
        ("93.184.216.34", 8765),
        ("127.0.0.2", 8765),
        ("127.0.0.1", 9999),
        ("::1", 8765, 0, 0),
        "127.0.0.1:8765",
    ],
)
def test_peer_address_verification_fails_closed(peer_addr: Any) -> None:
    with pytest.raises(PolicyViolation):
        verify_peer_address(peer_addr, expected_port=8765)


def test_peer_address_verification_accepts_exact_loopback_tuple() -> None:
    verify_peer_address(("127.0.0.1", 8765), expected_port=8765)


def test_transport_does_not_leak_raw_httpx_client() -> None:
    policy = ScopePolicy(authorized_port=8765, allowed_paths=("/api/v1/resources/{resource_id}",))
    with HttpxTransport(scope_policy=policy) as transport:
        public_attrs = [name for name in dir(transport) if not name.startswith("_")]
        assert "client" not in public_attrs


def test_peer_address_rejects_float_port() -> None:
    with pytest.raises(PolicyViolation):
        verify_peer_address(("127.0.0.1", 8765.0), expected_port=8765)


def test_transport_rejects_tampered_url_on_authorized_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _no_dns(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("DNS lookup must never occur for tampered AuthorizedRequest")

    monkeypatch.setattr(socket, "getaddrinfo", _no_dns)
    policy = ScopePolicy(authorized_port=8765, allowed_paths=("/api/v1/resources/{resource_id}",))
    valid_req = policy.authorize(
        RequestIntent(method="GET", url="http://127.0.0.1:8765/api/v1/resources/resource-a")
    )
    tampered = dataclasses.replace(valid_req, url="http://evil.example:8765/steal")

    assert policy.is_authorized_request(tampered) is False
    with HttpxTransport(scope_policy=policy) as transport, pytest.raises(PolicyViolation):
        transport.send(tampered)


def test_request_intent_and_transport_response_hide_secrets_in_repr() -> None:
    secret = "super-secret-token-xyz"
    intent = RequestIntent(
        method="GET",
        url="http://127.0.0.1:8765/api/v1/resources/resource-a",
        headers={"Authorization": f"Bearer {secret}"},
    )
    assert secret not in repr(intent)
    assert secret not in str(intent)


def test_transport_rejects_gzip_bomb_and_scope_forbids_accept_encoding() -> None:
    cfg = _make_mock_config(mode=MockMode.VULNERABLE_IDOR, fault_mode=FaultMode.GZIP_BOMB)
    with LocalMockServer(cfg) as server:
        policy = ScopePolicy(
            authorized_port=server.port,
            allowed_paths=("/api/v1/resources/{resource_id}",),
        )
        # ScopePolicy forbids caller-supplied Accept-Encoding header.
        with pytest.raises(PolicyViolation):
            policy.authorize(
                RequestIntent(
                    method="GET",
                    url=f"{server.origin}/api/v1/resources/resource-b",
                    headers={"Accept-Encoding": "gzip"},
                )
            )

        req = policy.authorize(
            RequestIntent(
                method="GET",
                url=f"{server.origin}/api/v1/resources/resource-b",
                headers={"Authorization": f"Bearer {cfg.token_a}"},
            )
        )
        with HttpxTransport(scope_policy=policy) as transport:
            resp = transport.send(req)

        assert resp.status_code is None
        assert resp.body is None
        assert resp.error is not None
        assert "content-encoding" in resp.error.lower()


def test_transport_never_replays_target_set_cookies_across_controls() -> None:
    cfg = _make_mock_config(mode=MockMode.SECURE, fault_mode=FaultMode.SET_COOKIE)
    with LocalMockServer(cfg) as server:
        policy = ScopePolicy(
            authorized_port=server.port,
            allowed_paths=("/api/v1/resources/{resource_id}",),
        )
        req1 = policy.authorize(
            RequestIntent(
                method="GET",
                url=f"{server.origin}/api/v1/resources/resource-a",
                headers={"Authorization": f"Bearer {cfg.token_a}"},
            )
        )
        req2 = policy.authorize(
            RequestIntent(
                method="GET",
                url=f"{server.origin}/api/v1/resources/resource-b",
                headers={"Authorization": f"Bearer {cfg.token_a}"},
            )
        )
        with HttpxTransport(scope_policy=policy) as transport:
            resp1 = transport.send(req1)
            resp2 = transport.send(req2)

        assert resp1.status_code == 200
        assert resp2.status_code == 403
        assert server.request_count == 2
        assert server.received_cookie_count == 0


def test_transport_enforces_effective_pool_limits_on_http_transport() -> None:
    policy = ScopePolicy(authorized_port=8765, allowed_paths=("/api/v1/resources/{resource_id}",))
    with HttpxTransport(scope_policy=policy) as transport:
        inner_transport = transport._client._transport
        assert isinstance(inner_transport, httpx.HTTPTransport)
        pool = inner_transport._pool
        assert pool._max_connections == 1
        assert pool._max_keepalive_connections == 0


def test_transport_rejects_out_of_range_status_code_fail_closed() -> None:
    cfg = _make_mock_config(
        mode=MockMode.VULNERABLE_IDOR,
        fault_mode=FaultMode.OUT_OF_RANGE_STATUS,
    )
    with LocalMockServer(cfg) as server:
        policy = ScopePolicy(
            authorized_port=server.port,
            allowed_paths=("/api/v1/resources/{resource_id}",),
        )
        req = policy.authorize(
            RequestIntent(
                method="GET",
                url=f"{server.origin}/api/v1/resources/resource-b",
                headers={"Authorization": f"Bearer {cfg.token_a}"},
            )
        )
        with HttpxTransport(scope_policy=policy) as transport:
            resp = transport.send(req)

        assert resp.status_code is None
        assert resp.body is None
        assert resp.error is not None
        assert "999" in resp.error


def test_transport_enforces_total_timeout_on_slow_drip_stream() -> None:
    cfg = _make_mock_config(
        mode=MockMode.VULNERABLE_IDOR,
        fault_mode=FaultMode.SLOW_DRIP,
        delay_seconds=0.06,
    )
    with LocalMockServer(cfg) as server:
        policy = ScopePolicy(
            authorized_port=server.port,
            allowed_paths=("/api/v1/resources/{resource_id}",),
        )
        req = policy.authorize(
            RequestIntent(
                method="GET",
                url=f"{server.origin}/api/v1/resources/resource-b",
                headers={"Authorization": f"Bearer {cfg.token_a}"},
            )
        )
        # Per-read timeout is generous (2.0s), but total_timeout is tight (0.2s).
        limits = TransportLimits(read_timeout=2.0, total_timeout=0.2)
        with HttpxTransport(scope_policy=policy, limits=limits) as transport:
            resp = transport.send(req)

        assert resp.status_code is None
        assert resp.body is None
        assert resp.error is not None
        assert "deadline" in resp.error.lower() or "timeout" in resp.error.lower()


@pytest.mark.parametrize(
    ("max_bytes", "body_len", "expected_truncated"),
    [
        (4096, 4096, False),
        (4096, 4097, True),
        (8192, 8192, False),
        (8192, 8193, True),
    ],
)
def test_transport_exact_max_response_bytes_boundary(
    max_bytes: int,
    body_len: int,
    expected_truncated: bool,
) -> None:
    cfg = _make_mock_config(
        mode=MockMode.VULNERABLE_IDOR,
        fault_mode=FaultMode.EXACT_BODY_BYTES,
        exact_body_bytes=body_len,
    )
    with LocalMockServer(cfg) as server:
        policy = ScopePolicy(
            authorized_port=server.port,
            allowed_paths=("/api/v1/resources/{resource_id}",),
        )
        req = policy.authorize(
            RequestIntent(
                method="GET",
                url=f"{server.origin}/api/v1/resources/resource-b",
                headers={"Authorization": f"Bearer {cfg.token_a}"},
            )
        )
        limits = TransportLimits(max_response_bytes=max_bytes)
        with HttpxTransport(scope_policy=policy, limits=limits) as transport:
            resp = transport.send(req)

        assert resp.error is None
        assert resp.status_code == 200
        assert resp.truncated is expected_truncated
        assert resp.body is not None
        assert len(resp.body) == min(body_len, max_bytes)


@pytest.mark.parametrize(
    "bad_peer",
    [None, ("93.184.216.34", 8765), ("127.0.0.1", 9999)],
)
def test_transport_send_aborts_on_peer_mismatch_before_reading_body(
    monkeypatch: pytest.MonkeyPatch,
    bad_peer: Any,
) -> None:
    policy = ScopePolicy(authorized_port=8765, allowed_paths=("/api/v1/resources/{resource_id}",))
    req = policy.authorize(
        RequestIntent(method="GET", url="http://127.0.0.1:8765/api/v1/resources/resource-a")
    )

    class _FakeStream:
        def get_extra_info(self, key: str) -> Any:
            return bad_peer if key == "server_addr" else None

    class _FakeResponse:
        status_code = 200
        headers = httpx.Headers({"content-type": "application/json"})
        extensions: dict[str, Any] = (
            {"network_stream": _FakeStream()} if bad_peer is not None else {}
        )

        def iter_raw(self, chunk_size: int = 8192) -> Any:
            raise AssertionError("Body must never be read when peer address check fails")

    with HttpxTransport(scope_policy=policy) as transport:

        @contextmanager
        def _fake_stream(*args: Any, **kwargs: Any) -> Any:
            yield _FakeResponse()

        monkeypatch.setattr(transport._client, "stream", _fake_stream)
        with pytest.raises(PolicyViolation):
            transport.send(req)


def test_transport_same_origin_loopback_redirect_is_not_followed() -> None:
    cfg = _make_mock_config(mode=MockMode.VULNERABLE_IDOR, fault_mode=FaultMode.REDIRECT)
    with LocalMockServer(cfg) as server:
        # Point redirect right back to an in-scope loopback URL on the same mock server.
        server._httpd.mock_config = dataclasses.replace(  # type: ignore[union-attr]
            cfg, redirect_location=f"{server.origin}/api/v1/resources/resource-a"
        )
        policy = ScopePolicy(
            authorized_port=server.port,
            allowed_paths=("/api/v1/resources/{resource_id}",),
        )
        req = policy.authorize(
            RequestIntent(
                method="GET",
                url=f"{server.origin}/api/v1/resources/resource-b",
                headers={"Authorization": f"Bearer {cfg.token_a}"},
            )
        )
        with HttpxTransport(scope_policy=policy) as transport:
            resp = transport.send(req)

        assert resp.status_code == 302
        assert server.request_count == 1


def test_transport_connection_refused_and_closed_lifecycle_and_limits_validation() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        unused_port = int(sock.getsockname()[1])

    policy = ScopePolicy(
        authorized_port=unused_port,
        allowed_paths=("/api/v1/resources/{resource_id}",),
    )
    req = policy.authorize(
        RequestIntent(
            method="GET",
            url=f"http://127.0.0.1:{unused_port}/api/v1/resources/resource-a",
        )
    )
    transport = HttpxTransport(scope_policy=policy)
    resp = transport.send(req)
    assert resp.status_code is None
    assert resp.body is None
    assert resp.error is not None
    assert "connect" in resp.error.lower()
    # TransportResponse repr must exclude raw headers/body
    assert "headers=" not in repr(resp)
    assert "body=" not in repr(resp)

    transport.close()
    transport.close()  # idempotent
    with pytest.raises(RuntimeError):
        transport.send(req)

    # TransportLimits rejects NaN, Inf, bool, non-positive, out-of-range values
    for bad in (float("nan"), float("inf"), -1.0, 0.0, 31.0, True):
        with pytest.raises(ValueError):
            TransportLimits(read_timeout=bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        TransportLimits(total_timeout=float("nan"))
    with pytest.raises(ValueError):
        TransportLimits(max_response_bytes=512)
    with pytest.raises(ValueError):
        TransportLimits(max_response_bytes=True)
