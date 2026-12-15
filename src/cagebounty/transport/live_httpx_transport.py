"""DNS-rebinding-resistant live HTTPS transport adapter (Phase 8 Gate 3, ADR-0011).

Invariants enforced here:
- Accepts exclusively an AuthorizedRequest minted by its bound LiveScopePolicy with a pinned_ip.
- Connects directly to the pre-validated pinned_ip over HTTPS while preserving the original
  Host header and TLS SNI (extensions={'sni_hostname': ...}) with strict TLS verification.
- Verifies post-connect TCP peer IP equals authorized_request.pinned_ip before reading any bytes.
- Disables environment proxies (trust_env=False), redirects (follow_redirects=False), retries
  (retries=0), server Set-Cookie replay (cookies cleared before & after), and automatic
  decompression (iter_raw + Accept-Encoding: identity).
- Enforces max_connections=1, strict max_response_bytes cap, and total_timeout deadline.
"""

from __future__ import annotations

import ipaddress
import ssl
import time
from datetime import UTC, datetime
from typing import Any, Self

import httpx

from cagebounty.config.schema import MAX_REQUEST_BODY_BYTES
from cagebounty.policy.live_scope import LiveScopePolicy
from cagebounty.policy.scope import AuthorizedRequest, PolicyViolation
from cagebounty.transport.httpx_transport import _has_unsupported_content_encoding
from cagebounty.transport.interface import TransportLimits, TransportResponse

_CHUNK_SIZE = 8192


def _verify_pinned_peer(peer_addr: Any, *, expected_ip: str, expected_port: int) -> None:
    if (
        not isinstance(peer_addr, tuple)
        or len(peer_addr) < 2
        or type(peer_addr[0]) is not str
        or type(peer_addr[1]) is not int
        or peer_addr[1] != expected_port
    ):
        raise PolicyViolation(
            f"Connected peer {peer_addr!r} failed live pinned-IP peer verification"
        )
    try:
        actual = ipaddress.ip_address(peer_addr[0])
        expected = ipaddress.ip_address(expected_ip)
    except ValueError as exc:
        raise PolicyViolation(f"Invalid peer IP address: {peer_addr[0]!r}") from exc
    if actual != expected:
        raise PolicyViolation(
            f"Connected peer IP {peer_addr[0]!r} does not match pinned IP {expected_ip!r}"
        )


def _format_ip_url_host(ip_str: str) -> str:
    ip = ipaddress.ip_address(ip_str)
    return f"[{ip}]" if isinstance(ip, ipaddress.IPv6Address) else str(ip)


class LiveHttpxTransport:
    """Constrained live HTTPS transport bound strictly to a LiveScopePolicy with IP pinning."""

    def __init__(
        self,
        *,
        scope_policy: LiveScopePolicy,
        limits: TransportLimits | None = None,
        ssl_context: ssl.SSLContext | bool = True,
    ) -> None:
        if not isinstance(scope_policy, LiveScopePolicy):
            raise PolicyViolation("LiveHttpxTransport requires a LiveScopePolicy")
        if ssl_context is False:
            raise PolicyViolation("Disabling TLS certificate verification is forbidden")
        self._scope_policy = scope_policy
        self._limits = TransportLimits() if limits is None else limits
        self._closed = False
        pool_limits = httpx.Limits(max_connections=1, max_keepalive_connections=0)
        self._client = httpx.Client(
            transport=httpx.HTTPTransport(
                verify=ssl_context,
                retries=0,
                limits=pool_limits,
                trust_env=False,
                http1=True,
                http2=False,
            ),
            timeout=httpx.Timeout(
                connect=self._limits.connect_timeout,
                read=self._limits.read_timeout,
                write=self._limits.write_timeout,
                pool=self._limits.pool_timeout,
            ),
            limits=pool_limits,
            headers={"Accept-Encoding": "identity"},
            follow_redirects=False,
            max_redirects=0,
            trust_env=False,
        )

    def send(self, authorized_request: AuthorizedRequest) -> TransportResponse:
        """Execute a single LiveScopePolicy-approved HTTPS request directly to pinned_ip."""
        if self._closed:
            raise RuntimeError("LiveHttpxTransport has already been closed")

        if not self._scope_policy.is_authorized_request(authorized_request):
            raise PolicyViolation(
                "LiveHttpxTransport refused request not authorized by its bound LiveScopePolicy"
            )
        if authorized_request.pinned_ip is None:
            raise PolicyViolation("LiveHttpxTransport requires a pre-validated pinned_ip")
        body_ok = (
            authorized_request.body is None
            if authorized_request.method in ("GET", "DELETE")
            else (
                isinstance(authorized_request.body, bytes)
                and 0 < len(authorized_request.body) <= MAX_REQUEST_BODY_BYTES
            )
        )
        if authorized_request.scheme != "https" or not body_ok:
            raise PolicyViolation("AuthorizedRequest failed live defense-in-depth check")

        pinned_ip = authorized_request.pinned_ip
        ip_host = _format_ip_url_host(pinned_ip)
        port_part = f":{authorized_request.port}"
        query_part = f"?{authorized_request.query}" if authorized_request.query else ""
        pinned_connect_url = f"https://{ip_host}{port_part}{authorized_request.path}{query_part}"

        host_header = (
            authorized_request.host
            if authorized_request.port == 443
            else f"{authorized_request.host}:{authorized_request.port}"
        )
        request_headers = dict(authorized_request.headers)
        request_headers["Host"] = host_header
        request_headers["Accept-Encoding"] = "identity"

        started_at = datetime.now(UTC)
        start_monotonic = time.monotonic()
        deadline = start_monotonic + self._limits.total_timeout

        self._client.cookies.clear()
        try:
            with self._client.stream(
                authorized_request.method,
                pinned_connect_url,
                headers=request_headers,
                content=authorized_request.body,
                extensions={"sni_hostname": authorized_request.host.encode("ascii")},
            ) as response:
                network_stream = response.extensions.get("network_stream")
                peer_addr = (
                    network_stream.get_extra_info("server_addr")
                    if network_stream is not None
                    else None
                )
                _verify_pinned_peer(
                    peer_addr,
                    expected_ip=pinned_ip,
                    expected_port=authorized_request.port,
                )

                if response.status_code < 100 or response.status_code > 599:
                    duration_ms = max(0, int((time.monotonic() - start_monotonic) * 1000))
                    return TransportResponse(
                        status_code=None,
                        headers=(),
                        body=None,
                        truncated=False,
                        started_at=started_at,
                        duration_ms=duration_ms,
                        error=f"Invalid HTTP status code: {response.status_code}",
                    )

                if _has_unsupported_content_encoding(response.headers):
                    duration_ms = max(0, int((time.monotonic() - start_monotonic) * 1000))
                    return TransportResponse(
                        status_code=None,
                        headers=(),
                        body=None,
                        truncated=False,
                        started_at=started_at,
                        duration_ms=duration_ms,
                        error="Unsupported response Content-Encoding (identity-only)",
                    )

                buf = bytearray()
                truncated = False
                max_bytes = self._limits.max_response_bytes
                for chunk in response.iter_raw(chunk_size=_CHUNK_SIZE):
                    if time.monotonic() > deadline:
                        duration_ms = max(0, int((time.monotonic() - start_monotonic) * 1000))
                        return TransportResponse(
                            status_code=None,
                            headers=(),
                            body=None,
                            truncated=False,
                            started_at=started_at,
                            duration_ms=duration_ms,
                            error="TimeoutError: total response deadline exceeded",
                        )
                    if not chunk:
                        continue
                    remaining = max_bytes - len(buf)
                    if remaining <= 0:
                        truncated = True
                        break
                    if len(chunk) > remaining:
                        buf.extend(chunk[:remaining])
                        truncated = True
                        break
                    buf.extend(chunk)

                duration_ms = max(0, int((time.monotonic() - start_monotonic) * 1000))
                raw_headers = tuple((k, v) for k, v in response.headers.multi_items())
                return TransportResponse(
                    status_code=response.status_code,
                    headers=raw_headers,
                    body=bytes(buf),
                    truncated=truncated,
                    started_at=started_at,
                    duration_ms=duration_ms,
                    error=None,
                )
        except PolicyViolation:
            raise
        except httpx.HTTPError as exc:
            duration_ms = max(0, int((time.monotonic() - start_monotonic) * 1000))
            return TransportResponse(
                status_code=None,
                headers=(),
                body=None,
                truncated=False,
                started_at=started_at,
                duration_ms=duration_ms,
                error=f"{type(exc).__name__}: {exc}",
            )
        finally:
            self._client.cookies.clear()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._client.cookies.clear()
            self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
