"""Constrained httpx transport adapter enforcing MVP security boundaries (ADR-0002, ADR-0005).

Invariants enforced here:
- Accepts exclusively an AuthorizedRequest minted by the bound ScopePolicy.
- Environment proxies disabled (trust_env=False on both Client and HTTPTransport).
- Redirects disabled (follow_redirects=False, max_redirects=0).
- Retries disabled (retries=0), HTTP/1.1 only, concurrency capped to 1 connection, no keepalive.
- Cookie jar cleared before and after every send (never replays target-set cookies).
- Connected peer address verified as literal ('127.0.0.1', authorized_port) before body read.
- Unsupported Content-Encoding rejected without decompression; body streamed via iter_raw().
- Both max_response_bytes cap and total_timeout deadline enforced during streaming.
- Raw httpx.Client is never exposed outside this module.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any, Self

import httpx

from cagebounty.config.schema import MAX_REQUEST_BODY_BYTES
from cagebounty.policy.scope import AuthorizedRequest, PolicyViolation, ScopePolicy
from cagebounty.transport.interface import TransportLimits, TransportResponse

_CHUNK_SIZE = 8192


def verify_peer_address(peer_addr: Any, *, expected_port: int) -> None:
    """Fail-closed verification that the connected TCP peer is 127.0.0.1:<expected_port>."""
    if (
        not isinstance(peer_addr, tuple)
        or len(peer_addr) != 2
        or type(peer_addr[0]) is not str
        or type(peer_addr[1]) is not int
        or peer_addr[0] != "127.0.0.1"
        or peer_addr[1] != expected_port
    ):
        raise PolicyViolation(
            f"Connected peer address {peer_addr!r} violates MVP 127.0.0.1:{expected_port} boundary"
        )


def _has_unsupported_content_encoding(headers: httpx.Headers) -> bool:
    for header_val in headers.get_list("content-encoding"):
        for token in header_val.split(","):
            cleaned = token.strip().lower()
            if cleaned and cleaned != "identity":
                return True
    return False


class HttpxTransport:
    """Narrow synchronous HTTP transport backed by httpx.Client."""

    def __init__(
        self,
        *,
        scope_policy: ScopePolicy,
        limits: TransportLimits | None = None,
    ) -> None:
        self._scope_policy = scope_policy
        self._limits = TransportLimits() if limits is None else limits
        self._closed = False
        pool_limits = httpx.Limits(max_connections=1, max_keepalive_connections=0)
        self._client = httpx.Client(
            transport=httpx.HTTPTransport(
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
        """Execute a single ScopePolicy-authorized request with peer verification and byte cap."""
        if self._closed:
            raise RuntimeError("HttpxTransport has already been closed")

        if not self._scope_policy.is_authorized_request(authorized_request):
            raise PolicyViolation(
                "Transport refused request not authorized by its bound ScopePolicy"
            )

        base_url = (
            f"http://127.0.0.1:{self._scope_policy.authorized_port}{authorized_request.path}"
        )
        expected_url = (
            f"{base_url}?{authorized_request.query}" if authorized_request.query else base_url
        )
        body_ok = (
            authorized_request.body is None
            if authorized_request.method in ("GET", "DELETE")
            else (
                isinstance(authorized_request.body, bytes)
                and 0 < len(authorized_request.body) <= MAX_REQUEST_BODY_BYTES
            )
        )
        # Defense-in-depth re-assertion of local destination invariants prior to socket I/O.
        if (
            authorized_request.method not in ("GET", "POST", "PUT", "PATCH", "DELETE")
            or authorized_request.scheme != "http"
            or authorized_request.host != "127.0.0.1"
            or authorized_request.port != self._scope_policy.authorized_port
            or authorized_request.url != expected_url
            or not body_ok
        ):
            raise PolicyViolation("AuthorizedRequest failed defense-in-depth invariant check")

        started_at = datetime.now(UTC)
        start_monotonic = time.monotonic()
        deadline = start_monotonic + self._limits.total_timeout

        request_headers = dict(authorized_request.headers)
        request_headers["Accept-Encoding"] = "identity"

        self._client.cookies.clear()
        try:
            with self._client.stream(
                authorized_request.method,
                authorized_request.url,
                headers=request_headers,
                content=authorized_request.body,
            ) as response:
                network_stream = response.extensions.get("network_stream")
                peer_addr = (
                    network_stream.get_extra_info("server_addr")
                    if network_stream is not None
                    else None
                )
                verify_peer_address(
                    peer_addr, expected_port=self._scope_policy.authorized_port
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
                        error="Unsupported response Content-Encoding (identity-only in MVP)",
                    )

                buf = bytearray()
                truncated = False
                max_bytes = self._limits.max_response_bytes

                # Use iter_raw() so httpx never invokes automatic decompression decoders.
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
