"""Constrained HTTP transport boundary (FR-01, FR-02, ADR-0002)."""

from cagebounty.transport.httpx_transport import HttpxTransport, verify_peer_address
from cagebounty.transport.interface import Transport, TransportLimits, TransportResponse

__all__ = [
    "HttpxTransport",
    "Transport",
    "TransportLimits",
    "TransportResponse",
    "verify_peer_address",
]
