"""Abstract transport interface and bounded response models (ARCHITECTURE.md §2, §5)."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol, runtime_checkable

from cagebounty.policy.scope import AuthorizedRequest


@dataclass(frozen=True, slots=True)
class TransportLimits:
    """Conservative timeout and response-size limits enforced by Transport."""

    connect_timeout: float = 2.0
    read_timeout: float = 5.0
    write_timeout: float = 2.0
    pool_timeout: float = 2.0
    total_timeout: float = 10.0
    max_response_bytes: int = 65536

    def __post_init__(self) -> None:
        for name, val, upper in (
            ("connect_timeout", self.connect_timeout, 30.0),
            ("read_timeout", self.read_timeout, 30.0),
            ("write_timeout", self.write_timeout, 30.0),
            ("pool_timeout", self.pool_timeout, 30.0),
            ("total_timeout", self.total_timeout, 60.0),
        ):
            if (
                isinstance(val, bool)
                or not isinstance(val, (int, float))
                or not math.isfinite(val)
                or val <= 0.0
                or val > upper
            ):
                raise ValueError(f"{name} must be a finite positive number <= {upper} seconds")
        if (
            isinstance(self.max_response_bytes, bool)
            or not isinstance(self.max_response_bytes, int)
            or self.max_response_bytes < 1024
            or self.max_response_bytes > 1048576
        ):
            raise ValueError("max_response_bytes must be an integer between 1024 and 1048576")


@dataclass(frozen=True, slots=True)
class TransportResponse:
    """Bounded response or transport-error outcome from a single authorized request.

    Raw body bytes and headers are excluded from repr to avoid accidental unredacted logging.
    """

    status_code: int | None
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    body: bytes | None = field(repr=False)
    truncated: bool
    started_at: datetime
    duration_ms: int
    error: str | None = None


@runtime_checkable
class Transport(Protocol):
    """Narrow transport contract accepting exclusively ScopePolicy-approved requests."""

    def send(self, authorized_request: AuthorizedRequest) -> TransportResponse:
        """Execute a single authorized HTTP request without retries or redirects."""
        ...

    def close(self) -> None:
        """Release any underlying transport resources."""
        ...
