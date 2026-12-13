"""Versioned, strict test-case configuration schema (FR-02, ADR-0002, ADR-0003)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import ClassVar, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_ORIGIN_RE = re.compile(r"^http://127\.0\.0\.1:([1-9][0-9]{0,4})$")
_ENV_REF_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SAFE_PATH_SEGMENT_RE = re.compile(r"^(?:\{resource_id\}|[A-Za-z0-9._~-]+)$")
_MARKER_AUTH_PREFIX_RE = re.compile(r"^(?:Bearer|Basic|Token)\s+", re.IGNORECASE)
_MARKER_UNSAFE_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u0085\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]"
)

HttpMethod = Literal["GET"]


def validate_path_template(path: str) -> str:
    if not path or not path.startswith("/"):
        raise ValueError("Path must start with '/'")
    if any(ch in path for ch in ("\\", "?", "#", " ", "\t", "\r", "\n")) or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in path
    ):
        raise ValueError("Path contains forbidden characters")
    if "//" in path:
        raise ValueError("Path must not contain empty segments ('//')")
    segments = path.split("/")[1:]
    if not segments or any(seg == "" for seg in segments):
        raise ValueError("Path must not be root-only or end with a trailing slash")
    for seg in segments:
        if seg in (".", ".."):
            raise ValueError("Path traversal segments ('.', '..') are forbidden")
        if not _SAFE_PATH_SEGMENT_RE.fullmatch(seg):
            raise ValueError("Unsupported characters in path segment")
    return path


class FixtureContract(BaseModel):
    """Declarative response expectations distinguishing CONFIRMED, DISPROVEN, and UNRESOLVED."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    marker_json_path: tuple[str, ...] = ("resource", "marker")
    resource_id_json_path: tuple[str, ...] | None = ("resource", "id")
    positive_expected_status: int = Field(default=200, ge=200, le=299)
    negative_expected_statuses: tuple[int, ...] = (404,)
    disproven_expected_statuses: tuple[int, ...] = (403, 404)
    cross_identity_confirmed_status: int = Field(default=200, ge=200, le=299)
    expected_content_type_prefix: str = "application/json"
    max_response_bytes: int = Field(default=65536, ge=1024, le=1048576)

    @field_validator("marker_json_path")
    @classmethod
    def _check_marker_path(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value or any(not part or not part.strip() for part in value):
            raise ValueError("marker_json_path must contain non-empty field names")
        return value

    @field_validator("resource_id_json_path")
    @classmethod
    def _check_resource_id_path(
        cls, value: tuple[str, ...] | None
    ) -> tuple[str, ...] | None:
        if value is not None and (not value or any(not part or not part.strip() for part in value)):
            raise ValueError("resource_id_json_path must be None or non-empty field names")
        return value

    @field_validator("negative_expected_statuses", "disproven_expected_statuses")
    @classmethod
    def _check_client_error_statuses(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        if not value:
            raise ValueError("Expected status list must not be empty")
        if any(status < 400 or status > 499 for status in value):
            raise ValueError("Expected non-disclosure/negative statuses must be HTTP 4xx")
        return value

    @field_validator("expected_content_type_prefix")
    @classmethod
    def _check_content_type(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not cleaned or "/" not in cleaned:
            raise ValueError("expected_content_type_prefix must be a valid MIME prefix")
        return cleaned


class TestCase(BaseModel):
    """Validated, immutable MVP IDOR test case."""

    __test__: ClassVar[bool] = False
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    schema_version: Literal[1]
    id: UUID = Field(default_factory=uuid4)
    name: str = Field(min_length=1, max_length=120)
    target_origin: str
    allowed_paths: tuple[str, ...] = Field(min_length=1)
    resource_path_template: str
    allowed_methods: tuple[HttpMethod, ...] = Field(min_length=1)
    identity_a_ref: str
    identity_b_ref: str
    resource_a_id: str
    resource_b_id: str
    negative_resource_id: str
    marker_a: str = Field(min_length=8, max_length=256)
    marker_b: str = Field(min_length=8, max_length=256)
    fixture_contract: FixtureContract = Field(default_factory=FixtureContract)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def target_port(self) -> int:
        match = _ORIGIN_RE.fullmatch(self.target_origin)
        if match is None:  # pragma: no cover - guarded by field validator
            raise ValueError("Invalid target_origin")
        return int(match.group(1))

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("name must not contain control characters")
        stripped = value.strip()
        if not stripped:
            raise ValueError("name must not be blank")
        return stripped

    @field_validator("target_origin")
    @classmethod
    def _check_target_origin(cls, value: str) -> str:
        match = _ORIGIN_RE.fullmatch(value)
        if match is None:
            raise ValueError(
                "MVP target_origin must be strictly 'http://127.0.0.1:<port>' "
                "(no hostnames, localhost, IPv6, userinfo, paths, or https)"
            )
        port = int(match.group(1))
        if port < 1 or port > 65535:
            raise ValueError("target_origin port must be between 1 and 65535")
        return value

    @field_validator("allowed_paths")
    @classmethod
    def _check_allowed_paths(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(validate_path_template(p) for p in value)

    @field_validator("resource_path_template")
    @classmethod
    def _check_resource_path_template(cls, value: str) -> str:
        validated = validate_path_template(value)
        if "{resource_id}" not in validated:
            raise ValueError("resource_path_template must include '{resource_id}'")
        return validated

    @field_validator("identity_a_ref", "identity_b_ref")
    @classmethod
    def _check_identity_ref(cls, value: str) -> str:
        if not _ENV_REF_RE.fullmatch(value):
            raise ValueError(
                "Identity reference must be an environment variable identifier "
                "(uppercase letters, digits, underscores), never a raw credential"
            )
        return value

    @field_validator("resource_a_id", "resource_b_id", "negative_resource_id")
    @classmethod
    def _check_resource_id(cls, value: str) -> str:
        if not _RESOURCE_ID_RE.fullmatch(value):
            raise ValueError("Resource ID must match [A-Za-z0-9_-]{1,64}")
        return value

    @field_validator("marker_a", "marker_b")
    @classmethod
    def _check_marker(cls, value: str) -> str:
        if not value.strip() or _MARKER_UNSAFE_RE.search(value) is not None:
            raise ValueError("Marker must be a non-blank printable synthetic string")
        if _MARKER_AUTH_PREFIX_RE.match(value.strip()) is not None:
            raise ValueError("Marker must be a synthetic value, never an authorization credential")
        return value

    @model_validator(mode="after")
    def _check_cross_field_invariants(self) -> TestCase:
        if self.resource_path_template not in self.allowed_paths:
            raise ValueError("resource_path_template must be listed in allowed_paths")
        if self.identity_a_ref == self.identity_b_ref:
            raise ValueError("identity_a_ref and identity_b_ref must be distinct")
        resource_ids = {self.resource_a_id, self.resource_b_id, self.negative_resource_id}
        if len(resource_ids) != 3:
            raise ValueError(
                "resource_a_id, resource_b_id, and negative_resource_id must be distinct"
            )
        if self.marker_a == self.marker_b:
            raise ValueError("marker_a and marker_b must be distinct")
        return self
