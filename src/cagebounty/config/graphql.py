"""Strict GraphQL operation and field-level authorization schema (Phase 9.5, ADR-0016).

Mutations are disabled by default and require explicit double opt-in:
allow_mutation=True AND a non-empty canary_resource_attestation.
"""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from cagebounty.policy.redaction import contains_unsafe_unicode

GraphqlOperationType = Literal["query", "mutation"]

MAX_GRAPHQL_QUERY_CHARS = 8192
_OP_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_ERROR_CODE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_MUTATION_KEYWORD_RE = re.compile(r"(?:^|[\s}])mutation\b", re.IGNORECASE)
_QUERY_KEYWORD_RE = re.compile(r"(?:^|[\s}])query\b", re.IGNORECASE)
_OP_HEADER_RE = re.compile(r"\b(query|mutation)\s+([A-Za-z_][A-Za-z0-9_]{0,63})\b")
_FORBIDDEN_QUERY_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u0085\u061c\u200e\u200f"
    r"\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]"
)


class GraphqlOperation(BaseModel):
    """Validated GraphQL operation (query by default; mutation requires double opt-in)."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    operation_type: GraphqlOperationType = "query"
    operation_name: str
    query: str = Field(min_length=3, max_length=MAX_GRAPHQL_QUERY_CHARS)
    variables_template: dict[str, Any] = Field(default_factory=dict)
    allow_mutation: bool = False
    canary_resource_attestation: str | None = None

    @field_validator("operation_name")
    @classmethod
    def _check_op_name(cls, value: str) -> str:
        if not _OP_NAME_RE.fullmatch(value):
            raise ValueError("operation_name must match ^[A-Za-z_][A-Za-z0-9_]{0,63}$")
        return value

    @field_validator("query")
    @classmethod
    def _check_query(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("GraphQL query must not be blank")
        if _FORBIDDEN_QUERY_CONTROL_RE.search(stripped) is not None:
            raise ValueError("GraphQL query must not contain control or BiDi characters")
        if "{" not in stripped or "}" not in stripped:
            raise ValueError("GraphQL query must contain a selection set ('{ ... }')")
        return stripped

    @field_validator("canary_resource_attestation")
    @classmethod
    def _check_attestation(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if len(stripped) < 10 or len(stripped) > 256 or contains_unsafe_unicode(stripped):
            raise ValueError(
                "canary_resource_attestation must be 10..256 safe printable characters"
            )
        return stripped

    @model_validator(mode="after")
    def _check_graphql_invariants(self) -> GraphqlOperation:
        has_mutation_kw = _MUTATION_KEYWORD_RE.search(self.query) is not None
        if has_mutation_kw and self.operation_type != "mutation":
            raise ValueError(
                "GraphQL query text declares a mutation while operation_type='query'; "
                "set operation_type='mutation' with explicit double opt-in"
            )
        if self.operation_type == "mutation":
            if not has_mutation_kw:
                raise ValueError(
                    "operation_type='mutation' requires a 'mutation' operation in query text"
                )
            if not self.allow_mutation or not self.canary_resource_attestation:
                raise ValueError(
                    "GraphQL mutation requires explicit double opt-in: "
                    "allow_mutation=True AND canary_resource_attestation"
                )
        elif self.allow_mutation:
            raise ValueError("allow_mutation=True is only valid when operation_type='mutation'")

        # Ensure variables_template is JSON-serializable without NaN/Infinity
        try:
            json.dumps(self.variables_template, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid GraphQL variables_template: {exc}") from exc

        return self


class GraphqlFieldAuthContract(BaseModel):
    """Declarative GraphQL envelope and field-level authorization contract."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    denied_error_codes: tuple[str, ...] = (
        "FORBIDDEN",
        "UNAUTHORIZED",
        "UNAUTHENTICATED",
        "ACCESS_DENIED",
    )
    not_found_error_codes: tuple[str, ...] = ("NOT_FOUND",)
    fail_closed_error_codes: tuple[str, ...] = (
        "GRAPHQL_PARSE_FAILED",
        "GRAPHQL_VALIDATION_FAILED",
        "BAD_USER_INPUT",
        "INTERNAL_SERVER_ERROR",
    )
    require_matching_error_path: bool = False

    @field_validator("denied_error_codes", "not_found_error_codes", "fail_closed_error_codes")
    @classmethod
    def _check_error_codes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value or len(value) > 16:
            raise ValueError("GraphQL error code list must contain 1..16 entries")
        cleaned: list[str] = []
        for code in value:
            norm = code.strip().upper()
            if not _ERROR_CODE_RE.fullmatch(norm):
                raise ValueError(f"Invalid GraphQL error code: {code!r}")
            if norm not in cleaned:
                cleaned.append(norm)
        return tuple(cleaned)


def render_graphql_body(op: GraphqlOperation) -> dict[str, Any]:
    """Render standard GraphQL HTTP POST JSON envelope from a GraphqlOperation."""
    return {
        "operationName": op.operation_name,
        "query": op.query,
        "variables": dict(op.variables_template),
    }


def extract_graphql_operation_info(
    raw_body: str | None,
) -> tuple[GraphqlOperationType, str, str, dict[str, Any]] | None:
    """Detect a GraphQL JSON POST body and extract (op_type, op_name, query, variables)."""
    if not raw_body:
        return None
    try:
        parsed = json.loads(raw_body)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None
    raw_query = parsed.get("query")
    if not isinstance(raw_query, str) or "{" not in raw_query or "}" not in raw_query:
        return None
    query = raw_query.strip()
    if not query or len(query) > MAX_GRAPHQL_QUERY_CHARS:
        return None

    op_type: GraphqlOperationType = (
        "mutation" if _MUTATION_KEYWORD_RE.search(query) is not None else "query"
    )
    raw_op_name = parsed.get("operationName")
    op_name: str | None = None
    if isinstance(raw_op_name, str) and _OP_NAME_RE.fullmatch(raw_op_name.strip()):
        op_name = raw_op_name.strip()
    if op_name is None:
        m = _OP_HEADER_RE.search(query)
        if m is not None and _OP_NAME_RE.fullmatch(m.group(2)):
            op_name = m.group(2)
    if op_name is None:
        op_name = "AnonymousMutation" if op_type == "mutation" else "AnonymousQuery"

    raw_vars = parsed.get("variables")
    variables: dict[str, Any] = dict(raw_vars) if isinstance(raw_vars, dict) else {}
    return op_type, op_name, query, variables
