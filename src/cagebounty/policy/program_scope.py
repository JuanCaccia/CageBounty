"""Read-only manual program scope document importer (ROADMAP Phase 5, SECURITY §1 & §8).

CRITICAL INVARIANT:
Imported program scope documents are purely descriptive reference records for a researcher's
notes. They NEVER enable live-target testing, NEVER modify ScopePolicy, and NEVER authorize
network requests outside http://127.0.0.1:<authorized_port>.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from cagebounty.policy.redaction import REDACTED_PLACEHOLDER, Redactor

MAX_SCOPE_DOC_BYTES = 256 * 1024  # 256 KiB hard bound on manual scope documents
_MAX_ASSETS = 200
_MAX_NOTES = 100
_AUTHORIZATION_NOTICE = (
    "Reference document only. Imported program scope CANNOT enable live-target testing, "
    "modify ScopePolicy, or authorize requests outside http://127.0.0.1:<authorized_port>."
)
_URL_USERINFO_RE = re.compile(r"(https?://)[^/\s@]+@", re.IGNORECASE)
_INLINE_KV_SECRET_RE = re.compile(
    r"\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret|cookie)\s*[:=]\s*[^\s,;\"']+",
    re.IGNORECASE,
)


class ProgramScopeError(ValueError):
    """Raised when a manually supplied program scope document cannot be safely parsed."""


class ProgramScopeReference(BaseModel):
    """Immutable, read-only reference representation of a manually supplied scope document."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
        revalidate_instances="always",
    )

    schema_version: Literal[1] = 1
    program_name: str = Field(min_length=1, max_length=120)
    source_format: Literal["json", "text"]
    source_digest: str = Field(min_length=64, max_length=64)
    in_scope_assets: tuple[str, ...] = Field(default=(), max_length=_MAX_ASSETS)
    out_of_scope_assets: tuple[str, ...] = Field(default=(), max_length=_MAX_ASSETS)
    notes: tuple[str, ...] = Field(default=(), max_length=_MAX_NOTES)
    truncated: bool = False
    live_testing_enabled: Literal[False] = False
    authorization_notice: str = _AUTHORIZATION_NOTICE


def _clean_item(value: object, redactor: Redactor, *, max_len: int) -> str:
    # Redact both before and after ANSI/control/BiDi stripping (prevents ANSI-smuggled tokens).
    cleaned = redactor.redact_and_sanitize(str(value))
    cleaned = _URL_USERINFO_RE.sub(rf"\1{REDACTED_PLACEHOLDER}@", cleaned)
    cleaned = _INLINE_KV_SECRET_RE.sub(rf"\1={REDACTED_PLACEHOLDER}", cleaned)
    return cleaned.strip()[:max_len]


def _read_bounded_regular_file(path: Path) -> bytes:
    if path.is_symlink():
        raise ProgramScopeError("Refusing symlinked scope document")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), os.O_RDONLY | nofollow | nonblock)
    except FileNotFoundError as exc:
        raise ProgramScopeError("Scope document not found") from exc
    except OSError as exc:
        raise ProgramScopeError(f"Unable to open scope document safely: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ProgramScopeError("Scope document must be a regular file")
        if st.st_size > MAX_SCOPE_DOC_BYTES:
            raise ProgramScopeError(
                f"Scope document exceeds maximum allowed size ({MAX_SCOPE_DOC_BYTES} bytes)"
            )
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(MAX_SCOPE_DOC_BYTES + 1)
    finally:
        if fd != -1:
            os.close(fd)

    if len(data) > MAX_SCOPE_DOC_BYTES:
        raise ProgramScopeError(
            f"Scope document exceeds maximum allowed size ({MAX_SCOPE_DOC_BYTES} bytes)"
        )
    if not data:
        raise ProgramScopeError("Scope document is empty")
    return data


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ProgramScopeError("Duplicate JSON key in scope document is not allowed")
        obj[k] = v
    return obj


def _reject_constants(token: str) -> Any:
    _ = token
    raise ProgramScopeError("Non-standard JSON constant is not allowed in scope document")


def _extract_str_list(
    raw: Any,
    *,
    field_name: str,
    redactor: Redactor,
    max_items: int,
    max_item_len: int,
) -> tuple[tuple[str, ...], bool]:
    if raw is None:
        return (), False
    if not isinstance(raw, list):
        raise ProgramScopeError(f"Field {field_name!r} must be a JSON array of strings")
    # Validate every element's type before truncating so invalid entries cannot hide past the cap.
    for entry in raw:
        if not isinstance(entry, str):
            raise ProgramScopeError(f"Every entry in {field_name!r} must be a string")

    truncated = False
    items: list[str] = []
    for entry in raw:
        cleaned = _clean_item(entry, redactor, max_len=max_item_len)
        if not cleaned:
            continue
        if len(items) >= max_items:
            truncated = True
            break
        items.append(cleaned)
    return tuple(items), truncated


def _parse_json_scope(
    raw_text: str,
    *,
    source_digest: str,
    fallback_name: str,
    redactor: Redactor,
) -> ProgramScopeReference:
    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constants,
        )
    except ProgramScopeError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ProgramScopeError(f"Invalid JSON in scope document: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ProgramScopeError("JSON scope document root must be a JSON object")

    raw_name = parsed.get("program_name")
    if raw_name is None:
        raw_name = parsed.get("name")
    if raw_name is None:
        raw_name = fallback_name
    if not isinstance(raw_name, str):
        raise ProgramScopeError("program_name must be a string")
    program_name = _clean_item(raw_name, redactor, max_len=120) or "Unnamed Program"

    in_scope, trunc_in = _extract_str_list(
        parsed.get("in_scope") if "in_scope" in parsed else parsed.get("in_scope_assets"),
        field_name="in_scope",
        redactor=redactor,
        max_items=_MAX_ASSETS,
        max_item_len=256,
    )
    out_of_scope, trunc_out = _extract_str_list(
        parsed.get("out_of_scope")
        if "out_of_scope" in parsed
        else parsed.get("out_of_scope_assets"),
        field_name="out_of_scope",
        redactor=redactor,
        max_items=_MAX_ASSETS,
        max_item_len=256,
    )
    notes, trunc_notes = _extract_str_list(
        parsed.get("notes"),
        field_name="notes",
        redactor=redactor,
        max_items=_MAX_NOTES,
        max_item_len=512,
    )

    # Deliberately ignore any live_testing_enabled field from untrusted input and hardcode False.
    return ProgramScopeReference(
        program_name=program_name,
        source_format="json",
        source_digest=source_digest,
        in_scope_assets=in_scope,
        out_of_scope_assets=out_of_scope,
        notes=notes,
        truncated=trunc_in or trunc_out or trunc_notes,
        live_testing_enabled=False,
    )


def _classify_markdown_section(
    heading_lower: str,
) -> Literal["none", "in_scope", "out_of_scope", "notes"]:
    # Check negative/exclusion headings BEFORE positive "in scope" to avoid misclassifying
    # "Not In Scope" or "Out of Scope" as in-scope assets.
    if any(
        kw in heading_lower
        for kw in ("out of scope", "out-of-scope", "not in scope", "not-in-scope", "excluded")
    ):
        return "out_of_scope"
    if "in scope" in heading_lower or "in-scope" in heading_lower:
        return "in_scope"
    if any(kw in heading_lower for kw in ("note", "rule", "policy")):
        return "notes"
    return "none"


def _parse_text_scope(
    raw_text: str,
    *,
    source_digest: str,
    fallback_name: str,
    redactor: Redactor,
) -> ProgramScopeReference:
    program_name = _clean_item(fallback_name, redactor, max_len=120) or "Unnamed Program"
    title_seen = False
    in_scope: list[str] = []
    out_of_scope: list[str] = []
    notes: list[str] = []
    truncated = False
    section: Literal["none", "in_scope", "out_of_scope", "notes"] = "none"

    for raw_line in raw_text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            heading_text = stripped.lstrip("#").strip()
            detected = _classify_markdown_section(heading_text.lower())
            if detected != "none":
                section = detected
                continue
            if stripped.startswith("# ") and not title_seen:
                cleaned_title = _clean_item(heading_text, redactor, max_len=120)
                if cleaned_title:
                    program_name = cleaned_title
                    title_seen = True
                continue
            section = "none"
            continue

        item_text = stripped[2:].strip() if stripped.startswith(("- ", "* ")) else stripped
        if section == "in_scope":
            cleaned = _clean_item(item_text, redactor, max_len=256)
            if cleaned:
                if len(in_scope) < _MAX_ASSETS:
                    in_scope.append(cleaned)
                else:
                    truncated = True
        elif section == "out_of_scope":
            cleaned = _clean_item(item_text, redactor, max_len=256)
            if cleaned:
                if len(out_of_scope) < _MAX_ASSETS:
                    out_of_scope.append(cleaned)
                else:
                    truncated = True
        elif section == "notes":
            cleaned = _clean_item(item_text, redactor, max_len=512)
            if cleaned:
                if len(notes) < _MAX_NOTES:
                    notes.append(cleaned)
                else:
                    truncated = True

    return ProgramScopeReference(
        program_name=program_name,
        source_format="text",
        source_digest=source_digest,
        in_scope_assets=tuple(in_scope),
        out_of_scope_assets=tuple(out_of_scope),
        notes=tuple(notes),
        truncated=truncated,
        live_testing_enabled=False,
    )


def import_program_scope_document(path: Path) -> ProgramScopeReference:
    """Safely parse a local JSON or Markdown/text scope document as a read-only reference."""
    raw_bytes = _read_bounded_regular_file(path)
    source_digest = hashlib.sha256(raw_bytes).hexdigest()
    try:
        raw_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ProgramScopeError("Scope document must be valid UTF-8 text") from exc

    redactor = Redactor()
    fallback_name = path.stem or "Unnamed Program"

    if path.suffix.lower() == ".json" or raw_text.lstrip().startswith("{"):
        return _parse_json_scope(
            raw_text,
            source_digest=source_digest,
            fallback_name=fallback_name,
            redactor=redactor,
        )
    return _parse_text_scope(
        raw_text,
        source_digest=source_digest,
        fallback_name=fallback_name,
        redactor=redactor,
    )
