"""Offline redacted HAR and Burp XML capture importer -> TestCase v2 drafts (ADR-0010).

Security invariants:
- Bounded regular-file read with O_NOFOLLOW (<= 5 MiB) and strict UTF-8 decoding.
- Rejects XML DTD/ENTITY declarations before parsing (prevents XXE / billion laughs).
- Extracts auth schemes and scrubs every observed credential through Redactor immediately.
- Never persists captured tokens, cookies, API keys, or response PII into generated drafts.
- Never enables live testing (live_testing_enabled is structurally False on draft reports).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qsl, urlsplit

from pydantic import BaseModel, ConfigDict, Field

from cagebounty.config.authoring import build_test_case_template
from cagebounty.config.graphql import (
    GraphqlFieldAuthContract,
    GraphqlOperation,
    extract_graphql_operation_info,
    render_graphql_body,
)
from cagebounty.config.schema import (
    AuthScheme,
    HttpMethod,
    JsonPathSegment,
    ResponseMode,
    TestCase,
    validate_path_template,
)
from cagebounty.policy.redaction import MIN_SECRET_LENGTH, Redactor, sanitize_untrusted_text

MAX_CAPTURE_BYTES = 5 * 1024 * 1024  # 5 MiB hard cap on offline captures
_MAX_CAPTURE_ENTRIES = 500
_MAX_DRAFTS = 64
_MIN_OPAQUE_COOKIE_SECRET_LEN = 12

_STATIC_EXTENSIONS = frozenset(
    {
        ".js",
        ".mjs",
        ".css",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".webp",
        ".avif",
        ".bmp",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".map",
        ".mp4",
        ".mp3",
        ".wasm",
        ".webmanifest",
    }
)
_VERSION_SEG_RE = re.compile(r"^v[0-9]+$", re.IGNORECASE)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_NUMERIC_ID_RE = re.compile(r"^[0-9]{1,18}$")
_SAFE_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SAFE_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SAFE_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_ID_KEY_HINTS = (
    "id",
    "resource_id",
    "resourceid",
    "user_id",
    "userid",
    "account_id",
    "accountid",
    "order_id",
    "orderid",
    "book_id",
    "bookid",
    "book_title",
    "item_id",
    "itemid",
    "doc_id",
    "docid",
    "object_id",
    "objectid",
    "uid",
    "pid",
)
_MARKER_KEY_HINTS = (
    "marker",
    "secret",
    "email",
    "private",
    "note",
    "notes",
    "content",
    "phone",
    "address",
    "profile",
    "bio",
    "description",
    "message",
)
_AUTH_HEADER_CANDIDATES = (
    "x-api-key",
    "x-auth-token",
    "x-session-token",
    "x-access-token",
    "api-key",
    "apikey",
)
_AUTH_COOKIE_HINTS = (
    "session",
    "sessionid",
    "sid",
    "phpsessid",
    "connect.sid",
    "jsessionid",
    "jwt",
    "token",
    "auth",
)
_XML_UNSAFE_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class CaptureImportError(ValueError):
    """Raised when an offline HAR or Burp XML capture cannot be safely parsed."""


@dataclass(frozen=True, slots=True)
class _ParsedExchange:
    method: str
    url: str
    request_headers: tuple[tuple[str, str], ...]
    request_body: str | None
    response_status: int | None
    response_headers: tuple[tuple[str, str], ...]
    response_body: str | None


class DraftCandidate(BaseModel):
    """Single sanitized TestCase v2 draft inferred from an offline HTTP capture."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    draft_id: str = Field(min_length=1, max_length=64)
    observed_origin: str = Field(min_length=1, max_length=256)
    observed_method: HttpMethod
    observed_path_template: str = Field(min_length=1, max_length=256)
    parameter_location: Literal["path", "query", "body"]
    detected_auth_scheme: AuthScheme
    test_case: TestCase
    notes: tuple[str, ...] = ()


class SkippedEntrySummary(BaseModel):
    """Redacted diagnostic record explaining why a capture entry was skipped (zero secrets)."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    entry_index: int = Field(ge=1)
    method: str = Field(min_length=1, max_length=16)
    path_redacted: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=1, max_length=64)


class CaptureDraftReport(BaseModel):
    """Read-only draft generation summary from an offline HAR or Burp XML capture."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    schema_version: Literal[1] = 1
    source_format: Literal["har", "burp_xml"]
    source_digest: str = Field(min_length=64, max_length=64)
    entries_inspected: int = Field(ge=0)
    skipped_count: int = Field(ge=0)
    skip_reasons: dict[str, int] = Field(default_factory=dict)
    skipped_entries: tuple[SkippedEntrySummary, ...] = ()
    truncated: bool = False
    drafts: tuple[DraftCandidate, ...] = ()
    live_testing_enabled: Literal[False] = False


def _read_bounded_capture(path: Path) -> bytes:
    if path.is_symlink():
        raise CaptureImportError("Refusing symlinked capture file")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), os.O_RDONLY | nofollow | nonblock)
    except FileNotFoundError as exc:
        raise CaptureImportError(f"Capture file not found: {path}") from exc
    except OSError as exc:
        raise CaptureImportError(f"Unable to open capture file safely: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CaptureImportError("Capture file must be a regular file")
        if st.st_size > MAX_CAPTURE_BYTES:
            raise CaptureImportError(
                f"Capture file exceeds maximum allowed size ({MAX_CAPTURE_BYTES} bytes)"
            )
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(MAX_CAPTURE_BYTES + 1)
    finally:
        if fd != -1:
            os.close(fd)

    if len(data) > MAX_CAPTURE_BYTES:
        raise CaptureImportError(
            f"Capture file exceeds maximum allowed size ({MAX_CAPTURE_BYTES} bytes)"
        )
    if not data:
        raise CaptureImportError("Capture file is empty")
    return data


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise CaptureImportError(f"Duplicate JSON key in capture: {k!r}")
        obj[k] = v
    return obj


def _reject_json_constants(token: str) -> Any:
    raise CaptureImportError(f"Non-standard JSON constant in capture: {token!r}")


def _parse_har_exchanges(raw_text: str) -> tuple[list[_ParsedExchange], bool]:
    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_json_constants,
        )
    except CaptureImportError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise CaptureImportError(f"Invalid HAR JSON: {exc}") from exc

    if not isinstance(parsed, dict) or not isinstance(parsed.get("log"), dict):
        raise CaptureImportError("HAR root must contain a 'log' object")
    entries = parsed["log"].get("entries")
    if not isinstance(entries, list):
        raise CaptureImportError("HAR 'log.entries' must be an array")

    truncated = len(entries) > _MAX_CAPTURE_ENTRIES
    exchanges: list[_ParsedExchange] = []
    for entry in entries[:_MAX_CAPTURE_ENTRIES]:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request")
        resp = entry.get("response")
        if not isinstance(req, dict):
            continue
        method = str(req.get("method", "")).upper().strip()
        url = str(req.get("url", "")).strip()
        if not method or not url:
            continue

        req_headers_list: list[tuple[str, str]] = []
        raw_req_hdrs = req.get("headers")
        if isinstance(raw_req_hdrs, list):
            for h in raw_req_hdrs:
                if isinstance(h, dict) and isinstance(h.get("name"), str):
                    req_headers_list.append((h["name"], str(h.get("value", ""))))
        # Also honor HAR structured cookies if Cookie header was omitted
        has_cookie_hdr = any(k.lower() == "cookie" for k, _ in req_headers_list)
        raw_cookies = req.get("cookies")
        if not has_cookie_hdr and isinstance(raw_cookies, list):
            pairs = [
                f"{c['name']}={c.get('value', '')}"
                for c in raw_cookies
                if isinstance(c, dict) and isinstance(c.get("name"), str)
            ]
            if pairs:
                req_headers_list.append(("Cookie", "; ".join(pairs)))

        req_body: str | None = None
        post_data = req.get("postData")
        if isinstance(post_data, dict) and isinstance(post_data.get("text"), str):
            req_body = post_data["text"]

        resp_status: int | None = None
        resp_headers_list: list[tuple[str, str]] = []
        resp_body: str | None = None
        if isinstance(resp, dict):
            raw_status = resp.get("status")
            if isinstance(raw_status, int) and not isinstance(raw_status, bool):
                resp_status = raw_status
            raw_resp_hdrs = resp.get("headers")
            if isinstance(raw_resp_hdrs, list):
                for h in raw_resp_hdrs:
                    if isinstance(h, dict) and isinstance(h.get("name"), str):
                        resp_headers_list.append((h["name"], str(h.get("value", ""))))
            content = resp.get("content")
            if isinstance(content, dict) and isinstance(content.get("text"), str):
                text_val = content["text"]
                if str(content.get("encoding", "")).lower() == "base64":
                    try:
                        resp_body = base64.b64decode(text_val).decode("utf-8", errors="replace")
                    except ValueError:
                        resp_body = None
                else:
                    resp_body = text_val

        exchanges.append(
            _ParsedExchange(
                method=method,
                url=url,
                request_headers=tuple(req_headers_list),
                request_body=req_body,
                response_status=resp_status,
                response_headers=tuple(resp_headers_list),
                response_body=resp_body,
            )
        )
    return exchanges, truncated


def _decode_raw_http_message(raw_text: str) -> tuple[str, tuple[tuple[str, str], ...], str | None]:
    sep = "\r\n\r\n" if "\r\n\r\n" in raw_text else "\n\n"
    if sep in raw_text:
        head, body = raw_text.split(sep, 1)
    else:
        head, body = raw_text, ""
    lines = head.splitlines()
    start_line = lines[0].strip() if lines else ""
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return start_line, tuple(headers), (body if body else None)


def _decode_burp_element_text(elem: ET.Element | None) -> str | None:
    if elem is None or elem.text is None:
        return None
    raw = elem.text.strip()
    if not raw:
        return None
    if elem.attrib.get("base64", "false").lower() == "true":
        try:
            return base64.b64decode(raw).decode("utf-8", errors="replace")
        except ValueError as exc:
            raise CaptureImportError("Invalid base64 payload in Burp XML item") from exc
    return raw


def _parse_burp_xml_exchanges(raw_text: str) -> tuple[list[_ParsedExchange], bool]:
    if _XML_UNSAFE_RE.search(raw_text) is not None:
        raise CaptureImportError("Refusing XML capture containing DOCTYPE or ENTITY declarations")
    try:
        root = ET.fromstring(raw_text)
    except ET.ParseError as exc:
        raise CaptureImportError(f"Invalid Burp XML capture: {exc}") from exc

    if root.tag != "items":
        raise CaptureImportError("Burp XML root element must be <items>")

    items = root.findall("item")
    truncated = len(items) > _MAX_CAPTURE_ENTRIES
    exchanges: list[_ParsedExchange] = []
    for item in items[:_MAX_CAPTURE_ENTRIES]:
        url = (item.findtext("url") or "").strip()
        method = (item.findtext("method") or "").strip().upper()
        req_raw = _decode_burp_element_text(item.find("request"))
        resp_raw = _decode_burp_element_text(item.find("response"))

        req_headers: tuple[tuple[str, str], ...] = ()
        req_body: str | None = None
        if req_raw:
            start_line, req_headers, req_body = _decode_raw_http_message(req_raw)
            if not method and start_line:
                method = start_line.split(" ", 1)[0].upper()

        resp_status: int | None = None
        resp_headers: tuple[tuple[str, str], ...] = ()
        resp_body: str | None = None
        raw_status = (item.findtext("status") or "").strip()
        if raw_status.isdigit():
            resp_status = int(raw_status)
        if resp_raw:
            resp_start, resp_headers, resp_body = _decode_raw_http_message(resp_raw)
            if resp_status is None:
                parts = resp_start.split(" ")
                if len(parts) >= 2 and parts[1].isdigit():
                    resp_status = int(parts[1])

        if method and url:
            exchanges.append(
                _ParsedExchange(
                    method=method,
                    url=url,
                    request_headers=req_headers,
                    request_body=req_body,
                    response_status=resp_status,
                    response_headers=resp_headers,
                    response_body=resp_body,
                )
            )
    return exchanges, truncated


def _detect_auth_and_secrets(
    headers: tuple[tuple[str, str], ...],
) -> tuple[AuthScheme, str | None, str | None, list[str]]:
    secrets_found: list[str] = []
    bearer_detected = False
    custom_header: str | None = None
    cookie_name: str | None = None

    for name, value in headers:
        lower = name.lower().strip()
        stripped_val = value.strip()
        if not stripped_val:
            continue
        if lower == "authorization":
            if len(stripped_val) >= MIN_SECRET_LENGTH:
                secrets_found.append(stripped_val)
            if stripped_val.lower().startswith("bearer "):
                token = stripped_val[7:].strip()
                if len(token) >= MIN_SECRET_LENGTH:
                    secrets_found.append(token)
                bearer_detected = True
            elif custom_header is None:
                custom_header = "Authorization"
        elif lower in _AUTH_HEADER_CANDIDATES:
            if len(stripped_val) >= MIN_SECRET_LENGTH:
                secrets_found.append(stripped_val)
            if custom_header is None and _SAFE_HEADER_NAME_RE.fullmatch(name.strip()):
                custom_header = name.strip()
        elif lower == "cookie":
            fallback_cookie: str | None = None
            for part in stripped_val.split(";"):
                if "=" not in part:
                    continue
                c_name, c_val = part.split("=", 1)
                c_name = c_name.strip()
                c_val = c_val.strip()
                is_auth_cookie = any(hint in c_name.lower() for hint in _AUTH_COOKIE_HINTS)
                if (is_auth_cookie and len(c_val) >= MIN_SECRET_LENGTH) or (
                    len(c_val) >= _MIN_OPAQUE_COOKIE_SECRET_LEN
                ):
                    secrets_found.append(c_val)
                if not _SAFE_COOKIE_NAME_RE.fullmatch(c_name):
                    continue
                if is_auth_cookie:
                    if cookie_name is None:
                        cookie_name = c_name
                elif fallback_cookie is None and len(c_val) >= MIN_SECRET_LENGTH:
                    fallback_cookie = c_name
            if cookie_name is None and fallback_cookie is not None:
                cookie_name = fallback_cookie

    if bearer_detected:
        return "bearer", None, None, secrets_found
    if custom_header is not None:
        return "header", custom_header, None, secrets_found
    if cookie_name is not None:
        return "cookie", None, cookie_name, secrets_found
    return "bearer", None, None, secrets_found


def _looks_like_id_segment(segment: str) -> bool:
    if not _SAFE_RESOURCE_ID_RE.fullmatch(segment):
        return False
    if _VERSION_SEG_RE.fullmatch(segment):
        return False
    if _NUMERIC_ID_RE.fullmatch(segment) or _UUID_RE.fullmatch(segment):
        return True
    # Hyphenated/underscored identifier containing digits (e.g. 'book-alice-001', 'res-a-001')
    return any(ch.isdigit() for ch in segment) and any(ch.isalpha() for ch in segment)


def _looks_like_id_key(key: str) -> bool:
    lower = key.lower()
    return lower in _ID_KEY_HINTS or lower.endswith("_id") or lower.endswith("id")


def _parameterize_path(path: str) -> tuple[str, str | None]:
    segments = [seg for seg in path.split("/") if seg]
    if not segments:
        return path, None
    # Scan from the end so '/api/v1/resources/res-a-001' replaces 'res-a-001'
    for idx in range(len(segments) - 1, -1, -1):
        seg = segments[idx]
        if _looks_like_id_segment(seg):
            new_segs = list(segments)
            new_segs[idx] = "{resource_id}"
            candidate = "/" + "/".join(new_segs)
            try:
                validate_path_template(candidate)
            except ValueError:
                return path, None
            return candidate, seg
    return path, None


def _parameterize_query(raw_query: str) -> tuple[dict[str, str] | None, str | None]:
    if not raw_query:
        return None, None
    pairs = parse_qsl(raw_query, keep_blank_values=False)
    if not pairs or len(pairs) > 16:
        return None, None
    template: dict[str, str] = {}
    observed_id: str | None = None
    for key, val in pairs:
        if key in template:
            return None, None
        if observed_id is None and (
            (_looks_like_id_key(key) and _SAFE_RESOURCE_ID_RE.fullmatch(val))
            or _looks_like_id_segment(val)
        ):
            template[key] = "{resource_id}"
            observed_id = val
        else:
            template[key] = val
    if observed_id is None:
        return None, None
    return template, observed_id


def _parameterize_json_body(
    raw_body: str | None,
) -> tuple[dict[str, Any] | None, str | None]:
    if not raw_body:
        return None, None
    try:
        parsed = json.loads(raw_body)
    except (json.JSONDecodeError, ValueError):
        return None, None
    if not isinstance(parsed, dict) or not parsed:
        return None, None

    found_id: list[str] = []

    def _walk(node: Any) -> Any:
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                if (
                    not found_id
                    and isinstance(k, str)
                    and _looks_like_id_key(k)
                    and isinstance(v, (str, int))
                    and not isinstance(v, bool)
                ):
                    str_v = str(v)
                    if _SAFE_RESOURCE_ID_RE.fullmatch(str_v):
                        found_id.append(str_v)
                        out[k] = "{resource_id}"
                        continue
                out[k] = _walk(v)
            return out
        if isinstance(node, list):
            return [_walk(item) for item in node]
        return node

    replaced = _walk(parsed)
    if not found_id:
        return None, None
    return replaced, found_id[0]


def _infer_response_contract(
    response_headers: tuple[tuple[str, str], ...],
    response_body: str | None,
    observed_id: str,
) -> tuple[ResponseMode, str, str, str | None]:
    content_type = "application/json"
    for k, v in response_headers:
        if k.lower() == "content-type":
            media = v.split(";", 1)[0].strip().lower()
            if media and "/" in media:
                content_type = media
            break

    if content_type in ("text/plain", "text/html"):
        return "text_exact", content_type, "resource.marker", None

    marker_path = "resource.marker"
    id_path: str | None = None
    if response_body:
        try:
            parsed = json.loads(response_body)
        except (json.JSONDecodeError, ValueError):
            parsed = None
        if isinstance(parsed, dict):
            candidates: list[tuple[int, str]] = []
            matched_id_paths: list[str] = []

            def _scan(node: Any, prefix: tuple[JsonPathSegment, ...]) -> None:
                if len(prefix) > 6:
                    return
                if isinstance(node, dict):
                    for k, v in node.items():
                        if not isinstance(k, str) or not k.strip() or "." in k:
                            continue
                        new_prefix = (*prefix, k)
                        dotted = ".".join(
                            f"[{p}]" if isinstance(p, int) else p for p in new_prefix
                        )
                        if isinstance(v, (str, int)) and not isinstance(v, bool):
                            if str(v) == observed_id and not matched_id_paths:
                                matched_id_paths.append(dotted)
                            elif isinstance(v, str) and len(v.strip()) >= 3:
                                score = 2 if any(h in k.lower() for h in _MARKER_KEY_HINTS) else 1
                                candidates.append((score, dotted))
                        elif isinstance(v, (dict, list)):
                            _scan(v, new_prefix)
                elif isinstance(node, list) and node:
                    _scan(node[0], (*prefix, 0))

            _scan(parsed, ())
            if matched_id_paths:
                id_path = matched_id_paths[0]
            if candidates:
                candidates.sort(key=lambda item: (-item[0], len(item[1])))
                marker_path = candidates[0][1]

    return "json_path", "application/json", marker_path, id_path


def _derive_distinct_resource_ids(observed_id: str) -> tuple[str, str, str]:
    res_a = observed_id if _SAFE_RESOURCE_ID_RE.fullmatch(observed_id) else "resource-a"
    if _NUMERIC_ID_RE.fullmatch(res_a):
        res_b = str(int(res_a) + 1)
        res_neg = "999999999" if res_a != "999999999" else "999999998"
    else:
        res_b = f"{res_a[:56]}-other"
        res_neg = "resource-nonexistent-999"
    if res_b == res_a:
        res_b = "resource-b-002"
    if res_neg in (res_a, res_b):
        res_neg = "resource-missing-999"
    return res_a, res_b, res_neg


def _parameterize_graphql_request(
    raw_body: str | None,
) -> tuple[str | None, GraphqlOperation | None, dict[str, Any] | None, str | None]:
    """Detect GraphQL JSON POST body and parameterize resource ID inside variables.

    Returns (skip_reason, graphql_op, rendered_body, observed_id).
    Mutations are skipped fail-closed with 'graphql_mutation_requires_opt_in'.
    """
    info = extract_graphql_operation_info(raw_body)
    if info is None:
        return None, None, None, None
    op_type, op_name, query_text, variables = info
    if op_type == "mutation":
        return "graphql_mutation_requires_opt_in", None, None, None
    if not variables:
        return "no_resource_id_parameter", None, None, None
    var_tpl, observed_id = _parameterize_json_body(json.dumps(variables))
    if var_tpl is None or observed_id is None:
        return "no_resource_id_parameter", None, None, None
    try:
        gql_op = GraphqlOperation(
            operation_type="query",
            operation_name=op_name,
            query=query_text,
            variables_template=var_tpl,
        )
    except ValueError:
        return "contract_validation_error", None, None, None
    return None, gql_op, render_graphql_body(gql_op), observed_id


def _slugify_name(method: str, path_template: str, index: int, suffix: str | None = None) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", path_template.lower()).strip("-")
    cleaned = cleaned[:30] or "endpoint"
    if suffix:
        clean_sfx = re.sub(r"[^a-z0-9]+", "-", suffix.lower()).strip("-")[:20]
        if clean_sfx:
            return f"{index:02d}-{method.lower()}-{cleaned}-{clean_sfx}"
    return f"{index:02d}-{method.lower()}-{cleaned}"


def import_capture_drafts(
    path: Path,
    *,
    target_port: int | None = None,
) -> CaptureDraftReport:
    """Parse a local HAR or Burp XML capture into redacted TestCase v2 drafts."""
    raw_bytes = _read_bounded_capture(path)
    source_digest = hashlib.sha256(raw_bytes).hexdigest()
    try:
        raw_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise CaptureImportError("Capture file must be valid UTF-8 text") from exc

    stripped = raw_text.lstrip()
    if path.suffix.lower() == ".xml" or stripped.startswith("<"):
        source_format: Literal["har", "burp_xml"] = "burp_xml"
        exchanges, truncated = _parse_burp_xml_exchanges(raw_text)
    else:
        source_format = "har"
        exchanges, truncated = _parse_har_exchanges(raw_text)

    drafts: list[DraftCandidate] = []
    seen_signatures: set[tuple[str, str, tuple[str, ...], str]] = set()
    skipped = 0
    skip_reasons: dict[str, int] = {}
    skipped_entries: list[SkippedEntrySummary] = []

    def _record_skip(
        entry_idx: int,
        method: str,
        raw_path: str,
        reason: str,
        entry_redactor: Redactor | None = None,
    ) -> None:
        nonlocal skipped
        skipped += 1
        skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
        safe_method = sanitize_untrusted_text(method or "UNKNOWN")[:16] or "UNKNOWN"
        clean_path = raw_path or "/"
        if entry_redactor is not None:
            clean_path = entry_redactor.redact_text(clean_path)
        clean_path = sanitize_untrusted_text(clean_path)[:256] or "/"
        skipped_entries.append(
            SkippedEntrySummary(
                entry_index=entry_idx,
                method=safe_method,
                path_redacted=clean_path,
                reason=reason,
            )
        )

    for entry_idx, ex in enumerate(exchanges, start=1):
        parsed_url = urlsplit(ex.url)
        raw_path_only = parsed_url.path or "/"
        if ex.method not in ("GET", "POST"):
            _record_skip(entry_idx, ex.method, raw_path_only, "unsupported_method")
            continue
        if parsed_url.scheme not in ("http", "https") or not parsed_url.hostname:
            _record_skip(entry_idx, ex.method, raw_path_only, "invalid_url")
            continue
        lower_path = parsed_url.path.lower()
        if any(lower_path.endswith(ext) for ext in _STATIC_EXTENSIONS):
            _record_skip(entry_idx, ex.method, raw_path_only, "static_asset")
            continue

        auth_scheme, auth_header, auth_cookie, secrets_found = _detect_auth_and_secrets(
            ex.request_headers
        )
        redactor = Redactor(secrets_found)

        # Build safe observed_origin (never includes userinfo or secrets)
        if parsed_url.port is not None:
            observed_origin = f"{parsed_url.scheme}://{parsed_url.hostname}:{parsed_url.port}"
        else:
            observed_origin = f"{parsed_url.scheme}://{parsed_url.hostname}"

        effective_port = target_port
        if effective_port is None:
            if (
                parsed_url.scheme == "http"
                and parsed_url.hostname == "127.0.0.1"
                and parsed_url.port is not None
            ):
                effective_port = parsed_url.port
            else:
                effective_port = 8765

        path_template = parsed_url.path
        query_template: dict[str, str] | None = None
        body_template: dict[str, Any] | None = None
        gql_op: GraphqlOperation | None = None
        param_location: Literal["path", "query", "body"] | None = None
        observed_id: str | None = None

        if ex.method == "POST":
            gql_skip, gql_op, gql_body, gql_id = _parameterize_graphql_request(ex.request_body)
            if gql_skip is not None:
                _record_skip(entry_idx, ex.method, raw_path_only, gql_skip, redactor)
                continue
            if gql_op is not None and gql_body is not None and gql_id is not None:
                body_template = gql_body
                observed_id = gql_id
                param_location = "body"
            else:
                body_template, observed_id = _parameterize_json_body(ex.request_body)
                if body_template is not None and observed_id is not None:
                    param_location = "body"
        else:
            q_tpl, q_id = _parameterize_query(parsed_url.query)
            if q_tpl is not None and q_id is not None:
                query_template = q_tpl
                observed_id = q_id
                param_location = "query"
            else:
                p_tpl, p_id = _parameterize_path(parsed_url.path)
                if p_id is not None:
                    path_template = p_tpl
                    observed_id = p_id
                    param_location = "path"

        if param_location is None or observed_id is None:
            _record_skip(entry_idx, ex.method, raw_path_only, "no_resource_id_parameter", redactor)
            continue

        try:
            validate_path_template(path_template)
        except ValueError:
            _record_skip(entry_idx, ex.method, raw_path_only, "invalid_path_template", redactor)
            continue

        sig_keys: tuple[str, ...] = (
            (f"gql:{gql_op.operation_name}",)
            if gql_op is not None
            else (tuple(sorted(query_template.keys())) if query_template else ())
        )
        sig = (
            ex.method,
            path_template,
            sig_keys,
            param_location,
        )
        if sig in seen_signatures:
            _record_skip(entry_idx, ex.method, path_template, "duplicate_signature", redactor)
            continue
        seen_signatures.add(sig)

        if len(drafts) >= _MAX_DRAFTS:
            truncated = True
            break

        response_mode, content_type, marker_path, id_path = _infer_response_contract(
            ex.response_headers, ex.response_body, observed_id
        )
        res_a, res_b, res_neg = _derive_distinct_resource_ids(observed_id)
        draft_idx = len(drafts) + 1
        draft_id = _slugify_name(
            ex.method,
            path_template,
            draft_idx,
            suffix=(gql_op.operation_name if gql_op is not None else None),
        )
        method_typed: HttpMethod = "POST" if ex.method == "POST" else "GET"

        op_label = (
            f"{ex.method} {path_template} ({gql_op.operation_name})"
            if gql_op is not None
            else f"{ex.method} {path_template}"
        )
        notes: list[str] = [
            f"Inferred from {source_format} capture ({param_location} parameter).",
            "Review resource_b_id, synthetic markers, and marker_json_path before running.",
        ]
        if gql_op is not None:
            notes.append(
                f"GraphQL operation '{gql_op.operation_name}' detected and deduplicated by name."
            )
        if observed_origin != f"http://127.0.0.1:{effective_port}":
            clean_origin = sanitize_untrusted_text(redactor.redact_text(observed_origin))
            notes.append(
                f"Capture targeted {clean_origin}; local draft mapped to "
                f"http://127.0.0.1:{effective_port} (live testing disabled)."
            )

        try:
            tc = build_test_case_template(
                name=f"Draft {draft_idx}: {op_label}"[:120],
                port=effective_port,
                path_template=path_template,
                resource_a_id=res_a,
                resource_b_id=res_b,
                negative_resource_id=res_neg,
                generate_markers=True,
                marker_json_path=marker_path,
                resource_id_json_path=id_path,
                method=method_typed,
                auth_scheme=auth_scheme,
                auth_header_name=auth_header,
                auth_cookie_name=auth_cookie,
                query_template=query_template,
                request_body_template=body_template,
                graphql_operation=gql_op,
                graphql_contract=(GraphqlFieldAuthContract() if gql_op is not None else None),
                response_mode=response_mode,
                expected_content_type_prefix=content_type,
                schema_version=2,
            )
        except ValueError:
            _record_skip(
                entry_idx, ex.method, path_template, "contract_validation_error", redactor
            )
            continue

        # Belt-and-suspenders verification: ensure no captured secret survived in the draft JSON.
        draft_serialized = json.dumps(tc.model_dump(mode="json"))
        if redactor.redact_text(draft_serialized) != draft_serialized:
            _record_skip(
                entry_idx, ex.method, path_template, "secret_redaction_collision", redactor
            )
            continue

        drafts.append(
            DraftCandidate(
                draft_id=draft_id,
                observed_origin=sanitize_untrusted_text(redactor.redact_text(observed_origin)),
                observed_method=method_typed,
                observed_path_template=path_template,
                parameter_location=param_location,
                detected_auth_scheme=auth_scheme,
                test_case=tc,
                notes=tuple(notes),
            )
        )

    return CaptureDraftReport(
        source_format=source_format,
        source_digest=source_digest,
        entries_inspected=len(exchanges),
        skipped_count=skipped,
        skip_reasons=dict(sorted(skip_reasons.items())),
        skipped_entries=tuple(skipped_entries),
        truncated=truncated,
        drafts=tuple(drafts),
        live_testing_enabled=False,
    )


_AUX_SAFE_HEADERS = frozenset(
    {
        "origin",
        "x-tenant-id",
        "x-requested-with",
        "accept-version",
        "x-client-version",
        "x-org-id",
        "x-workspace-id",
    }
)
_CSRF_HEADER_CANDIDATES = frozenset({"x-csrf-token", "x-xsrf-token", "csrf-token"})


def _extract_flat_json_leaves(raw_body: str | None) -> dict[str, Any]:
    """Extract dotted JSON leaf paths in memory for A/B diffing (values are never persisted)."""
    if not raw_body:
        return {}
    try:
        parsed = json.loads(raw_body)
    except (json.JSONDecodeError, ValueError):
        return {}
    if not isinstance(parsed, (dict, list)):
        return {}

    leaves: dict[str, Any] = {}

    def _walk(node: Any, prefix: tuple[JsonPathSegment, ...]) -> None:
        if len(prefix) > 6 or len(leaves) >= 128:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if not isinstance(k, str) or not k.strip() or "." in k:
                    continue
                new_prefix = (*prefix, k)
                if isinstance(v, (dict, list)):
                    _walk(v, new_prefix)
                elif isinstance(v, (str, int)) and not isinstance(v, bool):
                    dotted = ".".join(f"[{p}]" if isinstance(p, int) else p for p in new_prefix)
                    leaves[dotted] = v
        elif isinstance(node, list) and node:
            _walk(node[0], (*prefix, 0))

    _walk(parsed, ())
    return leaves


def _diff_ab_marker_paths(
    body_a: str | None,
    body_b: str | None,
    *,
    id_a: str,
    id_b: str,
) -> tuple[list[str], str | None]:
    """Compare JSON responses A and B in memory to find differing marker paths (zero PII saved)."""
    leaves_a = _extract_flat_json_leaves(body_a)
    leaves_b = _extract_flat_json_leaves(body_b)
    if not leaves_a or not leaves_b:
        return [], None

    scored_markers: list[tuple[int, int, str]] = []
    matched_id_path: str | None = None
    for dotted in sorted(set(leaves_a) & set(leaves_b)):
        va = leaves_a[dotted]
        vb = leaves_b[dotted]
        if str(va) == id_a and str(vb) == id_b:
            if matched_id_path is None:
                matched_id_path = dotted
            continue
        if isinstance(va, str) and isinstance(vb, str):
            sa = va.strip()
            sb = vb.strip()
            if sa != sb and len(sa) >= 3 and len(sb) >= 3:
                leaf_key = dotted.rsplit(".", 1)[-1].lower()
                # Deprioritize timestamps like createdAt / updatedAt
                if leaf_key.endswith("at") or "time" in leaf_key or "date" in leaf_key:
                    score = 0
                elif any(h in leaf_key for h in _MARKER_KEY_HINTS):
                    score = 3
                else:
                    score = 2
                scored_markers.append((-score, len(dotted), dotted))

    scored_markers.sort()
    return [item[2] for item in scored_markers], matched_id_path


def _detect_aux_headers_and_csrf(
    headers: tuple[tuple[str, str], ...],
) -> tuple[dict[str, str], str | None, list[str]]:
    """Extract safe non-secret auxiliary headers and detect runtime CSRF header name + secrets."""
    aux: dict[str, str] = {}
    csrf_header: str | None = None
    extra_secrets: list[str] = []
    for name, value in headers:
        clean_name = name.strip()
        clean_val = value.strip()
        lower = clean_name.lower()
        if not clean_val:
            continue
        if lower in _CSRF_HEADER_CANDIDATES:
            if len(clean_val) >= MIN_SECRET_LENGTH:
                extra_secrets.append(clean_val)
            if csrf_header is None and _SAFE_HEADER_NAME_RE.fullmatch(clean_name):
                csrf_header = clean_name
        elif (
            lower in _AUX_SAFE_HEADERS
            and _SAFE_HEADER_NAME_RE.fullmatch(clean_name)
            and len(clean_val) <= 256
            and all(32 <= ord(ch) < 127 for ch in clean_val)
        ):
            aux[clean_name] = clean_val
    return aux, csrf_header, extra_secrets


def _load_capture_exchanges(
    path: Path,
) -> tuple[Literal["har", "burp_xml"], str, list[_ParsedExchange], bool]:
    raw_bytes = _read_bounded_capture(path)
    source_digest = hashlib.sha256(raw_bytes).hexdigest()
    try:
        raw_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise CaptureImportError("Capture file must be valid UTF-8 text") from exc
    stripped = raw_text.lstrip()
    if path.suffix.lower() == ".xml" or stripped.startswith("<"):
        fmt: Literal["har", "burp_xml"] = "burp_xml"
        exchanges, truncated = _parse_burp_xml_exchanges(raw_text)
    else:
        fmt = "har"
        exchanges, truncated = _parse_har_exchanges(raw_text)
    return fmt, source_digest, exchanges, truncated


def _extract_exchange_signature(
    ex: _ParsedExchange,
) -> tuple[
    str | None,
    tuple[str, str, tuple[str, ...], str] | None,
    str,
    dict[str, str] | None,
    dict[str, Any] | None,
    Literal["path", "query", "body"] | None,
    str | None,
    GraphqlOperation | None,
]:
    parsed_url = urlsplit(ex.url)
    if ex.method not in ("GET", "POST"):
        return "unsupported_method", None, parsed_url.path or "/", None, None, None, None, None
    if parsed_url.scheme not in ("http", "https") or not parsed_url.hostname:
        return "invalid_url", None, parsed_url.path or "/", None, None, None, None, None
    if any(parsed_url.path.lower().endswith(ext) for ext in _STATIC_EXTENSIONS):
        return "static_asset", None, parsed_url.path or "/", None, None, None, None, None

    path_template = parsed_url.path
    query_template: dict[str, str] | None = None
    body_template: dict[str, Any] | None = None
    gql_op: GraphqlOperation | None = None
    param_location: Literal["path", "query", "body"] | None = None
    observed_id: str | None = None

    if ex.method == "POST":
        gql_skip, gql_op, gql_body, gql_id = _parameterize_graphql_request(ex.request_body)
        if gql_skip is not None:
            return gql_skip, None, parsed_url.path or "/", None, None, None, None, None
        if gql_op is not None and gql_body is not None and gql_id is not None:
            body_template = gql_body
            observed_id = gql_id
            param_location = "body"
        else:
            body_template, observed_id = _parameterize_json_body(ex.request_body)
            if body_template is not None and observed_id is not None:
                param_location = "body"
    else:
        q_tpl, q_id = _parameterize_query(parsed_url.query)
        if q_tpl is not None and q_id is not None:
            query_template = q_tpl
            observed_id = q_id
            param_location = "query"
        else:
            p_tpl, p_id = _parameterize_path(parsed_url.path)
            if p_id is not None:
                path_template = p_tpl
                observed_id = p_id
                param_location = "path"

    if param_location is None or observed_id is None:
        return (
            "no_resource_id_parameter",
            None,
            parsed_url.path or "/",
            None,
            None,
            None,
            None,
            None,
        )
    try:
        validate_path_template(path_template)
    except ValueError:
        return "invalid_path_template", None, parsed_url.path or "/", None, None, None, None, None

    sig_keys: tuple[str, ...] = (
        (f"gql:{gql_op.operation_name}",)
        if gql_op is not None
        else (tuple(sorted(query_template.keys())) if query_template else ())
    )
    sig = (
        ex.method,
        path_template,
        sig_keys,
        param_location,
    )
    return (
        None,
        sig,
        path_template,
        query_template,
        body_template,
        param_location,
        observed_id,
        gql_op,
    )


def import_dual_capture_drafts(
    path_a: Path,
    path_b: Path,
    *,
    target_port: int | None = None,
) -> CaptureDraftReport:
    """Compare captures from Identity A and Identity B to auto-pair IDs and marker JSON paths.

    Security invariant: never persists credentials or raw response PII from either capture.
    """
    fmt_a, digest_a, exchanges_a, trunc_a = _load_capture_exchanges(path_a)
    _fmt_b, digest_b, exchanges_b, trunc_b = _load_capture_exchanges(path_b)
    combined_digest = hashlib.sha256(f"{digest_a}:{digest_b}".encode("ascii")).hexdigest()

    # Index valid parameterized exchanges from capture B by structural signature.
    b_by_sig: dict[tuple[str, str, tuple[str, ...], str], tuple[_ParsedExchange, str]] = {}
    for ex_b in exchanges_b:
        err_b, sig_b, _, _, _, _, obs_id_b, _ = _extract_exchange_signature(ex_b)
        if err_b is None and sig_b is not None and obs_id_b is not None and sig_b not in b_by_sig:
            b_by_sig[sig_b] = (ex_b, obs_id_b)

    drafts: list[DraftCandidate] = []
    seen_signatures: set[tuple[str, str, tuple[str, ...], str]] = set()
    skipped = 0
    skip_reasons: dict[str, int] = {}
    skipped_entries: list[SkippedEntrySummary] = []
    truncated = trunc_a or trunc_b

    def _record_skip(idx: int, method: str, raw_path: str, reason: str) -> None:
        nonlocal skipped
        skipped += 1
        skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
        skipped_entries.append(
            SkippedEntrySummary(
                entry_index=idx,
                method=sanitize_untrusted_text(method or "UNKNOWN")[:16] or "UNKNOWN",
                path_redacted=sanitize_untrusted_text(raw_path or "/")[:256] or "/",
                reason=reason,
            )
        )

    for entry_idx, ex_a in enumerate(exchanges_a, start=1):
        (
            skip_err,
            sig,
            path_template,
            query_template,
            body_template,
            param_location,
            observed_id_a,
            gql_op,
        ) = _extract_exchange_signature(ex_a)
        if skip_err is not None or sig is None or param_location is None or observed_id_a is None:
            _record_skip(entry_idx, ex_a.method, path_template, skip_err or "invalid_entry")
            continue
        if sig in seen_signatures:
            _record_skip(entry_idx, ex_a.method, path_template, "duplicate_signature")
            continue
        seen_signatures.add(sig)
        if len(drafts) >= _MAX_DRAFTS:
            truncated = True
            break

        auth_scheme, auth_header, auth_cookie, secrets_a = _detect_auth_and_secrets(
            ex_a.request_headers
        )
        aux_headers, csrf_header, csrf_secrets_a = _detect_aux_headers_and_csrf(
            ex_a.request_headers
        )
        all_secrets = list(secrets_a) + list(csrf_secrets_a)

        parsed_url = urlsplit(ex_a.url)
        observed_origin = (
            f"{parsed_url.scheme}://{parsed_url.hostname}:{parsed_url.port}"
            if parsed_url.port is not None
            else f"{parsed_url.scheme}://{parsed_url.hostname}"
        )
        effective_port = target_port
        if effective_port is None:
            if (
                parsed_url.scheme == "http"
                and parsed_url.hostname == "127.0.0.1"
                and parsed_url.port is not None
            ):
                effective_port = parsed_url.port
            else:
                effective_port = 8765

        response_mode, content_type, marker_path, id_path = _infer_response_contract(
            ex_a.response_headers, ex_a.response_body, observed_id_a
        )
        res_a, res_b, res_neg = _derive_distinct_resource_ids(observed_id_a)
        notes: list[str] = []

        matched_b = b_by_sig.get(sig)
        if matched_b is not None:
            ex_b, observed_id_b = matched_b
            _, _, _, secrets_b = _detect_auth_and_secrets(ex_b.request_headers)
            _, _, csrf_secrets_b = _detect_aux_headers_and_csrf(ex_b.request_headers)
            all_secrets.extend(secrets_b)
            all_secrets.extend(csrf_secrets_b)

            if observed_id_b != res_a and _SAFE_RESOURCE_ID_RE.fullmatch(observed_id_b):
                res_b = observed_id_b
                if res_neg in (res_a, res_b):
                    res_neg = "999999997" if _NUMERIC_ID_RE.fullmatch(res_a) else "res-missing-997"
                notes.append(
                    f"Matched A/B capture: paired resource_a_id={res_a!r} and "
                    f"resource_b_id={res_b!r}."
                )
            else:
                notes.append(
                    "Matched A/B capture on endpoint, but observed IDs were identical; "
                    "review resource_b_id manually."
                )

            diff_paths, diff_id_path = _diff_ab_marker_paths(
                ex_a.response_body, ex_b.response_body, id_a=res_a, id_b=res_b
            )
            if diff_id_path is not None:
                id_path = diff_id_path
            if diff_paths:
                marker_path = diff_paths[0]
                notes.append(
                    "A/B diff candidate marker paths (values never persisted): "
                    + ", ".join(diff_paths[:5])
                )
        else:
            notes.append(
                f"Observed only in capture A ({param_location} parameter); "
                "review resource_b_id and marker_json_path."
            )

        redactor = Redactor(all_secrets)
        if observed_origin != f"http://127.0.0.1:{effective_port}":
            clean_origin = sanitize_untrusted_text(redactor.redact_text(observed_origin))
            notes.append(
                f"Capture targeted {clean_origin}; local draft mapped to "
                f"http://127.0.0.1:{effective_port} (live testing disabled)."
            )

        draft_idx = len(drafts) + 1
        draft_id = _slugify_name(
            ex_a.method,
            path_template,
            draft_idx,
            suffix=(gql_op.operation_name if gql_op is not None else None),
        )
        method_typed: HttpMethod = "POST" if ex_a.method == "POST" else "GET"
        op_label = (
            f"{ex_a.method} {path_template} ({gql_op.operation_name})"
            if gql_op is not None
            else f"{ex_a.method} {path_template}"
        )

        try:
            tc = build_test_case_template(
                name=f"Draft {draft_idx}: {op_label}"[:120],
                port=effective_port,
                path_template=path_template,
                resource_a_id=res_a,
                resource_b_id=res_b,
                negative_resource_id=res_neg,
                generate_markers=True,
                marker_json_path=marker_path,
                resource_id_json_path=id_path,
                method=method_typed,
                auth_scheme=auth_scheme,
                auth_header_name=auth_header,
                auth_cookie_name=auth_cookie,
                csrf_header_name=csrf_header,
                csrf_token_ref="CAGEBOUNTY_CSRF_A" if csrf_header is not None else None,
                extra_headers=aux_headers or None,
                query_template=query_template,
                request_body_template=body_template,
                graphql_operation=gql_op,
                graphql_contract=(GraphqlFieldAuthContract() if gql_op is not None else None),
                response_mode=response_mode,
                expected_content_type_prefix=content_type,
                schema_version=2,
            )
        except ValueError:
            _record_skip(entry_idx, ex_a.method, path_template, "contract_validation_error")
            continue

        draft_serialized = json.dumps(tc.model_dump(mode="json"))
        if redactor.redact_text(draft_serialized) != draft_serialized:
            _record_skip(entry_idx, ex_a.method, path_template, "secret_redaction_collision")
            continue

        drafts.append(
            DraftCandidate(
                draft_id=draft_id,
                observed_origin=sanitize_untrusted_text(redactor.redact_text(observed_origin)),
                observed_method=method_typed,
                observed_path_template=path_template,
                parameter_location=param_location,
                detected_auth_scheme=auth_scheme,
                test_case=tc,
                notes=tuple(notes),
            )
        )

    return CaptureDraftReport(
        source_format=fmt_a,
        source_digest=combined_digest,
        entries_inspected=len(exchanges_a) + len(exchanges_b),
        skipped_count=skipped,
        skip_reasons=dict(sorted(skip_reasons.items())),
        skipped_entries=tuple(skipped_entries),
        truncated=truncated,
        drafts=tuple(drafts),
        live_testing_enabled=False,
    )


def render_capture_draft_text(report: CaptureDraftReport, *, verbose: bool = False) -> str:
    lines = [
        f"Capture Format       : {report.source_format}",
        f"Source Digest        : {report.source_digest}",
        f"Entries Inspected    : {report.entries_inspected}",
        f"Draft Candidates     : {len(report.drafts)} (skipped={report.skipped_count})",
        f"Live testing enabled : {report.live_testing_enabled}",
    ]
    if report.skip_reasons:
        breakdown = ", ".join(f"{k}={v}" for k, v in sorted(report.skip_reasons.items()))
        lines.append(f"Skip Breakdown       : {breakdown}")
    for idx, d in enumerate(report.drafts, start=1):
        lines.append(
            f"  [{idx}] {d.draft_id} | {d.observed_method} {d.observed_path_template} "
            f"| param={d.parameter_location} auth={d.detected_auth_scheme} "
            f"origin={d.observed_origin}"
        )
    if verbose and report.skipped_entries:
        lines.append("Skipped Entries:")
        for item in report.skipped_entries:
            lines.append(
                f"  [#{item.entry_index}] {item.method:<6} {item.path_redacted} "
                f"-> {item.reason}"
            )
    return "\n".join(lines) + "\n"


def render_capture_draft_json(report: CaptureDraftReport) -> str:
    return (
        json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True, ensure_ascii=True)
        + "\n"
    )
