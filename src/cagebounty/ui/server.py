"""Strictly local (127.0.0.1) HTTP UI server wrapping the existing CageBounty engine.

Security invariants:
- Binds exclusively to 127.0.0.1 (verified at kernel socket level; never 0.0.0.0).
- Rejects Host header mismatches (anti-DNS-rebinding) and cross-origin mutations.
- Protects all /api/* endpoints with a per-launch random X-CageBounty-UI-Token.
- Strict Content-Security-Policy (default-src 'self'; script-src 'self'; style-src 'self')
  with zero external network requests or CDN dependencies.
- Hybrid runtime credentials stay strictly in Python process RAM (RuntimeEnvVault),
  never returned over API, never written to disk/SQLite/localStorage, and scrubbed
  from all responses/errors through Redactor.
- Preserves Gate 1-7 live controls: live execution ALWAYS requires an explicit dry-run
  followed by human confirmation and exact SHA-256 Plan Digest match, with an interactive
  kill-switch toggle.
"""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import tempfile
import threading
from collections import deque
from collections.abc import Mapping
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Self
from urllib.parse import unquote, urlsplit
from uuid import UUID

from cagebounty import __version__
from cagebounty.ai.containment import AiContainmentEngine
from cagebounty.ai.interface import AiAdvisor, SafeAdvisoryReport
from cagebounty.ai.local_advisor import OfflineDeterministicAdvisor
from cagebounty.authoring.capture_import import (
    CaptureImportError,
    import_capture_drafts,
    import_dual_capture_drafts,
)
from cagebounty.config.authoring import (
    build_test_case_template,
    parse_content_types,
    parse_header_entries,
    parse_json_field_path,
    parse_key_value_pairs,
    parse_query_params,
    parse_status_codes,
    promote_draft_to_live,
)
from cagebounty.config.bfla_schema import (
    BflaConfigError,
    BflaTestCase,
    build_bfla_test_case_template,
    compute_bfla_config_digest,
    load_bfla_test_case,
)
from cagebounty.config.graphql import GraphqlFieldAuthContract, GraphqlOperation
from cagebounty.config.loader import (
    ConfigError,
    compute_config_digest,
    load_test_case,
    load_test_suite,
)
from cagebounty.config.schema import TestCase, TestSuiteManifest
from cagebounty.evidence.hashing import INTEGRITY_LIMITATION_NOTE
from cagebounty.evidence.models import RunState
from cagebounty.evidence.store import (
    EvidenceStore,
    EvidenceStoreError,
    effective_verdict_for_run,
)
from cagebounty.fixtures.mock_target import LocalMockServer, MockMode, MockTargetConfig
from cagebounty.llm_clients.http_clients import LlmClientError, build_ollama_advisor
from cagebounty.policy.audit_log import AuditLogError, verify_audit_log
from cagebounty.policy.live_scope import (
    AuthorizedProgramPolicy,
    build_program_policy_template,
    compute_program_policy_digest,
    load_program_policy,
)
from cagebounty.policy.redaction import (
    MissingCredentialError,
    Redactor,
    contains_unsafe_unicode,
    load_runtime_credentials,
    sanitize_untrusted_text,
)
from cagebounty.policy.scope import PolicyViolation, ScopePolicy
from cagebounty.reporting.compare import compare_runs, render_comparison_markdown
from cagebounty.reporting.disclosure import (
    render_disclosure_json_report,
    render_disclosure_markdown_report,
)
from cagebounty.reporting.json_report import render_json_report
from cagebounty.reporting.markdown import render_markdown_report
from cagebounty.transport.httpx_transport import HttpxTransport
from cagebounty.transport.interface import TransportLimits
from cagebounty.verification.idor import diagnose_unresolved_run, summarize_json_structure
from cagebounty.verification.verdicts import VerdictStatus
from cagebounty.workflow.bfla_orchestrator import (
    BflaExecutionResult,
    BflaOrchestrator,
    build_bfla_scope_policy,
    execute_bfla_live_session,
    render_bfla_disclosure_markdown,
    render_bfla_dry_run_plan,
)
from cagebounty.workflow.live_runner import execute_live_session, render_dry_run_plan
from cagebounty.workflow.live_suite import execute_live_suite_session, render_live_suite_dry_run
from cagebounty.workflow.orchestrator import IdorOrchestrator
from cagebounty.workflow.request_builder import build_test_plan
from cagebounty.workflow.suite import run_local_suite

_LOOPBACK_HOST = "127.0.0.1"
_STATIC_DIR = Path(__file__).resolve().parent / "static"
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}\.json$")
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_MAX_API_BODY_BYTES = 256 * 1024  # 256 KiB for normal API requests
_MAX_CAPTURE_API_BYTES = 11 * 1024 * 1024  # 11 MiB for dual-HAR import requests
_STANDARD_ENV_REFS = (
    "CAGEBOUNTY_TOKEN_A",
    "CAGEBOUNTY_TOKEN_B",
    "CAGEBOUNTY_ADMIN_TOKEN",
    "CAGEBOUNTY_MEMBER_TOKEN",
    "CAGEBOUNTY_CSRF_A",
)
_WORKSPACE_KINDS = ("cases", "policies", "suites")
_CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
)


class RuntimeEnvVault:
    """Thread-safe RAM-only runtime credential overrides (never written to disk or returned)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._overrides: dict[str, str] = {}

    def __repr__(self) -> str:
        with self._lock:
            keys = sorted(self._overrides.keys())
        return f"RuntimeEnvVault(keys={keys!r}, values=[REDACTED])"

    def set_var(self, name: str, value: str) -> None:
        if not isinstance(name, str) or not _ENV_NAME_RE.fullmatch(name):
            raise ValueError("Variable name must match ^[A-Z][A-Z0-9_]{1,63}$")
        if (
            not isinstance(value, str)
            or len(value) < 4
            or len(value) > 4096
            or value != value.strip()
            or contains_unsafe_unicode(value)
        ):
            raise ValueError(
                "Secret value must be 4..4096 printable characters without surrounding spaces"
            )
        with self._lock:
            self._overrides[name] = value

    def unset_var(self, name: str) -> bool:
        with self._lock:
            return self._overrides.pop(name, None) is not None

    def clear_all(self) -> int:
        with self._lock:
            count = len(self._overrides)
            self._overrides.clear()
            return count

    def effective_env(self) -> dict[str, str]:
        merged = dict(os.environ)
        with self._lock:
            merged.update(self._overrides)
        return merged

    def all_secret_values(self) -> tuple[str, ...]:
        with self._lock:
            vals = list(self._overrides.values())
        for ref in _STANDARD_ENV_REFS:
            env_val = os.environ.get(ref)
            if env_val and len(env_val) >= 4:
                vals.append(env_val)
        return tuple(vals)

    def status_summary(self, extra_names: tuple[str, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            ram_keys = set(self._overrides.keys())
        ordered_names = list(
            dict.fromkeys([*_STANDARD_ENV_REFS, *sorted(extra_names), *sorted(ram_keys)])
        )
        items: list[dict[str, Any]] = []
        for name in ordered_names:
            if name in ram_keys:
                source = "ram"
            elif os.environ.get(name):
                source = "shell"
            else:
                source = "unset"
            items.append({"name": name, "source": source, "is_set": source != "unset"})
        return items


def _atomic_write_json(path: Path, text: str) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {path.name}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".cb-ui-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


def _validate_workspace_file(workspace_dir: Path, kind: str, filename: str) -> Path:
    if kind not in _WORKSPACE_KINDS:
        raise ValueError(f"Unsupported workspace kind: {kind!r}")
    if not _SAFE_FILENAME_RE.fullmatch(filename):
        raise ValueError(
            "Filename must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,95}\\.json$ (no path separators)"
        )
    base = (workspace_dir / kind).resolve()
    target = (base / filename).resolve()
    if target.parent != base:
        raise ValueError("Path traversal refused")
    if target.is_symlink():
        raise ValueError("Symlink files are not permitted in workspace")
    return target


def _classify_case_file(path: Path) -> dict[str, Any]:
    """Read and validate a workspace case JSON file as either BOLA TestCase or BflaTestCase."""
    raw_text = path.read_text(encoding="utf-8")
    parsed = json.loads(raw_text)
    if not isinstance(parsed, dict):
        raise ValueError("Case root must be a JSON object")

    if parsed.get("test_kind") == "bfla":
        bfla = load_bfla_test_case(path)
        return {
            "filename": path.name,
            "engine": "bfla",
            "name": bfla.name,
            "target_mode": bfla.target_mode,
            "target_origin": bfla.target_origin,
            "method": bfla.method,
            "path": bfla.operation_path,
            "auth_scheme": bfla.privileged_role.auth_profile.scheme,
            "graphql": bfla.graphql_operation is not None,
            "graphql_operation": (
                bfla.graphql_operation.operation_name if bfla.graphql_operation else None
            ),
            "identity_refs": [
                bfla.privileged_role.identity_ref,
                bfla.low_privilege_role.identity_ref,
            ],
            "config_digest": compute_bfla_config_digest(bfla),
            "valid": True,
            "error": None,
        }

    tc = load_test_case(path)
    refs = [tc.identity_a_ref, tc.identity_b_ref]
    if tc.auth_profile.csrf_token_ref:
        refs.append(tc.auth_profile.csrf_token_ref)
    refs.extend(tc.auth_profile.extra_cookie_refs.values())
    return {
        "filename": path.name,
        "engine": "bola",
        "schema_version": tc.schema_version,
        "name": tc.name,
        "target_mode": tc.target_mode,
        "target_origin": tc.target_origin,
        "method": tc.allowed_methods[0],
        "path": tc.resource_path_template,
        "auth_scheme": tc.auth_profile.scheme,
        "graphql": tc.graphql_operation is not None,
        "graphql_operation": tc.graphql_operation.operation_name if tc.graphql_operation else None,
        "identity_refs": refs,
        "config_digest": compute_config_digest(tc),
        "valid": True,
        "error": None,
    }


def _serialize_bfla_result(tc: BflaTestCase, result: BflaExecutionResult) -> dict[str, Any]:
    controls = []
    for item in result.evidence_items:
        rec = item.record
        controls.append(
            {
                "sequence_number": rec.sequence_number,
                "control_type": rec.control_type.value,
                "method": rec.request_method,
                "url": rec.request_url_redacted,
                "status": rec.response_status,
                "duration_ms": rec.duration_ms,
                "truncated": rec.response_truncated,
                "body_structure": summarize_json_structure(item.body_bytes),
                "record_digest": rec.record_digest,
                "transport_error": rec.transport_error,
            }
        )
    return {
        "run_id": str(result.run.id),
        "engine": "bfla",
        "test_case_name": tc.name,
        "target_origin": tc.target_origin,
        "target_mode": tc.target_mode,
        "method": tc.method,
        "operation_path": tc.operation_path,
        "state": result.run.state.value,
        "verdict": result.verdict.status.value,
        "rule_id": result.verdict.rule_id,
        "reason_codes": list(result.verdict.reason_codes),
        "started_at": result.run.started_at.isoformat(),
        "failure_reason": result.run.failure_reason,
        "controls": controls,
        "disclosure_markdown": render_bfla_disclosure_markdown(tc, result),
    }


class _UiHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        port: int,
        *,
        data_dir: Path,
        workspace_dir: Path,
        ui_token: str,
        vault: RuntimeEnvVault,
    ) -> None:
        self.data_dir = data_dir
        self.workspace_dir = workspace_dir
        self.ui_token = ui_token
        self.vault = vault
        self.kill_switch_path = data_dir / "ui-kill-switch.stop"
        self.bfla_runs: deque[dict[str, Any]] = deque(maxlen=25)
        self.bfla_lock = threading.Lock()
        for sub in _WORKSPACE_KINDS:
            (workspace_dir / sub).mkdir(parents=True, exist_ok=True)
        data_dir.mkdir(parents=True, exist_ok=True)
        super().__init__((_LOOPBACK_HOST, port), _UiRequestHandler)


class _UiRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _UiHttpServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr HTTP request logs.
        return

    def _bound_origin(self) -> str:
        bound_port = int(self.server.server_address[1])
        return f"http://{_LOOPBACK_HOST}:{bound_port}"

    def _bound_host_header(self) -> str:
        bound_port = int(self.server.server_address[1])
        return f"{_LOOPBACK_HOST}:{bound_port}"

    def _redactor(self) -> Redactor:
        return Redactor(self.server.vault.all_secret_values())

    def _safe_error_text(self, exc: object) -> str:
        return sanitize_untrusted_text(self._redactor().redact_text(str(exc)))

    def _send_raw(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", _CSP_HEADER)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            self.wfile.write(body)

    def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        # Defense-in-depth: scrub any runtime secret before sending over localhost HTTP.
        scrubbed = self._redactor().redact_bytes(raw)
        self._send_raw(status, scrubbed, content_type="application/json; charset=utf-8")

    def _send_error_json(self, status: int, message: str) -> None:
        self._send_json(status, {"error": self._safe_error_text(message)})

    def _check_host_and_origin(self, *, require_token: bool, mutating: bool) -> bool:
        host = (self.headers.get("Host") or "").strip()
        if host != self._bound_host_header():
            self._send_error_json(HTTPStatus.FORBIDDEN, "Invalid Host header (127.0.0.1 only)")
            return False
        origin = self.headers.get("Origin")
        if mutating and origin is not None and origin.strip() != self._bound_origin():
            self._send_error_json(HTTPStatus.FORBIDDEN, "Cross-origin request rejected")
            return False
        if require_token:
            provided = self.headers.get("X-CageBounty-UI-Token") or ""
            if not hmac.compare_digest(provided, self.server.ui_token):
                self._send_error_json(HTTPStatus.FORBIDDEN, "Missing or invalid UI session token")
                return False
        return True

    def _read_json_body(self, *, max_bytes: int = _MAX_API_BODY_BYTES) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length < 0 or length > max_bytes:
            raise ValueError(f"Request body exceeds limit ({max_bytes} bytes)")
        if length == 0:
            return {}
        data = self.rfile.read(length)
        parsed = json.loads(data.decode("utf-8", errors="strict"))
        if not isinstance(parsed, dict):
            raise ValueError("JSON request body must be an object")
        return parsed

    def _collect_workspace_snapshot(self) -> dict[str, Any]:
        cases_list: list[dict[str, Any]] = []
        extra_env_refs: list[str] = []
        for f in sorted((self.server.workspace_dir / "cases").glob("*.json")):
            if f.is_symlink() or not _SAFE_FILENAME_RE.fullmatch(f.name):
                continue
            try:
                info = _classify_case_file(f)
                extra_env_refs.extend(info.get("identity_refs", []))
                cases_list.append(info)
            except (ConfigError, BflaConfigError, ValueError, OSError) as exc:
                cases_list.append(
                    {
                        "filename": f.name,
                        "engine": "unknown",
                        "name": f.name,
                        "valid": False,
                        "error": self._safe_error_text(exc),
                    }
                )

        policies_list: list[dict[str, Any]] = []
        for f in sorted((self.server.workspace_dir / "policies").glob("*.json")):
            if f.is_symlink() or not _SAFE_FILENAME_RE.fullmatch(f.name):
                continue
            try:
                pol = load_program_policy(f)
                policies_list.append(
                    {
                        "filename": f.name,
                        "program_name": pol.program_name,
                        "program_url": pol.program_url,
                        "researcher_handle": pol.researcher_handle,
                        "in_scope_origins": list(pol.in_scope_origins),
                        "in_scope_path_prefixes": list(pol.in_scope_path_prefixes),
                        "max_requests_per_minute": pol.max_requests_per_minute,
                        "max_requests_per_suite": pol.max_requests_per_suite,
                        "policy_digest": compute_program_policy_digest(pol),
                        "valid": True,
                        "error": None,
                    }
                )
            except (PolicyViolation, ValueError, OSError) as exc:
                policies_list.append(
                    {
                        "filename": f.name,
                        "program_name": f.name,
                        "valid": False,
                        "error": self._safe_error_text(exc),
                    }
                )

        suites_list: list[dict[str, Any]] = []
        for f in sorted((self.server.workspace_dir / "suites").glob("*.json")):
            if f.is_symlink() or not _SAFE_FILENAME_RE.fullmatch(f.name):
                continue
            try:
                raw = json.loads(f.read_text(encoding="utf-8"))
                manifest = TestSuiteManifest.model_validate(raw)
                suites_list.append(
                    {
                        "filename": f.name,
                        "name": manifest.name,
                        "test_cases": list(manifest.test_cases),
                        "count": len(manifest.test_cases),
                        "valid": True,
                        "error": None,
                    }
                )
            except (ValueError, OSError) as exc:
                suites_list.append(
                    {
                        "filename": f.name,
                        "name": f.name,
                        "valid": False,
                        "error": self._safe_error_text(exc),
                    }
                )

        return {
            "workspace_dir": str(self.server.workspace_dir),
            "data_dir": str(self.server.data_dir),
            "cases": cases_list,
            "policies": policies_list,
            "suites": suites_list,
            "referenced_env_vars": sorted(set(extra_env_refs)),
        }

    def _list_all_runs(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        with EvidenceStore(self.server.data_dir) as store:
            summaries = store.list_runs()
        for item in summaries:
            verdict = "NONE" if item.run.final_verdict is None else item.run.final_verdict.value
            rows.append(
                {
                    "run_id": str(item.run.id),
                    "engine": "bola",
                    "test_case_name": item.test_case_name,
                    "target_origin": item.target_origin,
                    "state": item.run.state.value,
                    "verdict": verdict,
                    "started_at": item.run.started_at.isoformat(),
                    "failure_reason": item.run.failure_reason,
                }
            )
        with self.server.bfla_lock:
            for b_item in self.server.bfla_runs:
                rows.append(
                    {
                        "run_id": b_item["run_id"],
                        "engine": "bfla",
                        "test_case_name": b_item["test_case_name"],
                        "target_origin": b_item["target_origin"],
                        "state": b_item["state"],
                        "verdict": b_item["verdict"],
                        "started_at": b_item["started_at"],
                        "failure_reason": b_item["failure_reason"],
                    }
                )
        rows.sort(key=lambda r: str(r["started_at"]), reverse=True)
        return rows

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path

        if path == "/":
            if not self._check_host_and_origin(require_token=False, mutating=False):
                return
            html = (_STATIC_DIR / "index.html").read_text(encoding="utf-8")
            rendered = html.replace("{{CB_UI_TOKEN}}", self.server.ui_token)
            self._send_raw(
                HTTPStatus.OK,
                rendered.encode("utf-8"),
                content_type="text/html; charset=utf-8",
            )
            return

        if path in ("/assets/app.css", "/assets/app.js"):
            if not self._check_host_and_origin(require_token=False, mutating=False):
                return
            asset_name = path.rsplit("/", 1)[-1]
            ctype = (
                "text/css; charset=utf-8"
                if asset_name.endswith(".css")
                else "application/javascript; charset=utf-8"
            )
            data = (_STATIC_DIR / asset_name).read_bytes()
            self._send_raw(HTTPStatus.OK, data, content_type=ctype)
            return

        if path == "/favicon.ico":
            if not self._check_host_and_origin(require_token=False, mutating=False):
                return
            svg = (
                b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
                b'<rect width="32" height="32" rx="7" fill="#15171a"/>'
                b'<text x="16" y="21" text-anchor="middle" fill="#ffffff" '
                b'font-family="sans-serif" font-size="14" font-weight="700">CB</text></svg>'
            )
            self._send_raw(HTTPStatus.OK, svg, content_type="image/svg+xml")
            return

        if not path.startswith("/api/"):
            self._send_error_json(HTTPStatus.NOT_FOUND, "Not found")
            return
        if not self._check_host_and_origin(require_token=True, mutating=False):
            return

        try:
            self._dispatch_api_get(path)
        except (
            EvidenceStoreError,
            ConfigError,
            BflaConfigError,
            PolicyViolation,
            ValueError,
        ) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
        except (sqlite3.Error, OSError) as exc:
            self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc))

    def _dispatch_api_get(self, path: str) -> None:
        if path == "/api/dashboard":
            runs = self._list_all_runs()
            ws = self._collect_workspace_snapshot()
            audit_path = self.server.data_dir / "audit.jsonl"
            audit_res = verify_audit_log(audit_path)
            counts = {"CONFIRMED": 0, "DISPROVEN": 0, "UNRESOLVED": 0}
            for r in runs:
                v = str(r["verdict"])
                if v in counts:
                    counts[v] += 1
            self._send_json(
                HTTPStatus.OK,
                {
                    "version": __version__,
                    "counts": counts,
                    "total_runs": len(runs),
                    "recent_runs": runs[:10],
                    "workspace_counts": {
                        "cases": len(ws["cases"]),
                        "policies": len(ws["policies"]),
                        "suites": len(ws["suites"]),
                    },
                    "audit": {
                        "path": str(audit_path),
                        "entries": audit_res.entry_count,
                        "valid": audit_res.valid,
                        "reason": audit_res.reason,
                    },
                    "kill_switch_active": self.server.kill_switch_path.exists(),
                    "runtime_env": self.server.vault.status_summary(
                        tuple(ws["referenced_env_vars"])
                    ),
                },
            )
            return

        if path == "/api/runtime-env":
            ws = self._collect_workspace_snapshot()
            self._send_json(
                HTTPStatus.OK,
                {
                    "variables": self.server.vault.status_summary(tuple(ws["referenced_env_vars"])),
                },
            )
            return

        if path == "/api/kill-switch":
            self._send_json(
                HTTPStatus.OK,
                {
                    "active": self.server.kill_switch_path.exists(),
                    "path": str(self.server.kill_switch_path),
                },
            )
            return

        if path == "/api/workspace":
            self._send_json(HTTPStatus.OK, self._collect_workspace_snapshot())
            return

        if path.startswith("/api/workspace/"):
            parts = [unquote(p) for p in path.split("/")[3:]]
            if len(parts) != 2:
                self._send_error_json(
                    HTTPStatus.BAD_REQUEST, "Expected /api/workspace/<kind>/<file>"
                )
                return
            kind, filename = parts
            target = _validate_workspace_file(self.server.workspace_dir, kind, filename)
            if not target.exists():
                self._send_error_json(HTTPStatus.NOT_FOUND, "Workspace file not found")
                return
            content = target.read_text(encoding="utf-8")
            self._send_json(
                HTTPStatus.OK,
                {"kind": kind, "filename": filename, "content": content},
            )
            return

        if path == "/api/runs":
            self._send_json(HTTPStatus.OK, {"runs": self._list_all_runs()})
            return

        if path.startswith("/api/runs/"):
            raw_id = unquote(path[len("/api/runs/") :])
            with self.server.bfla_lock:
                for b_item in self.server.bfla_runs:
                    if b_item["run_id"] == raw_id:
                        self._send_json(HTTPStatus.OK, b_item)
                        return
            try:
                run_uuid = UUID(raw_id)
            except ValueError:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid run UUID")
                return
            with EvidenceStore(self.server.data_dir) as store:
                bundle, integrity = store.load_and_verify_run(run_uuid)
            if bundle is None:
                self._send_error_json(
                    HTTPStatus.NOT_FOUND, "Run not found or stored metadata is corrupt"
                )
                return
            effective = effective_verdict_for_run(bundle, integrity)
            check_map = {c.evidence_id: c for c in integrity.checks}
            redactor = self._redactor()
            controls = []
            for item in bundle.evidence_items:
                rec = item.record
                chk = check_map.get(str(rec.id))
                controls.append(
                    {
                        "sequence_number": rec.sequence_number,
                        "control_type": rec.control_type.value,
                        "method": rec.request_method,
                        "url": sanitize_untrusted_text(
                            redactor.redact_text(rec.request_url_redacted)
                        ),
                        "status": rec.response_status,
                        "duration_ms": rec.duration_ms,
                        "truncated": rec.response_truncated,
                        "request_headers": redactor.redact_request_headers(
                            rec.request_headers_redacted
                        ),
                        "response_headers": redactor.redact_response_headers(
                            rec.response_headers_redacted
                        ),
                        "body_structure": summarize_json_structure(item.body_bytes),
                        "body_digest": rec.response_body_digest,
                        "record_digest": rec.record_digest,
                        "integrity_valid": bool(chk and chk.valid),
                        "integrity_reason": chk.reason if chk else "missing",
                        "transport_error": rec.transport_error,
                    }
                )
            diagnostics = []
            if effective.status is VerdictStatus.UNRESOLVED:
                for diag in diagnose_unresolved_run(
                    bundle.test_case, bundle.evidence_items, effective
                ):
                    diagnostics.append(
                        {
                            "control_type": diag.control_type,
                            "status": diag.status,
                            "content_type": diag.content_type,
                            "json_structure": diag.json_structure,
                            "cause": diag.cause,
                            "suggestion": diag.suggestion,
                        }
                    )
            self._send_json(
                HTTPStatus.OK,
                {
                    "run_id": str(bundle.run.id),
                    "engine": "bola",
                    "test_case_name": bundle.test_case.name,
                    "target_origin": bundle.test_case.target_origin,
                    "target_mode": bundle.test_case.target_mode,
                    "state": bundle.run.state.value,
                    "verdict": effective.status.value,
                    "rule_id": effective.rule_id,
                    "reason_codes": list(effective.reason_codes),
                    "config_digest": bundle.run.config_digest,
                    "started_at": bundle.run.started_at.isoformat(),
                    "failure_reason": bundle.run.failure_reason,
                    "integrity": {
                        "all_valid": integrity.all_valid,
                        "config_digest_valid": integrity.config_digest_valid,
                        "verdict_valid": integrity.verdict_valid,
                        "verdict_reason": integrity.verdict_reason,
                        "note": INTEGRITY_LIMITATION_NOTE,
                    },
                    "controls": controls,
                    "diagnostics": diagnostics,
                },
            )
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "Unknown API endpoint")

    def do_PUT(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        if not path.startswith("/api/workspace/"):
            self._send_error_json(HTTPStatus.NOT_FOUND, "Not found")
            return
        if not self._check_host_and_origin(require_token=True, mutating=True):
            return

        try:
            parts = [unquote(p) for p in path.split("/")[3:]]
            if len(parts) != 2:
                raise ValueError("Expected /api/workspace/<kind>/<filename>")
            kind, filename = parts
            target = _validate_workspace_file(self.server.workspace_dir, kind, filename)
            body = self._read_json_body()
            raw_content = body.get("content")
            if not isinstance(raw_content, str) or not raw_content.strip():
                raise ValueError("'content' must be a non-empty JSON string")
            parsed_obj = json.loads(raw_content)
            if not isinstance(parsed_obj, dict):
                raise ValueError("Workspace file root must be a JSON object")

            # Strict schema validation before touching disk!
            if kind == "cases":
                if parsed_obj.get("test_kind") == "bfla":
                    bfla = BflaTestCase.model_validate(parsed_obj)
                    canonical = json.dumps(bfla.model_dump(mode="json"), indent=2) + "\n"
                    digest = compute_bfla_config_digest(bfla)
                else:
                    tc = TestCase.model_validate(parsed_obj)
                    canonical = json.dumps(tc.model_dump(mode="json"), indent=2) + "\n"
                    digest = compute_config_digest(tc)
            elif kind == "policies":
                pol = AuthorizedProgramPolicy.model_validate(parsed_obj)
                canonical = json.dumps(pol.model_dump(mode="json"), indent=2) + "\n"
                digest = compute_program_policy_digest(pol)
            else:
                manifest = TestSuiteManifest.model_validate(parsed_obj)
                canonical = json.dumps(manifest.model_dump(mode="json"), indent=2) + "\n"
                digest = ""

            _atomic_write_json(target, canonical)
            self._send_json(
                HTTPStatus.OK,
                {
                    "saved": True,
                    "kind": kind,
                    "filename": filename,
                    "digest": digest,
                    "content": canonical,
                },
            )
        except (ValueError, PolicyViolation, ConfigError, BflaConfigError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
        except OSError as exc:
            self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc))

    def do_DELETE(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            self._send_error_json(HTTPStatus.NOT_FOUND, "Not found")
            return
        if not self._check_host_and_origin(require_token=True, mutating=True):
            return

        try:
            if path == "/api/runtime-env":
                body = self._read_json_body()
                if body.get("all") is True:
                    cleared = self.server.vault.clear_all()
                    self._send_json(HTTPStatus.OK, {"cleared": cleared})
                    return
                name = str(body.get("name") or "")
                removed = self.server.vault.unset_var(name)
                self._send_json(HTTPStatus.OK, {"removed": removed, "name": name})
                return

            if path.startswith("/api/workspace/"):
                parts = [unquote(p) for p in path.split("/")[3:]]
                if len(parts) != 2:
                    raise ValueError("Expected /api/workspace/<kind>/<filename>")
                kind, filename = parts
                target = _validate_workspace_file(self.server.workspace_dir, kind, filename)
                if not target.exists():
                    self._send_error_json(HTTPStatus.NOT_FOUND, "File not found")
                    return
                target.unlink()
                self._send_json(HTTPStatus.OK, {"deleted": True, "filename": filename})
                return

            if path.startswith("/api/runs/"):
                body = self._read_json_body()
                if body.get("confirm") is not True:
                    raise ValueError("Purging a run requires explicit confirm=true")
                raw_id = unquote(path[len("/api/runs/") :])
                run_uuid = UUID(raw_id)
                with EvidenceStore(self.server.data_dir) as store:
                    removed = store.purge_run(run_uuid, confirmed=True)
                self._send_json(HTTPStatus.OK, {"deleted": removed, "run_id": raw_id})
                return

            self._send_error_json(HTTPStatus.NOT_FOUND, "Unknown DELETE endpoint")
        except (ValueError, EvidenceStoreError) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
        except (sqlite3.Error, OSError) as exc:
            self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc))

    def do_POST(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            self._send_error_json(HTTPStatus.NOT_FOUND, "Not found")
            return
        if not self._check_host_and_origin(require_token=True, mutating=True):
            return

        max_bytes = (
            _MAX_CAPTURE_API_BYTES if path == "/api/cases/import-capture" else _MAX_API_BODY_BYTES
        )
        try:
            body = self._read_json_body(max_bytes=max_bytes)
            self._dispatch_api_post(path, body)
        except (
            ValueError,
            ConfigError,
            BflaConfigError,
            PolicyViolation,
            CaptureImportError,
            MissingCredentialError,
            LlmClientError,
            AuditLogError,
            EvidenceStoreError,
        ) as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
        except (sqlite3.Error, OSError) as exc:
            self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc))

    def _dispatch_api_post(self, path: str, body: dict[str, Any]) -> None:
        if path == "/api/runtime-env":
            name = str(body.get("name") or "").strip()
            value = str(body.get("value") or "")
            self.server.vault.set_var(name, value)
            ws = self._collect_workspace_snapshot()
            self._send_json(
                HTTPStatus.OK,
                {
                    "updated": name,
                    "variables": self.server.vault.status_summary(tuple(ws["referenced_env_vars"])),
                },
            )
            return

        if path == "/api/kill-switch":
            active = bool(body.get("active"))
            if active:
                _atomic_write_json(self.server.kill_switch_path, '{"emergency_stop":true}\n')
            else:
                with contextlib.suppress(FileNotFoundError):
                    self.server.kill_switch_path.unlink()
            self._send_json(
                HTTPStatus.OK,
                {
                    "active": self.server.kill_switch_path.exists(),
                    "path": str(self.server.kill_switch_path),
                },
            )
            return

        if path == "/api/cases/create":
            self._handle_create_case(body)
            return

        if path == "/api/policies/create":
            self._handle_create_policy(body)
            return

        if path == "/api/cases/import-capture":
            self._handle_import_capture(body)
            return

        if path == "/api/cases/promote":
            self._handle_promote_case(body)
            return

        if path == "/api/execute/local":
            self._handle_execute_local(body)
            return

        if path == "/api/execute/live-dry-run":
            self._handle_live_execution(body, execute=False)
            return

        if path == "/api/execute/live-run":
            if body.get("human_confirmed") is not True:
                raise PolicyViolation(
                    "Live execution requires explicit human_confirmed=true after reviewing dry-run"
                )
            self._handle_live_execution(body, execute=True)
            return

        if path.startswith("/api/runs/") and path.endswith("/verify"):
            raw_id = unquote(path[len("/api/runs/") : -len("/verify")])
            run_uuid = UUID(raw_id)
            with EvidenceStore(self.server.data_dir) as store:
                rep = store.verify_run_integrity(run_uuid)
            self._send_json(
                HTTPStatus.OK,
                {
                    "run_id": str(rep.run_id),
                    "all_valid": rep.all_valid,
                    "config_digest_valid": rep.config_digest_valid,
                    "verdict_valid": rep.verdict_valid,
                    "verdict_reason": rep.verdict_reason,
                    "checks": [
                        {
                            "evidence_id": c.evidence_id,
                            "control_type": c.control_type,
                            "valid": c.valid,
                            "reason": c.reason,
                        }
                        for c in rep.checks
                    ],
                    "note": INTEGRITY_LIMITATION_NOTE,
                },
            )
            return

        if path == "/api/runs/compare":
            run_a = UUID(str(body.get("run_a") or ""))
            run_b = UUID(str(body.get("run_b") or ""))
            with EvidenceStore(self.server.data_dir) as store:
                bundle_a, integ_a = store.load_and_verify_run(run_a)
                bundle_b, integ_b = store.load_and_verify_run(run_b)
            if bundle_a is None or bundle_b is None:
                raise ValueError("One or both runs not found or corrupted")
            comp = compare_runs(bundle_a, integ_a, bundle_b, integ_b)
            self._send_json(
                HTTPStatus.OK,
                {
                    "summary": comp.summary_note,
                    "verdict_transition": (
                        f"{comp.run_a_verdict.value} -> {comp.run_b_verdict.value}"
                    ),
                    "config_changed": comp.config_changed,
                    "both_integrity_valid": comp.both_integrity_valid,
                    "markdown": render_comparison_markdown(comp),
                },
            )
            return

        if path == "/api/reports/render":
            self._handle_render_report(body)
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "Unknown POST endpoint")

    def _handle_create_case(self, body: dict[str, Any]) -> None:
        filename = str(body.get("filename") or "").strip()
        if not filename.endswith(".json"):
            filename = f"{filename}.json"
        target = _validate_workspace_file(self.server.workspace_dir, "cases", filename)
        engine = str(body.get("engine") or "bola").lower()

        gql_op: GraphqlOperation | None = None
        gql_contract: GraphqlFieldAuthContract | None = None
        gql_name = str(body.get("graphql_operation_name") or "").strip()
        gql_query = str(body.get("graphql_query") or "").strip()
        if gql_name or gql_query:
            if not gql_name or not gql_query:
                raise ValueError("graphql_operation_name and graphql_query must be set together")
            raw_vars = str(body.get("graphql_variables") or "").strip()
            vars_obj = json.loads(raw_vars) if raw_vars else {}
            if not isinstance(vars_obj, dict):
                raise ValueError("graphql_variables must be a JSON object")
            is_mut = bool(body.get("graphql_mutation"))
            gql_op = GraphqlOperation(
                operation_type="mutation" if is_mut else "query",
                operation_name=gql_name,
                query=gql_query,
                variables_template=vars_obj,
                allow_mutation=is_mut,
                canary_resource_attestation=str(body.get("canary_attestation") or "").strip()
                or None,
            )
            gql_contract = GraphqlFieldAuthContract()

        if engine == "bfla":
            marker_path = parse_json_field_path(str(body.get("marker_json_path") or "admin.marker"))
            raw_method: Any = "POST" if gql_op is not None else str(body.get("method") or "GET")
            raw_mode: Any = "live" if body.get("target_mode") == "live" else "local"
            raw_auth: Any = str(body.get("auth_scheme") or "bearer")
            bfla = build_bfla_test_case_template(
                name=str(body.get("name") or "BFLA check"),
                port=int(body.get("port") or 8765),
                target_mode=raw_mode,
                target_origin=str(body.get("target_origin") or "").strip() or None,
                operation_path=str(body.get("path_template") or "/api/v1/admin/audit-summary"),
                method=raw_method,
                privileged_role_name=str(body.get("privileged_role") or "admin"),
                privileged_identity_ref=str(
                    body.get("privileged_identity_ref") or "CAGEBOUNTY_ADMIN_TOKEN"
                ),
                low_privilege_role_name=str(body.get("low_privilege_role") or "member"),
                low_privilege_identity_ref=str(
                    body.get("low_privilege_identity_ref") or "CAGEBOUNTY_MEMBER_TOKEN"
                ),
                auth_scheme=raw_auth,
                auth_header_name=str(body.get("auth_header_name") or "").strip() or None,
                auth_cookie_name=str(body.get("auth_cookie_name") or "").strip() or None,
                privileged_marker=str(
                    body.get("privileged_marker") or "SYNTH_ADMIN_AUDIT_MARKER_001"
                ),
                privileged_marker_json_path=marker_path,
                allow_state_changing_operation=bool(body.get("allow_state_changing")),
                canary_resource_attestation=str(body.get("canary_attestation") or "").strip()
                or None,
                graphql_operation=gql_op,
                graphql_contract=gql_contract,
            )
            canonical = json.dumps(bfla.model_dump(mode="json"), indent=2) + "\n"
            _atomic_write_json(target, canonical)
            self._send_json(
                HTTPStatus.CREATED,
                {"created": True, "filename": target.name, "engine": "bfla"},
            )
            return

        # BOLA TestCase
        raw_query_lines = [
            ln.strip() for ln in str(body.get("query_params") or "").splitlines() if ln.strip()
        ]
        raw_extra_hdrs = [
            ln.strip() for ln in str(body.get("extra_headers") or "").splitlines() if ln.strip()
        ]
        raw_extra_cookies = [
            ln.strip()
            for ln in str(body.get("extra_cookie_refs") or "").splitlines()
            if ln.strip()
        ]
        raw_body = str(body.get("request_body_template") or "").strip()
        parsed_body = json.loads(raw_body) if raw_body else None
        raw_id_path = str(body.get("resource_id_json_path") or "resource.id").strip()
        id_path = None if raw_id_path.lower() in ("", "none") else raw_id_path
        bola_method: Any = "POST" if gql_op is not None else str(body.get("method") or "GET")
        bola_mode: Any = "live" if body.get("target_mode") == "live" else "local"
        bola_auth: Any = str(body.get("auth_scheme") or "bearer")
        neg_statuses = (
            parse_status_codes(str(body["negative_statuses"]))
            if str(body.get("negative_statuses") or "").strip()
            else (404,)
        )
        disp_statuses = (
            parse_status_codes(str(body["disproven_statuses"]))
            if str(body.get("disproven_statuses") or "").strip()
            else (403, 404)
        )
        err_cts = (
            parse_content_types(str(body["error_content_types"]))
            if str(body.get("error_content_types") or "").strip()
            else None
        )
        tc = build_test_case_template(
            name=str(body.get("name") or "BOLA check"),
            port=int(body.get("port") or 8765),
            path_template=str(body.get("path_template") or "/api/v1/resources/{resource_id}"),
            identity_a_ref=str(body.get("identity_a_ref") or "CAGEBOUNTY_TOKEN_A"),
            identity_b_ref=str(body.get("identity_b_ref") or "CAGEBOUNTY_TOKEN_B"),
            resource_a_id=str(body.get("resource_a_id") or "resource-a"),
            resource_b_id=str(body.get("resource_b_id") or "resource-b"),
            negative_resource_id=str(body.get("negative_resource_id") or "resource-nonexistent"),
            marker_a=str(body.get("marker_a") or "").strip() or None,
            marker_b=str(body.get("marker_b") or "").strip() or None,
            generate_markers=not (
                str(body.get("marker_a") or "").strip() and str(body.get("marker_b") or "").strip()
            ),
            marker_json_path=str(body.get("marker_json_path") or "resource.marker"),
            resource_id_json_path=id_path,
            negative_expected_statuses=neg_statuses,
            disproven_expected_statuses=disp_statuses,
            negative_empty_json_path=str(body.get("negative_empty_json_path") or "").strip()
            or None,
            disproven_empty_json_path=str(body.get("disproven_empty_json_path") or "").strip()
            or None,
            method=bola_method,
            auth_scheme=bola_auth,
            auth_header_name=str(body.get("auth_header_name") or "").strip() or None,
            auth_cookie_name=str(body.get("auth_cookie_name") or "").strip() or None,
            extra_cookie_refs=(
                parse_key_value_pairs(raw_extra_cookies, label="extra cookie ref")
                if raw_extra_cookies
                else None
            ),
            csrf_header_name=str(body.get("csrf_header_name") or "").strip() or None,
            csrf_token_ref=str(body.get("csrf_token_ref") or "").strip() or None,
            extra_headers=parse_header_entries(raw_extra_hdrs) if raw_extra_hdrs else None,
            query_template=parse_query_params(raw_query_lines) if raw_query_lines else None,
            request_body_template=parsed_body,
            graphql_operation=gql_op,
            graphql_contract=gql_contract,
            error_content_type_prefixes=err_cts,
            target_mode=bola_mode,
            target_origin=str(body.get("target_origin") or "").strip() or None,
        )
        canonical = json.dumps(tc.model_dump(mode="json"), indent=2) + "\n"
        _atomic_write_json(target, canonical)
        self._send_json(
            HTTPStatus.CREATED,
            {"created": True, "filename": target.name, "engine": "bola"},
        )

    def _handle_create_policy(self, body: dict[str, Any]) -> None:
        filename = str(body.get("filename") or "").strip()
        if not filename.endswith(".json"):
            filename = f"{filename}.json"
        target = _validate_workspace_file(self.server.workspace_dir, "policies", filename)

        origins = [
            ln.strip()
            for ln in str(body.get("in_scope_origins") or "").splitlines()
            if ln.strip()
        ]
        in_paths = [
            ln.strip()
            for ln in str(body.get("in_scope_path_prefixes") or "/api/").splitlines()
            if ln.strip()
        ]
        oos_hosts = [
            ln.strip()
            for ln in str(body.get("out_of_scope_hosts") or "").splitlines()
            if ln.strip()
        ]
        oos_paths = [
            ln.strip()
            for ln in str(body.get("out_of_scope_path_prefixes") or "").splitlines()
            if ln.strip()
        ]
        pol = build_program_policy_template(
            program_name=str(body.get("program_name") or "").strip(),
            program_url=str(body.get("program_url") or "").strip(),
            researcher_handle=str(body.get("researcher_handle") or "").strip(),
            in_scope_origins=origins,
            in_scope_path_prefixes=in_paths or ("/api/",),
            out_of_scope_hosts=oos_hosts,
            out_of_scope_path_prefixes=oos_paths,
            max_requests_per_minute=int(body.get("max_requests_per_minute") or 10),
        )
        canonical = json.dumps(pol.model_dump(mode="json"), indent=2) + "\n"
        _atomic_write_json(target, canonical)
        self._send_json(
            HTTPStatus.CREATED,
            {
                "created": True,
                "filename": target.name,
                "policy_digest": compute_program_policy_digest(pol),
            },
        )

    def _handle_import_capture(self, body: dict[str, Any]) -> None:
        raw_port = body.get("target_port")
        target_port = int(raw_port) if raw_port not in (None, "") else None
        content_single = body.get("content")
        content_a = body.get("content_a")
        content_b = body.get("content_b")
        prefix = re.sub(r"[^a-z0-9_-]+", "-", str(body.get("prefix") or "draft").lower()).strip(
            "-"
        )[:24] or "draft"

        with tempfile.TemporaryDirectory(prefix="cb-ui-cap-") as tmp_dir:
            tmp = Path(tmp_dir)
            if (
                isinstance(content_a, str)
                and isinstance(content_b, str)
                and content_a
                and content_b
            ):
                pa = tmp / "capture-a.har"
                pb = tmp / "capture-b.har"
                pa.write_text(content_a, encoding="utf-8")
                pb.write_text(content_b, encoding="utf-8")
                report = import_dual_capture_drafts(pa, pb, target_port=target_port)
            elif isinstance(content_single, str) and content_single.strip():
                suffix = ".xml" if content_single.lstrip().startswith("<") else ".har"
                ps = tmp / f"capture{suffix}"
                ps.write_text(content_single, encoding="utf-8")
                report = import_capture_drafts(ps, target_port=target_port)
            else:
                raise ValueError(
                    "Provide either 'content' (single capture) or 'content_a' + 'content_b'"
                )

        saved_files: list[str] = []
        if report.drafts:
            for draft in report.drafts:
                fname = f"{prefix}-{draft.draft_id}.json"[:95]
                if not fname.endswith(".json"):
                    fname = f"{fname}.json"
                dest = _validate_workspace_file(self.server.workspace_dir, "cases", fname)
                serialized = json.dumps(draft.test_case.model_dump(mode="json"), indent=2) + "\n"
                _atomic_write_json(dest, serialized)
                saved_files.append(dest.name)
            suite_fname = f"{prefix}-suite.json"
            suite_dest = _validate_workspace_file(self.server.workspace_dir, "suites", suite_fname)
            suite_payload = {
                "schema_version": 1,
                "name": f"Imported Suite ({prefix})",
                "test_cases": [f"../cases/{f}" for f in saved_files],
            }
            _atomic_write_json(suite_dest, json.dumps(suite_payload, indent=2) + "\n")

        self._send_json(
            HTTPStatus.OK,
            {
                "source_format": report.source_format,
                "entries_inspected": report.entries_inspected,
                "draft_count": len(report.drafts),
                "skipped_count": report.skipped_count,
                "skip_reasons": report.skip_reasons,
                "skipped_entries": [e.model_dump(mode="json") for e in report.skipped_entries[:50]],
                "saved_files": saved_files,
                "live_testing_enabled": False,
            },
        )

    def _handle_promote_case(self, body: dict[str, Any]) -> None:
        draft_file = str(body.get("draft_filename") or "").strip()
        policy_file = str(body.get("policy_filename") or "").strip()
        target_origin = str(body.get("target_origin") or "").strip()
        out_name = str(body.get("output_filename") or "").strip()
        if not out_name.endswith(".json"):
            out_name = f"{out_name}.json"
        ack = bool(body.get("acknowledge_markers_reviewed"))
        if not ack:
            raise ValueError(
                "Promoting a case to live requires explicit acknowledge_markers_reviewed=true"
            )

        draft_path = _validate_workspace_file(self.server.workspace_dir, "cases", draft_file)
        pol_path = _validate_workspace_file(self.server.workspace_dir, "policies", policy_file)
        out_path = _validate_workspace_file(self.server.workspace_dir, "cases", out_name)

        draft = load_test_case(draft_path)
        policy = load_program_policy(pol_path)
        live_tc = promote_draft_to_live(
            draft,
            target_origin=target_origin,
            program_policy=policy,
            acknowledge_markers_reviewed=ack,
        )
        _atomic_write_json(out_path, json.dumps(live_tc.model_dump(mode="json"), indent=2) + "\n")
        self._send_json(
            HTTPStatus.CREATED,
            {
                "promoted": True,
                "output_filename": out_path.name,
                "target_origin": live_tc.target_origin,
                "schema_version": live_tc.schema_version,
            },
        )

    def _handle_execute_local(self, body: dict[str, Any]) -> None:
        case_file = str(body.get("case_filename") or "").strip()
        suite_file = str(body.get("suite_filename") or "").strip()
        mock_mode_raw = str(body.get("mock_mode") or "").strip().lower()
        auth_port_raw = body.get("authorized_port")
        auth_port = int(auth_port_raw) if auth_port_raw not in (None, "") else None
        env = self.server.vault.effective_env()

        mock_enum: MockMode | None = None
        if mock_mode_raw == "vulnerable":
            mock_enum = MockMode.VULNERABLE_IDOR
        elif mock_mode_raw == "secure":
            mock_enum = MockMode.SECURE
        elif mock_mode_raw:
            raise ValueError("mock_mode must be 'vulnerable', 'secure', or omitted")

        if (mock_enum is None) == (auth_port is None):
            raise ValueError("Specify either mock_mode ('secure'|'vulnerable') OR authorized_port")

        if suite_file:
            suite_path = _validate_workspace_file(self.server.workspace_dir, "suites", suite_file)
            manifest, loaded = load_test_suite(suite_path)
            res = run_local_suite(
                suite_name=manifest.name,
                cases=loaded,
                data_dir=self.server.data_dir,
                authorized_port=auth_port,
                mock_mode=mock_enum,
                env=env,
            )
            self._send_json(
                HTTPStatus.OK,
                {
                    "mode": "local_suite",
                    "suite_name": res.suite_name,
                    "total_cases": res.total_cases,
                    "confirmed": res.confirmed_count,
                    "disproven": res.disproven_count,
                    "unresolved": res.unresolved_count,
                    "results": [
                        {
                            "test_case_name": r.test_case_name,
                            "run_id": r.run_id,
                            "state": r.state.value,
                            "verdict": r.verdict.value,
                            "rule_id": r.rule_id,
                        }
                        for r in res.results
                    ],
                },
            )
            return

        case_path = _validate_workspace_file(self.server.workspace_dir, "cases", case_file)
        parsed = json.loads(case_path.read_text(encoding="utf-8"))
        if isinstance(parsed, dict) and parsed.get("test_kind") == "bfla":
            bfla = load_bfla_test_case(case_path)
            mock_ctx: contextlib.AbstractContextManager[LocalMockServer | None]
            if mock_enum is not None:
                creds = load_runtime_credentials(
                    bfla.privileged_role.identity_ref,
                    bfla.low_privilege_role.identity_ref,
                    env=env,
                    auth_scheme=bfla.privileged_role.auth_profile.scheme,
                )
                mock_ctx = LocalMockServer(
                    MockTargetConfig(
                        mode=mock_enum,
                        token_a=creds.secret_a,
                        token_b=creds.secret_b,
                        resource_a_id="admin-res-a",
                        resource_b_id="member-res-b",
                        marker_a=bfla.privileged_marker,
                        marker_b=f"{bfla.privileged_marker}-low",
                        port=bfla.target_port,
                        auth_scheme=bfla.privileged_role.auth_profile.scheme,
                        auth_header_name=bfla.privileged_role.auth_profile.header_name,
                        auth_cookie_name=bfla.privileged_role.auth_profile.cookie_name,
                    )
                )
                eff_port = bfla.target_port
            else:
                assert auth_port is not None
                mock_ctx = contextlib.nullcontext(None)
                eff_port = auth_port
            policy = build_bfla_scope_policy(bfla, authorized_mock_port=eff_port)
            with (
                mock_ctx,
                HttpxTransport(
                    scope_policy=policy,
                    limits=TransportLimits(max_response_bytes=bfla.bfla_contract.max_response_bytes),
                ) as transport,
            ):
                bfla_res = BflaOrchestrator(scope_policy=policy, transport=transport).execute(
                    bfla, env=env
                )
            serialized_bfla = _serialize_bfla_result(bfla, bfla_res)
            with self.server.bfla_lock:
                self.server.bfla_runs.appendleft(serialized_bfla)
            self._send_json(HTTPStatus.OK, serialized_bfla)
            return

        tc = load_test_case(case_path)
        mock_ctx_bola: contextlib.AbstractContextManager[LocalMockServer | None]
        if mock_enum is not None:
            creds = load_runtime_credentials(
                tc.identity_a_ref,
                tc.identity_b_ref,
                env=env,
                auth_scheme=tc.auth_profile.scheme,
                extra_cookie_refs=tc.auth_profile.extra_cookie_refs,
                csrf_token_ref=tc.auth_profile.csrf_token_ref,
            )
            req_cookies = tuple(
                sorted([*creds.extra_cookies, *tc.auth_profile.static_cookies.items()])
            )
            mock_ctx_bola = LocalMockServer(
                MockTargetConfig(
                    mode=mock_enum,
                    token_a=creds.secret_a,
                    token_b=creds.secret_b,
                    resource_a_id=tc.resource_a_id,
                    resource_b_id=tc.resource_b_id,
                    marker_a=tc.marker_a,
                    marker_b=tc.marker_b,
                    port=tc.target_port,
                    auth_scheme=tc.auth_profile.scheme,
                    auth_header_name=tc.auth_profile.header_name,
                    auth_cookie_name=tc.auth_profile.cookie_name,
                    required_extra_headers=tuple(sorted(tc.extra_headers.items())),
                    required_cookies=req_cookies,
                    required_csrf_header=tc.auth_profile.csrf_header_name,
                    required_csrf_token=creds.csrf_token,
                )
            )
            eff_port = tc.target_port
        else:
            assert auth_port is not None
            mock_ctx_bola = contextlib.nullcontext(None)
            eff_port = auth_port

        scope_policy = ScopePolicy.from_test_case(tc, authorized_mock_port=eff_port)
        with (
            mock_ctx_bola,
            EvidenceStore(self.server.data_dir) as store,
            HttpxTransport(
                scope_policy=scope_policy,
                limits=TransportLimits(max_response_bytes=tc.fixture_contract.max_response_bytes),
            ) as transport,
        ):
            run_res = IdorOrchestrator(
                scope_policy=scope_policy, transport=transport, evidence_store=store
            ).execute(tc, env=env)
        self._send_json(
            HTTPStatus.OK,
            {
                "run_id": str(run_res.run.id),
                "engine": "bola",
                "state": run_res.run.state.value,
                "verdict": run_res.verdict.status.value,
                "rule_id": run_res.verdict.rule_id,
                "reason_codes": list(run_res.verdict.reason_codes),
                "failure_reason": run_res.run.failure_reason,
            },
        )

    def _handle_live_execution(self, body: dict[str, Any], *, execute: bool) -> None:
        policy_file = str(body.get("policy_filename") or "").strip()
        case_file = str(body.get("case_filename") or "").strip()
        suite_file = str(body.get("suite_filename") or "").strip()
        approve_plan = str(body.get("approved_plan_digest") or "").strip() or None
        pol_path = _validate_workspace_file(self.server.workspace_dir, "policies", policy_file)
        policy = load_program_policy(pol_path)
        env = self.server.vault.effective_env()

        if suite_file:
            suite_path = _validate_workspace_file(self.server.workspace_dir, "suites", suite_file)
            manifest, cases = load_test_suite(suite_path)
            outcome = execute_live_suite_session(
                suite_name=manifest.name,
                cases=cases,
                program_policy=policy,
                data_dir=self.server.data_dir,
                execute=execute,
                approve_plan=approve_plan,
                kill_switch_file=self.server.kill_switch_path,
                env=env,
            )
            payload: dict[str, Any] = {
                "kind": "live_suite",
                "executed": outcome.executed,
                "plan_approval_digest": outcome.dry_run_plan.suite_approval_digest,
                "plan_text": render_live_suite_dry_run(outcome.dry_run_plan),
                "audit_log": str(outcome.audit_log_path),
            }
            if outcome.suite_result is not None:
                payload["suite_result"] = {
                    "total_cases": outcome.suite_result.total_cases,
                    "confirmed": outcome.suite_result.confirmed_count,
                    "disproven": outcome.suite_result.disproven_count,
                    "unresolved": outcome.suite_result.unresolved_count,
                    "results": [
                        {
                            "test_case_name": r.test_case_name,
                            "run_id": r.run_id,
                            "state": r.state.value,
                            "verdict": r.verdict.value,
                            "rule_id": r.rule_id,
                        }
                        for r in outcome.suite_result.results
                    ],
                }
            self._send_json(HTTPStatus.OK, payload)
            return

        case_path = _validate_workspace_file(self.server.workspace_dir, "cases", case_file)
        parsed = json.loads(case_path.read_text(encoding="utf-8"))
        if isinstance(parsed, dict) and parsed.get("test_kind") == "bfla":
            bfla = load_bfla_test_case(case_path)
            plan, bfla_res, audit_path = execute_bfla_live_session(
                test_case=bfla,
                program_policy=policy,
                data_dir=self.server.data_dir,
                execute=execute,
                approved_plan_digest=approve_plan,
                kill_switch_file=self.server.kill_switch_path,
                env=env,
            )
            resp: dict[str, Any] = {
                "kind": "live_bfla",
                "executed": bfla_res is not None,
                "plan_approval_digest": plan.plan_approval_digest,
                "plan_text": render_bfla_dry_run_plan(plan),
                "audit_log": str(audit_path),
            }
            if bfla_res is not None:
                ser = _serialize_bfla_result(bfla, bfla_res)
                with self.server.bfla_lock:
                    self.server.bfla_runs.appendleft(ser)
                resp["result"] = ser
            self._send_json(HTTPStatus.OK, resp)
            return

        tc = load_test_case(case_path)
        live_outcome = execute_live_session(
            test_case=tc,
            program_policy=policy,
            data_dir=self.server.data_dir,
            execute=execute,
            approved_plan_digest=approve_plan,
            kill_switch_file=self.server.kill_switch_path,
            env=env,
        )
        live_resp: dict[str, Any] = {
            "kind": "live_bola",
            "executed": live_outcome.executed,
            "plan_approval_digest": live_outcome.dry_run_plan.plan_approval_digest,
            "plan_text": render_dry_run_plan(live_outcome.dry_run_plan),
            "audit_log": str(live_outcome.audit_log_path),
        }
        if live_outcome.execution_result is not None:
            r = live_outcome.execution_result
            live_resp["result"] = {
                "run_id": str(r.run.id),
                "state": r.run.state.value,
                "verdict": r.verdict.status.value,
                "rule_id": r.verdict.rule_id,
                "reason_codes": list(r.verdict.reason_codes),
                "failure_reason": r.run.failure_reason,
            }
        self._send_json(HTTPStatus.OK, live_resp)

    def _handle_render_report(self, body: dict[str, Any]) -> None:
        raw_id = str(body.get("run_id") or "").strip()
        fmt = str(body.get("format") or "markdown").lower()
        template = str(body.get("template") or "disclosure").lower()
        ai_mode = str(body.get("ai_advisor") or "disabled").lower()
        ai_model = str(body.get("ai_model") or "llama3.2").strip()

        if fmt not in ("markdown", "json"):
            raise ValueError("format must be 'markdown' or 'json'")
        if template not in ("standard", "disclosure"):
            raise ValueError("template must be 'standard' or 'disclosure'")
        if ai_mode not in ("disabled", "offline", "ollama"):
            raise ValueError("ai_advisor must be 'disabled', 'offline', or 'ollama'")

        with self.server.bfla_lock:
            for b_item in self.server.bfla_runs:
                if b_item["run_id"] == raw_id:
                    content = (
                        json.dumps(b_item, indent=2) + "\n"
                        if fmt == "json"
                        else str(b_item["disclosure_markdown"])
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "run_id": raw_id,
                            "format": fmt,
                            "template": template,
                            "content": content,
                        },
                    )
                    return

        run_uuid = UUID(raw_id)
        with EvidenceStore(self.server.data_dir) as store:
            bundle, integrity = store.load_and_verify_run(run_uuid)
            if bundle is None:
                raise ValueError("Run not found or metadata is corrupted")
            advisory: SafeAdvisoryReport | None = None
            if ai_mode != "disabled":
                if not integrity.all_valid:
                    advisory = SafeAdvisoryReport(
                        ai_enabled=True,
                        provider_name=ai_mode,
                        fixed_deterministic_verdict=VerdictStatus.UNRESOLVED,
                        summary="AI advisory withheld due to integrity failure.",
                    )
                else:
                    advisor_impl: AiAdvisor = (
                        OfflineDeterministicAdvisor()
                        if ai_mode == "offline"
                        else build_ollama_advisor(model=ai_model)
                    )
                    tc = bundle.test_case
                    advisory_policy = (
                        ScopePolicy(authorized_port=1, allowed_paths=("/__live_ai_prohibited__",))
                        if tc.target_mode == "live"
                        else ScopePolicy.from_test_case(tc, authorized_mock_port=tc.target_port)
                    )
                    advisory = AiContainmentEngine(
                        advisor=advisor_impl,
                        scope_policy=advisory_policy,
                        test_plan=build_test_plan(tc),
                        enabled=True,
                    ).advise_on_run(bundle, integrity)

            if template == "disclosure":
                rendered = (
                    render_disclosure_json_report(bundle, integrity, advisory=advisory)
                    if fmt == "json"
                    else render_disclosure_markdown_report(bundle, integrity, advisory=advisory)
                )
            else:
                rendered = (
                    render_json_report(bundle, integrity, advisory=advisory)
                    if fmt == "json"
                    else render_markdown_report(bundle, integrity, advisory=advisory)
                )
            if integrity.all_valid and bundle.run.state is RunState.EVALUATED:
                store.mark_exported(run_uuid)

        self._send_json(
            HTTPStatus.OK,
            {
                "run_id": raw_id,
                "format": fmt,
                "template": template,
                "all_valid": integrity.all_valid,
                "content": rendered,
            },
        )


class LocalUiServer:
    """Lifecycle-managed local-only HTTP UI server bound strictly to 127.0.0.1."""

    def __init__(
        self,
        *,
        data_dir: Path,
        workspace_dir: Path,
        port: int = 8787,
        vault: RuntimeEnvVault | None = None,
    ) -> None:
        if isinstance(port, bool) or not isinstance(port, int) or port < 0 or port > 65535:
            raise ValueError("port must be an integer between 0 and 65535")
        self._data_dir = data_dir
        self._workspace_dir = workspace_dir
        self._requested_port = port
        self._vault = RuntimeEnvVault() if vault is None else vault
        self._ui_token = secrets.token_urlsafe(32)
        self._httpd: _UiHttpServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        return _LOOPBACK_HOST

    @property
    def port(self) -> int:
        if self._httpd is None:
            raise RuntimeError("LocalUiServer is not running")
        return int(self._httpd.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{_LOOPBACK_HOST}:{self.port}"

    @property
    def ui_token(self) -> str:
        return self._ui_token

    @property
    def vault(self) -> RuntimeEnvVault:
        return self._vault

    def start(self) -> Self:
        if self._httpd is not None:
            return self
        self._httpd = _UiHttpServer(
            self._requested_port,
            data_dir=self._data_dir,
            workspace_dir=self._workspace_dir,
            ui_token=self._ui_token,
            vault=self._vault,
        )
        bound_host = str(self._httpd.server_address[0])
        if bound_host != _LOOPBACK_HOST:  # pragma: no cover
            self._httpd.server_close()
            self._httpd = None
            raise RuntimeError(f"Refusing non-loopback UI bind address: {bound_host!r}")
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="cagebounty-local-ui",
            daemon=True,
        )
        self._thread.start()
        return self

    def serve_forever(self) -> None:
        if self._httpd is None:
            self._httpd = _UiHttpServer(
                self._requested_port,
                data_dir=self._data_dir,
                workspace_dir=self._workspace_dir,
                ui_token=self._ui_token,
                vault=self._vault,
            )
            bound_host = str(self._httpd.server_address[0])
            if bound_host != _LOOPBACK_HOST:  # pragma: no cover
                self._httpd.server_close()
                self._httpd = None
                raise RuntimeError(f"Refusing non-loopback UI bind address: {bound_host!r}")
        try:
            self._httpd.serve_forever(poll_interval=0.2)
        finally:
            self.stop()

    def stop(self) -> None:
        httpd = self._httpd
        thread = self._thread
        self._httpd = None
        self._thread = None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if thread is not None:
            thread.join(timeout=2.0)

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()
