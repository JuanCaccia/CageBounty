"""Hash-chained append-only audit log and emergency stop controller (Phase 8, Gate 6)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import signal
import stat
import threading
from collections.abc import Iterable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

from cagebounty.policy.redaction import Redactor, sanitize_untrusted_text

_GENESIS_DIGEST = "0" * 64
_MAX_AUDIT_READ_BYTES = 10 * 1024 * 1024


class AuditLogError(ValueError):
    """Raised when the audit log cannot be safely opened, appended, or verified."""


class EmergencyStopError(RuntimeError):
    """Raised when an operator emergency stop or kill-switch file halts a live session."""


@dataclass(frozen=True, slots=True)
class AuditVerificationResult:
    """Integrity verification outcome for a hash-chained audit.jsonl file."""

    valid: bool
    entry_count: int
    last_digest: str
    reason: str


def _canonical_entry_bytes(payload_without_digest: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload_without_digest,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _compute_entry_digest(payload_without_digest: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_entry_bytes(payload_without_digest)).hexdigest()


class AuditLog:
    """Append-only, redacted, SHA-256 hash-chained JSONL audit log (mode 0o600)."""

    def __init__(self, path: Path, *, secrets: Iterable[str] = ()) -> None:
        if path.is_symlink():
            raise AuditLogError(f"Refusing symlinked audit log path: {path}")
        if path.parent.is_symlink():
            raise AuditLogError(f"Refusing symlinked audit log parent directory: {path.parent}")
        self._path = path
        self._redactor = Redactor(secrets)
        self._lock = threading.Lock()
        self._last_digest = self._read_last_digest()

    @property
    def path(self) -> Path:
        return self._path

    def _read_last_digest(self) -> str:
        if not self._path.exists():
            return _GENESIS_DIGEST
        verification = verify_audit_log(self._path)
        if not verification.valid:
            raise AuditLogError(
                f"Existing audit log failed integrity verification: {verification.reason}"
            )
        return verification.last_digest

    def _sanitize_details(self, details: Mapping[str, Any]) -> dict[str, Any]:
        clean: dict[str, Any] = {}
        for k, v in sorted(details.items()):
            safe_k = sanitize_untrusted_text(self._redactor.redact_text(str(k)))[:64]
            if isinstance(v, (bool, int)):
                clean[safe_k] = v
            elif v is None:
                clean[safe_k] = None
            else:
                clean[safe_k] = sanitize_untrusted_text(
                    self._redactor.redact_text(str(v))
                )[:512]
        return clean

    def record(
        self,
        *,
        event: str,
        outcome: str,
        session_id: str,
        details: Mapping[str, Any] | None = None,
    ) -> str:
        """Append a single redacted, hash-chained audit entry and fsync to disk."""
        with self._lock:
            if self._path.is_symlink():
                raise AuditLogError(f"Refusing symlinked audit log path: {self._path}")
            self._path.parent.mkdir(parents=True, exist_ok=True)
            entry_body: dict[str, Any] = {
                "timestamp": datetime.now(UTC).isoformat(),
                "session_id": sanitize_untrusted_text(session_id)[:64],
                "event": sanitize_untrusted_text(event)[:64],
                "outcome": sanitize_untrusted_text(outcome)[:64],
                "details": self._sanitize_details(details or {}),
                "prev_digest": self._last_digest,
            }
            digest = _compute_entry_digest(entry_body)
            full_entry = {**entry_body, "entry_digest": digest}
            line = (
                json.dumps(
                    full_entry,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                )
                + "\n"
            )
            nofollow = getattr(os, "O_NOFOLLOW", 0)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | nofollow
            fd = os.open(str(self._path), flags, 0o600)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise AuditLogError("Audit log path must be a regular file")
                with os.fdopen(fd, "a", encoding="utf-8") as handle:
                    fd = -1
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())
            finally:
                if fd != -1:
                    os.close(fd)
            self._last_digest = digest
            return digest


def verify_audit_log(path: Path) -> AuditVerificationResult:
    """Verify the complete SHA-256 hash chain of an append-only audit.jsonl file."""
    if path.is_symlink():
        return AuditVerificationResult(False, 0, _GENESIS_DIGEST, "symlinked_audit_log")
    if not path.exists():
        return AuditVerificationResult(True, 0, _GENESIS_DIGEST, "empty_or_absent")
    if not path.is_file():
        return AuditVerificationResult(False, 0, _GENESIS_DIGEST, "not_a_regular_file")

    raw = path.read_bytes()
    if len(raw) > _MAX_AUDIT_READ_BYTES:
        return AuditVerificationResult(False, 0, _GENESIS_DIGEST, "exceeds_max_size")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return AuditVerificationResult(False, 0, _GENESIS_DIGEST, "invalid_utf8")

    expected_prev = _GENESIS_DIGEST
    count = 0
    for idx, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            return AuditVerificationResult(False, count, expected_prev, f"invalid_json_line_{idx}")
        if not isinstance(parsed, dict):
            return AuditVerificationResult(False, count, expected_prev, f"non_object_line_{idx}")
        actual_prev = parsed.get("prev_digest")
        actual_digest = parsed.get("entry_digest")
        if not isinstance(actual_prev, str) or not isinstance(actual_digest, str):
            return AuditVerificationResult(
                False, count, expected_prev, f"missing_digest_fields_line_{idx}"
            )
        if not hmac.compare_digest(actual_prev, expected_prev):
            return AuditVerificationResult(
                False, count, expected_prev, f"broken_hash_chain_line_{idx}"
            )
        body = {k: v for k, v in parsed.items() if k != "entry_digest"}
        expected_digest = _compute_entry_digest(body)
        if not hmac.compare_digest(actual_digest, expected_digest):
            return AuditVerificationResult(
                False, count, expected_prev, f"entry_digest_mismatch_line_{idx}"
            )
        expected_prev = actual_digest
        count += 1

    return AuditVerificationResult(True, count, expected_prev, "ok")


class EmergencyStopController(AbstractContextManager["EmergencyStopController"]):
    """Operator emergency stop supporting in-memory trigger, kill-switch file, and SIGINT."""

    def __init__(
        self,
        *,
        kill_switch_file: Path | None = None,
        install_sigint_handler: bool = False,
    ) -> None:
        self._kill_switch_file = kill_switch_file
        self._install_sigint = install_sigint_handler
        self._event = threading.Event()
        self._reason: str | None = None
        self._prev_sigint: Any = None

    def trigger(self, reason: str = "operator_emergency_stop") -> None:
        self._reason = reason
        self._event.set()

    @property
    def is_triggered(self) -> bool:
        if self._event.is_set():
            return True
        if self._kill_switch_file is not None and self._kill_switch_file.exists():
            self._reason = f"kill_switch_file_present:{self._kill_switch_file}"
            self._event.set()
            return True
        return False

    @property
    def reason(self) -> str | None:
        _ = self.is_triggered
        return self._reason

    def check_or_raise(self) -> None:
        if self.is_triggered:
            raise EmergencyStopError(self._reason or "emergency_stop_triggered")

    def __enter__(self) -> Self:
        if self._install_sigint and threading.current_thread() is threading.main_thread():
            self._prev_sigint = signal.getsignal(signal.SIGINT)

            def _handle_sigint(_signum: int, _frame: Any) -> None:
                self.trigger("sigint_emergency_stop")

            signal.signal(signal.SIGINT, _handle_sigint)
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if (
            self._install_sigint
            and self._prev_sigint is not None
            and threading.current_thread() is threading.main_thread()
        ):
            signal.signal(signal.SIGINT, self._prev_sigint)
            self._prev_sigint = None
