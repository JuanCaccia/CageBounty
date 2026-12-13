"""SQLite evidence store and bounded content-addressed body storage (FR-06, DATA_MODEL.md)."""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import re
import sqlite3
import stat
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Self
from uuid import UUID

from pydantic import ValidationError

from cagebounty.config.loader import compute_config_digest
from cagebounty.config.schema import TestCase
from cagebounty.evidence.hashing import sha256_bytes, verify_evidence_record
from cagebounty.evidence.models import ControlType, EvidenceRecord, RunRecord, RunState
from cagebounty.verification.idor import VERIFIER_VERSION, EvidenceItem, IdorVerifier
from cagebounty.verification.verdicts import VerdictResult, VerdictStatus

_ARTIFACT_LOCATION_RE = re.compile(r"^bodies/([0-9a-f]{2})/([0-9a-f]{64})\.bin$")
_SHARD_DIR_RE = re.compile(r"^[0-9a-f]{2}$")
_ARTIFACT_FILE_RE = re.compile(r"^([0-9a-f]{64}\.bin|\.tmp_[A-Za-z0-9_.-]+)$")
_MAX_ARTIFACT_READ_BYTES = 2 * 1024 * 1024  # Hard cap when reading artifacts from disk

_ALLOWED_STATE_TRANSITIONS: dict[RunState, frozenset[RunState]] = {
    RunState.CREATED: frozenset(
        {
            RunState.CONFIG_VALIDATED,
            RunState.RUNNING,
            RunState.FAILED,
            RunState.REJECTED_BY_POLICY,
        }
    ),
    RunState.CONFIG_VALIDATED: frozenset(
        {
            RunState.RUNNING,
            RunState.FAILED,
            RunState.REJECTED_BY_POLICY,
        }
    ),
    RunState.RUNNING: frozenset(
        {
            RunState.EVIDENCE_COMPLETE,
            RunState.EVALUATED,
            RunState.INCOMPLETE,
            RunState.FAILED,
            RunState.REJECTED_BY_POLICY,
        }
    ),
    RunState.EVIDENCE_COMPLETE: frozenset(
        {
            RunState.EVALUATED,
            RunState.INCOMPLETE,
            RunState.FAILED,
        }
    ),
    RunState.EVALUATED: frozenset({RunState.EXPORTED}),
    RunState.EXPORTED: frozenset(),
    RunState.REJECTED_BY_POLICY: frozenset(),
    RunState.INCOMPLETE: frozenset(),
    RunState.FAILED: frozenset(),
}

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS test_cases (
    config_digest TEXT PRIMARY KEY,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    schema_version INTEGER NOT NULL,
    config_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    test_case_id TEXT NOT NULL,
    state TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    software_version TEXT NOT NULL,
    config_digest TEXT NOT NULL REFERENCES test_cases(config_digest) ON DELETE RESTRICT,
    final_verdict TEXT,
    failure_reason TEXT
);

CREATE TABLE IF NOT EXISTS evidence_records (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    control_type TEXT NOT NULL,
    sequence_number INTEGER NOT NULL,
    request_method TEXT NOT NULL,
    request_url_redacted TEXT NOT NULL,
    request_headers_redacted_json TEXT NOT NULL,
    request_body_digest TEXT,
    response_status INTEGER,
    response_headers_redacted_json TEXT NOT NULL,
    response_body_location TEXT,
    response_body_digest TEXT,
    response_truncated INTEGER NOT NULL,
    started_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    transport_error TEXT,
    record_digest TEXT NOT NULL,
    UNIQUE(run_id, control_type),
    UNIQUE(run_id, sequence_number)
);

CREATE TABLE IF NOT EXISTS verdicts (
    run_id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    reason_codes_json TEXT NOT NULL,
    evaluated_at TEXT NOT NULL,
    verifier_version TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS prevent_test_case_update
BEFORE UPDATE ON test_cases
BEGIN
    SELECT RAISE(ABORT, 'test_cases snapshots are immutable');
END;

CREATE TRIGGER IF NOT EXISTS prevent_evidence_update
BEFORE UPDATE ON evidence_records
BEGIN
    SELECT RAISE(ABORT, 'evidence_records is append-only');
END;

CREATE TRIGGER IF NOT EXISTS prevent_verdict_update
BEFORE UPDATE ON verdicts
BEGIN
    SELECT RAISE(ABORT, 'verdicts is immutable');
END;
"""


class EvidenceStoreError(RuntimeError):
    """Raised on storage, artifact boundary, or persistence invariant errors."""


@dataclass(frozen=True, slots=True)
class RunSummary:
    """Sanitized run listing item."""

    run: RunRecord
    test_case_name: str
    target_origin: str


@dataclass(frozen=True, slots=True)
class StoredRunBundle:
    """Loaded run, test-case snapshot (no secrets), evidence items, and stored verdict."""

    run: RunRecord
    test_case: TestCase
    evidence_items: tuple[EvidenceItem, ...]
    verdict: VerdictResult | None


@dataclass(frozen=True, slots=True)
class EvidenceIntegrityCheck:
    """Integrity verification outcome for a single EvidenceRecord + body artifact."""

    evidence_id: str
    control_type: str
    valid: bool
    reason: str


@dataclass(frozen=True, slots=True)
class RunIntegrityReport:
    """Full SHA-256 and cross-table integrity verification report for a stored run."""

    run_id: UUID
    config_digest_valid: bool
    verdict_valid: bool
    verdict_reason: str
    checks: tuple[EvidenceIntegrityCheck, ...]
    all_valid: bool


def effective_verdict_for_run(
    bundle: StoredRunBundle,
    integrity: RunIntegrityReport,
) -> VerdictResult:
    """Return stored verdict iff integrity passes; force UNRESOLVED on any corruption."""
    evidence_ids = tuple(item.record.id for item in bundle.evidence_items)
    if not integrity.all_valid:
        return VerdictResult(
            run_id=bundle.run.id,
            status=VerdictStatus.UNRESOLVED,
            rule_id="IDOR-UNRESOLVED-INTEGRITY",
            evidence_ids=evidence_ids,
            reason_codes=("EVIDENCE_INTEGRITY_MISMATCH",),
            verifier_version=VERIFIER_VERSION,
        )
    if bundle.verdict is None:
        return VerdictResult(
            run_id=bundle.run.id,
            status=VerdictStatus.UNRESOLVED,
            rule_id="IDOR-UNRESOLVED-NO-VERDICT",
            evidence_ids=evidence_ids,
            reason_codes=("MISSING_STORED_VERDICT",),
            verifier_version=VERIFIER_VERSION,
        )
    return bundle.verdict


def _chmod_restrictive(path: Path, mode: int) -> None:
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, mode)


def _ensure_safe_directory(path: Path) -> None:
    if path.is_symlink():
        raise EvidenceStoreError(f"Refusing symlinked storage directory: {path.name!r}")
    if path.exists() and not path.is_dir():
        raise EvidenceStoreError(f"Storage path is not a directory: {path.name!r}")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise EvidenceStoreError(f"Refusing symlinked storage directory: {path.name!r}")
    _chmod_restrictive(path, 0o700)


def _ensure_safe_db_file(db_path: Path) -> None:
    if db_path.is_symlink():
        raise EvidenceStoreError("Refusing symlinked SQLite database file")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(
            str(db_path),
            os.O_CREAT | os.O_EXCL | os.O_RDWR | nofollow,
            0o600,
        )
        os.close(fd)
    except FileExistsError:
        try:
            fd = os.open(str(db_path), os.O_RDONLY | nofollow)
        except OSError as exc:
            raise EvidenceStoreError(f"Unable to open SQLite database safely: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise EvidenceStoreError("SQLite database path is not a regular file")
        finally:
            os.close(fd)
    except OSError as exc:
        raise EvidenceStoreError(f"Unable to initialize SQLite database file: {exc}") from exc
    _chmod_restrictive(db_path, 0o600)


def _expected_artifact_location(body_digest: str) -> str:
    return f"bodies/{body_digest[:2]}/{body_digest}.bin"


def _row_to_run(row: sqlite3.Row) -> RunRecord:
    return RunRecord(
        id=UUID(str(row["id"])),
        test_case_id=UUID(str(row["test_case_id"])),
        state=RunState(str(row["state"])),
        started_at=datetime.fromisoformat(str(row["started_at"])),
        finished_at=(
            None if row["finished_at"] is None else datetime.fromisoformat(str(row["finished_at"]))
        ),
        software_version=str(row["software_version"]),
        config_digest=str(row["config_digest"]),
        final_verdict=(
            None if row["final_verdict"] is None else VerdictStatus(str(row["final_verdict"]))
        ),
        failure_reason=None if row["failure_reason"] is None else str(row["failure_reason"]),
    )


def _row_to_evidence(row: sqlite3.Row) -> EvidenceRecord:
    req_headers = json.loads(str(row["request_headers_redacted_json"]))
    resp_headers = json.loads(str(row["response_headers_redacted_json"]))
    if not isinstance(req_headers, dict) or not isinstance(resp_headers, dict):
        raise ValueError("Stored headers must be JSON objects")
    return EvidenceRecord(
        id=UUID(str(row["id"])),
        run_id=UUID(str(row["run_id"])),
        control_type=ControlType(str(row["control_type"])),
        sequence_number=int(row["sequence_number"]),
        request_method=str(row["request_method"]),
        request_url_redacted=str(row["request_url_redacted"]),
        request_headers_redacted=req_headers,
        request_body_digest=(
            None if row["request_body_digest"] is None else str(row["request_body_digest"])
        ),
        response_status=None if row["response_status"] is None else int(row["response_status"]),
        response_headers_redacted=resp_headers,
        response_body_location=(
            None if row["response_body_location"] is None else str(row["response_body_location"])
        ),
        response_body_digest=(
            None if row["response_body_digest"] is None else str(row["response_body_digest"])
        ),
        response_truncated=bool(int(row["response_truncated"])),
        started_at=datetime.fromisoformat(str(row["started_at"])),
        duration_ms=int(row["duration_ms"]),
        transport_error=None if row["transport_error"] is None else str(row["transport_error"]),
        record_digest=str(row["record_digest"]),
    )


def _row_to_verdict(row: sqlite3.Row) -> VerdictResult:
    raw_eids = json.loads(str(row["evidence_ids_json"]))
    raw_reasons = json.loads(str(row["reason_codes_json"]))
    if not isinstance(raw_eids, list) or not isinstance(raw_reasons, list):
        raise ValueError("Stored verdict evidence_ids and reason_codes must be JSON arrays")
    return VerdictResult(
        run_id=UUID(str(row["run_id"])),
        status=VerdictStatus(str(row["status"])),
        rule_id=str(row["rule_id"]),
        evidence_ids=tuple(UUID(str(e)) for e in raw_eids),
        reason_codes=tuple(str(r) for r in raw_reasons),
        evaluated_at=datetime.fromisoformat(str(row["evaluated_at"])),
        verifier_version=str(row["verifier_version"]),
    )


class EvidenceStore:
    """Local-first SQLite + content-addressed redacted evidence store."""

    def __init__(self, data_dir: Path) -> None:
        self._data_dir = data_dir
        self._bodies_dir = data_dir / "bodies"
        self._db_path = data_dir / "cagebounty.sqlite3"
        _ensure_safe_directory(self._data_dir)
        _ensure_safe_directory(self._bodies_dir)
        _ensure_safe_db_file(self._db_path)

        self._conn = sqlite3.connect(str(self._db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA synchronous = FULL")
        self._conn.execute("PRAGMA secure_delete = ON")
        self._conn.executescript(_SCHEMA_SQL)
        self._conn.commit()
        self._closed = False

    @property
    def data_dir(self) -> Path:
        return self._data_dir

    @property
    def db_path(self) -> Path:
        return self._db_path

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def _resolve_artifact_path(self, location: str) -> Path:
        match = _ARTIFACT_LOCATION_RE.fullmatch(location)
        if match is None or match.group(1) != match.group(2)[:2]:
            raise EvidenceStoreError("Invalid body artifact location format")
        if self._data_dir.is_symlink() or self._bodies_dir.is_symlink():
            raise EvidenceStoreError("Refusing symlinked storage directory")
        prefix_dir = self._bodies_dir / match.group(1)
        if prefix_dir.is_symlink():
            raise EvidenceStoreError("Refusing symlinked artifact shard directory")
        candidate = prefix_dir / f"{match.group(2)}.bin"
        if candidate.is_symlink():
            raise EvidenceStoreError("Refusing symlinked body artifact file")
        bodies_root = self._bodies_dir.resolve()
        resolved = candidate.resolve(strict=False)
        try:
            resolved.relative_to(bodies_root)
        except ValueError as exc:
            raise EvidenceStoreError("Artifact path escapes bodies directory") from exc
        return candidate

    def store_body_artifact(self, redacted_bytes: bytes, *, max_bytes: int) -> str:
        """Persist bounded, already-redacted bytes as a content-addressed file."""
        if len(redacted_bytes) > max_bytes:
            raise EvidenceStoreError(
                f"Redacted body length {len(redacted_bytes)} exceeds max_bytes {max_bytes}"
            )
        digest = sha256_bytes(redacted_bytes)
        location = _expected_artifact_location(digest)
        target = self._resolve_artifact_path(location)
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _chmod_restrictive(target.parent, 0o700)

        if target.exists():
            try:
                existing = self.read_body_artifact(location)
                if hmac.compare_digest(sha256_bytes(existing), digest):
                    return location
            except EvidenceStoreError:
                pass

        fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(redacted_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            _chmod_restrictive(tmp_path, 0o600)
            os.replace(tmp_path, target)
        except OSError as exc:
            tmp_path.unlink(missing_ok=True)
            raise EvidenceStoreError(f"Unable to persist body artifact: {exc}") from exc
        return location

    def read_body_artifact(self, location: str) -> bytes:
        """Safely read a bounded content-addressed body artifact using O_NOFOLLOW."""
        path = self._resolve_artifact_path(location)
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(path), os.O_RDONLY | nofollow)
        except FileNotFoundError as exc:
            raise EvidenceStoreError("Body artifact missing on disk") from exc
        except OSError as exc:
            raise EvidenceStoreError(f"Unable to open body artifact safely: {exc}") from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise EvidenceStoreError("Body artifact is not a regular file")
            if st.st_size > _MAX_ARTIFACT_READ_BYTES:
                raise EvidenceStoreError(
                    f"Body artifact exceeds maximum safe read limit "
                    f"({_MAX_ARTIFACT_READ_BYTES} bytes)"
                )
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                data = handle.read(_MAX_ARTIFACT_READ_BYTES + 1)
        finally:
            if fd != -1:
                os.close(fd)

        if len(data) > _MAX_ARTIFACT_READ_BYTES:
            raise EvidenceStoreError(
                f"Body artifact exceeds maximum safe read limit ({_MAX_ARTIFACT_READ_BYTES} bytes)"
            )
        return data

    def save_test_case(self, test_case: TestCase) -> None:
        """Persist a secret-free TestCase snapshot (content-addressed by config_digest)."""
        config_digest = compute_config_digest(test_case)
        config_json = json.dumps(
            test_case.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        self._conn.execute(
            """
            INSERT OR IGNORE INTO test_cases
                (config_digest, id, name, schema_version, config_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                config_digest,
                str(test_case.id),
                test_case.name,
                test_case.schema_version,
                config_json,
                test_case.created_at.isoformat(),
            ),
        )
        self._conn.commit()

    def create_run(self, run: RunRecord) -> None:
        """Insert a new run row."""
        self._conn.execute(
            """
            INSERT INTO runs
                (id, test_case_id, state, started_at, finished_at,
                 software_version, config_digest, final_verdict, failure_reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(run.id),
                str(run.test_case_id),
                run.state.value,
                run.started_at.isoformat(),
                None if run.finished_at is None else run.finished_at.isoformat(),
                run.software_version,
                run.config_digest,
                None if run.final_verdict is None else run.final_verdict.value,
                run.failure_reason,
            ),
        )
        self._conn.commit()

    def _validate_transition(self, run_id: UUID, new_state: RunState) -> None:
        row = self._conn.execute(
            "SELECT state FROM runs WHERE id = ?", (str(run_id),)
        ).fetchone()
        if row is None:
            raise EvidenceStoreError(f"Run not found: {run_id}")
        current = RunState(str(row["state"]))
        if current is new_state:
            return
        if new_state not in _ALLOWED_STATE_TRANSITIONS[current]:
            raise EvidenceStoreError(
                f"Invalid run state transition: {current.value} -> {new_state.value}"
            )

    def update_run(self, run: RunRecord) -> None:
        """Update run lifecycle state, enforcing valid state-machine transitions."""
        self._validate_transition(run.id, run.state)
        cursor = self._conn.execute(
            """
            UPDATE runs
            SET state = ?, finished_at = ?, final_verdict = ?, failure_reason = ?
            WHERE id = ?
            """,
            (
                run.state.value,
                None if run.finished_at is None else run.finished_at.isoformat(),
                None if run.final_verdict is None else run.final_verdict.value,
                run.failure_reason,
                str(run.id),
            ),
        )
        if cursor.rowcount != 1:
            raise EvidenceStoreError(f"Run not found during update: {run.id}")
        self._conn.commit()

    def append_evidence(self, record: EvidenceRecord) -> None:
        """Append an immutable, already-redacted EvidenceRecord."""
        self._conn.execute(
            """
            INSERT INTO evidence_records (
                id, run_id, control_type, sequence_number,
                request_method, request_url_redacted, request_headers_redacted_json,
                request_body_digest, response_status, response_headers_redacted_json,
                response_body_location, response_body_digest, response_truncated,
                started_at, duration_ms, transport_error, record_digest
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(record.id),
                str(record.run_id),
                record.control_type.value,
                record.sequence_number,
                record.request_method,
                record.request_url_redacted,
                json.dumps(record.request_headers_redacted, sort_keys=True, separators=(",", ":")),
                record.request_body_digest,
                record.response_status,
                json.dumps(record.response_headers_redacted, sort_keys=True, separators=(",", ":")),
                record.response_body_location,
                record.response_body_digest,
                int(record.response_truncated),
                record.started_at.isoformat(),
                record.duration_ms,
                record.transport_error,
                record.record_digest,
            ),
        )
        self._conn.commit()

    def save_verdict(self, verdict: VerdictResult) -> None:
        """Persist an immutable VerdictResult for a run."""
        self._conn.execute(
            """
            INSERT INTO verdicts
                (run_id, status, rule_id, evidence_ids_json,
                 reason_codes_json, evaluated_at, verifier_version)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(verdict.run_id),
                verdict.status.value,
                verdict.rule_id,
                json.dumps([str(e) for e in verdict.evidence_ids]),
                json.dumps(list(verdict.reason_codes)),
                verdict.evaluated_at.isoformat(),
                verdict.verifier_version,
            ),
        )
        self._conn.commit()

    def finalize_run(self, run: RunRecord, verdict: VerdictResult) -> None:
        """Atomically persist the immutable VerdictResult and terminal RunRecord in one txn."""
        if run.id != verdict.run_id:
            raise EvidenceStoreError("Run ID and VerdictResult run_id must match")
        if run.final_verdict is not verdict.status:
            raise EvidenceStoreError("Run final_verdict must match VerdictResult status")
        with self._conn:
            self._validate_transition(run.id, run.state)
            self._conn.execute(
                """
                INSERT INTO verdicts
                    (run_id, status, rule_id, evidence_ids_json,
                     reason_codes_json, evaluated_at, verifier_version)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(verdict.run_id),
                    verdict.status.value,
                    verdict.rule_id,
                    json.dumps([str(e) for e in verdict.evidence_ids]),
                    json.dumps(list(verdict.reason_codes)),
                    verdict.evaluated_at.isoformat(),
                    verdict.verifier_version,
                ),
            )
            cursor = self._conn.execute(
                """
                UPDATE runs
                SET state = ?, finished_at = ?, final_verdict = ?, failure_reason = ?
                WHERE id = ?
                """,
                (
                    run.state.value,
                    None if run.finished_at is None else run.finished_at.isoformat(),
                    run.final_verdict.value,
                    run.failure_reason,
                    str(run.id),
                ),
            )
            if cursor.rowcount != 1:
                raise EvidenceStoreError(f"Run not found during finalize: {run.id}")

    def list_runs(self) -> list[RunSummary]:
        """List recorded local runs newest-first without secrets (resilient to corrupt rows)."""
        rows = self._conn.execute(
            """
            SELECT r.*, tc.name AS tc_name, tc.config_json AS tc_json
            FROM runs r
            LEFT JOIN test_cases tc ON r.config_digest = tc.config_digest
            ORDER BY r.started_at DESC, r.id DESC
            """
        ).fetchall()
        summaries: list[RunSummary] = []
        for row in rows:
            try:
                run = _row_to_run(row)
            except (ValueError, TypeError, ValidationError):
                continue
            target_origin = "<corrupt-config>"
            tc_name = "<corrupt-config>" if row["tc_name"] is None else str(row["tc_name"])
            if row["tc_json"] is not None:
                try:
                    tc_data = json.loads(str(row["tc_json"]))
                    if isinstance(tc_data, dict) and isinstance(tc_data.get("target_origin"), str):
                        target_origin = tc_data["target_origin"]
                except (ValueError, json.JSONDecodeError):
                    target_origin = "<corrupt-config>"
            summaries.append(
                RunSummary(
                    run=run,
                    test_case_name=tc_name,
                    target_origin=target_origin,
                )
            )
        return summaries

    def load_and_verify_run(
        self, run_id: UUID
    ) -> tuple[StoredRunBundle | None, RunIntegrityReport]:
        """Load and verify a run consistently, verifying digests, cross-table links, and verdict."""
        run_row = self._conn.execute(
            "SELECT * FROM runs WHERE id = ?", (str(run_id),)
        ).fetchone()
        if run_row is None:
            raise EvidenceStoreError(f"Run not found: {run_id}")

        run: RunRecord | None = None
        tc: TestCase | None = None
        config_digest_valid = False
        try:
            run = _row_to_run(run_row)
            tc_row = self._conn.execute(
                "SELECT config_json FROM test_cases WHERE config_digest = ?",
                (run.config_digest,),
            ).fetchone()
            if tc_row is not None:
                tc = TestCase.model_validate_json(str(tc_row["config_json"]))
                config_digest_valid = (
                    hmac.compare_digest(compute_config_digest(tc), run.config_digest)
                    and tc.id == run.test_case_id
                )
        except (ValueError, TypeError, ValidationError, json.JSONDecodeError):
            config_digest_valid = False

        ev_rows = self._conn.execute(
            "SELECT * FROM evidence_records WHERE run_id = ? ORDER BY sequence_number ASC",
            (str(run_id),),
        ).fetchall()

        checks: list[EvidenceIntegrityCheck] = []
        valid_items: list[EvidenceItem] = []
        parsed_items: list[EvidenceItem] = []

        for ev_row in ev_rows:
            ev_id = str(ev_row["id"])
            ctrl = str(ev_row["control_type"])
            try:
                record = _row_to_evidence(ev_row)
            except (ValueError, TypeError, ValidationError, json.JSONDecodeError) as exc:
                checks.append(
                    EvidenceIntegrityCheck(
                        evidence_id=ev_id,
                        control_type=ctrl,
                        valid=False,
                        reason=f"Record schema invalid: {exc}",
                    )
                )
                continue

            if record.run_id != run_id:
                checks.append(
                    EvidenceIntegrityCheck(
                        evidence_id=ev_id,
                        control_type=ctrl,
                        valid=False,
                        reason="Record run_id does not match parent run",
                    )
                )
                parsed_items.append(EvidenceItem(record=record, body_bytes=None))
                continue

            body_bytes: bytes | None = None
            if record.response_body_location is not None:
                expected_loc = (
                    None
                    if record.response_body_digest is None
                    else _expected_artifact_location(record.response_body_digest)
                )
                if record.response_body_location != expected_loc:
                    checks.append(
                        EvidenceIntegrityCheck(
                            evidence_id=ev_id,
                            control_type=ctrl,
                            valid=False,
                            reason="Body artifact location does not match response_body_digest",
                        )
                    )
                    parsed_items.append(EvidenceItem(record=record, body_bytes=None))
                    continue
                try:
                    body_bytes = self.read_body_artifact(record.response_body_location)
                except EvidenceStoreError as exc:
                    checks.append(
                        EvidenceIntegrityCheck(
                            evidence_id=ev_id,
                            control_type=ctrl,
                            valid=False,
                            reason=str(exc),
                        )
                    )
                    parsed_items.append(EvidenceItem(record=record, body_bytes=None))
                    continue
            elif record.response_body_digest is not None:
                checks.append(
                    EvidenceIntegrityCheck(
                        evidence_id=ev_id,
                        control_type=ctrl,
                        valid=False,
                        reason="Missing body artifact location for non-null response_body_digest",
                    )
                )
                parsed_items.append(EvidenceItem(record=record, body_bytes=None))
                continue

            item = EvidenceItem(record=record, body_bytes=body_bytes)
            parsed_items.append(item)

            if not verify_evidence_record(record, body_bytes=body_bytes):
                checks.append(
                    EvidenceIntegrityCheck(
                        evidence_id=ev_id,
                        control_type=ctrl,
                        valid=False,
                        reason="SHA-256 record or body digest mismatch",
                    )
                )
            else:
                checks.append(
                    EvidenceIntegrityCheck(
                        evidence_id=ev_id,
                        control_type=ctrl,
                        valid=True,
                        reason="OK",
                    )
                )
                valid_items.append(item)

        verdict_row = self._conn.execute(
            "SELECT * FROM verdicts WHERE run_id = ?", (str(run_id),)
        ).fetchone()
        verdict: VerdictResult | None = None
        verdict_valid = False
        verdict_reason = "OK"

        if run is None:
            verdict_reason = "Stored run metadata failed validation"
        elif verdict_row is None:
            verdict_reason = "Missing stored verdict record"
        else:
            try:
                verdict = _row_to_verdict(verdict_row)
            except (ValueError, TypeError, ValidationError, json.JSONDecodeError) as exc:
                verdict_reason = f"Stored verdict record invalid: {exc}"
            else:
                verdict_valid, verdict_reason = self._verify_verdict_consistency(
                    run=run,
                    test_case=tc,
                    verdict=verdict,
                    checks=checks,
                    valid_items=valid_items,
                )

        all_valid = (
            config_digest_valid
            and verdict_valid
            and all(c.valid for c in checks)
            and run is not None
            and tc is not None
        )
        report = RunIntegrityReport(
            run_id=run_id,
            config_digest_valid=config_digest_valid,
            verdict_valid=verdict_valid,
            verdict_reason=verdict_reason,
            checks=tuple(checks),
            all_valid=all_valid,
        )
        bundle = (
            None
            if (run is None or tc is None)
            else StoredRunBundle(
                run=run,
                test_case=tc,
                evidence_items=tuple(parsed_items),
                verdict=verdict,
            )
        )
        return bundle, report

    @staticmethod
    def _verify_verdict_consistency(
        *,
        run: RunRecord,
        test_case: TestCase | None,
        verdict: VerdictResult,
        checks: list[EvidenceIntegrityCheck],
        valid_items: list[EvidenceItem],
    ) -> tuple[bool, str]:
        if verdict.run_id != run.id:
            return False, "Stored verdict run_id mismatch"
        if run.final_verdict is not verdict.status:
            return False, "Run final_verdict does not match stored verdict status"
        if run.state in (
            RunState.CREATED,
            RunState.CONFIG_VALIDATED,
            RunState.RUNNING,
            RunState.EVIDENCE_COMPLETE,
        ):
            return False, f"Run is in non-terminal state {run.state.value}"

        present_ids = tuple(item.record.id for item in valid_items)
        if not all(c.valid for c in checks):
            return False, "One or more evidence records failed verification"
        if verdict.evidence_ids != present_ids:
            return False, "Stored verdict evidence_ids do not match present evidence records"

        if run.state in (RunState.FAILED, RunState.INCOMPLETE, RunState.REJECTED_BY_POLICY):
            if verdict.status is not VerdictStatus.UNRESOLVED:
                return False, f"Failure state {run.state.value} requires UNRESOLVED verdict"
            return True, "OK"

        # Terminal EVALUATED / EXPORTED runs must deterministically reproduce the stored verdict.
        if test_case is None:
            return False, "Missing TestCase snapshot for deterministic verdict re-evaluation"
        if any(
            item.record.transport_error is not None
            or item.record.response_truncated
            or item.record.response_status is None
            for item in valid_items
        ):
            return False, "Evaluated run contains incomplete or truncated evidence"

        recomputed = IdorVerifier().evaluate(run.id, test_case, valid_items)
        if (
            recomputed.status is not verdict.status
            or recomputed.rule_id != verdict.rule_id
            or recomputed.evidence_ids != verdict.evidence_ids
        ):
            return (
                False,
                f"Deterministic re-evaluation mismatch "
                f"(stored={verdict.status.value}/{verdict.rule_id}, "
                f"recomputed={recomputed.status.value}/{recomputed.rule_id})",
            )
        return True, "OK"

    def get_run_bundle(self, run_id: UUID) -> StoredRunBundle | None:
        """Load a run, its TestCase snapshot, its evidence items, and its stored verdict."""
        try:
            bundle, _ = self.load_and_verify_run(run_id)
        except EvidenceStoreError:
            return None
        return bundle

    def verify_run_integrity(self, run_id: UUID) -> RunIntegrityReport:
        """Verify config digest, evidence digests, body artifacts, and deterministic verdict."""
        _, report = self.load_and_verify_run(run_id)
        return report

    def verify_evidence_integrity(self, evidence_id: UUID) -> bool:
        """Verify a single EvidenceRecord and its body artifact by evidence UUID."""
        ev_row = self._conn.execute(
            "SELECT * FROM evidence_records WHERE id = ?", (str(evidence_id),)
        ).fetchone()
        if ev_row is None:
            return False
        try:
            record = _row_to_evidence(ev_row)
            if record.response_body_location is not None:
                if record.response_body_digest is None or (
                    record.response_body_location
                    != _expected_artifact_location(record.response_body_digest)
                ):
                    return False
                body_bytes: bytes | None = self.read_body_artifact(record.response_body_location)
            elif record.response_body_digest is not None:
                return False
            else:
                body_bytes = None
        except (ValueError, TypeError, ValidationError, json.JSONDecodeError, EvidenceStoreError):
            return False
        return verify_evidence_record(record, body_bytes=body_bytes)

    def _gc_unreferenced_artifacts(self, candidate_locations: set[str]) -> None:
        if not candidate_locations:
            return
        referenced_rows = self._conn.execute(
            "SELECT DISTINCT response_body_location FROM evidence_records "
            "WHERE response_body_location IS NOT NULL"
        ).fetchall()
        still_referenced = {str(r[0]) for r in referenced_rows}
        for loc in candidate_locations - still_referenced:
            try:
                path = self._resolve_artifact_path(loc)
            except EvidenceStoreError:
                continue
            path.unlink(missing_ok=True)
            with contextlib.suppress(OSError):
                path.parent.rmdir()

    def _gc_unreferenced_test_cases(self) -> None:
        self._conn.execute(
            "DELETE FROM test_cases WHERE config_digest NOT IN "
            "(SELECT DISTINCT config_digest FROM runs)"
        )

    def purge_run(self, run_id: UUID, *, confirmed: bool) -> bool:
        """Delete one run, its evidence/verdict, unreferenced artifacts, and VACUUM SQLite."""
        if not confirmed:
            raise ValueError("Purge requires explicit confirmation (confirmed=True)")
        existing = self._conn.execute(
            "SELECT 1 FROM runs WHERE id = ?", (str(run_id),)
        ).fetchone()
        if existing is None:
            return False

        loc_rows = self._conn.execute(
            "SELECT response_body_location FROM evidence_records "
            "WHERE run_id = ? AND response_body_location IS NOT NULL",
            (str(run_id),),
        ).fetchall()
        candidate_locs = {str(r[0]) for r in loc_rows}

        with self._conn:
            self._conn.execute("DELETE FROM runs WHERE id = ?", (str(run_id),))
            self._gc_unreferenced_test_cases()
        self._conn.execute("VACUUM")
        self._gc_unreferenced_artifacts(candidate_locs)
        return True

    def purge_all(self, *, confirmed: bool) -> int:
        """Delete all recorded runs, evidence, verdicts, test cases, validated bodies, & VACUUM."""
        if not confirmed:
            raise ValueError("Purge requires explicit confirmation (confirmed=True)")
        count_row = self._conn.execute("SELECT COUNT(*) FROM runs").fetchone()
        deleted_runs = int(count_row[0]) if count_row is not None else 0

        with self._conn:
            self._conn.execute("DELETE FROM verdicts")
            self._conn.execute("DELETE FROM evidence_records")
            self._conn.execute("DELETE FROM runs")
            self._conn.execute("DELETE FROM test_cases")
        self._conn.execute("VACUUM")

        if (
            not self._data_dir.is_symlink()
            and self._bodies_dir.exists()
            and not self._bodies_dir.is_symlink()
        ):
            for shard in self._bodies_dir.iterdir():
                if shard.is_symlink() or not shard.is_dir():
                    continue
                if not _SHARD_DIR_RE.fullmatch(shard.name):
                    continue
                for file_path in shard.iterdir():
                    if (
                        not file_path.is_symlink()
                        and file_path.is_file()
                        and _ARTIFACT_FILE_RE.fullmatch(file_path.name)
                    ):
                        file_path.unlink(missing_ok=True)
                with contextlib.suppress(OSError):
                    shard.rmdir()
        return deleted_runs

    def mark_exported(self, run_id: UUID) -> None:
        """Transition a cleanly EVALUATED run to EXPORTED (ARCHITECTURE.md §6)."""
        self._conn.execute(
            "UPDATE runs SET state = ? WHERE id = ? AND state = ?",
            (RunState.EXPORTED.value, str(run_id), RunState.EVALUATED.value),
        )
        self._conn.commit()
