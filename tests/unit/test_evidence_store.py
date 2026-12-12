"""Unit and security tests for SQLite EvidenceStore and body artifacts (FR-06, DATA_MODEL.md)."""

from __future__ import annotations

import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from cagebounty.config.loader import compute_config_digest
from cagebounty.config.schema import TestCase
from cagebounty.evidence.hashing import create_evidence_record, sha256_bytes
from cagebounty.evidence.models import ControlType, EvidenceRecord, RunRecord, RunState
from cagebounty.evidence.store import (
    EvidenceStore,
    EvidenceStoreError,
    effective_verdict_for_run,
)
from cagebounty.verification.idor import EvidenceItem, IdorVerifier
from cagebounty.verification.verdicts import VerdictStatus


def _sample_test_case(
    *,
    name: str = "Local store test",
    marker_b: str = "SYNTH_STORE_MARKER_B",
) -> TestCase:
    return TestCase.model_validate(
        {
            "schema_version": 1,
            "name": name,
            "target_origin": "http://127.0.0.1:8765",
            "allowed_paths": ["/api/v1/resources/{resource_id}"],
            "resource_path_template": "/api/v1/resources/{resource_id}",
            "allowed_methods": ["GET"],
            "identity_a_ref": "CAGEBOUNTY_TOKEN_A",
            "identity_b_ref": "CAGEBOUNTY_TOKEN_B",
            "resource_a_id": "resource-a",
            "resource_b_id": "resource-b",
            "negative_resource_id": "resource-nonexistent",
            "marker_a": "SYNTH_STORE_MARKER_A",
            "marker_b": marker_b,
        }
    )


def _persist_complete_run(
    store: EvidenceStore,
    tc: TestCase,
    *,
    vulnerable: bool = False,
) -> tuple[UUID, tuple[EvidenceRecord, ...]]:
    run_id = uuid4()
    started = datetime.now(UTC)
    digest = compute_config_digest(tc)
    store.save_test_case(tc)
    run = RunRecord(
        id=run_id,
        test_case_id=tc.id,
        state=RunState.RUNNING,
        started_at=started,
        software_version="0.1.0",
        config_digest=digest,
    )
    store.create_run(run)

    pos_body = (
        f'{{"resource":{{"id":"{tc.resource_a_id}","marker":"{tc.marker_a}"}}}}'.encode()
    )
    neg_body = b'{"error":"not_found"}'
    if vulnerable:
        cross_status = 200
        cross_body = (
            f'{{"resource":{{"id":"{tc.resource_b_id}","marker":"{tc.marker_b}"}}}}'.encode()
        )
    else:
        cross_status = 403
        cross_body = b'{"error":"forbidden"}'

    specs = (
        (ControlType.POSITIVE, 1, tc.resource_a_id, 200, pos_body),
        (ControlType.NEGATIVE, 2, tc.negative_resource_id, 404, neg_body),
        (ControlType.CROSS_IDENTITY, 3, tc.resource_b_id, cross_status, cross_body),
    )
    records: list[EvidenceRecord] = []
    items: list[EvidenceItem] = []
    for ctrl, seq, res_id, status, body in specs:
        loc = store.store_body_artifact(body, max_bytes=65536)
        rec = create_evidence_record(
            run_id=run_id,
            control_type=ctrl,
            sequence_number=seq,
            request_method="GET",
            request_url_redacted=f"http://127.0.0.1:8765/api/v1/resources/{res_id}",
            request_headers_redacted={"authorization": "[REDACTED]", "accept": "application/json"},
            response_status=status,
            response_headers_redacted={"content-type": "application/json"},
            response_body_location=loc,
            response_body_bytes=body,
            started_at=started,
            duration_ms=8,
        )
        store.append_evidence(rec)
        records.append(rec)
        items.append(EvidenceItem(record=rec, body_bytes=body))

    store.update_run(run.model_copy(update={"state": RunState.EVIDENCE_COMPLETE}))
    verdict = IdorVerifier().evaluate(run_id, tc, items)
    final_run = run.model_copy(
        update={
            "state": RunState.EVALUATED,
            "finished_at": datetime.now(UTC),
            "final_verdict": verdict.status,
        }
    )
    store.finalize_run(final_run, verdict)
    return run_id, tuple(records)


def test_store_roundtrip_triggers_transitions_and_evidence_verify(tmp_path: Path) -> None:
    data_dir = tmp_path / "xdg_data"
    tc = _sample_test_case()

    with EvidenceStore(data_dir) as store:
        run_id, records = _persist_complete_run(store, tc, vulnerable=False)

        loaded = store.get_run_bundle(run_id)
        assert loaded is not None
        assert loaded.run.id == run_id
        assert loaded.run.state is RunState.EVALUATED
        assert loaded.verdict is not None
        assert loaded.verdict.status is VerdictStatus.DISPROVEN
        assert len(loaded.evidence_items) == 3

        report = store.verify_run_integrity(run_id)
        assert report.all_valid is True
        assert report.config_digest_valid is True
        assert report.verdict_valid is True
        assert len(report.checks) == 3
        assert all(c.valid for c in report.checks)

        # Single evidence verification
        assert store.verify_evidence_integrity(records[0].id) is True
        assert store.verify_evidence_integrity(uuid4()) is False

        # List runs returns newest first
        runs = store.list_runs()
        assert len(runs) == 1
        assert runs[0].run.id == run_id

        # Immutability triggers block UPDATE on test_cases, evidence_records, and verdicts
        with pytest.raises(sqlite3.IntegrityError):
            store._conn.execute(
                "UPDATE test_cases SET name = 'tampered' WHERE config_digest = ?",
                (loaded.run.config_digest,),
            )
        with pytest.raises(sqlite3.IntegrityError):
            store._conn.execute(
                "UPDATE evidence_records SET response_status = 500 WHERE id = ?",
                (str(records[0].id),),
            )
        with pytest.raises(sqlite3.IntegrityError):
            store._conn.execute(
                "UPDATE verdicts SET status = 'CONFIRMED' WHERE run_id = ?",
                (str(run_id),),
            )

        # Invalid state-machine transition (EVALUATED -> RUNNING) rejected
        with pytest.raises(EvidenceStoreError):
            store.update_run(loaded.run.model_copy(update={"state": RunState.RUNNING}))


def test_store_detects_corrupted_artifacts_deleted_rows_and_tampered_verdicts(
    tmp_path: Path,
) -> None:
    # 1. Corrupted & missing body artifact
    data_dir = tmp_path / "corrupt_body"
    tc = _sample_test_case()
    with EvidenceStore(data_dir) as store:
        run_id, records = _persist_complete_run(store, tc, vulnerable=True)
        cross_rec = records[2]
        assert cross_rec.response_body_location is not None
        artifact_path = data_dir / cross_rec.response_body_location

        assert store.verify_run_integrity(run_id).all_valid is True
        assert store.verify_evidence_integrity(cross_rec.id) is True

        artifact_path.write_bytes(b'{"tampered":true}')
        report = store.verify_run_integrity(run_id)
        assert report.all_valid is False
        assert report.checks[2].valid is False
        assert store.verify_evidence_integrity(cross_rec.id) is False

        artifact_path.unlink()
        report_missing = store.verify_run_integrity(run_id)
        assert report_missing.all_valid is False
        assert "missing" in report_missing.checks[2].reason.lower()
        assert store.verify_evidence_integrity(cross_rec.id) is False

    # 2. Deleted evidence_records row must NEVER verify as VALID or CONFIRMED
    data_dir_del = tmp_path / "deleted_row"
    with EvidenceStore(data_dir_del) as store:
        run_id, records = _persist_complete_run(store, tc, vulnerable=True)
        store._conn.execute("DELETE FROM evidence_records WHERE id = ?", (str(records[2].id),))
        store._conn.commit()
        bundle, report = store.load_and_verify_run(run_id)
        assert bundle is not None
        assert report.all_valid is False
        assert report.verdict_valid is False
        assert effective_verdict_for_run(bundle, report).status is VerdictStatus.UNRESOLVED

    # 3. Replacing verdict row via DELETE + INSERT (forging CONFIRMED on a DISPROVEN run)
    data_dir_verdict = tmp_path / "tampered_verdict"
    with EvidenceStore(data_dir_verdict) as store:
        run_id, records = _persist_complete_run(store, tc, vulnerable=False)
        store._conn.execute("DELETE FROM verdicts WHERE run_id = ?", (str(run_id),))
        store._conn.execute(
            """
            INSERT INTO verdicts
                (run_id, status, rule_id, evidence_ids_json,
                 reason_codes_json, evaluated_at, verifier_version)
            VALUES (?, 'CONFIRMED', 'IDOR-CONFIRMED-001', ?, '["FORGED"]', ?, '0.1.0')
            """,
            (
                str(run_id),
                f'["{records[0].id}","{records[1].id}","{records[2].id}"]',
                datetime.now(UTC).isoformat(),
            ),
        )
        store._conn.execute(
            "UPDATE runs SET final_verdict = 'CONFIRMED' WHERE id = ?", (str(run_id),)
        )
        store._conn.commit()
        bundle, report = store.load_and_verify_run(run_id)
        assert bundle is not None
        assert report.all_valid is False
        assert report.verdict_valid is False
        assert "re-evaluation mismatch" in report.verdict_reason.lower()
        assert effective_verdict_for_run(bundle, report).status is VerdictStatus.UNRESOLVED

    # 4. Corrupted record_digest and corrupted config_json
    data_dir_sql = tmp_path / "corrupt_sql"
    with EvidenceStore(data_dir_sql) as store:
        run_id, records = _persist_complete_run(store, tc, vulnerable=True)
        store._conn.execute("DROP TRIGGER prevent_evidence_update")
        store._conn.execute(
            "UPDATE evidence_records SET record_digest = ? WHERE id = ?",
            ("f" * 64, str(records[0].id)),
        )
        store._conn.commit()
        assert store.verify_run_integrity(run_id).all_valid is False
        assert store.verify_evidence_integrity(records[0].id) is False

        # Corrupt test_cases.config_json -> list_runs stays resilient, verify fails closed
        store._conn.execute("DROP TRIGGER prevent_test_case_update")
        store._conn.execute("UPDATE test_cases SET config_json = '{not-json'")
        store._conn.commit()
        summaries = store.list_runs()
        assert len(summaries) == 1
        assert summaries[0].target_origin == "<corrupt-config>"
        bundle, report = store.load_and_verify_run(run_id)
        assert bundle is None
        assert report.all_valid is False


def test_store_rejects_oversized_body_path_traversal_and_symlinks(tmp_path: Path) -> None:
    data_dir = tmp_path / "sec_store"
    with EvidenceStore(data_dir) as store:
        with pytest.raises(EvidenceStoreError):
            store.store_body_artifact(b"A" * 5000, max_bytes=4096)

        for bad_loc in (
            "../outside.bin",
            "/etc/passwd",
            "bodies/../../etc/passwd",
            "bodies/zz/not-a-sha256.bin",
            "bodies/ab/" + ("a" * 64) + ".txt",
        ):
            with pytest.raises(EvidenceStoreError):
                store.read_body_artifact(bad_loc)

        # Symlink placed where an artifact should live must be rejected
        outside = tmp_path / "secret.txt"
        outside.write_text("DO_NOT_READ", encoding="utf-8")
        fake_digest = sha256_bytes(b"anything")
        symlink_dir = data_dir / "bodies" / fake_digest[:2]
        symlink_dir.mkdir(parents=True, exist_ok=True)
        symlink_path = symlink_dir / f"{fake_digest}.bin"
        os.symlink(outside, symlink_path)

        with pytest.raises(EvidenceStoreError):
            store.read_body_artifact(f"bodies/{fake_digest[:2]}/{fake_digest}.bin")

        # Oversized artifact (>2 MiB) on disk must be refused safely
        big_digest = sha256_bytes(b"big-file")
        big_dir = data_dir / "bodies" / big_digest[:2]
        big_dir.mkdir(parents=True, exist_ok=True)
        (big_dir / f"{big_digest}.bin").write_bytes(b"B" * (2 * 1024 * 1024 + 10))
        with pytest.raises(EvidenceStoreError):
            store.read_body_artifact(f"bodies/{big_digest[:2]}/{big_digest}.bin")

    # Symlinked data_dir, bodies/, and cagebounty.sqlite3 rejected in __init__
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_data_dir = tmp_path / "sym_data_dir"
    os.symlink(real_dir, sym_data_dir)
    with pytest.raises(EvidenceStoreError):
        EvidenceStore(sym_data_dir)

    sym_db_dir = tmp_path / "sym_db_dir"
    sym_db_dir.mkdir()
    target_file = tmp_path / "precious.txt"
    target_file.write_text("KEEP", encoding="utf-8")
    os.symlink(target_file, sym_db_dir / "cagebounty.sqlite3")
    with pytest.raises(EvidenceStoreError):
        EvidenceStore(sym_db_dir)
    assert target_file.read_text(encoding="utf-8") == "KEEP"


def test_store_edited_test_case_same_uuid_and_purge_vacuum(tmp_path: Path) -> None:
    data_dir = tmp_path / "purge_test"
    tc_v1 = _sample_test_case(name="Version 1", marker_b="SYNTH_STORE_MARKER_B_V1")
    # Same UUID, modified marker_b & name
    tc_v2 = tc_v1.model_copy(
        update={"name": "Version 2", "marker_b": "SYNTH_STORE_MARKER_B_V2"}
    )

    with EvidenceStore(data_dir) as store:
        run1, recs1 = _persist_complete_run(store, tc_v1, vulnerable=False)
        run2, recs2 = _persist_complete_run(store, tc_v2, vulnerable=False)

        assert store.verify_run_integrity(run1).all_valid is True
        assert store.verify_run_integrity(run2).all_valid is True

        # Shared negative-control body location is identical between run1 and run2
        shared_loc = recs1[1].response_body_location
        assert shared_loc is not None
        assert shared_loc == recs2[1].response_body_location

        # Confirmation is mandatory
        with pytest.raises(ValueError):
            store.purge_run(run1, confirmed=False)
        with pytest.raises(ValueError):
            store.purge_all(confirmed=False)

        # Purging run1 preserves run2's snapshot and shared body artifact
        assert store.purge_run(run1, confirmed=True) is True
        assert store.get_run_bundle(run1) is None
        assert (data_dir / shared_loc).is_file()
        assert store.verify_run_integrity(run2).all_valid is True

        # Purging all removes runs, body artifacts, and scrubs plaintext via secure_delete+VACUUM
        assert store.purge_all(confirmed=True) == 1
        assert not (data_dir / shared_loc).exists()
        assert store.list_runs() == []
        assert store.purge_run(uuid4(), confirmed=True) is False

    raw_db = (data_dir / "cagebounty.sqlite3").read_bytes()
    assert b"SYNTH_STORE_MARKER_B_V1" not in raw_db
    assert b"SYNTH_STORE_MARKER_B_V2" not in raw_db
