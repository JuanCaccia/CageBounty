"""End-to-end Phase 3 CLI workflow tests: run -> runs -> inspect -> verify -> export -> purge."""

from __future__ import annotations

import json
import re
import socket
from pathlib import Path

import pytest

from cagebounty.cli import main
from cagebounty.evidence.store import EvidenceStore

_TOK_A = "synth-cli-p3-secret-alpha-001"
_TOK_B = "synth-cli-p3-secret-bravo-002"
_RUN_ID_RE = re.compile(r"Run ID\s*:\s*([0-9a-f-]{36})")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_phase3_cli_full_lifecycle_without_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    data_dir = tmp_path / "data"
    cfg_path = tmp_path / "case.json"
    port = _free_port()

    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", _TOK_A)
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", _TOK_B)

    assert main(["init", "--output", str(cfg_path), "--port", str(port)]) == 0
    capsys.readouterr()

    # 1. Run persisted against bundled vulnerable mock -> CONFIRMED
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "run",
                "--config",
                str(cfg_path),
                "--mock-mode",
                "vulnerable",
            ]
        )
        == 0
    )
    run_out = capsys.readouterr()
    assert "CONFIRMED" in run_out.out
    assert _TOK_A not in run_out.out and _TOK_B not in run_out.out
    match = _RUN_ID_RE.search(run_out.out)
    assert match is not None
    run_id = match.group(1)

    # Zero secrets in raw SQLite bytes and all body artifacts on disk
    db_bytes = (data_dir / "cagebounty.sqlite3").read_bytes()
    assert _TOK_A.encode("utf-8") not in db_bytes
    assert _TOK_B.encode("utf-8") not in db_bytes
    for artifact in (data_dir / "bodies").rglob("*.bin"):
        raw = artifact.read_bytes()
        assert _TOK_A.encode("utf-8") not in raw
        assert _TOK_B.encode("utf-8") not in raw

    # 2. List runs
    assert main(["--data-dir", str(data_dir), "runs"]) == 0
    runs_out = capsys.readouterr().out
    assert run_id in runs_out
    assert "CONFIRMED" in runs_out

    # 3. Inspect run
    assert main(["--data-dir", str(data_dir), "inspect", "--run-id", run_id]) == 0
    inspect_out = capsys.readouterr().out
    assert run_id in inspect_out
    assert "CONFIRMED" in inspect_out
    assert "[REDACTED]" in inspect_out
    assert _TOK_A not in inspect_out and _TOK_B not in inspect_out

    # 4. Verify integrity -> exit 0
    assert main(["--data-dir", str(data_dir), "verify", "--run-id", run_id]) == 0
    verify_out = capsys.readouterr().out
    assert "VALID" in verify_out

    # 5. Export Markdown & JSON (with overwrite protection)
    md_path = tmp_path / "report.md"
    json_path = tmp_path / "report.json"
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "export",
                "--run-id",
                run_id,
                "--format",
                "markdown",
                "--output",
                str(md_path),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert md_path.is_file()
    md_text = md_path.read_text(encoding="utf-8")
    assert "CONFIRMED" in md_text
    assert _TOK_A not in md_text and _TOK_B not in md_text

    # Overwrite refused without --force, allowed with --force
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "export",
                "--run-id",
                run_id,
                "--format",
                "markdown",
                "--output",
                str(md_path),
            ]
        )
        == 2
    )
    capsys.readouterr()
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "export",
                "--run-id",
                run_id,
                "--format",
                "json",
                "--output",
                str(json_path),
            ]
        )
        == 0
    )
    capsys.readouterr()
    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["deterministic_conclusion"]["status"] == "CONFIRMED"
    assert parsed["run"]["state"] == "EXPORTED"
    assert _TOK_A not in json.dumps(parsed) and _TOK_B not in json.dumps(parsed)

    # 6. Corrupt a body artifact -> verify/inspect exit 1 and export forces UNRESOLVED
    artifacts = list((data_dir / "bodies").rglob("*.bin"))
    assert len(artifacts) >= 1
    artifacts[0].write_bytes(b'{"corrupted":true}')

    assert main(["--data-dir", str(data_dir), "verify", "--run-id", run_id]) == 1
    capsys.readouterr()

    assert main(["--data-dir", str(data_dir), "inspect", "--run-id", run_id]) == 1
    corrupt_inspect = capsys.readouterr().out
    assert "UNRESOLVED" in corrupt_inspect

    corrupt_json = tmp_path / "corrupt_report.json"
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "export",
                "--run-id",
                run_id,
                "--format",
                "json",
                "--output",
                str(corrupt_json),
            ]
        )
        == 1
    )
    capsys.readouterr()
    corrupt_parsed = json.loads(corrupt_json.read_text(encoding="utf-8"))
    assert corrupt_parsed["deterministic_conclusion"]["status"] == "UNRESOLVED"
    assert corrupt_parsed["integrity"]["all_valid"] is False

    # 7. Purge requires --confirm
    assert main(["--data-dir", str(data_dir), "purge", "--run-id", run_id]) == 2
    capsys.readouterr()
    assert main(["--data-dir", str(data_dir), "purge", "--all"]) == 2
    capsys.readouterr()

    assert main(["--data-dir", str(data_dir), "purge", "--run-id", run_id, "--confirm"]) == 0
    capsys.readouterr()
    with EvidenceStore(data_dir) as store:
        assert store.list_runs() == []

    # Invalid UUID fails closed (exit 2)
    assert main(["--data-dir", str(data_dir), "inspect", "--run-id", "not-a-uuid"]) == 2
    assert main(["--data-dir", str(data_dir), "verify", "--run-id", "not-a-uuid"]) == 2
    assert main(["--data-dir", str(data_dir), "purge", "--run-id", "not-a-uuid", "--confirm"]) == 2


def test_phase3_cli_export_force_symlink_protection_and_purge_all(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import os

    from cagebounty.cli import resolve_data_dir
    from cagebounty.evidence.models import RunState

    # Relative XDG_DATA_HOME is ignored per XDG spec
    monkeypatch.setenv("XDG_DATA_HOME", "relative/path")
    assert resolve_data_dir() == Path.home() / ".local" / "share" / "cagebounty"

    data_dir = tmp_path / "data_extra"
    cfg_path = tmp_path / "case.json"
    port = _free_port()
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", _TOK_A)
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", _TOK_B)

    assert main(["init", "--output", str(cfg_path), "--port", str(port)]) == 0
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "run",
                "--config",
                str(cfg_path),
                "--mock-mode",
                "secure",
            ]
        )
        == 0
    )
    run_id = _RUN_ID_RE.search(capsys.readouterr().out).group(1)  # type: ignore[union-attr]

    # Dangling symlink at --output is rejected even without --force
    dangling_target = tmp_path / "should_not_exist.md"
    dangling_link = tmp_path / "dangling.md"
    os.symlink(dangling_target, dangling_link)
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "export",
                "--run-id",
                run_id,
                "--output",
                str(dangling_link),
            ]
        )
        == 2
    )
    assert not dangling_target.exists()

    # Export to a directory fails cleanly (exit 2) and does NOT mutate state to EXPORTED
    out_dir = tmp_path / "is_a_dir"
    out_dir.mkdir()
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "export",
                "--run-id",
                run_id,
                "--output",
                str(out_dir),
            ]
        )
        == 2
    )
    from uuid import UUID

    with EvidenceStore(data_dir) as store:
        bundle = store.get_run_bundle(UUID(run_id))
        assert bundle is not None
        assert bundle.run.state is RunState.EVALUATED

    # Valid export then overwrite with --force succeeds
    out_file = tmp_path / "out.md"
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "export",
                "--run-id",
                run_id,
                "--output",
                str(out_file),
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "export",
                "--run-id",
                run_id,
                "--output",
                str(out_file),
                "--force",
            ]
        )
        == 0
    )

    # purge --all --confirm cleans runs and bodies/
    assert list((data_dir / "bodies").rglob("*.bin"))
    assert main(["--data-dir", str(data_dir), "purge", "--all", "--confirm"]) == 0
    assert list((data_dir / "bodies").rglob("*.bin")) == []


def test_phase3_truncated_body_not_persisted_and_midrun_exception_finalizes_failed(
    tmp_path: Path,
) -> None:
    from cagebounty.config.schema import FixtureContract, TestCase
    from cagebounty.evidence.models import RunState
    from cagebounty.fixtures.mock_target import (
        FaultMode,
        LocalMockServer,
        MockMode,
        MockTargetConfig,
    )
    from cagebounty.policy.scope import AuthorizedRequest, ScopePolicy
    from cagebounty.transport.httpx_transport import HttpxTransport
    from cagebounty.transport.interface import TransportLimits, TransportResponse
    from cagebounty.verification.verdicts import VerdictStatus
    from cagebounty.workflow.orchestrator import IdorOrchestrator

    # 1. Truncated body is NEVER persisted to bodies/ on disk, yet run integrity passes
    data_dir = tmp_path / "trunc_store"
    mock_cfg = MockTargetConfig(
        mode=MockMode.VULNERABLE_IDOR,
        token_a=_TOK_A,
        token_b=_TOK_B,
        resource_a_id="resource-a",
        resource_b_id="resource-b",
        marker_a="SYNTH_TRUNC_MARKER_A",
        marker_b="SYNTH_TRUNC_MARKER_B",
        port=0,
        fault_mode=FaultMode.OVERSIZED,
        oversized_bytes=16 * 1024,
    )
    with LocalMockServer(mock_cfg) as server:
        tc = TestCase.model_validate(
            {
                "schema_version": 1,
                "name": "Truncated persisted test",
                "target_origin": server.origin,
                "allowed_paths": ["/api/v1/resources/{resource_id}"],
                "resource_path_template": "/api/v1/resources/{resource_id}",
                "allowed_methods": ["GET"],
                "identity_a_ref": "CB_T_A",
                "identity_b_ref": "CB_T_B",
                "resource_a_id": "resource-a",
                "resource_b_id": "resource-b",
                "negative_resource_id": "resource-nonexistent",
                "marker_a": "SYNTH_TRUNC_MARKER_A",
                "marker_b": "SYNTH_TRUNC_MARKER_B",
                "fixture_contract": FixtureContract(max_response_bytes=4096).model_dump(),
            }
        )
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        limits = TransportLimits(max_response_bytes=4096)
        with (
            EvidenceStore(data_dir) as store,
            HttpxTransport(scope_policy=policy, limits=limits) as transport,
        ):
            result = IdorOrchestrator(
                scope_policy=policy,
                transport=transport,
                evidence_store=store,
            ).execute(tc, env={"CB_T_A": _TOK_A, "CB_T_B": _TOK_B})

            assert result.run.state is RunState.INCOMPLETE
            assert result.verdict.status is VerdictStatus.UNRESOLVED
            cross = result.evidence_items[2]
            assert cross.record.response_truncated is True
            assert cross.record.response_body_location is None
            assert cross.record.response_body_digest is None
            assert store.verify_run_integrity(result.run.id).all_valid is True

    # 2. Mid-run unexpected exception finalizes FAILED/UNRESOLVED and scrubs secrets
    class _ExplodingTransport:
        def send(self, authorized_request: AuthorizedRequest) -> TransportResponse:
            raise RuntimeError(f"boom leaking {_TOK_A}")

        def close(self) -> None:
            return

    err_dir = tmp_path / "err_store"
    tc2 = TestCase.model_validate(
        {
            "schema_version": 1,
            "name": "Mid-run crash test",
            "target_origin": "http://127.0.0.1:8765",
            "allowed_paths": ["/api/v1/resources/{resource_id}"],
            "resource_path_template": "/api/v1/resources/{resource_id}",
            "allowed_methods": ["GET"],
            "identity_a_ref": "CB_T_A",
            "identity_b_ref": "CB_T_B",
            "resource_a_id": "resource-a",
            "resource_b_id": "resource-b",
            "negative_resource_id": "resource-nonexistent",
            "marker_a": "SYNTH_CRASH_MARKER_A",
            "marker_b": "SYNTH_CRASH_MARKER_B",
        }
    )
    policy2 = ScopePolicy.from_test_case(tc2, authorized_mock_port=8765)
    with EvidenceStore(err_dir) as store:
        res = IdorOrchestrator(
            scope_policy=policy2,
            transport=_ExplodingTransport(),
            evidence_store=store,
        ).execute(tc2, env={"CB_T_A": _TOK_A, "CB_T_B": _TOK_B})
        assert res.run.state is RunState.FAILED
        assert res.verdict.status is VerdictStatus.UNRESOLVED
        assert _TOK_A not in (res.run.failure_reason or "")
        assert store.verify_run_integrity(res.run.id).all_valid is True
