"""Integration tests for Phase 5 multi-run evidence comparison (ROADMAP Phase 5)."""

from __future__ import annotations

import json
import re
import socket
from pathlib import Path
from uuid import UUID

import pytest

from cagebounty.cli import main
from cagebounty.evidence.store import EvidenceStore
from cagebounty.reporting.compare import (
    compare_runs,
    render_comparison_json,
    render_comparison_markdown,
    render_comparison_text,
)
from cagebounty.verification.verdicts import VerdictStatus

_TOK_A = "synth-cmp-secret-alpha-001"
_TOK_B = "synth-cmp-secret-bravo-002"
_RUN_ID_RE = re.compile(r"Run ID\s*:\s*([0-9a-f-]{36})")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_compare_vulnerable_vs_secure_runs_and_cli_formats(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    data_dir = tmp_path / "cmp_data"
    cfg_path = tmp_path / "case.json"
    port = _free_port()

    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", _TOK_A)
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", _TOK_B)

    assert main(["init", "--output", str(cfg_path), "--port", str(port), "--generate-markers"]) == 0
    capsys.readouterr()

    # Run A: vulnerable -> CONFIRMED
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
    run_a_id = _RUN_ID_RE.search(capsys.readouterr().out).group(1)  # type: ignore[union-attr]

    # Run B: secure -> DISPROVEN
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
    run_b_id = _RUN_ID_RE.search(capsys.readouterr().out).group(1)  # type: ignore[union-attr]

    with EvidenceStore(data_dir) as store:
        bundle_a, integ_a = store.load_and_verify_run(UUID(run_a_id))
        bundle_b, integ_b = store.load_and_verify_run(UUID(run_b_id))
        assert bundle_a is not None and bundle_b is not None

    comp = compare_runs(bundle_a, integ_a, bundle_b, integ_b)
    assert comp.run_a_verdict is VerdictStatus.CONFIRMED
    assert comp.run_b_verdict is VerdictStatus.DISPROVEN
    assert comp.verdict_changed is True
    assert comp.config_changed is False
    assert comp.both_integrity_valid is True
    assert len(comp.control_diffs) == 3

    cross_diff = comp.control_diffs[2]
    assert cross_diff.status_a == 200
    assert cross_diff.status_b == 403
    assert cross_diff.status_changed is True
    assert cross_diff.body_digest_changed is True

    # All 3 renderers produce sanitized output with zero secrets
    for rendered in (
        render_comparison_text(comp),
        render_comparison_json(comp),
        render_comparison_markdown(comp),
    ):
        assert _TOK_A not in rendered
        assert _TOK_B not in rendered
        assert "CONFIRMED" in rendered
        assert "DISPROVEN" in rendered

    # CLI compare stdout (text) & file export (json, markdown)
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "compare",
                "--run-a",
                run_a_id,
                "--run-b",
                run_b_id,
            ]
        )
        == 0
    )
    assert "CONFIRMED -> DISPROVEN" in capsys.readouterr().out

    out_json = tmp_path / "diff.json"
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "compare",
                "--run-a",
                run_a_id,
                "--run-b",
                run_b_id,
                "--format",
                "json",
                "--output",
                str(out_json),
            ]
        )
        == 0
    )
    capsys.readouterr()
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed["verdict_changed"] is True
    assert parsed["run_a_verdict"] == "CONFIRMED"
    assert parsed["run_b_verdict"] == "DISPROVEN"

    # Corrupt run A's cross-identity body artifact -> compare exits 1 & forces UNRESOLVED
    cross_loc = bundle_a.evidence_items[2].record.response_body_location
    assert cross_loc is not None
    (data_dir / cross_loc).write_bytes(b'{"corrupted":true}')

    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "compare",
                "--run-a",
                run_a_id,
                "--run-b",
                run_b_id,
                "--format",
                "markdown",
            ]
        )
        == 1
    )
    md_out = capsys.readouterr().out
    assert "UNRESOLVED" in md_out

    # Invalid UUID fails closed (exit 2)
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "compare",
                "--run-a",
                "bad-uuid",
                "--run-b",
                run_b_id,
            ]
        )
        == 2
    )


def test_compare_edge_cases_same_run_regression_config_changed_and_output_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import os
    from uuid import uuid4

    data_dir = tmp_path / "cmp_edges"
    cfg_v1 = tmp_path / "case_v1.json"
    cfg_v2 = tmp_path / "case_v2.json"
    port = _free_port()

    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", _TOK_A)
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", _TOK_B)

    assert main(["init", "--output", str(cfg_v1), "--port", str(port), "--name", "V1"]) == 0
    assert (
        main(
            [
                "init",
                "--output",
                str(cfg_v2),
                "--port",
                str(port),
                "--name",
                "V2",
                "--generate-markers",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Run 1: V1 secure (DISPROVEN)
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "run",
                "--config",
                str(cfg_v1),
                "--mock-mode",
                "secure",
            ]
        )
        == 0
    )
    run_sec_v1 = _RUN_ID_RE.search(capsys.readouterr().out).group(1)  # type: ignore[union-attr]

    # Run 2: V1 vulnerable (CONFIRMED)
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "run",
                "--config",
                str(cfg_v1),
                "--mock-mode",
                "vulnerable",
            ]
        )
        == 0
    )
    run_vuln_v1 = _RUN_ID_RE.search(capsys.readouterr().out).group(1)  # type: ignore[union-attr]

    # Run 3: V2 secure (DISPROVEN, different config_digest!)
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "run",
                "--config",
                str(cfg_v2),
                "--mock-mode",
                "secure",
            ]
        )
        == 0
    )
    run_sec_v2 = _RUN_ID_RE.search(capsys.readouterr().out).group(1)  # type: ignore[union-attr]

    with EvidenceStore(data_dir) as store:
        b_sec1, i_sec1 = store.load_and_verify_run(UUID(run_sec_v1))
        b_vuln1, i_vuln1 = store.load_and_verify_run(UUID(run_vuln_v1))
        b_sec2, i_sec2 = store.load_and_verify_run(UUID(run_sec_v2))
        assert b_sec1 is not None and b_vuln1 is not None and b_sec2 is not None

    # 1. Same run ID comparison
    same = compare_runs(b_sec1, i_sec1, b_sec1, i_sec1)
    assert same.verdict_changed is False
    assert "same run ID" in same.summary_note

    # 2. DISPROVEN -> CONFIRMED regression
    reg = compare_runs(b_sec1, i_sec1, b_vuln1, i_vuln1)
    assert reg.verdict_changed is True
    assert "regressed" in reg.summary_note.lower()

    # 3. M5: CONFIRMED -> DISPROVEN across DIFFERENT configs does NOT claim remediation verified
    diff_cfg = compare_runs(b_vuln1, i_vuln1, b_sec2, i_sec2)
    assert diff_cfg.config_changed is True
    assert "not verified" in diff_cfg.summary_note.lower()

    # 4. L2: mismatched integrity run_id rejected
    with pytest.raises(ValueError):
        compare_runs(b_sec1, i_vuln1, b_sec2, i_sec2)

    # 5. Missing run ID -> exit 2; --output overwrite protection + symlink rejection
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "compare",
                "--run-a",
                str(uuid4()),
                "--run-b",
                run_sec_v1,
            ]
        )
        == 2
    )
    out_file = tmp_path / "cmp_out.md"
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "compare",
                "--run-a",
                run_sec_v1,
                "--run-b",
                run_vuln_v1,
                "--format",
                "markdown",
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
                "compare",
                "--run-a",
                run_sec_v1,
                "--run-b",
                run_vuln_v1,
                "--output",
                str(out_file),
            ]
        )
        == 2
    )
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "compare",
                "--run-a",
                run_sec_v1,
                "--run-b",
                run_vuln_v1,
                "--output",
                str(out_file),
                "--force",
            ]
        )
        == 0
    )
    sym_cmp = tmp_path / "sym_cmp.md"
    os.symlink(tmp_path / "nope.md", sym_cmp)
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "compare",
                "--run-a",
                run_sec_v1,
                "--run-b",
                run_vuln_v1,
                "--output",
                str(sym_cmp),
            ]
        )
        == 2
    )
