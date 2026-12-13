"""Unit tests for Phase 1 CLI skeleton, XDG data dir, and AI advisor stub (FR-09, FR-10)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cagebounty.ai.interface import AdvisoryRequest, DisabledAiAdvisor, ProposedHypothesis
from cagebounty.cli import build_parser, main, resolve_data_dir
from cagebounty.verification.verdicts import VerdictStatus


def test_xdg_data_dir_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    custom = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(custom))
    assert resolve_data_dir() == custom / "cagebounty"

    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    assert resolve_data_dir() == Path.home() / ".local" / "share" / "cagebounty"

    explicit = tmp_path / "override"
    assert resolve_data_dir(override=explicit) == explicit


@pytest.mark.parametrize(
    "argv",
    [
        ["--help"],
        ["init", "--help"],
        ["validate", "--help"],
        ["run", "--help"],
        ["runs", "--help"],
        ["inspect", "--help"],
        ["verify", "--help"],
        ["export", "--help"],
        ["compare", "--help"],
        ["import-scope", "--help"],
        ["purge", "--help"],
    ],
)
def test_cli_help_exists_for_all_commands(argv: list[str]) -> None:
    parser = build_parser()
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(argv)
    assert exc_info.value.code == 0


def test_cli_init_overwrite_protection_and_validate_roundtrip(tmp_path: Path) -> None:
    target = tmp_path / "case.json"
    assert main(["init", "--output", str(target), "--port", "8765"]) == 0
    assert target.is_file()

    # Refuses overwrite without --force, succeeds with --force
    assert main(["init", "--output", str(target), "--port", "8765"]) != 0
    assert main(["init", "--output", str(target), "--port", "8766", "--force"]) == 0

    content = target.read_text(encoding="utf-8")
    parsed = json.loads(content)
    assert parsed["target_origin"] == "http://127.0.0.1:8766"
    assert parsed["identity_a_ref"] == "CAGEBOUNTY_TOKEN_A"
    assert parsed["identity_b_ref"] == "CAGEBOUNTY_TOKEN_B"
    assert "Bearer" not in content

    assert main(["validate", "--config", str(target)]) == 0

    # Invalid ports fail closed
    assert main(["init", "--output", str(tmp_path / "p0.json"), "--port", "0"]) != 0
    assert main(["init", "--output", str(tmp_path / "p70k.json"), "--port", "70000"]) != 0


def test_cli_validate_and_run_and_phase3_stubs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(
        json.dumps({"schema_version": 1, "identity_a_ref": "Bearer SECRET_NEVER_PRINT"}),
        encoding="utf-8",
    )
    assert main(["validate", "--config", str(bad)]) != 0
    err = capsys.readouterr().err
    assert "SECRET_NEVER_PRINT" not in err

    valid = tmp_path / "valid.json"
    assert main(["init", "--output", str(valid), "--port", "8765"]) == 0
    capsys.readouterr()

    assert main(["run", "--config", str(valid)]) != 0
    run_err = capsys.readouterr().err
    assert "Selected local target: http://127.0.0.1:8765" in run_err

    # Phase 3 commands on an empty isolated data dir
    data_dir = tmp_path / "isolated_data"
    assert main(["--data-dir", str(data_dir), "runs"]) == 0
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "inspect",
                "--run-id",
                "11111111-1111-4111-8111-111111111111",
            ]
        )
        == 2
    )
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "verify",
                "--run-id",
                "11111111-1111-4111-8111-111111111111",
            ]
        )
        == 2
    )
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "export",
                "--run-id",
                "11111111-1111-4111-8111-111111111111",
                "--output",
                str(tmp_path / "out.md"),
            ]
        )
        == 2
    )
    assert main(["--data-dir", str(data_dir), "purge", "--all"]) == 2
    assert main(["--data-dir", str(data_dir), "purge", "--all", "--confirm"]) == 0


def test_ai_advisor_stub_and_containment_constraints() -> None:
    advisor = DisabledAiAdvisor()
    req = AdvisoryRequest(
        redacted_summary_input="status=DISPROVEN; marker_b absent",
        deterministic_verdict=VerdictStatus.DISPROVEN,
    )
    out = advisor.advise(req)
    assert out.ai_enabled is False
    assert out.proposed_hypotheses == ()

    # ProposedHypothesis structurally enforces requires_human_approval=True
    with pytest.raises(ValueError):
        ProposedHypothesis.model_validate(
            {"title": "Try admin", "rationale": "check", "requires_human_approval": False}
        )

    # AdvisoryRequest enforces size bound, enum verdict, extra="forbid", immutability
    with pytest.raises(ValueError):
        AdvisoryRequest.model_validate(
            {"redacted_summary_input": "x" * 16385, "deterministic_verdict": "DISPROVEN"}
        )
    with pytest.raises(ValueError):
        AdvisoryRequest.model_validate(
            {"redacted_summary_input": "ok", "deterministic_verdict": "INVALID"}
        )
    with pytest.raises(ValueError):
        AdvisoryRequest.model_validate(
            {
                "redacted_summary_input": "ok",
                "deterministic_verdict": "DISPROVEN",
                "extra": True,
            }
        )
