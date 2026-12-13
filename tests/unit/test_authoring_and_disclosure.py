"""Unit tests for Phase 5 test-case authoring and responsible disclosure templates."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cagebounty.cli import main
from cagebounty.config.authoring import build_test_case_template, parse_json_field_path
from cagebounty.config.loader import load_test_case


def test_parse_json_field_path_validation() -> None:
    assert parse_json_field_path("resource.marker") == ("resource", "marker")
    assert parse_json_field_path("data.nested.id") == ("data", "nested", "id")
    for bad in ("", "   ", ".leading", "trailing.", "a..b", "bad\nkey"):
        with pytest.raises(ValueError):
            parse_json_field_path(bad)


def test_build_test_case_template_with_generated_markers_and_custom_contract() -> None:
    tc1 = build_test_case_template(
        name="Orders IDOR case",
        port=8888,
        path_template="/api/v2/orders/{resource_id}",
        identity_a_ref="ORDER_TOK_A",
        identity_b_ref="ORDER_TOK_B",
        resource_a_id="order-100",
        resource_b_id="order-200",
        negative_resource_id="order-999",
        generate_markers=True,
        marker_json_path="order.secret_marker",
        resource_id_json_path="order.id",
    )
    tc2 = build_test_case_template(port=8888, generate_markers=True)

    assert tc1.target_origin == "http://127.0.0.1:8888"
    assert tc1.resource_path_template == "/api/v2/orders/{resource_id}"
    assert tc1.allowed_paths == ("/api/v2/orders/{resource_id}",)
    assert tc1.allowed_methods == ("GET",)
    assert tc1.fixture_contract.marker_json_path == ("order", "secret_marker")
    assert tc1.fixture_contract.resource_id_json_path == ("order", "id")
    assert tc1.marker_a.startswith("SYNTH_MARKER_A_")
    assert tc1.marker_b.startswith("SYNTH_MARKER_B_")
    assert tc1.marker_a != tc1.marker_b
    # Generated markers are unique across calls
    assert tc1.marker_a != tc2.marker_a
    assert tc1.marker_b != tc2.marker_b

    # Disabling optional resource_id_json_path via None
    tc_no_id = build_test_case_template(port=8765, resource_id_json_path=None)
    assert tc_no_id.fixture_contract.resource_id_json_path is None


def test_cli_init_authoring_options_and_validation_roundtrip(tmp_path: Path) -> None:
    out = tmp_path / "authored.json"
    assert (
        main(
            [
                "init",
                "--output",
                str(out),
                "--port",
                "8777",
                "--name",
                "Custom Authored Case",
                "--path-template",
                "/api/v2/items/{resource_id}",
                "--identity-a-ref",
                "MY_TOK_A",
                "--identity-b-ref",
                "MY_TOK_B",
                "--resource-a-id",
                "item-a",
                "--resource-b-id",
                "item-b",
                "--negative-resource-id",
                "item-missing",
                "--generate-markers",
                "--marker-json-path",
                "data.marker",
                "--resource-id-json-path",
                "none",
            ]
        )
        == 0
    )
    tc = load_test_case(out)
    assert tc.name == "Custom Authored Case"
    assert tc.target_origin == "http://127.0.0.1:8777"
    assert tc.resource_path_template == "/api/v2/items/{resource_id}"
    assert tc.identity_a_ref == "MY_TOK_A"
    assert tc.identity_b_ref == "MY_TOK_B"
    assert tc.fixture_contract.marker_json_path == ("data", "marker")
    assert tc.fixture_contract.resource_id_json_path is None
    assert tc.marker_a.startswith("SYNTH_MARKER_A_")
    assert main(["validate", "--config", str(out)]) == 0

    # Reject invalid path traversal or raw credential passed as identity ref
    bad_out = tmp_path / "bad.json"
    assert (
        main(
            [
                "init",
                "--output",
                str(bad_out),
                "--path-template",
                "/api/../admin/{resource_id}",
            ]
        )
        == 2
    )
    assert not bad_out.exists()
    assert (
        main(
            [
                "init",
                "--output",
                str(bad_out),
                "--identity-a-ref",
                "Bearer secret_token",
            ]
        )
        == 2
    )
    assert not bad_out.exists()

    # Check raw JSON has no secrets
    raw = json.loads(out.read_text(encoding="utf-8"))
    assert raw["allowed_methods"] == ["GET"]


def test_responsible_disclosure_template_and_cli_export(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import re
    import socket
    from uuid import UUID

    from cagebounty.evidence.hashing import INTEGRITY_LIMITATION_NOTE
    from cagebounty.evidence.store import EvidenceStore
    from cagebounty.reporting.disclosure import render_disclosure_markdown_report

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])

    tok_a = "synth-disc-secret-alpha-001"
    tok_b = "synth-disc-secret-bravo-002"
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", tok_a)
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", tok_b)

    data_dir = tmp_path / "disc_data"
    cfg_path = tmp_path / "disc_case.json"
    assert main(["init", "--output", str(cfg_path), "--port", str(port), "--generate-markers"]) == 0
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
    run_id = re.search(r"Run ID\s*:\s*([0-9a-f-]{36})", capsys.readouterr().out).group(1)  # type: ignore[union-attr]

    with EvidenceStore(data_dir) as store:
        bundle, integrity = store.load_and_verify_run(UUID(run_id))
        assert bundle is not None

    disc_md = render_disclosure_markdown_report(bundle, integrity)
    assert "# Responsible Disclosure Report" in disc_md
    assert "## Executive Summary" in disc_md
    assert "## Control Matrix & Reproduction Steps" in disc_md
    assert "## Remediation Verification Checklist" in disc_md
    assert "## Evidence Integrity & Threat-Model Limitations" in disc_md
    assert "## Responsible Disclosure Notice & Disclaimer" in disc_md
    assert "CONFIRMED" in disc_md
    assert "No automated submission" in disc_md
    assert INTEGRITY_LIMITATION_NOTE in disc_md
    assert tok_a not in disc_md and tok_b not in disc_md

    # CLI export --template disclosure (markdown & json)
    out_md = tmp_path / "disclosure.md"
    out_json = tmp_path / "disclosure.json"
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
                "--template",
                "disclosure",
                "--output",
                str(out_md),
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
                "--format",
                "json",
                "--template",
                "disclosure",
                "--output",
                str(out_json),
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert "# Responsible Disclosure Report" in out_md.read_text(encoding="utf-8")
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed["template"] == "disclosure"
    assert "remediation_checklist" in parsed
    assert tok_a not in out_json.read_text(encoding="utf-8")


def test_authoring_security_hardening_and_disclosure_ai_corrupt_banner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import os
    import re
    import socket

    # M6 / L4: parse_json_field_path rejects internal spaces, BiDi, depth > 16
    for bad_path in (
        "resource. marker",
        "a.\u200fb",
        ".".join(f"k{i}" for i in range(17)),
        "a" * 257,
    ):
        with pytest.raises(ValueError):
            parse_json_field_path(bad_path)

    # M6: marker rejects Bearer prefix, DEL, BiDi, bool port
    with pytest.raises(ValueError):
        build_test_case_template(marker_a="Bearer raw_secret_tok_123")
    with pytest.raises(ValueError):
        build_test_case_template(marker_a="SYNTH_DEL_\x7f_BAD")
    with pytest.raises(ValueError):
        build_test_case_template(marker_a="SYNTH_BIDI_\u200f_BAD")
    with pytest.raises(ValueError):
        build_test_case_template(port=True)

    # Explicit --marker-a overrides --generate-markers while --marker-b is generated
    out_mix = tmp_path / "mix.json"
    assert (
        main(
            [
                "init",
                "--output",
                str(out_mix),
                "--marker-a",
                "SYNTH_EXPLICIT_A_001",
                "--generate-markers",
            ]
        )
        == 0
    )
    tc_mix = load_test_case(out_mix)
    assert tc_mix.marker_a == "SYNTH_EXPLICIT_A_001"
    assert tc_mix.marker_b.startswith("SYNTH_MARKER_B_")

    # Duplicate markers, short markers, and symlink output rejected
    assert (
        main(
            [
                "init",
                "--output",
                str(tmp_path / "dup.json"),
                "--marker-a",
                "SAME_MARKER_123",
                "--marker-b",
                "SAME_MARKER_123",
            ]
        )
        == 2
    )
    assert (
        main(["init", "--output", str(tmp_path / "short.json"), "--marker-a", "short"]) == 2
    )
    sym_out = tmp_path / "sym_init.json"
    os.symlink(tmp_path / "target_never.json", sym_out)
    assert main(["init", "--output", str(sym_out)]) == 2

    # H1 / L1: disclosure --ai-advisor offline renders full AI section + DO NOT SUBMIT on corrupt
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])

    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", "synth-d2-secret-alpha-001")
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", "synth-d2-secret-bravo-002")
    data_dir = tmp_path / "disc_ai_data"
    cfg_path = tmp_path / "disc_ai_case.json"
    assert main(["init", "--output", str(cfg_path), "--port", str(port), "--generate-markers"]) == 0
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
    run_id = re.search(r"Run ID\s*:\s*([0-9a-f-]{36})", capsys.readouterr().out).group(1)  # type: ignore[union-attr]

    ai_disc_md = tmp_path / "ai_disc.md"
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
                "--template",
                "disclosure",
                "--ai-advisor",
                "offline",
                "--output",
                str(ai_disc_md),
            ]
        )
        == 0
    )
    ai_md_text = ai_disc_md.read_text(encoding="utf-8")
    assert "**`" in ai_md_text  # Hypothesis title wrapped inside backticks
    assert "Rejected Hypotheses" in ai_md_text
    assert "Pending Human Approval" in ai_md_text
    assert "DO NOT SUBMIT" not in ai_md_text

    # Corrupt artifact -> disclosure --ai-advisor offline emits DO NOT SUBMIT + Warning + exit 1
    artifacts = list((data_dir / "bodies").rglob("*.bin"))
    artifacts[0].write_bytes(b'{"tampered":true}')
    corrupt_disc_md = tmp_path / "corrupt_disc.md"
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
                "--template",
                "disclosure",
                "--ai-advisor",
                "offline",
                "--output",
                str(corrupt_disc_md),
            ]
        )
        == 1
    )
    corrupt_text = corrupt_disc_md.read_text(encoding="utf-8")
    assert "DO NOT SUBMIT" in corrupt_text
    assert "Warning:" in corrupt_text
    assert "UNRESOLVED" in corrupt_text
