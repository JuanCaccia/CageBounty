"""Unit, security, and E2E tests for Phase 9.4: dedicated deterministic BFLA engine."""

from __future__ import annotations

import json
import socket
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from cagebounty.cli import main as cli_main
from cagebounty.config.bfla_schema import (
    BflaContract,
    BflaTestCase,
    RoleSpec,
    build_bfla_test_case_template,
    load_bfla_test_case,
)
from cagebounty.evidence.hashing import create_evidence_record
from cagebounty.evidence.models import ControlType
from cagebounty.policy.audit_log import verify_audit_log
from cagebounty.policy.live_scope import build_program_policy_template
from cagebounty.policy.scope import PolicyViolation, ScopePolicy
from cagebounty.verification.bfla import BflaVerifier
from cagebounty.verification.idor import EvidenceItem
from cagebounty.verification.verdicts import VerdictStatus


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_evidence(
    *,
    run_id: UUID,
    seq: int,
    control: ControlType,
    status: int,
    payload: dict[str, object],
) -> EvidenceItem:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    rec = create_evidence_record(
        run_id=run_id,
        sequence_number=seq,
        control_type=control,
        request_method="GET",
        request_url_redacted="http://127.0.0.1:8765/api/v1/admin/audit-summary",
        request_headers_redacted={},
        response_status=status,
        response_headers_redacted={"content-type": "application/json; charset=utf-8"},
        response_body_location=None,
        response_body_bytes=body,
        response_truncated=False,
        started_at=datetime.now(UTC),
        duration_ms=5,
        transport_error=None,
    )
    return EvidenceItem(record=rec, body_bytes=body)


def test_bfla_schema_double_opt_in_for_mutating_methods() -> None:
    # DELETE rejected without opt-in flags
    with pytest.raises(ValueError, match="double opt-in"):
        build_bfla_test_case_template(
            operation_path="/api/v1/admin/canary",
            method="DELETE",
        )

    # DELETE rejected with allow_state_changing_operation=True but missing attestation
    with pytest.raises(ValueError, match="double opt-in"):
        build_bfla_test_case_template(
            operation_path="/api/v1/admin/canary",
            method="DELETE",
            allow_state_changing_operation=True,
        )

    # DELETE accepted with explicit double opt-in
    tc = build_bfla_test_case_template(
        operation_path="/api/v1/admin/canary",
        method="DELETE",
        allow_state_changing_operation=True,
        canary_resource_attestation=(
            "Isolated synthetic canary endpoint owned exclusively by test lab"
        ),
    )
    assert tc.method == "DELETE"
    assert tc.allow_state_changing_operation is True

    # Distinct roles and identity_refs enforced
    with pytest.raises(ValueError, match="distinct"):
        BflaTestCase(
            name="Same role",
            target_origin="http://127.0.0.1:8765",
            operation_path="/api/v1/admin/audit-summary",
            privileged_role=RoleSpec(role_name="admin", identity_ref="CAGEBOUNTY_ADMIN_TOKEN"),
            low_privilege_role=RoleSpec(role_name="ADMIN", identity_ref="CAGEBOUNTY_MEMBER_TOKEN"),
            privileged_marker="SYNTH_ADMIN_MARKER_001",
        )

    # Local ScopePolicy refuses DELETE unless allow_state_changing_methods=True
    with pytest.raises(PolicyViolation):
        ScopePolicy(
            authorized_port=8765,
            allowed_paths=("/api/v1/admin/canary",),
            allowed_methods=("DELETE",),
            allow_state_changing_methods=False,
        )


def test_bfla_verifier_verdict_matrix() -> None:
    tc = build_bfla_test_case_template()
    verifier = BflaVerifier()
    run_id = uuid4()

    # 1. CONFIRMED via low-privilege cross-role access
    items_confirmed = (
        _make_evidence(
            run_id=run_id,
            seq=1,
            control=ControlType.PRIVILEGED_POSITIVE,
            status=200,
            payload={"admin": {"marker": tc.privileged_marker}},
        ),
        _make_evidence(
            run_id=run_id,
            seq=2,
            control=ControlType.UNAUTHENTICATED,
            status=401,
            payload={"error": "unauthorized"},
        ),
        _make_evidence(
            run_id=run_id,
            seq=3,
            control=ControlType.LOW_PRIVILEGE_CROSS_ROLE,
            status=200,
            payload={"admin": {"marker": tc.privileged_marker}},
        ),
    )
    v = verifier.evaluate(run_id, tc, items_confirmed)
    assert v.status is VerdictStatus.CONFIRMED
    assert v.rule_id == "BFLA-CONFIRMED-001"

    # 2. CONFIRMED via unauthenticated access
    items_unauth = (
        items_confirmed[0],
        _make_evidence(
            run_id=run_id,
            seq=2,
            control=ControlType.UNAUTHENTICATED,
            status=200,
            payload={"admin": {"marker": tc.privileged_marker}},
        ),
        items_confirmed[2],
    )
    v_unauth = verifier.evaluate(run_id, tc, items_unauth)
    assert v_unauth.status is VerdictStatus.CONFIRMED
    assert v_unauth.rule_id == "BFLA-CONFIRMED-UNAUTH-001"

    # 3. DISPROVEN (401 unauth + 403 member, 0 leaks)
    items_disproven = (
        items_confirmed[0],
        items_confirmed[1],
        _make_evidence(
            run_id=run_id,
            seq=3,
            control=ControlType.LOW_PRIVILEGE_CROSS_ROLE,
            status=403,
            payload={"error": "forbidden_admin_only"},
        ),
    )
    v_disp = verifier.evaluate(run_id, tc, items_disproven)
    assert v_disp.status is VerdictStatus.DISPROVEN
    assert v_disp.rule_id == "BFLA-DISPROVEN-001"

    # 4. DISPROVEN via 200 empty-payload contract
    tc_empty = tc.model_copy(
        update={
            "bfla_contract": BflaContract(
                privileged_marker_json_path=("admin", "marker"),
                denied_empty_json_path=("admin",),
            )
        }
    )
    items_empty = (
        items_confirmed[0],
        items_confirmed[1],
        _make_evidence(
            run_id=run_id,
            seq=3,
            control=ControlType.LOW_PRIVILEGE_CROSS_ROLE,
            status=200,
            payload={"admin": None},
        ),
    )
    v_empty = verifier.evaluate(run_id, tc_empty, items_empty)
    assert v_empty.status is VerdictStatus.DISPROVEN
    assert v_empty.rule_id == "BFLA-DISPROVEN-EMPTY-001"

    # 5. UNRESOLVED on off-contract leak
    items_off_contract = (
        items_confirmed[0],
        items_confirmed[1],
        _make_evidence(
            run_id=run_id,
            seq=3,
            control=ControlType.LOW_PRIVILEGE_CROSS_ROLE,
            status=403,
            payload={"debug_leak": tc.privileged_marker},
        ),
    )
    v_off = verifier.evaluate(run_id, tc, items_off_contract)
    assert v_off.status is VerdictStatus.UNRESOLVED
    assert v_off.rule_id == "BFLA-UNRESOLVED-OFF-CONTRACT-MARKER"


def test_bfla_cli_e2e_local_get_and_opt_in_delete(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    admin_secret = "synth-admin-token-9401"
    member_secret = "synth-member-token-9402"
    monkeypatch.setenv("CAGEBOUNTY_ADMIN_TOKEN", admin_secret)
    monkeypatch.setenv("CAGEBOUNTY_MEMBER_TOKEN", member_secret)

    # 1. GET /api/v1/admin/audit-summary
    port = _free_port()
    cfg_path = tmp_path / "bfla-get.json"
    report_path = tmp_path / "bfla-disclosure.md"
    assert (
        cli_main(
            [
                "bfla-init",
                "--output",
                str(cfg_path),
                "--port",
                str(port),
                "--force",
            ]
        )
        == 0
    )
    loaded = load_bfla_test_case(cfg_path)
    assert loaded.method == "GET"

    assert (
        cli_main(
            [
                "bfla-run",
                "--config",
                str(cfg_path),
                "--mock-mode",
                "vulnerable",
                "--disclosure-output",
                str(report_path),
                "--force",
            ]
        )
        == 0
    )
    out_vuln = capsys.readouterr().out
    assert "CONFIRMED" in out_vuln
    assert "BFLA-CONFIRMED-001" in out_vuln
    md = report_path.read_text(encoding="utf-8")
    assert "Broken Function Level Authorization (BFLA)" in md
    assert "curl -i -X GET" in md
    assert "${CAGEBOUNTY_ADMIN_TOKEN}" in md
    assert admin_secret not in md
    assert member_secret not in md

    assert (
        cli_main(
            [
                "bfla-run",
                "--config",
                str(cfg_path),
                "--mock-mode",
                "secure",
            ]
        )
        == 0
    )
    out_sec = capsys.readouterr().out
    assert "DISPROVEN" in out_sec
    assert "BFLA-DISPROVEN-001" in out_sec

    # 2. Opt-in DELETE /api/v1/admin/canary
    del_port = _free_port()
    del_cfg = tmp_path / "bfla-delete.json"
    assert (
        cli_main(
            [
                "bfla-init",
                "--output",
                str(del_cfg),
                "--port",
                str(del_port),
                "--operation-path",
                "/api/v1/admin/canary",
                "--method",
                "DELETE",
                "--allow-state-changing",
                "--canary-attestation",
                "Isolated local synthetic canary resource only",
                "--force",
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "bfla-run",
                "--config",
                str(del_cfg),
                "--mock-mode",
                "vulnerable",
            ]
        )
        == 0
    )
    assert "BFLA-CONFIRMED-001" in capsys.readouterr().out

    assert (
        cli_main(
            [
                "bfla-run",
                "--config",
                str(del_cfg),
                "--mock-mode",
                "secure",
            ]
        )
        == 0
    )
    assert "BFLA-DISPROVEN-001" in capsys.readouterr().out


def test_bfla_live_dry_run_approval_and_kill_switch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("CAGEBOUNTY_ADMIN_TOKEN", "synth-live-admin-001")
    monkeypatch.setenv("CAGEBOUNTY_MEMBER_TOKEN", "synth-live-member-002")

    policy_path = tmp_path / "policy.json"
    policy = build_program_policy_template(
        program_name="BFLA Live Gate Check",
        program_url="https://security.example.com/bounty",
        researcher_handle="tester",
        in_scope_origins=("https://api.example.com",),
        in_scope_path_prefixes=("/api/v1/admin/",),
    )
    policy_path.write_text(json.dumps(policy.model_dump(mode="json")), encoding="utf-8")

    cfg_path = tmp_path / "bfla-live.json"
    assert (
        cli_main(
            [
                "bfla-init",
                "--output",
                str(cfg_path),
                "--live",
                "--target-origin",
                "https://api.example.com",
                "--operation-path",
                "/api/v1/admin/audit-summary",
                "--force",
            ]
        )
        == 0
    )
    capsys.readouterr()

    data_dir = tmp_path / "bfla-data"
    # Dry-run prints plan digest and sends zero network traffic
    assert (
        cli_main(
            [
                "--data-dir",
                str(data_dir),
                "bfla-run-live",
                "--config",
                str(cfg_path),
                "--program-policy",
                str(policy_path),
            ]
        )
        == 0
    )
    dry_out = capsys.readouterr().out
    assert "LIVE BFLA DRY-RUN PLAN" in dry_out
    digest_line = next(line for line in dry_out.splitlines() if line.startswith("Plan Digest"))
    plan_digest = digest_line.split(":", 1)[1].strip()
    assert len(plan_digest) == 64

    # Wrong approval digest rejected
    assert (
        cli_main(
            [
                "--data-dir",
                str(data_dir),
                "bfla-run-live",
                "--config",
                str(cfg_path),
                "--program-policy",
                str(policy_path),
                "--execute",
                "--approve-plan",
                "0" * 64,
            ]
        )
        == 2
    )
    capsys.readouterr()

    # Kill-switch halts immediately before DNS/network
    stop_file = tmp_path / "STOP"
    stop_file.write_text("halt", encoding="utf-8")
    rc = cli_main(
        [
            "--data-dir",
            str(data_dir),
            "bfla-run-live",
            "--config",
            str(cfg_path),
            "--program-policy",
            str(policy_path),
            "--execute",
            "--approve-plan",
            plan_digest,
            "--kill-switch-file",
            str(stop_file),
        ]
    )
    assert rc == 1
    stop_out = capsys.readouterr().out
    assert "BFLA-UNRESOLVED-EMERGENCY-STOP" in stop_out
    assert verify_audit_log(data_dir / "audit.jsonl").valid is True
