"""Unit and security tests for Phase 9.3 (dual-HAR A/B diff, promote-to-live, run-live-suite)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cagebounty.authoring.capture_import import import_dual_capture_drafts
from cagebounty.cli import main as cli_main
from cagebounty.config.authoring import build_test_case_template, promote_draft_to_live
from cagebounty.config.loader import load_test_case
from cagebounty.policy.audit_log import verify_audit_log
from cagebounty.policy.live_scope import build_program_policy_template
from cagebounty.policy.scope import PolicyViolation
from cagebounty.workflow.live_suite import (
    build_live_suite_dry_run_plan,
    execute_live_suite_session,
    render_live_suite_dry_run,
)


def _write_har(path: Path, entries: list[dict[str, object]]) -> None:
    path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}), encoding="utf-8")


def test_dual_har_ab_diff_pairs_ids_and_marker_paths_with_zero_pii(tmp_path: Path) -> None:
    jwt_a = "eyJhbGciOiJIUzI1NiJ9.alice_live_secret_token_9301"
    jwt_b = "eyJhbGciOiJIUzI1NiJ9.bob_live_secret_token_9302"
    csrf_a = "csrf-live-secret-alice-9303"
    csrf_b = "csrf-live-secret-bob-9304"
    pii_a = "Alice Private Street 123"
    pii_b = "Bob Private Avenue 456"

    har_a = tmp_path / "alice.har"
    har_b = tmp_path / "bob.har"
    _write_har(
        har_a,
        [
            {
                "request": {
                    "method": "GET",
                    "url": "https://api.example.com/api/v1/addresses/101",
                    "headers": [
                        {"name": "Authorization", "value": f"Bearer {jwt_a}"},
                        {"name": "X-Tenant-ID", "value": "acme-prod"},
                        {"name": "X-CSRF-Token", "value": csrf_a},
                    ],
                },
                "response": {
                    "status": 200,
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "content": {
                        "text": json.dumps(
                            {
                                "status": "success",
                                "data": {
                                    "id": 101,
                                    "country": "AR",
                                    "streetAddress": pii_a,
                                    "updatedAt": "2026-12-14T10:00:00Z",
                                },
                            }
                        )
                    },
                },
            }
        ],
    )
    _write_har(
        har_b,
        [
            {
                "request": {
                    "method": "GET",
                    "url": "https://api.example.com/api/v1/addresses/202",
                    "headers": [
                        {"name": "Authorization", "value": f"Bearer {jwt_b}"},
                        {"name": "X-Tenant-ID", "value": "acme-prod"},
                        {"name": "X-CSRF-Token", "value": csrf_b},
                    ],
                },
                "response": {
                    "status": 200,
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "content": {
                        "text": json.dumps(
                            {
                                "status": "success",
                                "data": {
                                    "id": 202,
                                    "country": "AR",
                                    "streetAddress": pii_b,
                                    "updatedAt": "2026-12-14T11:00:00Z",
                                },
                            }
                        )
                    },
                },
            }
        ],
    )

    report = import_dual_capture_drafts(har_a, har_b, target_port=8765)
    assert report.live_testing_enabled is False
    assert len(report.drafts) == 1
    draft = report.drafts[0]
    tc = draft.test_case
    assert tc.resource_a_id == "101"
    assert tc.resource_b_id == "202"
    assert tc.fixture_contract.marker_json_path == ("data", "streetAddress")
    assert tc.fixture_contract.resource_id_json_path == ("data", "id")
    assert tc.extra_headers == {"X-Tenant-ID": "acme-prod"}
    assert tc.auth_profile.csrf_header_name == "X-CSRF-Token"
    assert tc.auth_profile.csrf_token_ref == "CAGEBOUNTY_CSRF_A"

    # Security invariant: zero secrets AND zero raw PII from A or B persisted
    dumped = json.dumps(report.model_dump(mode="json"))
    for forbidden in (jwt_a, jwt_b, csrf_a, csrf_b, pii_a, pii_b):
        assert forbidden not in dumped


def test_promote_draft_to_live_enforces_review_and_policy_scope(tmp_path: Path) -> None:
    policy = build_program_policy_template(
        program_name="Promo Program",
        program_url="https://security.example.com/bounty",
        researcher_handle="researcher",
        in_scope_origins=("https://api.example.com",),
        in_scope_path_prefixes=("/api/v1/",),
        out_of_scope_path_prefixes=("/api/v1/admin",),
    )

    unreviewed = build_test_case_template(
        port=8765,
        path_template="/api/v1/orders/{resource_id}",
        generate_markers=True,
    )
    # Must fail closed on auto-generated placeholder markers unless reviewed
    with pytest.raises(ValueError, match="placeholder"):
        promote_draft_to_live(
            unreviewed,
            target_origin="https://api.example.com",
            program_policy=policy,
        )

    reviewed = build_test_case_template(
        port=8765,
        path_template="/api/v1/orders/{resource_id}",
        marker_a="CUSTOM_ALICE_ORDER_001",
        marker_b="CUSTOM_BOB_ORDER_002",
        extra_headers={"X-Tenant-ID": "acme"},
    )
    live_tc = promote_draft_to_live(
        reviewed,
        target_origin="https://api.example.com",
        program_policy=policy,
    )
    assert live_tc.schema_version == 3
    assert live_tc.target_mode == "live"
    assert live_tc.target_origin == "https://api.example.com"
    assert live_tc.extra_headers == {"X-Tenant-ID": "acme"}

    # Out-of-scope origin must fail closed
    with pytest.raises(PolicyViolation):
        promote_draft_to_live(
            reviewed,
            target_origin="https://evil.other.com",
            program_policy=policy,
        )

    # CLI init --live round-trip
    out_live = tmp_path / "live-init.json"
    rc = cli_main(
        [
            "init",
            "--output",
            str(out_live),
            "--live",
            "--target-origin",
            "https://api.example.com",
            "--path-template",
            "/api/v1/orders/{resource_id}",
            "--marker-a",
            "CUSTOM_ALICE_ORDER_001",
            "--marker-b",
            "CUSTOM_BOB_ORDER_002",
        ]
    )
    assert rc == 0
    loaded = load_test_case(out_live)
    assert loaded.schema_version == 3
    assert loaded.target_mode == "live"


def test_live_suite_dry_run_budget_kill_switch_and_audit_log(tmp_path: Path) -> None:
    policy = build_program_policy_template(
        program_name="Live Suite Program",
        program_url="https://security.example.com/bounty",
        researcher_handle="researcher",
        in_scope_origins=("https://api.example.com",),
        in_scope_path_prefixes=("/api/v1/",),
    )
    tc1 = build_test_case_template(
        name="Live Case 1",
        target_mode="live",
        target_origin="https://api.example.com",
        path_template="/api/v1/orders/{resource_id}",
        marker_a="LIVE_SUITE_MARK_A1",
        marker_b="LIVE_SUITE_MARK_B1",
    )
    tc2 = build_test_case_template(
        name="Live Case 2",
        target_mode="live",
        target_origin="https://api.example.com",
        path_template="/api/v1/invoices/{resource_id}",
        marker_a="LIVE_SUITE_MARK_A2",
        marker_b="LIVE_SUITE_MARK_B2",
    )
    cases = ((tmp_path / "c1.json", tc1), (tmp_path / "c2.json", tc2))

    # 1. Dry-run sends ZERO network/DNS and produces deterministic digest
    data_dir = tmp_path / "live-suite-data"
    outcome_dry = execute_live_suite_session(
        suite_name="Program BOLA Suite",
        cases=cases,
        program_policy=policy,
        data_dir=data_dir,
        execute=False,
    )
    assert outcome_dry.executed is False
    assert outcome_dry.dry_run_plan.total_cases == 2
    assert outcome_dry.dry_run_plan.total_planned_requests == 6
    rendered_dry = render_live_suite_dry_run(outcome_dry.dry_run_plan)
    assert "Suite Plan Digest" in rendered_dry
    assert outcome_dry.dry_run_plan.suite_approval_digest in rendered_dry

    # 2. Global suite budget ceiling enforced before execution
    tight_policy = policy.model_copy(update={"max_requests_per_suite": 3})
    with pytest.raises(PolicyViolation, match="max_requests_per_suite"):
        build_live_suite_dry_run_plan(
            suite_name="Overbudget Suite",
            cases=cases,
            program_policy=tight_policy,
        )

    # 3. Wrong approval digest rejected
    with pytest.raises(PolicyViolation, match="approve-plan"):
        execute_live_suite_session(
            suite_name="Program BOLA Suite",
            cases=cases,
            program_policy=policy,
            data_dir=data_dir,
            execute=True,
            approve_plan="0" * 64,
        )

    # 4. Kill-switch halts entire suite immediately with zero network traffic
    kill_file = tmp_path / "STOP"
    kill_file.write_text("stop", encoding="utf-8")
    outcome_halt = execute_live_suite_session(
        suite_name="Program BOLA Suite",
        cases=cases,
        program_policy=policy,
        data_dir=data_dir,
        execute=True,
        approve_plan=outcome_dry.dry_run_plan.suite_approval_digest,
        kill_switch_file=kill_file,
        env={
            "CAGEBOUNTY_TOKEN_A": "synth-live-a-9301",
            "CAGEBOUNTY_TOKEN_B": "synth-live-b-9302",
        },
    )
    assert outcome_halt.executed is True
    assert outcome_halt.halted_by_emergency_stop is True
    assert outcome_halt.requests_used == 0
    assert outcome_halt.suite_result is not None
    assert outcome_halt.suite_result.failed_count == 2
    assert all(
        r.rule_id == "IDOR-UNRESOLVED-EMERGENCY-STOP" for r in outcome_halt.suite_result.results
    )

    audit_check = verify_audit_log(data_dir / "audit.jsonl")
    assert audit_check.valid is True
    assert audit_check.entry_count >= 4
