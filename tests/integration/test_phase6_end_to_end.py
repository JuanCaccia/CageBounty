"""End-to-end integration tests for Phase 6 auth profiles, query/POST, text_exact, and suites."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cagebounty.cli import main
from cagebounty.config.authoring import build_test_case_template
from cagebounty.config.schema import AuthScheme, TestCase
from cagebounty.evidence.store import EvidenceStore
from cagebounty.fixtures.mock_target import LocalMockServer, MockMode, MockTargetConfig
from cagebounty.policy.scope import ScopePolicy
from cagebounty.transport.httpx_transport import HttpxTransport
from cagebounty.verification.verdicts import VerdictStatus
from cagebounty.workflow.orchestrator import IdorOrchestrator

_TOK_A = "synth-p6-secret-alpha-001"
_TOK_B = "synth-p6-secret-bravo-002"
_MARK_A = "SYNTH_P6_MARKER_ALPHA_001"
_MARK_B = "SYNTH_P6_MARKER_BRAVO_002"


def _assert_zero_secret_leaks(data_dir: Path, extra_files: list[Path] | None = None) -> None:
    targets = list(data_dir.rglob("*")) + (extra_files or [])
    for path in targets:
        if not path.is_file():
            continue
        raw = path.read_bytes()
        assert _TOK_A.encode("utf-8") not in raw, f"Secret A leaked in {path}"
        assert _TOK_B.encode("utf-8") not in raw, f"Secret B leaked in {path}"


@pytest.mark.parametrize(
    ("auth_scheme", "header_name", "cookie_name"),
    [
        ("header", "X-API-Key", None),
        ("cookie", None, "cb_session"),
    ],
)
@pytest.mark.parametrize(
    ("mock_mode", "expected_verdict"),
    [
        (MockMode.VULNERABLE_IDOR, VerdictStatus.CONFIRMED),
        (MockMode.SECURE, VerdictStatus.DISPROVEN),
    ],
)
def test_e2e_auth_profiles_with_zero_secret_persistence(
    tmp_path: Path,
    auth_scheme: AuthScheme,
    header_name: str | None,
    cookie_name: str | None,
    mock_mode: MockMode,
    expected_verdict: VerdictStatus,
) -> None:
    data_dir = tmp_path / "data"
    mock_cfg = MockTargetConfig(
        mode=mock_mode,
        token_a=_TOK_A,
        token_b=_TOK_B,
        resource_a_id="resource-a",
        resource_b_id="resource-b",
        marker_a=_MARK_A,
        marker_b=_MARK_B,
        port=0,
        auth_scheme=auth_scheme,
        auth_header_name=header_name,
        auth_cookie_name=cookie_name,
    )
    with LocalMockServer(mock_cfg) as server:
        tc = build_test_case_template(
            name=f"Auth {auth_scheme} test",
            port=server.port,
            marker_a=_MARK_A,
            marker_b=_MARK_B,
            auth_scheme=auth_scheme,
            auth_header_name=header_name,
            auth_cookie_name=cookie_name,
        )
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with EvidenceStore(data_dir) as store, HttpxTransport(scope_policy=policy) as transport:
            res = IdorOrchestrator(
                scope_policy=policy,
                transport=transport,
                evidence_store=store,
            ).execute(tc, env={"CAGEBOUNTY_TOKEN_A": _TOK_A, "CAGEBOUNTY_TOKEN_B": _TOK_B})
            assert res.verdict.status is expected_verdict
            report = store.verify_run_integrity(res.run.id)
            assert report.all_valid is True

    _assert_zero_secret_leaks(data_dir)


def test_e2e_query_param_post_json_array_and_text_exact(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    mock_cfg = MockTargetConfig(
        mode=MockMode.VULNERABLE_IDOR,
        token_a=_TOK_A,
        token_b=_TOK_B,
        resource_a_id="res-a",
        resource_b_id="res-b",
        marker_a=_MARK_A,
        marker_b=_MARK_B,
        port=0,
    )
    with LocalMockServer(mock_cfg) as server:
        cases: list[TestCase] = [
            build_test_case_template(
                name="Query param IDOR",
                port=server.port,
                path_template="/api/v1/resource",
                query_template={"id": "{resource_id}"},
                resource_a_id="res-a",
                resource_b_id="res-b",
                negative_resource_id="res-missing",
                marker_a=_MARK_A,
                marker_b=_MARK_B,
            ),
            build_test_case_template(
                name="POST JSON lookup IDOR",
                port=server.port,
                path_template="/api/v1/resources/lookup",
                method="POST",
                request_body_template={"variables": {"id": "{resource_id}"}},
                resource_a_id="res-a",
                resource_b_id="res-b",
                negative_resource_id="res-missing",
                marker_a=_MARK_A,
                marker_b=_MARK_B,
            ),
            build_test_case_template(
                name="Nested JSON array IDOR",
                port=server.port,
                path_template="/api/v1/resources-list/{resource_id}",
                resource_a_id="res-a",
                resource_b_id="res-b",
                negative_resource_id="res-missing",
                marker_a=_MARK_A,
                marker_b=_MARK_B,
                marker_json_path="data.items.[0].marker",
                resource_id_json_path="data.items.[0].id",
            ),
            build_test_case_template(
                name="Plain text exact IDOR",
                port=server.port,
                path_template="/api/v1/text-resources/{resource_id}",
                resource_a_id="res-a",
                resource_b_id="res-b",
                negative_resource_id="res-missing",
                marker_a=_MARK_A,
                marker_b=_MARK_B,
                response_mode="text_exact",
                expected_content_type_prefix="text/plain",
            ),
        ]

        with EvidenceStore(data_dir) as store:
            for tc in cases:
                policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
                with HttpxTransport(scope_policy=policy) as transport:
                    result = IdorOrchestrator(
                        scope_policy=policy,
                        transport=transport,
                        evidence_store=store,
                    ).execute(
                        tc, env={"CAGEBOUNTY_TOKEN_A": _TOK_A, "CAGEBOUNTY_TOKEN_B": _TOK_B}
                    )
                    assert result.verdict.status is VerdictStatus.CONFIRMED, tc.name
                    integrity = store.verify_run_integrity(result.run.id)
                    assert integrity.all_valid is True, tc.name
                    if tc.allowed_methods == ("POST",):
                        for item in result.evidence_items:
                            assert item.record.request_body_digest is not None

    _assert_zero_secret_leaks(data_dir)


def test_cli_init_v2_and_run_suite_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", _TOK_A)
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", _TOK_B)

    data_dir = tmp_path / "suite_data"
    case_query = tmp_path / "case_query.json"
    case_post = tmp_path / "case_post.json"
    case_cookie = tmp_path / "case_cookie.json"

    assert (
        main(
            [
                "init",
                "--output",
                str(case_query),
                "--port",
                "18761",
                "--name",
                "CLI Query Case",
                "--path-template",
                "/api/v1/resource",
                "--query-param",
                "id={resource_id}",
                "--generate-markers",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "init",
                "--output",
                str(case_post),
                "--port",
                "18762",
                "--name",
                "CLI POST Case",
                "--path-template",
                "/api/v1/resources/lookup",
                "--method",
                "POST",
                "--body-template",
                '{"resource_id": "{resource_id}"}',
                "--generate-markers",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "init",
                "--output",
                str(case_cookie),
                "--port",
                "18763",
                "--name",
                "CLI Cookie Case",
                "--auth-scheme",
                "cookie",
                "--auth-cookie-name",
                "session",
                "--generate-markers",
            ]
        )
        == 0
    )

    suite_file = tmp_path / "suite.json"
    suite_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "name": "Phase 6 Local Suite",
                "test_cases": ["case_query.json", "case_post.json", "case_cookie.json"],
            }
        ),
        encoding="utf-8",
    )

    out_json = tmp_path / "suite_summary.json"
    out_md = tmp_path / "suite_summary.md"

    # Run vulnerable suite -> 3 CONFIRMED
    rc_vuln = main(
        [
            "--data-dir",
            str(data_dir),
            "run-suite",
            "--suite",
            str(suite_file),
            "--mock-mode",
            "vulnerable",
            "--format",
            "json",
            "--output",
            str(out_json),
        ]
    )
    assert rc_vuln == 0
    summary = json.loads(out_json.read_text(encoding="utf-8"))
    assert summary["total_cases"] == 3
    assert summary["confirmed_count"] == 3
    assert summary["disproven_count"] == 0
    assert summary["unresolved_count"] == 0

    # Verify every persisted run in SQLite passes integrity check
    for entry in summary["results"]:
        assert main(["--data-dir", str(data_dir), "verify", "--run-id", entry["run_id"]]) == 0

    # Run secure suite -> 3 DISPROVEN and markdown output
    rc_sec = main(
        [
            "--data-dir",
            str(data_dir),
            "run-suite",
            "--suite",
            str(suite_file),
            "--mock-mode",
            "secure",
            "--format",
            "markdown",
            "--output",
            str(out_md),
        ]
    )
    assert rc_sec == 0
    md_text = out_md.read_text(encoding="utf-8")
    assert "**DISPROVEN:** `3`" in md_text
    assert "CLI Query Case" in md_text
    assert "CLI POST Case" in md_text
    assert "CLI Cookie Case" in md_text

    # Missing authorization flag must fail closed with exit 2
    assert main(["--data-dir", str(data_dir), "run-suite", "--suite", str(suite_file)]) == 2

    captured = capsys.readouterr()
    assert _TOK_A not in captured.out and _TOK_A not in captured.err
    assert _TOK_B not in captured.out and _TOK_B not in captured.err
    _assert_zero_secret_leaks(data_dir, [out_json, out_md])
