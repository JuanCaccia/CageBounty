"""Unit, security, HAR drafting, and E2E tests for Phase 9.5: GraphQL support."""

from __future__ import annotations

import json
import socket
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from cagebounty.authoring.capture_import import (
    import_capture_drafts,
    import_dual_capture_drafts,
)
from cagebounty.cli import main as cli_main
from cagebounty.config.authoring import build_test_case_template
from cagebounty.config.graphql import GraphqlFieldAuthContract, GraphqlOperation
from cagebounty.evidence.hashing import create_evidence_record, sha256_bytes
from cagebounty.evidence.models import ControlType
from cagebounty.verification.idor import EvidenceItem, IdorVerifier
from cagebounty.verification.verdicts import VerdictStatus


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_graphql_operation_mutation_double_opt_in_and_bidi_guards() -> None:
    # Mutation disguised as query -> rejected
    with pytest.raises(ValueError, match="mutation"):
        GraphqlOperation(
            operation_type="query",
            operation_name="ResetCanary",
            query="mutation ResetCanary { resetCanary { ok } }",
        )

    # Mutation without allow_mutation + attestation -> rejected
    with pytest.raises(ValueError, match="double opt-in"):
        GraphqlOperation(
            operation_type="mutation",
            operation_name="ResetCanary",
            query="mutation ResetCanary { resetCanary { ok } }",
        )

    # Mutation with allow_mutation=True but missing attestation -> rejected
    with pytest.raises(ValueError, match="double opt-in"):
        GraphqlOperation(
            operation_type="mutation",
            operation_name="ResetCanary",
            query="mutation ResetCanary { resetCanary { ok } }",
            allow_mutation=True,
        )

    # Mutation with explicit double opt-in -> accepted
    mut = GraphqlOperation(
        operation_type="mutation",
        operation_name="ResetCanary",
        query="mutation ResetCanary {\n  resetCanary { ok }\n}",
        allow_mutation=True,
        canary_resource_attestation="Isolated local canary GraphQL mutation only",
    )
    assert mut.operation_type == "mutation"

    # BiDi override characters rejected even in multiline query
    with pytest.raises(ValueError, match="control or BiDi"):
        GraphqlOperation(
            operation_type="query",
            operation_name="GetOrder",
            query="query GetOrder {\n  order { \u202e secret }\n}",
        )

    # Schema v1 rejects GraphQL options
    with pytest.raises(ValueError, match="schema_version"):
        build_test_case_template(
            path_template="/graphql",
            method="POST",
            schema_version=1,
            graphql_operation=GraphqlOperation(
                operation_name="GetOrder",
                query="query GetOrder($id: ID!) { order(id: $id) { id secret } }",
                variables_template={"id": "{resource_id}"},
            ),
        )


def test_graphql_bola_e2e_confirmed_disproven_and_fail_closed_bad_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", "synth-gql-token-alpha-9501")
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", "synth-gql-token-bravo-9502")

    port = _free_port()
    cfg_path = tmp_path / "gql-order.json"
    data_dir = tmp_path / "gql-data"

    query = "query GetOrder($id: ID!) {\n  order(id: $id) {\n    id\n    secret\n  }\n}"
    assert (
        cli_main(
            [
                "init",
                "--output",
                str(cfg_path),
                "--port",
                str(port),
                "--path-template",
                "/graphql",
                "--graphql-operation-name",
                "GetOrder",
                "--graphql-query",
                query,
                "--graphql-variables",
                '{"id": "{resource_id}"}',
                "--marker-json-path",
                "data.order.secret",
                "--resource-id-json-path",
                "data.order.id",
                "--generate-markers",
                "--force",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # 1. Vulnerable mode (even with partial sibling error!) -> CONFIRMED (GQL-IDOR-CONFIRMED-001)
    assert (
        cli_main(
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
    vuln_out = capsys.readouterr().out
    assert "CONFIRMED" in vuln_out
    assert "GQL-IDOR-CONFIRMED-001" in vuln_out

    # 2. Secure field-level authz (200 data.order.secret=null + FORBIDDEN error) -> DISPROVEN
    assert (
        cli_main(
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
    sec_out = capsys.readouterr().out
    assert "DISPROVEN" in sec_out
    assert "GQL-IDOR-DISPROVEN-FIELD-001" in sec_out

    # 3. Broken query (BAD_USER_INPUT) must fail closed to UNRESOLVED, never false DISPROVEN
    bad_port = _free_port()
    bad_cfg = tmp_path / "gql-bad.json"
    assert (
        cli_main(
            [
                "init",
                "--output",
                str(bad_cfg),
                "--port",
                str(bad_port),
                "--path-template",
                "/graphql",
                "--graphql-operation-name",
                "GetOrder",
                "--graphql-query",
                "query GetOrder($id: ID!) { order(id: $id) { INVALID_FIELD } }",
                "--graphql-variables",
                '{"id": "{resource_id}"}',
                "--marker-json-path",
                "data.order.secret",
                "--resource-id-json-path",
                "data.order.id",
                "--generate-markers",
                "--force",
            ]
        )
        == 0
    )
    capsys.readouterr()
    rc = cli_main(
        [
            "--data-dir",
            str(data_dir),
            "run",
            "--config",
            str(bad_cfg),
            "--mock-mode",
            "secure",
        ]
    )
    assert rc == 0
    bad_out = capsys.readouterr().out
    assert "Verdict       : UNRESOLVED" in bad_out
    assert "IDOR-UNRESOLVED-POSITIVE-CONTROL" in bad_out


def test_graphql_off_contract_leak_in_errors_and_bad_user_input_cross_fail_closed() -> None:
    op = GraphqlOperation(
        operation_name="GetOrder",
        query="query GetOrder($id: ID!) { order(id: $id) { id secret } }",
        variables_template={"id": "{resource_id}"},
    )
    tc = build_test_case_template(
        port=8765,
        path_template="/graphql",
        method="POST",
        marker_json_path="data.order.secret",
        resource_id_json_path="data.order.id",
        marker_a="SYNTH_GQL_MARKER_A_001",
        marker_b="SYNTH_GQL_MARKER_B_002",
        graphql_operation=op,
        graphql_contract=GraphqlFieldAuthContract(require_matching_error_path=True),
    )
    run_id = uuid4()
    from cagebounty.config.schema import render_request_body_bytes

    def _ev(seq: int, ctrl: ControlType, rid: str, payload: dict[str, object]) -> EvidenceItem:
        assert tc.request_body_template is not None
        req_digest = sha256_bytes(render_request_body_bytes(tc.request_body_template, rid))
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        rec = create_evidence_record(
            run_id=run_id,
            sequence_number=seq,
            control_type=ctrl,
            request_method="POST",
            request_url_redacted="http://127.0.0.1:8765/graphql",
            request_headers_redacted={},
            request_body_digest=req_digest,
            response_status=200,
            response_headers_redacted={"content-type": "application/json"},
            response_body_location=None,
            response_body_bytes=body,
            response_truncated=False,
            started_at=datetime.now(UTC),
            duration_ms=4,
            transport_error=None,
        )
        return EvidenceItem(record=rec, body_bytes=body)

    pos = _ev(
        1,
        ControlType.POSITIVE,
        tc.resource_a_id,
        {"data": {"order": {"id": tc.resource_a_id, "secret": tc.marker_a}}},
    )
    neg = _ev(
        2,
        ControlType.NEGATIVE,
        tc.negative_resource_id,
        {
            "data": {"order": None},
            "errors": [{"message": "not found", "extensions": {"code": "NOT_FOUND"}}],
        },
    )

    # 1. marker_b leaked inside errors[].message -> MUST be UNRESOLVED, never DISPROVEN
    cross_leak = _ev(
        3,
        ControlType.CROSS_IDENTITY,
        tc.resource_b_id,
        {
            "data": {"order": {"id": tc.resource_b_id, "secret": None}},
            "errors": [
                {
                    "message": f"Denied secret={tc.marker_b}",
                    "path": ["order", "secret"],
                    "extensions": {"code": "FORBIDDEN"},
                }
            ],
        },
    )
    v_leak = IdorVerifier().evaluate(run_id, tc, (pos, neg, cross_leak))
    assert v_leak.status is VerdictStatus.UNRESOLVED
    assert v_leak.rule_id == "IDOR-UNRESOLVED-OFF-CONTRACT-MARKER"

    # 2. BAD_USER_INPUT on cross-identity -> fail closed GQL-IDOR-UNRESOLVED-QUERY-ERROR
    cross_bad = _ev(
        3,
        ControlType.CROSS_IDENTITY,
        tc.resource_b_id,
        {
            "data": {"order": None},
            "errors": [{"message": "bad variable", "extensions": {"code": "BAD_USER_INPUT"}}],
        },
    )
    v_bad = IdorVerifier().evaluate(run_id, tc, (pos, neg, cross_bad))
    assert v_bad.status is VerdictStatus.UNRESOLVED
    assert v_bad.rule_id == "GQL-IDOR-UNRESOLVED-QUERY-ERROR"


def test_graphql_bfla_query_and_opt_in_mutation_e2e(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("CAGEBOUNTY_ADMIN_TOKEN", "synth-gql-admin-9501")
    monkeypatch.setenv("CAGEBOUNTY_MEMBER_TOKEN", "synth-gql-member-9502")

    # 1. GraphQL BFLA query (AdminAuditSummary)
    q_port = _free_port()
    q_cfg = tmp_path / "bfla-gql-query.json"
    assert (
        cli_main(
            [
                "bfla-init",
                "--output",
                str(q_cfg),
                "--port",
                str(q_port),
                "--operation-path",
                "/graphql",
                "--graphql-operation-name",
                "AdminAuditSummary",
                "--graphql-query",
                "query AdminAuditSummary { adminAudit { marker } }",
                "--marker-path",
                "data.adminAudit.marker",
                "--force",
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert cli_main(["bfla-run", "--config", str(q_cfg), "--mock-mode", "vulnerable"]) == 0
    assert "GQL-BFLA-CONFIRMED-001" in capsys.readouterr().out

    assert cli_main(["bfla-run", "--config", str(q_cfg), "--mock-mode", "secure"]) == 0
    assert "GQL-BFLA-DISPROVEN-FIELD-001" in capsys.readouterr().out

    # 2. GraphQL BFLA opt-in mutation (AdminResetCanary)
    m_port = _free_port()
    m_cfg = tmp_path / "bfla-gql-mut.json"
    assert (
        cli_main(
            [
                "bfla-init",
                "--output",
                str(m_cfg),
                "--port",
                str(m_port),
                "--operation-path",
                "/graphql",
                "--graphql-operation-name",
                "AdminResetCanary",
                "--graphql-query",
                "mutation AdminResetCanary { adminResetCanary { marker } }",
                "--graphql-mutation",
                "--canary-attestation",
                "Isolated synthetic local GraphQL canary mutation only",
                "--marker-path",
                "data.adminResetCanary.marker",
                "--force",
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert cli_main(["bfla-run", "--config", str(m_cfg), "--mock-mode", "vulnerable"]) == 0
    assert "GQL-BFLA-CONFIRMED-001" in capsys.readouterr().out

    assert cli_main(["bfla-run", "--config", str(m_cfg), "--mock-mode", "secure"]) == 0
    assert "GQL-BFLA-DISPROVEN-FIELD-001" in capsys.readouterr().out


def test_graphql_har_drafting_deduplicates_by_operation_name_and_skips_mutations(
    tmp_path: Path,
) -> None:
    secret_a = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sigA9501"
    secret_b = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.sigB9502"

    def _entry(auth: str, req_body: dict[str, object], resp_body: dict[str, object]) -> dict:
        return {
            "request": {
                "method": "POST",
                "url": "https://shop.example.test/graphql",
                "headers": [
                    {"name": "Authorization", "value": auth},
                    {"name": "Content-Type", "value": "application/json"},
                ],
                "postData": {
                    "mimeType": "application/json",
                    "text": json.dumps(req_body),
                },
            },
            "response": {
                "status": 200,
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {"text": json.dumps(resp_body)},
            },
        }

    har_a = tmp_path / "gql-a.har"
    har_a.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        _entry(
                            secret_a,
                            {
                                "operationName": "GetOrder",
                                "query": "query GetOrder($id: ID!) { order(id: $id) { id note } }",
                                "variables": {"id": "101"},
                            },
                            {"data": {"order": {"id": "101", "note": "alice-private-order"}}},
                        ),
                        _entry(
                            secret_a,
                            {
                                "operationName": "GetInvoice",
                                "query": (
                                    "query GetInvoice($id: ID!) { invoice(id: $id) { id memo } }"
                                ),
                                "variables": {"id": "501"},
                            },
                            {"data": {"invoice": {"id": "501", "memo": "alice-private-invoice"}}},
                        ),
                        _entry(
                            secret_a,
                            {
                                "operationName": "DeleteOrder",
                                "query": "mutation DeleteOrder($id: ID!) { deleteOrder(id: $id) }",
                                "variables": {"id": "101"},
                            },
                            {"data": {"deleteOrder": True}},
                        ),
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    har_b = tmp_path / "gql-b.har"
    har_b.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        _entry(
                            secret_b,
                            {
                                "operationName": "GetOrder",
                                "query": "query GetOrder($id: ID!) { order(id: $id) { id note } }",
                                "variables": {"id": "202"},
                            },
                            {"data": {"order": {"id": "202", "note": "bob-private-order"}}},
                        ),
                        _entry(
                            secret_b,
                            {
                                "operationName": "GetInvoice",
                                "query": (
                                    "query GetInvoice($id: ID!) { invoice(id: $id) { id memo } }"
                                ),
                                "variables": {"id": "602"},
                            },
                            {"data": {"invoice": {"id": "602", "memo": "bob-private-invoice"}}},
                        ),
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    # Single-HAR: 2 distinct GraphQL query drafts, 1 skipped mutation
    single = import_capture_drafts(har_a, target_port=8765)
    assert len(single.drafts) == 2
    assert single.skip_reasons.get("graphql_mutation_requires_opt_in") == 1
    op_names = [
        d.test_case.graphql_operation.operation_name
        for d in single.drafts
        if d.test_case.graphql_operation is not None
    ]
    assert op_names == ["GetOrder", "GetInvoice"]

    # Dual-HAR A/B diff: auto-pairs IDs per GraphQL operation and never persists secrets/PII
    dual = import_dual_capture_drafts(har_a, har_b, target_port=8765)
    assert len(dual.drafts) == 2
    assert dual.skip_reasons.get("graphql_mutation_requires_opt_in") == 1
    assert dual.drafts[0].test_case.resource_a_id == "101"
    assert dual.drafts[0].test_case.resource_b_id == "202"
    assert dual.drafts[0].test_case.fixture_contract.marker_json_path == ("data", "order", "note")
    assert dual.drafts[1].test_case.resource_a_id == "501"
    assert dual.drafts[1].test_case.resource_b_id == "602"
    assert dual.drafts[1].test_case.fixture_contract.marker_json_path == ("data", "invoice", "memo")

    dumped = json.dumps([d.model_dump(mode="json") for d in dual.drafts])
    assert "sigA9501" not in dumped
    assert "sigB9502" not in dumped
    assert "alice-private-order" not in dumped
    assert "bob-private-invoice" not in dumped
