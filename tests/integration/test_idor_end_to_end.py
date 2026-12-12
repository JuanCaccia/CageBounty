"""End-to-end integration tests for the three-control IDOR workflow (FR-03..FR-07, FR-09)."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest

from cagebounty.cli import main
from cagebounty.config.schema import FixtureContract, TestCase
from cagebounty.evidence.hashing import verify_evidence_record
from cagebounty.evidence.models import ControlType, RunState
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

_TOKEN_A = "synth-e2e-token-alpha-9876"
_TOKEN_B = "synth-e2e-token-bravo-5432"
_MARKER_A = "SYNTH_E2E_MARKER_ALPHA_001"
_MARKER_B = "SYNTH_E2E_MARKER_BRAVO_002"


def _make_test_case(port: int, *, max_response_bytes: int = 65536) -> TestCase:
    return TestCase.model_validate(
        {
            "schema_version": 1,
            "name": "Local E2E IDOR test",
            "target_origin": f"http://127.0.0.1:{port}",
            "allowed_paths": ["/api/v1/resources/{resource_id}"],
            "resource_path_template": "/api/v1/resources/{resource_id}",
            "allowed_methods": ["GET"],
            "identity_a_ref": "CB_E2E_TOKEN_A",
            "identity_b_ref": "CB_E2E_TOKEN_B",
            "resource_a_id": "resource-a",
            "resource_b_id": "resource-b",
            "negative_resource_id": "resource-nonexistent",
            "marker_a": _MARKER_A,
            "marker_b": _MARKER_B,
            "fixture_contract": FixtureContract(
                max_response_bytes=max_response_bytes
            ).model_dump(),
        }
    )


def _make_mock_config(
    *,
    mode: MockMode,
    fault_mode: FaultMode = FaultMode.NONE,
    delay_seconds: float = 0.0,
    oversized_bytes: int = 32 * 1024,
) -> MockTargetConfig:
    return MockTargetConfig(
        mode=mode,
        token_a=_TOKEN_A,
        token_b=_TOKEN_B,
        resource_a_id="resource-a",
        resource_b_id="resource-b",
        marker_a=_MARKER_A,
        marker_b=_MARKER_B,
        port=0,
        fault_mode=fault_mode,
        delay_seconds=delay_seconds,
        oversized_bytes=oversized_bytes,
    )


def _assert_no_secrets_in_result(result: Any) -> None:
    serialized = json.dumps(
        {
            "run": result.run.model_dump(mode="json"),
            "verdict": result.verdict.model_dump(mode="json"),
            "records": [item.record.model_dump(mode="json") for item in result.evidence_items],
        }
    )
    assert _TOKEN_A not in serialized
    assert _TOKEN_B not in serialized
    for item in result.evidence_items:
        assert item.record.request_headers_redacted.get("authorization") == "[REDACTED]"
        if item.body_bytes is not None:
            assert _TOKEN_A.encode("utf-8") not in item.body_bytes
            assert _TOKEN_B.encode("utf-8") not in item.body_bytes


def test_e2e_secure_fixture_produces_disproven_with_verified_redacted_evidence() -> None:
    cfg = _make_mock_config(mode=MockMode.SECURE)
    env = {"CB_E2E_TOKEN_A": _TOKEN_A, "CB_E2E_TOKEN_B": _TOKEN_B}
    with LocalMockServer(cfg) as server:
        tc = _make_test_case(server.port)
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with HttpxTransport(scope_policy=policy) as transport:
            orchestrator = IdorOrchestrator(scope_policy=policy, transport=transport)
            result = orchestrator.execute(tc, env=env)

        assert server.request_count == 3

    assert result.run.state is RunState.EVALUATED
    assert result.run.final_verdict is VerdictStatus.DISPROVEN
    assert result.verdict.status is VerdictStatus.DISPROVEN
    assert result.verdict.rule_id == "IDOR-DISPROVEN-001"
    assert len(result.evidence_items) == 3
    assert [i.record.control_type for i in result.evidence_items] == [
        ControlType.POSITIVE,
        ControlType.NEGATIVE,
        ControlType.CROSS_IDENTITY,
    ]
    for item in result.evidence_items:
        assert verify_evidence_record(item.record, body_bytes=item.body_bytes)
    _assert_no_secrets_in_result(result)


def test_e2e_vulnerable_fixture_produces_confirmed_with_exact_marker_b() -> None:
    cfg = _make_mock_config(mode=MockMode.VULNERABLE_IDOR)
    env = {"CB_E2E_TOKEN_A": _TOKEN_A, "CB_E2E_TOKEN_B": _TOKEN_B}
    with LocalMockServer(cfg) as server:
        tc = _make_test_case(server.port)
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with HttpxTransport(scope_policy=policy) as transport:
            orchestrator = IdorOrchestrator(scope_policy=policy, transport=transport)
            result = orchestrator.execute(tc, env=env)

        assert server.request_count == 3

    assert result.run.state is RunState.EVALUATED
    assert result.run.final_verdict is VerdictStatus.CONFIRMED
    assert result.verdict.status is VerdictStatus.CONFIRMED
    assert result.verdict.rule_id == "IDOR-CONFIRMED-001"
    for item in result.evidence_items:
        assert verify_evidence_record(item.record, body_bytes=item.body_bytes)
    _assert_no_secrets_in_result(result)


def test_e2e_missing_identity_fails_closed_without_sending_requests() -> None:
    cfg = _make_mock_config(mode=MockMode.VULNERABLE_IDOR)
    with LocalMockServer(cfg) as server:
        tc = _make_test_case(server.port)
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with HttpxTransport(scope_policy=policy) as transport:
            orchestrator = IdorOrchestrator(scope_policy=policy, transport=transport)
            result = orchestrator.execute(tc, env={"CB_E2E_TOKEN_A": _TOKEN_A})

        assert server.request_count == 0

    assert result.run.state is RunState.FAILED
    assert result.run.final_verdict is VerdictStatus.UNRESOLVED
    assert result.verdict.status is VerdictStatus.UNRESOLVED
    assert result.evidence_items == ()


def test_e2e_timeout_produces_incomplete_unresolved_with_error_evidence() -> None:
    cfg = _make_mock_config(
        mode=MockMode.VULNERABLE_IDOR,
        fault_mode=FaultMode.DELAY,
        delay_seconds=0.7,
    )
    env = {"CB_E2E_TOKEN_A": _TOKEN_A, "CB_E2E_TOKEN_B": _TOKEN_B}
    with LocalMockServer(cfg) as server:
        tc = _make_test_case(server.port)
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        limits = TransportLimits(read_timeout=0.15)
        with HttpxTransport(scope_policy=policy, limits=limits) as transport:
            orchestrator = IdorOrchestrator(scope_policy=policy, transport=transport)
            result = orchestrator.execute(tc, env=env)

        assert server.request_count == 3

    assert result.run.state is RunState.INCOMPLETE
    assert result.run.final_verdict is VerdictStatus.UNRESOLVED
    assert result.verdict.status is VerdictStatus.UNRESOLVED
    cross = result.evidence_items[2]
    assert cross.record.control_type is ControlType.CROSS_IDENTITY
    assert cross.record.transport_error is not None
    assert verify_evidence_record(cross.record, body_bytes=cross.body_bytes)
    _assert_no_secrets_in_result(result)


@pytest.mark.parametrize(
    "fault_mode",
    [
        FaultMode.REDIRECT,
        FaultMode.MALFORMED_JSON,
        FaultMode.OFF_CONTRACT_MARKER,
        FaultMode.GENERIC_200_NO_MARKER,
    ],
)
def test_e2e_ambiguous_or_fault_responses_always_yield_unresolved(
    fault_mode: FaultMode,
) -> None:
    cfg = _make_mock_config(mode=MockMode.VULNERABLE_IDOR, fault_mode=fault_mode)
    env = {"CB_E2E_TOKEN_A": _TOKEN_A, "CB_E2E_TOKEN_B": _TOKEN_B}
    with LocalMockServer(cfg) as server:
        tc = _make_test_case(server.port)
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with HttpxTransport(scope_policy=policy) as transport:
            orchestrator = IdorOrchestrator(scope_policy=policy, transport=transport)
            result = orchestrator.execute(tc, env=env)

        assert server.request_count == 3

    assert result.verdict.status is VerdictStatus.UNRESOLVED
    assert result.run.final_verdict is VerdictStatus.UNRESOLVED
    for item in result.evidence_items:
        assert verify_evidence_record(item.record, body_bytes=item.body_bytes)
    _assert_no_secrets_in_result(result)


def test_e2e_oversized_response_is_truncated_and_forces_unresolved() -> None:
    cfg = _make_mock_config(
        mode=MockMode.VULNERABLE_IDOR,
        fault_mode=FaultMode.OVERSIZED,
        oversized_bytes=16 * 1024,
    )
    env = {"CB_E2E_TOKEN_A": _TOKEN_A, "CB_E2E_TOKEN_B": _TOKEN_B}
    with LocalMockServer(cfg) as server:
        tc = _make_test_case(server.port, max_response_bytes=4096)
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        limits = TransportLimits(max_response_bytes=4096)
        with HttpxTransport(scope_policy=policy, limits=limits) as transport:
            orchestrator = IdorOrchestrator(scope_policy=policy, transport=transport)
            result = orchestrator.execute(tc, env=env)

    assert result.run.state is RunState.INCOMPLETE
    assert result.verdict.status is VerdictStatus.UNRESOLVED
    cross = result.evidence_items[2]
    assert cross.record.response_truncated is True
    assert cross.body_bytes is None
    assert cross.record.response_body_digest is None
    assert verify_evidence_record(cross.record, body_bytes=cross.body_bytes)


def test_e2e_reflected_secret_is_redacted_before_hashing_and_verification() -> None:
    cfg = _make_mock_config(
        mode=MockMode.SECURE,
        fault_mode=FaultMode.REFLECT_CREDENTIAL,
    )
    env = {"CB_E2E_TOKEN_A": _TOKEN_A, "CB_E2E_TOKEN_B": _TOKEN_B}
    with LocalMockServer(cfg) as server:
        tc = _make_test_case(server.port)
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with HttpxTransport(scope_policy=policy) as transport:
            orchestrator = IdorOrchestrator(scope_policy=policy, transport=transport)
            result = orchestrator.execute(tc, env=env)

    assert result.verdict.status is VerdictStatus.DISPROVEN
    cross = result.evidence_items[2]
    assert cross.record.response_headers_redacted.get("x-debug-secret") == "[REDACTED]"
    assert cross.body_bytes is not None
    assert b"[REDACTED]" in cross.body_bytes
    assert verify_evidence_record(cross.record, body_bytes=cross.body_bytes)
    _assert_no_secrets_in_result(result)


def test_e2e_policy_rejection_prevents_transport_invocation() -> None:
    class _SpyTransport:
        def __init__(self) -> None:
            self.calls = 0

        def send(self, authorized_request: AuthorizedRequest) -> TransportResponse:
            self.calls += 1
            raise AssertionError("Transport.send must never be called after policy rejection")

        def close(self) -> None:
            return

    tc = _make_test_case(8765)
    # Runtime policy authorizes a DIFFERENT port than the test case claims.
    policy = ScopePolicy(
        authorized_port=9999,
        allowed_paths=("/api/v1/resources/{resource_id}",),
    )
    spy = _SpyTransport()
    orchestrator = IdorOrchestrator(scope_policy=policy, transport=spy)
    result = orchestrator.execute(
        tc, env={"CB_E2E_TOKEN_A": _TOKEN_A, "CB_E2E_TOKEN_B": _TOKEN_B}
    )

    assert spy.calls == 0
    assert result.run.state is RunState.REJECTED_BY_POLICY
    assert result.verdict.status is VerdictStatus.UNRESOLVED


def _reserve_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_cli_run_with_bundled_mock_modes_and_port_authorization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    port = _reserve_free_loopback_port()
    config_file = tmp_path / "e2e_case.json"
    assert main(["init", "--output", str(config_file), "--port", str(port)]) == 0
    capsys.readouterr()

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", _TOKEN_A)
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", _TOKEN_B)

    # Without --authorized-port or --mock-mode -> fail closed (exit 2)
    assert main(["run", "--config", str(config_file)]) == 2
    err = capsys.readouterr().err
    assert f"Selected local target: http://127.0.0.1:{port}" in err

    # Bundled secure mode -> exit 0, DISPROVEN, no secrets printed
    assert main(["run", "--config", str(config_file), "--mock-mode", "secure"]) == 0
    captured = capsys.readouterr()
    assert "DISPROVEN" in captured.out
    assert _TOKEN_A not in captured.out and _TOKEN_A not in captured.err
    assert _TOKEN_B not in captured.out and _TOKEN_B not in captured.err

    # Bundled vulnerable mode -> exit 0, CONFIRMED, no secrets printed
    assert main(["run", "--config", str(config_file), "--mock-mode", "vulnerable"]) == 0
    captured = capsys.readouterr()
    assert "CONFIRMED" in captured.out
    assert _TOKEN_A not in captured.out and _TOKEN_A not in captured.err
    assert _TOKEN_B not in captured.out and _TOKEN_B not in captured.err

    # Wrong --authorized-port -> fail closed (exit 2)
    wrong_port = port + 1 if port < 65535 else port - 1
    assert main(["run", "--config", str(config_file), "--authorized-port", str(wrong_port)]) == 2
    captured = capsys.readouterr()
    assert "policy" in captured.err.lower() or "port" in captured.err.lower()


def test_e2e_reflected_secret_in_header_name_is_redacted() -> None:
    cfg = _make_mock_config(
        mode=MockMode.SECURE,
        fault_mode=FaultMode.REFLECT_CREDENTIAL,
    )
    env = {"CB_E2E_TOKEN_A": _TOKEN_A, "CB_E2E_TOKEN_B": _TOKEN_B}
    with LocalMockServer(cfg) as server:
        tc = _make_test_case(server.port)
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with HttpxTransport(scope_policy=policy) as transport:
            result = IdorOrchestrator(scope_policy=policy, transport=transport).execute(tc, env=env)

    cross = result.evidence_items[2]
    assert all(_TOKEN_A not in k for k in cross.record.response_headers_redacted)
    assert "x-echo-[redacted]" in cross.record.response_headers_redacted
    _assert_no_secrets_in_result(result)


def test_e2e_out_of_range_status_fails_closed_without_crashing() -> None:
    cfg = _make_mock_config(
        mode=MockMode.VULNERABLE_IDOR,
        fault_mode=FaultMode.OUT_OF_RANGE_STATUS,
    )
    env = {"CB_E2E_TOKEN_A": _TOKEN_A, "CB_E2E_TOKEN_B": _TOKEN_B}
    with LocalMockServer(cfg) as server:
        tc = _make_test_case(server.port)
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with HttpxTransport(scope_policy=policy) as transport:
            result = IdorOrchestrator(scope_policy=policy, transport=transport).execute(tc, env=env)

    assert result.run.state is RunState.INCOMPLETE
    assert result.verdict.status is VerdictStatus.UNRESOLVED
    assert result.evidence_items[2].record.transport_error is not None
    assert verify_evidence_record(
        result.evidence_items[2].record, body_bytes=result.evidence_items[2].body_bytes
    )


def test_e2e_public_host_in_orchestrator_blocked_with_zero_dns_and_zero_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _no_dns(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("DNS resolution must never be invoked for public hosts")

    monkeypatch.setattr(socket, "getaddrinfo", _no_dns)

    class _SpyTransport:
        calls = 0

        def send(self, authorized_request: AuthorizedRequest) -> TransportResponse:
            self.calls += 1
            raise AssertionError("Transport.send must never be called for public hosts")

        def close(self) -> None:
            return

    # Bypass Pydantic field validation via model_construct to prove orchestrator+ScopeGuard defense.
    base_tc = _make_test_case(8765)
    public_tc = TestCase.model_construct(
        **{
            **base_tc.model_dump(),
            "fixture_contract": base_tc.fixture_contract,
            "target_origin": "http://example.com:8765",
        }
    )
    policy = ScopePolicy(authorized_port=8765, allowed_paths=("/api/v1/resources/{resource_id}",))
    spy = _SpyTransport()
    result = IdorOrchestrator(scope_policy=policy, transport=spy).execute(
        public_tc, env={"CB_E2E_TOKEN_A": _TOKEN_A, "CB_E2E_TOKEN_B": _TOKEN_B}
    )
    assert spy.calls == 0
    assert result.run.state is RunState.REJECTED_BY_POLICY
    assert result.verdict.status is VerdictStatus.UNRESOLVED


@pytest.mark.parametrize(
    "bad_env",
    [
        {},
        {"CB_E2E_TOKEN_A": _TOKEN_A},
        {"CB_E2E_TOKEN_B": _TOKEN_B},
        {"CB_E2E_TOKEN_A": _TOKEN_A, "CB_E2E_TOKEN_B": _TOKEN_A},
        {"CB_E2E_TOKEN_A": "tok-non-ascii-\u00e9", "CB_E2E_TOKEN_B": _TOKEN_B},
    ],
)
def test_e2e_identity_preflight_matrix_fails_closed(bad_env: dict[str, str]) -> None:
    cfg = _make_mock_config(mode=MockMode.VULNERABLE_IDOR)
    with LocalMockServer(cfg) as server:
        tc = _make_test_case(server.port)
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with HttpxTransport(scope_policy=policy) as transport:
            result = IdorOrchestrator(scope_policy=policy, transport=transport).execute(
                tc, env=bad_env
            )
        assert server.request_count == 0

    assert result.run.state is RunState.FAILED
    assert result.verdict.status is VerdictStatus.UNRESOLVED
    assert _TOKEN_A not in (result.run.failure_reason or "")
    assert _TOKEN_B not in (result.run.failure_reason or "")


def test_e2e_invalid_positive_control_never_confirms_vulnerable_target() -> None:
    cfg = _make_mock_config(mode=MockMode.VULNERABLE_IDOR)
    # Supply wrong marker_a in TestCase so positive control fails even though target is vulnerable.
    with LocalMockServer(cfg) as server:
        tc = _make_test_case(server.port).model_copy(
            update={"marker_a": "WRONG_EXPECTED_MARKER_A"}
        )
        policy = ScopePolicy.from_test_case(tc, authorized_mock_port=server.port)
        with HttpxTransport(scope_policy=policy) as transport:
            result = IdorOrchestrator(scope_policy=policy, transport=transport).execute(
                tc, env={"CB_E2E_TOKEN_A": _TOKEN_A, "CB_E2E_TOKEN_B": _TOKEN_B}
            )

    assert result.run.state is RunState.EVALUATED
    assert result.verdict.status is VerdictStatus.UNRESOLVED
    assert "POSITIVE_CONTROL_INVALID" in result.verdict.reason_codes


def test_e2e_connection_refused_and_cli_authorized_port_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", _TOKEN_A)
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", _TOKEN_B)

    # 1. Connection refused on unbound authorized port -> INCOMPLETE + UNRESOLVED + CLI exit 1
    unused_port = _reserve_free_loopback_port()
    unbound_cfg = tmp_path / "unbound.json"
    assert main(["init", "--output", str(unbound_cfg), "--port", str(unused_port)]) == 0
    capsys.readouterr()
    assert (
        main(["run", "--config", str(unbound_cfg), "--authorized-port", str(unused_port)]) == 1
    )
    out = capsys.readouterr().out
    assert "INCOMPLETE" in out
    assert "UNRESOLVED" in out

    # 2. Matching --authorized-port against already-running SECURE and VULNERABLE mocks
    for mode, expected_verdict in (
        (MockMode.SECURE, "DISPROVEN"),
        (MockMode.VULNERABLE_IDOR, "CONFIRMED"),
    ):
        mock_cfg = MockTargetConfig(
            mode=mode,
            token_a=_TOKEN_A,
            token_b=_TOKEN_B,
            resource_a_id="resource-a",
            resource_b_id="resource-b",
            marker_a="SYNTH_MARKER_A_REPLACE_ME",
            marker_b="SYNTH_MARKER_B_REPLACE_ME",
            port=0,
        )
        with LocalMockServer(mock_cfg) as server:
            cfg_path = tmp_path / f"live_{mode.value.lower()}.json"
            assert main(["init", "--output", str(cfg_path), "--port", str(server.port)]) == 0
            capsys.readouterr()
            assert (
                main(
                    ["run", "--config", str(cfg_path), "--authorized-port", str(server.port)]
                )
                == 0
            )
            captured = capsys.readouterr()
            assert expected_verdict in captured.out
            assert _TOKEN_A not in captured.out and _TOKEN_B not in captured.out

    # 3. Missing credentials with --mock-mode fails closed (exit 2)
    monkeypatch.delenv("CAGEBOUNTY_TOKEN_B", raising=False)
    assert main(["run", "--config", str(unbound_cfg), "--mock-mode", "secure"]) == 2


def test_run_record_rejects_confirmed_verdict_on_failed_or_incomplete_state() -> None:
    from datetime import UTC, datetime
    from uuid import uuid4

    from cagebounty.evidence.models import RunRecord

    for bad_state in (RunState.FAILED, RunState.INCOMPLETE, RunState.REJECTED_BY_POLICY):
        with pytest.raises(ValueError):
            RunRecord(
                test_case_id=uuid4(),
                state=bad_state,
                started_at=datetime.now(UTC),
                software_version="0.1.0",
                config_digest="0" * 64,
                final_verdict=VerdictStatus.CONFIRMED,
            )
