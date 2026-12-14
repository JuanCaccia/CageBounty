"""Adversarial security and integration tests for Phase 8 seven-point live gate (ADR-0011)."""

from __future__ import annotations

import json
import socket
import ssl
import subprocess
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from cagebounty.cli import main
from cagebounty.config.schema import TestCase
from cagebounty.evidence.models import RunState
from cagebounty.evidence.store import EvidenceStore
from cagebounty.policy.audit_log import AuditLog, EmergencyStopController, verify_audit_log
from cagebounty.policy.live_scope import (
    AuthorizedProgramPolicy,
    LiveScopePolicy,
    build_program_policy_template,
    is_public_routable_ip,
)
from cagebounty.policy.program_scope import ProgramScopeReference
from cagebounty.policy.scope import AuthorizedRequest, PolicyViolation, RequestIntent, ScopePolicy
from cagebounty.transport.live_httpx_transport import LiveHttpxTransport, _verify_pinned_peer
from cagebounty.verification.verdicts import VerdictStatus
from cagebounty.workflow.live_runner import build_dry_run_plan, execute_live_session

_TOK_A = "synth-live-secret-alpha-001"
_TOK_B = "synth-live-secret-bravo-002"
_MARK_A = "SYNTH_LIVE_MARKER_ALPHA_001"
_MARK_B = "SYNTH_LIVE_MARKER_BRAVO_002"


def _make_live_case(
    origin: str = "https://api.target.example",
    path_template: str = "/api/v1/resources/{resource_id}",
) -> TestCase:
    return TestCase.model_validate(
        {
            "schema_version": 3,
            "target_mode": "live",
            "name": "Authorized Live BOLA Check",
            "target_origin": origin,
            "allowed_paths": [path_template],
            "resource_path_template": path_template,
            "allowed_methods": ["GET"],
            "identity_a_ref": "CAGEBOUNTY_TOKEN_A",
            "identity_b_ref": "CAGEBOUNTY_TOKEN_B",
            "resource_a_id": "res-a-001",
            "resource_b_id": "res-b-002",
            "negative_resource_id": "res-nonexistent-999",
            "marker_a": _MARK_A,
            "marker_b": _MARK_B,
        }
    )


def _make_program_policy(
    origin: str = "https://api.target.example",
    in_prefixes: tuple[str, ...] = ("/api/v1/",),
    oos_hosts: tuple[str, ...] = ("admin.target.example", ".internal.example"),
    oos_prefixes: tuple[str, ...] = ("/api/v1/admin",),
    max_rpm: int = 10,
    max_per_run: int = 3,
) -> AuthorizedProgramPolicy:
    return AuthorizedProgramPolicy(
        program_name="Example Security Program",
        program_url="https://security.example.com/bounty",
        researcher_handle="researcher_01",
        authorization_statement=(
            "I am explicitly authorized under Example Security Program rules "
            "to run bounded non-destructive IDOR tests."
        ),
        authorized_at=datetime.now(UTC),
        in_scope_origins=(origin,),
        in_scope_path_prefixes=in_prefixes,
        out_of_scope_hosts=oos_hosts,
        out_of_scope_path_prefixes=oos_prefixes,
        max_requests_per_minute=max_rpm,
        max_requests_per_run=max_per_run,
        required_headers={
            "User-Agent": "CageBounty-Researcher/0.1 (researcher_01)",
            "X-Bug-Bounty": "researcher_01",
        },
    )


def test_gate1_and_gate2_reject_wildcards_http_ips_readonly_scope_and_oos_precedence() -> None:
    # Wildcard, plain HTTP, raw IP, localhost, .local, .internal all rejected
    for bad_origin in (
        "https://*.example.com",
        "http://api.target.example",
        "https://1.2.3.4",
        "https://127.0.0.1:8443",
        "https://localhost:8443",
        "https://api.local",
        "https://svc.internal",
        "https://user:pass@api.target.example",
        "https://api.target.example/path",
    ):
        with pytest.raises(ValueError):
            _make_program_policy(origin=bad_origin)

    # Read-only ProgramScopeReference from import-scope CANNOT be passed to LiveScopePolicy
    tc = _make_live_case()
    ro_ref = ProgramScopeReference(
        program_name="Read Only",
        source_format="text",
        source_digest="a" * 64,
        in_scope_assets=("https://api.target.example",),
    )
    with pytest.raises(PolicyViolation, match="AuthorizedProgramPolicy"):
        LiveScopePolicy(program_policy=ro_ref, test_case=tc)  # type: ignore[arg-type]

    # Local ScopePolicy refuses live TestCases
    with pytest.raises(PolicyViolation, match="target_mode='live'"):
        ScopePolicy.from_test_case(tc, authorized_mock_port=443)

    # Deny-wins out_of_scope_hosts overrides in_scope_origins
    oos_host_policy = _make_program_policy(
        origin="https://admin.target.example",
        oos_hosts=("admin.target.example",),
    )
    with pytest.raises(PolicyViolation, match="out_of_scope_hosts"):
        LiveScopePolicy(
            program_policy=oos_host_policy,
            test_case=_make_live_case(origin="https://admin.target.example"),
        )

    # Deny-wins out_of_scope_path_prefixes overrides in_scope_path_prefixes
    policy = _make_program_policy()
    admin_tc = _make_live_case(path_template="/api/v1/admin/{resource_id}")
    live_scope = LiveScopePolicy(
        program_policy=policy,
        test_case=admin_tc,
        dns_resolver=lambda _h, _p: ("93.184.216.34",),
    )
    with pytest.raises(PolicyViolation, match="out_of_scope"):
        live_scope.authorize(
            RequestIntent(method="GET", url="https://api.target.example/api/v1/admin/res-a-001")
        )


@pytest.mark.parametrize(
    "forbidden_ip",
    [
        "127.0.0.1",
        "127.0.0.2",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "not-an-ip",
    ],
)
def test_gate3_is_public_routable_ip_blocks_ssrf_and_metadata_ranges(forbidden_ip: str) -> None:
    assert is_public_routable_ip(forbidden_ip) is False


def test_gate3_public_ips_allowed_and_dns_rebinding_or_mixed_records_blocked() -> None:
    assert is_public_routable_ip("93.184.216.34") is True
    assert is_public_routable_ip("1.1.1.1") is True
    assert is_public_routable_ip("2606:2800:220:1:248:1893:25c8:1946") is True

    tc = _make_live_case()
    policy = _make_program_policy()

    # Mixed public + cloud metadata DNS response -> fail closed
    mixed_scope = LiveScopePolicy(
        program_policy=policy,
        test_case=tc,
        dns_resolver=lambda _h, _p: ("93.184.216.34", "169.254.169.254"),
    )
    with pytest.raises(PolicyViolation, match="non-public"):
        mixed_scope.authorize(
            RequestIntent(method="GET", url="https://api.target.example/api/v1/resources/res-a-001")
        )

    # DNS rebinding across sequential requests: 1st public -> allowed, 2nd rebinds -> blocked
    answers = iter([("93.184.216.34",), ("127.0.0.1",)])
    rebind_scope = LiveScopePolicy(
        program_policy=policy,
        test_case=tc,
        dns_resolver=lambda _h, _p: next(answers),
        sleeper=lambda _s: None,
    )
    first = rebind_scope.authorize(
        RequestIntent(method="GET", url="https://api.target.example/api/v1/resources/res-a-001")
    )
    assert first.pinned_ip == "93.184.216.34"
    assert ("X-Bug-Bounty", "researcher_01") in first.headers

    with pytest.raises(PolicyViolation, match="non-public"):
        rebind_scope.authorize(
            RequestIntent(method="GET", url="https://api.target.example/api/v1/resources/res-b-002")
        )

    # LiveHttpxTransport refuses ssl_context=False and mismatched peer IPs
    with pytest.raises(PolicyViolation, match="TLS"):
        LiveHttpxTransport(scope_policy=rebind_scope, ssl_context=False)
    with pytest.raises(PolicyViolation, match="pinned IP"):
        _verify_pinned_peer(
            ("169.254.169.254", 443),
            expected_ip="93.184.216.34",
            expected_port=443,
        )


def test_gate4_rate_limiting_and_max_requests_per_run() -> None:
    tc = _make_live_case()
    policy = _make_program_policy(max_rpm=12, max_per_run=3)  # min_interval = 5.0s
    sleeps: list[float] = []
    now_box = [100.0]

    def _clock() -> float:
        return now_box[0]

    def _sleep(sec: float) -> None:
        sleeps.append(sec)
        now_box[0] += sec

    scope = LiveScopePolicy(
        program_policy=policy,
        test_case=tc,
        dns_resolver=lambda _h, _p: ("93.184.216.34",),
        clock=_clock,
        sleeper=_sleep,
    )
    for rid in ("res-a-001", "res-nonexistent-999", "res-b-002"):
        scope.authorize(
            RequestIntent(method="GET", url=f"https://api.target.example/api/v1/resources/{rid}")
        )
    assert len(sleeps) == 2
    assert all(pytest.approx(5.0) == s for s in sleeps)

    # 4th request exceeds max_requests_per_run=3 -> fail closed
    with pytest.raises(PolicyViolation, match="ceiling exceeded"):
        scope.authorize(
            RequestIntent(method="GET", url="https://api.target.example/api/v1/resources/res-c-003")
        )


def test_gate5_and_gate6_dry_run_default_approval_emergency_stop_and_audit_chain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_dns(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Dry-run or unapproved live run must NEVER resolve DNS")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_dns)

    data_dir = tmp_path / "live_data"
    policy_path = tmp_path / "program_policy.json"
    case_path = tmp_path / "live_case.json"

    assert (
        main(
            [
                "init-program-policy",
                "--output",
                str(policy_path),
                "--program-name",
                "Acme Bounty",
                "--program-url",
                "https://acme.example/security",
                "--researcher-handle",
                "alice_sec",
                "--in-scope-origin",
                "https://api.target.example",
                "--in-scope-path-prefix",
                "/api/v1/",
            ]
        )
        == 0
    )
    # Write live_case.json WITHOUT id/created_at (hand-authored JSON) and verify stable digest
    raw_tc = _make_live_case().model_dump(mode="json", exclude={"id", "created_at"})
    case_path.write_text(json.dumps(raw_tc), encoding="utf-8")

    from cagebounty.config.loader import load_test_case
    from cagebounty.policy.live_scope import load_program_policy

    loaded_policy = load_program_policy(policy_path)
    plan_reload_1, _ = build_dry_run_plan(load_test_case(case_path), loaded_policy)
    plan_reload_2, _ = build_dry_run_plan(load_test_case(case_path), loaded_policy)
    assert plan_reload_1.plan_approval_digest == plan_reload_2.plan_approval_digest
    tc = load_test_case(case_path)

    # 1. Default run-live is zero-network dry-run (exit 0)
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "run-live",
                "--config",
                str(case_path),
                "--program-policy",
                str(policy_path),
            ]
        )
        == 0
    )

    # 2. --execute without --approve-plan or with wrong digest fails closed (exit 2)
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "run-live",
                "--config",
                str(case_path),
                "--program-policy",
                str(policy_path),
                "--execute",
                "--approve-plan",
                "0" * 64,
            ]
        )
        == 2
    )

    # 3. Audit log hash-chain verifies valid via CLI, and detects tampering!
    assert main(["--data-dir", str(data_dir), "audit-verify"]) == 0
    audit_path = data_dir / "audit.jsonl"
    assert verify_audit_log(audit_path).entry_count >= 3

    # Tamper a single character in audit.jsonl -> must exit 1 (CORRUPT)
    tampered = audit_path.read_text(encoding="utf-8").replace("Acme Bounty", "Evil Bounty", 1)
    audit_path.write_text(tampered, encoding="utf-8")
    assert main(["--data-dir", str(data_dir), "audit-verify"]) == 1

    # 4. Emergency stop via kill-switch file halts before sending any control
    data_dir_stop = tmp_path / "stop_data"
    kill_file = tmp_path / "STOP_NOW"
    kill_file.write_text("halt", encoding="utf-8")
    program_policy = build_program_policy_template(
        program_name="Acme Bounty",
        program_url="https://acme.example/security",
        researcher_handle="alice_sec",
        in_scope_origins=("https://api.target.example",),
        in_scope_path_prefixes=("/api/v1/",),
    )
    plan, _ = build_dry_run_plan(tc, program_policy)
    outcome = execute_live_session(
        test_case=tc,
        program_policy=program_policy,
        data_dir=data_dir_stop,
        execute=True,
        approved_plan_digest=plan.plan_approval_digest,
        kill_switch_file=kill_file,
        env={"CAGEBOUNTY_TOKEN_A": _TOK_A, "CAGEBOUNTY_TOKEN_B": _TOK_B},
        dns_resolver=lambda _h, _p: ("93.184.216.34",),
    )
    assert outcome.executed is True
    assert outcome.execution_result is not None
    assert outcome.execution_result.run.state is RunState.FAILED
    assert outcome.execution_result.verdict.status is VerdictStatus.UNRESOLVED
    assert outcome.execution_result.verdict.rule_id == "IDOR-UNRESOLVED-EMERGENCY-STOP"
    assert len(outcome.execution_result.evidence_items) == 0
    assert verify_audit_log(data_dir_stop / "audit.jsonl").valid is True
    # Zero secrets in audit log
    audit_raw = (data_dir_stop / "audit.jsonl").read_text(encoding="utf-8")
    assert _TOK_A not in audit_raw and _TOK_B not in audit_raw


def test_gate3_and_gate7_live_https_transport_sni_ip_pinning_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end TLS test proving IP pinning + SNI hostname verification + Host header + 0 DNS."""
    cert_file = tmp_path / "server.crt"
    key_file = tmp_path / "server.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_file),
            "-out",
            str(cert_file),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=api.target.example",
            "-addext",
            "subjectAltName=DNS:api.target.example",
        ],
        check=True,
        capture_output=True,
    )

    observed_hosts: list[str] = []
    observed_bounty_headers: list[str] = []

    class _TlsMockHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            observed_hosts.append(self.headers.get("Host", ""))
            observed_bounty_headers.append(self.headers.get("X-Bug-Bounty", ""))
            if self.headers.get("Authorization") != f"Bearer {_TOK_A}":
                self._write_json(401, {"error": "unauthorized"})
                return
            if self.path == "/api/v1/resources/res-a-001":
                self._write_json(200, {"resource": {"id": "res-a-001", "marker": _MARK_A}})
            elif self.path == "/api/v1/resources/res-b-002":
                # Vulnerable IDOR returns B's marker
                self._write_json(200, {"resource": {"id": "res-b-002", "marker": _MARK_B}})
            else:
                self._write_json(404, {"error": "not_found"})

        def _write_json(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

    server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ssl.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _TlsMockHandler)
    httpd.socket = server_ssl.wrap_socket(httpd.socket, server_side=True)
    port = int(httpd.server_address[1])
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    try:
        # Prove LiveHttpxTransport NEVER invokes system DNS for api.target.example
        real_getaddrinfo = socket.getaddrinfo

        def _forbid_hostname_dns(host: Any, *args: Any, **kwargs: Any) -> Any:
            assert host == "127.0.0.1", f"Unexpected DNS lookup during pinned live send: {host!r}"
            return real_getaddrinfo(host, *args, **kwargs)

        monkeypatch.setattr(socket, "getaddrinfo", _forbid_hostname_dns)

        origin = f"https://api.target.example:{port}"
        tc = _make_live_case(origin=origin)
        program_policy = _make_program_policy(origin=origin, max_rpm=60)
        plan, _ = build_dry_run_plan(tc, program_policy)

        client_ssl = ssl.create_default_context(cafile=str(cert_file))
        data_dir = tmp_path / "tls_live_data"
        outcome = execute_live_session(
            test_case=tc,
            program_policy=program_policy,
            data_dir=data_dir,
            execute=True,
            approved_plan_digest=plan.plan_approval_digest,
            env={"CAGEBOUNTY_TOKEN_A": _TOK_A, "CAGEBOUNTY_TOKEN_B": _TOK_B},
            # Test-only resolver + ip_validator pinning our local TLS mock IP
            dns_resolver=lambda _h, _p: ("127.0.0.1",),
            ip_validator=lambda ip: ip == "127.0.0.1",
            sleeper=lambda _s: None,
            ssl_context=client_ssl,
            emergency_stop=EmergencyStopController(install_sigint_handler=False),
        )
        assert outcome.executed is True
        assert outcome.execution_result is not None
        assert outcome.execution_result.verdict.status is VerdictStatus.CONFIRMED
        assert observed_hosts == [f"api.target.example:{port}"] * 3
        assert observed_bounty_headers == ["researcher_01"] * 3

        with EvidenceStore(data_dir) as store:
            integrity = store.verify_run_integrity(outcome.execution_result.run.id)
            assert integrity.all_valid is True
        assert verify_audit_log(data_dir / "audit.jsonl").valid is True

        # Zero secrets persisted anywhere on disk
        for path in data_dir.rglob("*"):
            if path.is_file():
                raw = path.read_bytes()
                assert _TOK_A.encode() not in raw
                assert _TOK_B.encode() not in raw
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)


def test_audit_log_redacts_secrets_and_rejects_symlinks(tmp_path: Path) -> None:
    real_file = tmp_path / "real.jsonl"
    link = tmp_path / "link.jsonl"
    link.symlink_to(real_file)
    with pytest.raises(ValueError, match="symlinked"):
        AuditLog(link)

    log = AuditLog(real_file, secrets=(_TOK_A,))
    log.record(
        event="test_event",
        outcome="ok",
        session_id="sess-1",
        details={"note": f"leaked {_TOK_A}"},
    )
    assert _TOK_A not in real_file.read_text(encoding="utf-8")
    assert verify_audit_log(real_file).valid is True

    # Ensure forged AuthorizedRequest cannot bypass LiveHttpxTransport
    tc = _make_live_case()
    scope = LiveScopePolicy(
        program_policy=_make_program_policy(),
        test_case=tc,
        dns_resolver=lambda _h, _p: ("93.184.216.34",),
    )
    forged = AuthorizedRequest(
        method="GET",
        scheme="https",
        host="api.target.example",
        port=443,
        path="/api/v1/resources/res-a-001",
        url="https://api.target.example/api/v1/resources/res-a-001",
        headers=(),
        _policy_token=object(),
        pinned_ip="93.184.216.34",
    )
    with LiveHttpxTransport(scope_policy=scope) as transport, pytest.raises(PolicyViolation):
        transport.send(forged)
