"""Unit/contract tests for the bundled local-only mock target fixture (TEST_STRATEGY.md §4)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

import pytest

from cagebounty.fixtures.mock_target import (
    FaultMode,
    LocalMockServer,
    MockMode,
    MockTargetConfig,
)


def _make_config(
    *,
    mode: MockMode = MockMode.SECURE,
    fault_mode: FaultMode = FaultMode.NONE,
    oversized_bytes: int = 128 * 1024,
) -> MockTargetConfig:
    return MockTargetConfig(
        mode=mode,
        token_a="synth-token-alpha-0001",
        token_b="synth-token-bravo-0002",
        resource_a_id="resource-a",
        resource_b_id="resource-b",
        marker_a="SYNTH_MARKER_ALPHA_0001",
        marker_b="SYNTH_MARKER_BRAVO_0002",
        port=0,
        fault_mode=fault_mode,
        oversized_bytes=oversized_bytes,
    )


def _http_get(url: str, *, token: str | None = None) -> tuple[int, dict[str, str], bytes]:
    headers: dict[str, str] = {"Accept": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=2.0) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(  # type: ignore[override]
        self, req, fp, code, msg, headers, newurl
    ):
        return None


def test_mock_config_validation_and_secret_hiding() -> None:
    cfg = _make_config()
    assert "synth-token-alpha-0001" not in repr(cfg)
    assert "synth-token-bravo-0002" not in repr(cfg)
    assert "synth-token-alpha-0001" not in str(cfg)
    assert "synth-token-bravo-0002" not in str(cfg)

    with pytest.raises(ValueError):
        MockTargetConfig(
            mode=MockMode.SECURE,
            token_a="same-token-1234",
            token_b="same-token-1234",
            resource_a_id="resource-a",
            resource_b_id="resource-b",
            marker_a="SYNTH_MARKER_A",
            marker_b="SYNTH_MARKER_B",
        )

    with pytest.raises(ValueError):
        MockTargetConfig(
            mode=MockMode.SECURE,
            token_a="tok-a-1234",
            token_b="tok-b-5678",
            resource_a_id="resource-a",
            resource_b_id="resource-b",
            marker_a="SAME_MARKER_1234",
            marker_b="SAME_MARKER_1234",
        )

    with pytest.raises(ValueError):
        MockTargetConfig(
            mode=MockMode.SECURE,
            token_a="tok-a-1234",
            token_b="tok-b-5678",
            resource_a_id="same-res",
            resource_b_id="same-res",
            marker_a="SYNTH_MARKER_A",
            marker_b="SYNTH_MARKER_B",
        )

    with pytest.raises(ValueError):
        MockTargetConfig(
            mode=MockMode.SECURE,
            token_a="tok-a-1234",
            token_b="tok-b-5678",
            resource_a_id="resource-a",
            resource_b_id="resource-b",
            marker_a="SYNTH_MARKER_A",
            marker_b="SYNTH_MARKER_B",
            port=70000,
        )


def test_mock_server_binds_strictly_to_127_0_0_1_and_enforces_secure_mode() -> None:
    cfg = _make_config(mode=MockMode.SECURE)
    with LocalMockServer(cfg) as server:
        assert server.host == "127.0.0.1"
        assert 1 <= server.port <= 65535
        assert server.origin == f"http://127.0.0.1:{server.port}"

        # Unauthenticated -> 401
        status, headers, body = _http_get(f"{server.origin}/api/v1/resources/resource-a")
        assert status == 401
        assert headers["content-type"].startswith("application/json")
        assert b"SYNTH_MARKER_ALPHA_0001" not in body

        # Wrong token -> 401
        status, _, _ = _http_get(
            f"{server.origin}/api/v1/resources/resource-a", token="wrong-token-0000"
        )
        assert status == 401

        # Identity A -> A's resource -> 200 with marker_a
        status, headers, body = _http_get(
            f"{server.origin}/api/v1/resources/resource-a", token=cfg.token_a
        )
        assert status == 200
        assert headers["content-type"].startswith("application/json")
        payload = json.loads(body.decode("utf-8"))
        assert payload["resource"]["id"] == "resource-a"
        assert payload["resource"]["marker"] == "SYNTH_MARKER_ALPHA_0001"

        # Identity B -> B's resource -> 200 with marker_b
        status, _, body = _http_get(
            f"{server.origin}/api/v1/resources/resource-b", token=cfg.token_b
        )
        assert status == 200
        payload = json.loads(body.decode("utf-8"))
        assert payload["resource"]["id"] == "resource-b"
        assert payload["resource"]["marker"] == "SYNTH_MARKER_BRAVO_0002"

        # Nonexistent resource -> 404 without markers
        status, _, body = _http_get(
            f"{server.origin}/api/v1/resources/resource-nonexistent", token=cfg.token_a
        )
        assert status == 404
        assert b"SYNTH_MARKER_ALPHA_0001" not in body
        assert b"SYNTH_MARKER_BRAVO_0002" not in body

        # Secure mode: Identity A -> B's resource -> 403 without marker_b
        status, _, body = _http_get(
            f"{server.origin}/api/v1/resources/resource-b", token=cfg.token_a
        )
        assert status == 403
        assert b"SYNTH_MARKER_BRAVO_0002" not in body


def test_mock_server_vulnerable_idor_mode_exposes_marker_b() -> None:
    cfg = _make_config(mode=MockMode.VULNERABLE_IDOR)
    with LocalMockServer(cfg) as server:
        status, headers, body = _http_get(
            f"{server.origin}/api/v1/resources/resource-b", token=cfg.token_a
        )
        assert status == 200
        assert headers["content-type"].startswith("application/json")
        payload = json.loads(body.decode("utf-8"))
        assert payload["resource"]["id"] == "resource-b"
        assert payload["resource"]["marker"] == "SYNTH_MARKER_BRAVO_0002"


def test_mock_server_fault_modes_for_cross_identity() -> None:
    # REDIRECT fault returns 302 without marker_b
    cfg_redir = _make_config(mode=MockMode.VULNERABLE_IDOR, fault_mode=FaultMode.REDIRECT)
    with LocalMockServer(cfg_redir) as server:
        status, headers, body = _http_get(
            f"{server.origin}/api/v1/resources/resource-b", token=cfg_redir.token_a
        )
        assert status == 302
        assert "location" in headers
        assert b"SYNTH_MARKER_BRAVO_0002" not in body

    # MALFORMED_JSON fault
    cfg_bad = _make_config(mode=MockMode.VULNERABLE_IDOR, fault_mode=FaultMode.MALFORMED_JSON)
    with LocalMockServer(cfg_bad) as server:
        status, _, body = _http_get(
            f"{server.origin}/api/v1/resources/resource-b", token=cfg_bad.token_a
        )
        assert status == 200
        with pytest.raises(json.JSONDecodeError):
            json.loads(body.decode("utf-8"))

    # OFF_CONTRACT_MARKER fault (marker_b outside resource.marker)
    cfg_off = _make_config(
        mode=MockMode.VULNERABLE_IDOR, fault_mode=FaultMode.OFF_CONTRACT_MARKER
    )
    with LocalMockServer(cfg_off) as server:
        status, _, body = _http_get(
            f"{server.origin}/api/v1/resources/resource-b", token=cfg_off.token_a
        )
        assert status == 200
        payload = json.loads(body.decode("utf-8"))
        assert "resource" not in payload
        assert payload["debug_echo"] == "SYNTH_MARKER_BRAVO_0002"

    # GENERIC_200_NO_MARKER fault
    cfg_gen = _make_config(
        mode=MockMode.VULNERABLE_IDOR, fault_mode=FaultMode.GENERIC_200_NO_MARKER
    )
    with LocalMockServer(cfg_gen) as server:
        status, _, body = _http_get(
            f"{server.origin}/api/v1/resources/resource-b", token=cfg_gen.token_a
        )
        assert status == 200
        assert b"SYNTH_MARKER_BRAVO_0002" not in body


def test_mock_config_and_lifecycle_and_test_plan_edge_cases() -> None:
    from uuid import uuid4

    from cagebounty.evidence.models import ControlType
    from cagebounty.workflow.models import PlannedControl, TestPlan

    # Invalid resource ID, NaN/bool delay_seconds, bool port
    with pytest.raises(ValueError):
        MockTargetConfig(
            mode=MockMode.SECURE,
            token_a="tok-a-1234",
            token_b="tok-b-5678",
            resource_a_id="bad/id",
            resource_b_id="resource-b",
            marker_a="SYNTH_MARKER_A",
            marker_b="SYNTH_MARKER_B",
        )
    with pytest.raises(ValueError):
        MockTargetConfig(
            mode=MockMode.SECURE,
            token_a="tok-a-1234",
            token_b="tok-b-5678",
            resource_a_id="resource-a",
            resource_b_id="resource-b",
            marker_a="SYNTH_MARKER_A",
            marker_b="SYNTH_MARKER_B",
            delay_seconds=float("nan"),
        )
    with pytest.raises(ValueError):
        MockTargetConfig(
            mode=MockMode.SECURE,
            token_a="tok-a-1234",
            token_b="tok-b-5678",
            resource_a_id="resource-a",
            resource_b_id="resource-b",
            marker_a="SYNTH_MARKER_A",
            marker_b="SYNTH_MARKER_B",
            delay_seconds=True,
        )
    with pytest.raises(ValueError):
        MockTargetConfig(
            mode=MockMode.SECURE,
            token_a="tok-a-1234",
            token_b="tok-b-5678",
            resource_a_id="resource-a",
            resource_b_id="resource-b",
            marker_a="SYNTH_MARKER_A",
            marker_b="SYNTH_MARKER_B",
            port=True,
        )

    # Server before start
    server = LocalMockServer(_make_config())
    assert server.request_count == 0
    assert server.received_cookie_count == 0
    with pytest.raises(RuntimeError):
        _ = server.port

    # Unknown path -> 404; non-Bearer auth -> 401
    with server:
        status, _, _ = _http_get(f"{server.origin}/unknown/path")
        assert status == 404
        req = urllib.request.Request(
            f"{server.origin}/api/v1/resources/resource-a",
            headers={"Authorization": "Basic dXNlcjpwYXNz"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req, timeout=2.0)
        assert exc_info.value.code == 401

    # TestPlan enforces exact control ordering
    c_pos = PlannedControl(
        control_type=ControlType.POSITIVE,
        sequence_number=1,
        method="GET",
        url="http://127.0.0.1:8765/api/v1/resources/resource-a",
        resource_id="resource-a",
    )
    with pytest.raises(ValueError):
        TestPlan(
            test_case_id=uuid4(),
            config_digest="0" * 64,
            target_origin="http://127.0.0.1:8765",
            controls=(c_pos,),
        )
