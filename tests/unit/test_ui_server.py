"""Unit, security, and end-to-end API tests for the strictly local CageBounty UI server."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import httpx
import pytest

from cagebounty.ui.server import LocalUiServer


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_ui_security_boundaries_host_origin_token_csp_and_traversal(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    ws_dir = tmp_path / "workspace"

    with LocalUiServer(data_dir=data_dir, workspace_dir=ws_dir, port=0) as ui:
        assert ui.host == "127.0.0.1"
        assert ui.url.startswith("http://127.0.0.1:")

        with httpx.Client(base_url=ui.url, timeout=5.0) as client:
            # 1. Index HTML includes strict CSP + session token meta
            home = client.get("/")
            assert home.status_code == 200
            assert "default-src 'self'" in home.headers["content-security-policy"]
            assert "script-src 'self'" in home.headers["content-security-policy"]
            assert home.headers["x-frame-options"] == "DENY"
            assert ui.ui_token in home.text

            # 2. Static assets served cleanly
            assert client.get("/assets/app.css").status_code == 200
            assert client.get("/assets/app.js").status_code == 200

            # 3. API without token -> 403
            no_tok = client.get("/api/dashboard")
            assert no_tok.status_code == 403

            # 4. API with wrong Host header (DNS rebinding attempt) -> 403
            bad_host = client.get(
                "/api/dashboard",
                headers={
                    "Host": "evil.rebind.test:8787",
                    "X-CageBounty-UI-Token": ui.ui_token,
                },
            )
            assert bad_host.status_code == 403

            # 5. Cross-origin POST -> 403
            bad_origin = client.post(
                "/api/kill-switch",
                headers={
                    "Origin": "https://attacker.example",
                    "X-CageBounty-UI-Token": ui.ui_token,
                },
                json={"active": True},
            )
            assert bad_origin.status_code == 403

            # 6. Path traversal refused -> 400
            trav = client.put(
                "/api/workspace/cases/..%2Fescape.json",
                headers={"X-CageBounty-UI-Token": ui.ui_token},
                json={"content": "{}"},
            )
            assert trav.status_code == 400


def test_ui_full_five_screen_workflow_and_zero_secret_persistence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Ensure shell does not already supply these tokens so RAM vault is exercised end-to-end
    for var in (
        "CAGEBOUNTY_TOKEN_A",
        "CAGEBOUNTY_TOKEN_B",
        "CAGEBOUNTY_ADMIN_TOKEN",
        "CAGEBOUNTY_MEMBER_TOKEN",
    ):
        monkeypatch.delenv(var, raising=False)

    secret_a = "synth-ui-ram-alpha-7701"
    secret_b = "synth-ui-ram-bravo-7702"
    admin_tok = "synth-ui-ram-admin-7703"
    member_tok = "synth-ui-ram-member-7704"

    data_dir = tmp_path / "data"
    ws_dir = tmp_path / "workspace"

    with LocalUiServer(data_dir=data_dir, workspace_dir=ws_dir, port=0) as ui:
        hdrs = {"X-CageBounty-UI-Token": ui.ui_token}
        with httpx.Client(base_url=ui.url, headers=hdrs, timeout=10.0) as client:
            # 1. Load runtime credentials strictly into Python RAM (never returned by API)
            for name, val in (
                ("CAGEBOUNTY_TOKEN_A", secret_a),
                ("CAGEBOUNTY_TOKEN_B", secret_b),
                ("CAGEBOUNTY_ADMIN_TOKEN", admin_tok),
                ("CAGEBOUNTY_MEMBER_TOKEN", member_tok),
            ):
                r = client.post("/api/runtime-env", json={"name": name, "value": val})
                assert r.status_code == 200
                assert val not in r.text

            env_status = client.get("/api/runtime-env")
            assert env_status.status_code == 200
            assert secret_a not in env_status.text
            assert any(
                v["name"] == "CAGEBOUNTY_TOKEN_A" and v["source"] == "ram"
                for v in env_status.json()["variables"]
            )

            # 2. CASES: create local BOLA case, local BFLA case, and VDP program policy
            mock_port = _free_port()
            r_bola = client.post(
                "/api/cases/create",
                json={
                    "engine": "bola",
                    "filename": "orders-local.json",
                    "name": "Local Orders BOLA",
                    "target_mode": "local",
                    "port": mock_port,
                    "method": "GET",
                    "path_template": "/api/v1/resources/{resource_id}",
                    "marker_a": "SYNTH_UI_MARKER_A_1001",
                    "marker_b": "SYNTH_UI_MARKER_B_2002",
                },
            )
            assert r_bola.status_code == 201

            bfla_port = _free_port()
            r_bfla = client.post(
                "/api/cases/create",
                json={
                    "engine": "bfla",
                    "filename": "admin-bfla.json",
                    "name": "Local Admin BFLA",
                    "target_mode": "local",
                    "port": bfla_port,
                    "method": "GET",
                    "path_template": "/api/v1/admin/audit-summary",
                    "marker_json_path": "admin.marker",
                },
            )
            assert r_bfla.status_code == 201

            r_pol = client.post(
                "/api/policies/create",
                json={
                    "filename": "vdp-policy.json",
                    "program_name": "Example VDP",
                    "program_url": "https://security.example.com/vdp",
                    "researcher_handle": "juancaccia",
                    "in_scope_origins": "https://api.example.com",
                    "in_scope_path_prefixes": "/api/v1/",
                    "max_requests_per_minute": 6,
                },
            )
            assert r_pol.status_code == 201

            # Promote local BOLA case to Live schema v3 (requires review ack)
            r_prom_no_ack = client.post(
                "/api/cases/promote",
                json={
                    "draft_filename": "orders-local.json",
                    "policy_filename": "vdp-policy.json",
                    "target_origin": "https://api.example.com",
                    "output_filename": "orders-live.json",
                    "acknowledge_markers_reviewed": False,
                },
            )
            assert r_prom_no_ack.status_code == 400

            r_prom = client.post(
                "/api/cases/promote",
                json={
                    "draft_filename": "orders-local.json",
                    "policy_filename": "vdp-policy.json",
                    "target_origin": "https://api.example.com",
                    "output_filename": "orders-live.json",
                    "acknowledge_markers_reviewed": True,
                },
            )
            assert r_prom.status_code == 201
            assert r_prom.json()["schema_version"] == 3

            # Import HAR capture via UI API
            sample_har = json.dumps(
                {
                    "log": {
                        "entries": [
                            {
                                "request": {
                                    "method": "GET",
                                    "url": "https://api.example.com/api/v1/items/42",
                                    "headers": [
                                        {"name": "Authorization", "value": f"Bearer {secret_a}"}
                                    ],
                                },
                                "response": {
                                    "status": 200,
                                    "headers": [
                                        {"name": "Content-Type", "value": "application/json"}
                                    ],
                                    "content": {
                                        "text": json.dumps({"id": 42, "note": "sample-note"})
                                    },
                                },
                            }
                        ]
                    }
                }
            )
            r_imp = client.post(
                "/api/cases/import-capture",
                json={"prefix": "har", "content": sample_har, "target_port": 18777},
            )
            assert r_imp.status_code == 200
            assert r_imp.json()["draft_count"] == 1
            assert secret_a not in r_imp.text

            # 3. EXECUTE: Local BOLA/BFLA + Live Dry-Run + Gate 5/6
            ex_vuln = client.post(
                "/api/execute/local",
                json={"case_filename": "orders-local.json", "mock_mode": "vulnerable"},
            )
            assert ex_vuln.status_code == 200
            run_vuln_id = ex_vuln.json()["run_id"]
            assert ex_vuln.json()["verdict"] == "CONFIRMED"

            ex_sec = client.post(
                "/api/execute/local",
                json={"case_filename": "orders-local.json", "mock_mode": "secure"},
            )
            assert ex_sec.status_code == 200
            run_sec_id = ex_sec.json()["run_id"]
            assert ex_sec.json()["verdict"] == "DISPROVEN"

            ex_bfla = client.post(
                "/api/execute/local",
                json={"case_filename": "admin-bfla.json", "mock_mode": "vulnerable"},
            )
            assert ex_bfla.status_code == 200
            assert ex_bfla.json()["verdict"] == "CONFIRMED"
            assert ex_bfla.json()["rule_id"] == "BFLA-CONFIRMED-001"

            # Live Dry-Run (0 network requests)
            dry = client.post(
                "/api/execute/live-dry-run",
                json={"case_filename": "orders-live.json", "policy_filename": "vdp-policy.json"},
            )
            assert dry.status_code == 200
            plan_digest = dry.json()["plan_approval_digest"]
            assert len(plan_digest) == 64
            assert dry.json()["executed"] is False

            # Live Run without human_confirmed -> rejected
            no_confirm = client.post(
                "/api/execute/live-run",
                json={
                    "case_filename": "orders-live.json",
                    "policy_filename": "vdp-policy.json",
                    "approved_plan_digest": plan_digest,
                    "human_confirmed": False,
                },
            )
            assert no_confirm.status_code == 400

            # Activate Kill-Switch then approve Live Run -> halts immediately via Gate 6
            ks = client.post("/api/kill-switch", json={"active": True})
            assert ks.status_code == 200
            assert ks.json()["active"] is True

            live_halted = client.post(
                "/api/execute/live-run",
                json={
                    "case_filename": "orders-live.json",
                    "policy_filename": "vdp-policy.json",
                    "approved_plan_digest": plan_digest,
                    "human_confirmed": True,
                },
            )
            assert live_halted.status_code == 200
            assert live_halted.json()["result"]["rule_id"] == "IDOR-UNRESOLVED-EMERGENCY-STOP"

            # 4. DASHBOARD & RUNS: inspect, verify SHA-256, compare
            dash = client.get("/api/dashboard")
            assert dash.status_code == 200
            assert dash.json()["counts"]["CONFIRMED"] >= 2
            assert dash.json()["audit"]["valid"] is True

            detail = client.get(f"/api/runs/{run_vuln_id}")
            assert detail.status_code == 200
            assert detail.json()["integrity"]["all_valid"] is True
            assert len(detail.json()["controls"]) == 3

            cmp_res = client.post(
                "/api/runs/compare",
                json={"run_a": run_vuln_id, "run_b": run_sec_id},
            )
            assert cmp_res.status_code == 200
            assert cmp_res.json()["verdict_transition"] == "CONFIRMED -> DISPROVEN"

            # 5. REPORTS: render disclosure with redacted curl
            rep = client.post(
                "/api/reports/render",
                json={
                    "run_id": run_vuln_id,
                    "format": "markdown",
                    "template": "disclosure",
                    "ai_advisor": "disabled",
                },
            )
            assert rep.status_code == 200
            md = rep.json()["content"]
            assert "Responsible Disclosure Report" in md
            assert "curl -i" in md
            assert "CAGEBOUNTY_TOKEN_A" in md
            assert secret_a not in md
            assert secret_b not in md

            # Clear RAM vault
            clr = client.request("DELETE", "/api/runtime-env", json={"all": True})
            assert clr.status_code == 200
            assert clr.json()["cleared"] == 4

    # Final belt-and-suspenders disk audit: ZERO secrets anywhere on disk
    for root in (data_dir, ws_dir):
        for p in root.rglob("*"):
            if p.is_file():
                raw_bytes = p.read_bytes()
                for secret in (secret_a, secret_b, admin_tok, member_tok):
                    assert secret.encode("utf-8") not in raw_bytes
