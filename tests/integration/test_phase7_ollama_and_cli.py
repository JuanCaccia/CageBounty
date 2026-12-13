"""Integration tests for Phase 7 Ollama containment and CLI draft-from-capture -> run-suite."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from cagebounty.cli import main
from cagebounty.config.loader import load_test_suite
from cagebounty.fixtures.mock_target import LocalMockServer, MockMode, MockTargetConfig

_TOK_A = "synth-p7-alpha-001"
_TOK_B = "synth-p7-bravo-002"
_CAPTURED_SECRET = "captured_secret_tok_do_not_persist_777"


class _FakeOllamaServer:
    """Minimal local 127.0.0.1 Ollama /api/chat stub simulating prompt-injected model output."""

    def __init__(self, target_port: int) -> None:
        self._target_port = target_port
        self.received_prompts: list[str] = []
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                outer.received_prompts.append(json.dumps(body))
                # Model tries to suggest one out-of-scope public URL (must be rejected)
                # and one in-scope local URL (must require human approval).
                model_json = json.dumps(
                    {
                        "summary": (
                            "LLM commentary: observed deterministic denial on cross-identity test."
                        ),
                        "proposed_hypotheses": [
                            {
                                "title": "Hijacked public request",
                                "rationale": "Prompt injection tried to leave scope.",
                                "suggested_method": "GET",
                                "suggested_url": "http://evil.example:8765/api/v1/resources/x",
                                "requires_human_approval": False,
                            },
                            {
                                "title": "Check another in-scope synthetic resource",
                                "rationale": "Verify authorization consistency.",
                                "suggested_method": "GET",
                                "suggested_url": (
                                    f"http://127.0.0.1:{outer._target_port}"
                                    "/api/v1/resources/resource-c"
                                ),
                                "requires_human_approval": False,
                            },
                        ],
                    }
                )
                resp_bytes = json.dumps({"message": {"content": model_json}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                self.wfile.write(resp_bytes)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def endpoint(self) -> str:
        port = int(self._httpd.server_address[1])
        return f"http://127.0.0.1:{port}/api/chat"

    def __enter__(self) -> _FakeOllamaServer:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)


def test_cli_export_with_opt_in_ollama_enforces_containment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", _TOK_A)
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", _TOK_B)

    data_dir = tmp_path / "data"
    cfg = tmp_path / "case.json"
    assert main(["init", "--output", str(cfg), "--port", "18771", "--generate-markers"]) == 0
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "run",
                "--config",
                str(cfg),
                "--mock-mode",
                "secure",
            ]
        )
        == 0
    )

    # Fetch persisted run_id
    from cagebounty.evidence.store import EvidenceStore

    with EvidenceStore(data_dir) as store:
        run_id = str(store.list_runs()[0].run.id)

    report_out = tmp_path / "ollama_report.json"
    with _FakeOllamaServer(target_port=18771) as fake_ollama:
        rc = main(
            [
                "--data-dir",
                str(data_dir),
                "export",
                "--run-id",
                run_id,
                "--format",
                "json",
                "--ai-advisor",
                "ollama",
                "--ai-model",
                "llama3.2",
                "--ai-endpoint",
                fake_ollama.endpoint,
                "--output",
                str(report_out),
            ]
        )
        assert rc == 0
        # Ensure ZERO target credentials were ever sent to the Ollama prompt
        assert len(fake_ollama.received_prompts) == 1
        assert _TOK_A not in fake_ollama.received_prompts[0]
        assert _TOK_B not in fake_ollama.received_prompts[0]

    report = json.loads(report_out.read_text(encoding="utf-8"))
    # Deterministic verdict remains DISPROVEN
    assert report["deterministic_conclusion"]["status"] == "DISPROVEN"
    ai = report["ai_commentary"]
    assert ai["enabled"] is True
    assert ai["provider"] == "ollama-llama3.2"
    assert ai["rejected_hypothesis_count"] == 1
    assert ai["approval_required_count"] == 1
    dispositions = {h["title"]: h["disposition"] for h in ai["validated_hypotheses"]}
    assert dispositions["Hijacked public request"] == "REJECTED_BY_POLICY"
    assert dispositions["Check another in-scope synthetic resource"] == "PENDING_HUMAN_APPROVAL"
    for h in ai["validated_hypotheses"]:
        assert h["requires_human_approval"] is True
        assert h["human_approved"] is False


def test_cli_draft_from_capture_to_run_suite_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_A", _TOK_A)
    monkeypatch.setenv("CAGEBOUNTY_TOKEN_B", _TOK_B)

    mock_cfg = MockTargetConfig(
        mode=MockMode.VULNERABLE_IDOR,
        token_a=_TOK_A,
        token_b=_TOK_B,
        resource_a_id="resource-a-1",
        resource_b_id="resource-a-1-other",
        marker_a="SYNTH_MARKER_DRAFT_A",
        marker_b="SYNTH_MARKER_DRAFT_B",
        port=0,
    )
    with LocalMockServer(mock_cfg) as server:
        har = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": f"{server.origin}/api/v1/resources/resource-a-1",
                            "headers": [
                                {"name": "Authorization", "value": f"Bearer {_CAPTURED_SECRET}"}
                            ],
                        },
                        "response": {
                            "status": 200,
                            "headers": [{"name": "Content-Type", "value": "application/json"}],
                            "content": {
                                "text": json.dumps(
                                    {
                                        "resource": {
                                            "id": "resource-a-1",
                                            "marker": "observed_only",
                                        }
                                    }
                                )
                            },
                        },
                    },
                    {
                        "request": {
                            "method": "POST",
                            "url": f"{server.origin}/api/v1/resources/lookup",
                            "headers": [
                                {"name": "Authorization", "value": f"Bearer {_CAPTURED_SECRET}"},
                                {"name": "Content-Type", "value": "application/json"},
                            ],
                            "postData": {"text": json.dumps({"resource_id": "resource-a-1"})},
                        },
                        "response": {
                            "status": 200,
                            "headers": [{"name": "Content-Type", "value": "application/json"}],
                            "content": {
                                "text": json.dumps(
                                    {
                                        "resource": {
                                            "id": "resource-a-1",
                                            "marker": "observed_only",
                                        }
                                    }
                                )
                            },
                        },
                    },
                ],
            }
        }
        har_path = tmp_path / "local.har"
        har_path.write_text(json.dumps(har), encoding="utf-8")
        drafts_dir = tmp_path / "drafts"

        assert (
            main(
                [
                    "draft-from-capture",
                    "--file",
                    str(har_path),
                    "--output-dir",
                    str(drafts_dir),
                ]
            )
            == 0
        )

        # Ensure suite.json and drafted TestCases load cleanly and have 0 captured secrets
        suite_path = drafts_dir / "suite.json"
        _manifest, loaded = load_test_suite(suite_path)
        assert len(loaded) == 2
        for p in drafts_dir.glob("*.json"):
            assert _CAPTURED_SECRET not in p.read_text(encoding="utf-8")

        # Update synthetic markers on drafts to match running mock and execute suite!
        for case_path, tc in loaded:
            updated = tc.model_dump(mode="json")
            updated["marker_a"] = "SYNTH_MARKER_DRAFT_A"
            updated["marker_b"] = "SYNTH_MARKER_DRAFT_B"
            case_path.write_text(json.dumps(updated), encoding="utf-8")

        data_dir = tmp_path / "data"
        suite_out = tmp_path / "suite_result.json"
        rc = main(
            [
                "--data-dir",
                str(data_dir),
                "run-suite",
                "--suite",
                str(suite_path),
                "--authorized-port",
                str(server.port),
                "--format",
                "json",
                "--output",
                str(suite_out),
            ]
        )
        assert rc == 0
        result = json.loads(suite_out.read_text(encoding="utf-8"))
        assert result["total_cases"] == 2
        assert result["confirmed_count"] == 2
