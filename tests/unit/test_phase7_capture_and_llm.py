"""Unit & security tests for Phase 7 capture importer and pure LLM protocol (ADR-0010)."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from cagebounty.ai.llm_protocol import (
    LlmProtocolError,
    parse_llm_advisory_json,
)
from cagebounty.authoring.capture_import import (
    CaptureImportError,
    import_capture_drafts,
)
from cagebounty.llm_clients.http_clients import (
    LlmClientError,
    build_ollama_advisor,
    build_openai_compat_advisor,
)

_CAPTURED_BEARER = "eyJhbGciOiJIUzI1NiJ9.captured_live_secret_token_999"
_CAPTURED_COOKIE = "sess_captured_secret_cookie_888"
_CAPTURED_API_KEY = "sk_live_captured_api_key_777"


def _build_sample_har() -> dict[str, object]:
    return {
        "log": {
            "version": "1.2",
            "entries": [
                # 1. Static JS asset -> must be skipped
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.com/static/app.js",
                        "headers": [],
                    },
                    "response": {
                        "status": 200,
                        "headers": [],
                        "content": {"text": "console.log(1)"},
                    },
                },
                # 2. Path IDOR candidate with Bearer auth
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.com/books/v1/book-alice-001",
                        "headers": [
                            {"name": "Authorization", "value": f"Bearer {_CAPTURED_BEARER}"}
                        ],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {
                            "text": json.dumps(
                                {
                                    "book_title": "book-alice-001",
                                    "secret": "real_private_data_never_copied",
                                }
                            )
                        },
                    },
                },
                # 3. Query IDOR candidate with Cookie auth
                {
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:5000/api/v1/resource?id=42&view=full",
                        "headers": [
                            {"name": "Cookie", "value": f"theme=dark; session={_CAPTURED_COOKIE}"}
                        ],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {
                            "text": json.dumps({"resource": {"id": 42, "marker": "observed_val"}})
                        },
                    },
                },
                # 4. POST JSON lookup with X-API-Key
                {
                    "request": {
                        "method": "POST",
                        "url": "http://127.0.0.1:5000/api/v1/resources/lookup",
                        "headers": [
                            {"name": "X-API-Key", "value": _CAPTURED_API_KEY},
                            {"name": "Content-Type", "value": "application/json"},
                        ],
                        "postData": {"text": json.dumps({"resource_id": "res-a-001"})},
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {
                            "text": json.dumps({"resource": {"id": "res-a-001", "notes": "hello"}})
                        },
                    },
                },
                # 5. Duplicate of #2 -> deduplicated
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.com/books/v1/book-bob-002",
                        "headers": [
                            {"name": "Authorization", "value": f"Bearer {_CAPTURED_BEARER}"}
                        ],
                    },
                    "response": {"status": 200, "headers": [], "content": {"text": "{}"}},
                },
            ],
        }
    }


def test_har_import_infers_v2_drafts_and_scrubs_all_secrets(tmp_path: Path) -> None:
    har_path = tmp_path / "capture.har"
    har_path.write_text(json.dumps(_build_sample_har()), encoding="utf-8")

    report = import_capture_drafts(har_path, target_port=8765)
    assert report.source_format == "har"
    assert report.live_testing_enabled is False
    assert report.entries_inspected == 5
    assert len(report.drafts) == 3

    d_path, d_query, d_post = report.drafts

    # 1. Path candidate from remote origin mapped safely to 127.0.0.1:8765
    assert d_path.observed_origin == "https://api.example.com"
    assert d_path.parameter_location == "path"
    assert d_path.detected_auth_scheme == "bearer"
    assert d_path.test_case.target_origin == "http://127.0.0.1:8765"
    assert d_path.test_case.resource_path_template == "/books/v1/{resource_id}"
    assert d_path.test_case.fixture_contract.marker_json_path == ("secret",)
    assert d_path.test_case.fixture_contract.resource_id_json_path == ("book_title",)

    # 2. Query candidate with Cookie auth
    assert d_query.parameter_location == "query"
    assert d_query.detected_auth_scheme == "cookie"
    assert d_query.test_case.auth_profile.cookie_name == "session"
    assert d_query.test_case.query_template == {"id": "{resource_id}", "view": "full"}

    # 3. POST JSON candidate with X-API-Key
    assert d_post.parameter_location == "body"
    assert d_post.detected_auth_scheme == "header"
    assert d_post.test_case.auth_profile.header_name == "X-API-Key"
    assert d_post.test_case.allowed_methods == ("POST",)
    assert d_post.test_case.allow_request_body is True
    assert d_post.test_case.request_body_template == {"resource_id": "{resource_id}"}

    # Security invariant: ZERO captured secrets or real response PII in output JSON
    dumped = json.dumps(report.model_dump(mode="json"))
    for forbidden in (
        _CAPTURED_BEARER,
        _CAPTURED_COOKIE,
        _CAPTURED_API_KEY,
        "real_private_data_never_copied",
    ):
        assert forbidden not in dumped


def test_burp_xml_import_and_xxe_rejection(tmp_path: Path) -> None:
    raw_req = (
        f"GET /api/v1/resources/res-101 HTTP/1.1\r\n"
        f"Host: 127.0.0.1:5000\r\n"
        f"Cookie: sid={_CAPTURED_COOKIE}\r\n\r\n"
    )
    raw_resp = (
        'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n'
        '{"resource":{"id":"res-101","marker":"captured_value_ignore"}}'
    )
    burp_xml = (
        "<?xml version='1.0'?>\n"
        "<items>\n"
        "  <item>\n"
        "    <url>http://127.0.0.1:5000/api/v1/resources/res-101</url>\n"
        "    <method>GET</method>\n"
        "    <status>200</status>\n"
        f'    <request base64="true">{base64.b64encode(raw_req.encode()).decode()}</request>\n'
        f'    <response base64="true">{base64.b64encode(raw_resp.encode()).decode()}</response>\n'
        "  </item>\n"
        "</items>\n"
    )
    xml_path = tmp_path / "burp.xml"
    xml_path.write_text(burp_xml, encoding="utf-8")

    report = import_capture_drafts(xml_path)
    assert report.source_format == "burp_xml"
    assert len(report.drafts) == 1
    draft = report.drafts[0]
    assert draft.test_case.target_origin == "http://127.0.0.1:5000"
    assert draft.test_case.auth_profile.scheme == "cookie"
    assert draft.test_case.auth_profile.cookie_name == "sid"
    assert _CAPTURED_COOKIE not in json.dumps(report.model_dump(mode="json"))

    # XXE / DOCTYPE declaration must be rejected fail-closed
    xxe_path = tmp_path / "xxe.xml"
    xxe_path.write_text(
        '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<items><item><url>&xxe;</url></item></items>",
        encoding="utf-8",
    )
    with pytest.raises(CaptureImportError, match="DOCTYPE"):
        import_capture_drafts(xxe_path)

    # Symlinked capture must be rejected
    link = tmp_path / "link.xml"
    link.symlink_to(xml_path)
    with pytest.raises(CaptureImportError, match="symlinked"):
        import_capture_drafts(link)


def test_llm_protocol_parser_and_client_boundary_guards() -> None:
    valid_json = json.dumps(
        {
            "summary": "Deterministic evidence shows access denial.",
            "proposed_hypotheses": [
                {
                    "title": "Check secondary route",
                    "rationale": "Verify consistent ownership middleware.",
                    "suggested_method": None,
                    "suggested_url": None,
                    "requires_human_approval": True,
                }
            ],
        }
    )
    parsed = parse_llm_advisory_json(f"```json\n{valid_json}\n```")
    assert parsed.ai_enabled is True
    assert len(parsed.proposed_hypotheses) == 1

    # Duplicate keys, NaN, empty, and extra keys rejected
    for bad in (
        "",
        "not json",
        '{"summary":"a","summary":"b"}',
        '{"summary":"a","x":NaN}',
        '{"summary":"a","verdict":"CONFIRMED"}',
    ):
        with pytest.raises((LlmProtocolError, ValueError)):
            parse_llm_advisory_json(bad)

    # Ollama client refuses non-127.0.0.1 endpoints
    for bad_ollama in (
        "http://localhost:11434/api/chat",
        "http://example.com:11434/api/chat",
        "http://127.0.0.1:11434/api/generate",
        "https://127.0.0.1:11434/api/chat",
    ):
        with pytest.raises(LlmClientError):
            build_ollama_advisor(model="llama3.2", endpoint=bad_ollama)

    # OpenAI-compat client refuses plain HTTP, raw API key as env name, or missing key
    with pytest.raises(LlmClientError):
        build_openai_compat_advisor(
            model="gpt-4o-mini",
            endpoint="http://api.openai.com/v1/chat/completions",
            env={"CAGEBOUNTY_AI_API_KEY": "sk-test-key-1234"},
        )
    with pytest.raises(LlmClientError):
        build_openai_compat_advisor(
            model="gpt-4o-mini",
            endpoint="https://api.openai.com/v1/chat/completions",
            api_key_env="sk-raw-secret-key",
            env={},
        )
    with pytest.raises(LlmClientError):
        build_openai_compat_advisor(
            model="gpt-4o-mini",
            endpoint="https://api.openai.com/v1/chat/completions",
            env={},
        )


def test_har_import_handles_short_locale_cookies_and_avif_assets(tmp_path: Path) -> None:
    """Short non-auth cookies like language=en must not cause Redactor false-positives."""
    continue_code = "cont_opaque_cookie_value_60_chars_long_1234567890abcdef12345"
    har = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:3000/rest/basket/6",
                        "headers": [
                            {"name": "Authorization", "value": f"Bearer {_CAPTURED_BEARER}"},
                            {
                                "name": "Cookie",
                                "value": (
                                    f"language=en; welcomebanner_status=dismiss; "
                                    f"continueCode={continue_code}; token={_CAPTURED_BEARER}"
                                ),
                            },
                        ],
                    },
                    "response": {
                        "status": 304,
                        "headers": [],
                        "content": {},
                    },
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:3000/assets/public/images/apple_juice-1x.avif",
                        "headers": [],
                    },
                    "response": {"status": 200, "headers": [], "content": {}},
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:3000/api/Addresss",
                        "headers": [
                            {"name": "Authorization", "value": f"Bearer {_CAPTURED_BEARER}"}
                        ],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {"text": '{"status":"success","data":[]}'},
                    },
                },
            ],
        }
    }
    har_path = tmp_path / "juice.har"
    har_path.write_text(json.dumps(har), encoding="utf-8")

    report = import_capture_drafts(har_path, target_port=3000)
    assert report.entries_inspected == 3
    assert len(report.drafts) == 1
    draft = report.drafts[0]
    assert draft.observed_path_template == "/rest/basket/{resource_id}"
    assert draft.detected_auth_scheme == "bearer"
    assert draft.test_case.resource_a_id == "6"
    assert draft.test_case.resource_b_id == "7"
    assert draft.test_case.target_origin == "http://127.0.0.1:3000"

    dumped = json.dumps(report.model_dump(mode="json"))
    assert _CAPTURED_BEARER not in dumped
    assert continue_code not in dumped

