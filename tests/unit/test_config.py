"""Unit tests for configuration schema and loader (FR-02, ADR-0002, ADR-0003)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cagebounty.config.loader import ConfigError, compute_config_digest, load_test_case
from cagebounty.config.schema import FixtureContract, TestCase


def _valid_payload() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "name": "Local IDOR mock case",
        "target_origin": "http://127.0.0.1:8765",
        "allowed_paths": ["/api/v1/resources/{resource_id}"],
        "resource_path_template": "/api/v1/resources/{resource_id}",
        "allowed_methods": ["GET"],
        "identity_a_ref": "CAGEBOUNTY_TOKEN_A",
        "identity_b_ref": "CAGEBOUNTY_TOKEN_B",
        "resource_a_id": "res-a-001",
        "resource_b_id": "res-b-002",
        "negative_resource_id": "res-nonexistent-999",
        "marker_a": "SYNTH_MARKER_A_7f3a9c",
        "marker_b": "SYNTH_MARKER_B_2e8d1b",
    }


def test_valid_test_case_parses_with_defaults() -> None:
    tc = TestCase.model_validate(_valid_payload())
    assert tc.schema_version == 1
    assert tc.target_origin == "http://127.0.0.1:8765"
    assert tc.target_port == 8765
    assert tc.fixture_contract == FixtureContract()
    assert tc.fixture_contract.marker_json_path == ("resource", "marker")
    assert tc.fixture_contract.resource_id_json_path == ("resource", "id")


def test_unknown_fields_are_rejected_fail_closed() -> None:
    payload = _valid_payload()
    payload["unexpected_flag"] = True
    with pytest.raises(ValueError):
        TestCase.model_validate(payload)


def test_unsupported_schema_version_rejected() -> None:
    for unsupported in (0, 3, 99):
        payload = _valid_payload()
        payload["schema_version"] = unsupported
        with pytest.raises(ValueError):
            TestCase.model_validate(payload)


@pytest.mark.parametrize(
    "bad_origin",
    [
        "https://127.0.0.1:8765",
        "http://localhost:8765",
        "http://[::1]:8765",
        "http://example.com:8765",
        "http://127.0.0.2:8765",
        "http://0.0.0.0:8765",
        "http://2130706433:8765",
        "http://0177.0.0.1:8765",
        "http://user:pass@127.0.0.1:8765",
        "http://127.0.0.1",
        "http://127.0.0.1:0",
        "http://127.0.0.1:70000",
        "http://127.0.0.1:8765/",
        "http://127.0.0.1:8765/api",
        "http://127.0.0.1:8765?x=1",
        "http://127.0.0.1:8765#frag",
        "ftp://127.0.0.1:8765",
    ],
)
def test_invalid_target_origins_rejected(bad_origin: str) -> None:
    payload = _valid_payload()
    payload["target_origin"] = bad_origin
    with pytest.raises(ValueError):
        TestCase.model_validate(payload)


@pytest.mark.parametrize("bad_method", ["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
def test_non_get_methods_rejected_in_mvp(bad_method: str) -> None:
    payload = _valid_payload()
    payload["allowed_methods"] = [bad_method]
    with pytest.raises(ValueError):
        TestCase.model_validate(payload)


@pytest.mark.parametrize(
    "bad_path",
    [
        "api/v1/resources/{resource_id}",
        "/api/../admin/{resource_id}",
        "/api/./resources/{resource_id}",
        "/api\\resources/{resource_id}",
        "/api/resources/{resource_id}?debug=1",
        "/api/resources/{resource_id}#frag",
        "/api//resources/{resource_id}",
        "/api/resources/{resource_id}/",
        "/api/resources/\x00/{resource_id}",
    ],
)
def test_invalid_allowed_paths_rejected(bad_path: str) -> None:
    payload = _valid_payload()
    payload["allowed_paths"] = [bad_path]
    payload["resource_path_template"] = bad_path
    with pytest.raises(ValueError):
        TestCase.model_validate(payload)


def test_resource_path_template_validation() -> None:
    payload = _valid_payload()
    payload["resource_path_template"] = "/api/v1/other/{resource_id}"
    with pytest.raises(ValueError):
        TestCase.model_validate(payload)

    payload2 = _valid_payload()
    payload2["allowed_paths"] = ["/api/v1/static"]
    payload2["resource_path_template"] = "/api/v1/static"
    with pytest.raises(ValueError):
        TestCase.model_validate(payload2)


def test_fixture_contract_negative_validation() -> None:
    with pytest.raises(ValueError):
        FixtureContract.model_validate({"disproven_expected_statuses": [200]})
    with pytest.raises(ValueError):
        FixtureContract.model_validate({"negative_expected_statuses": [200]})
    with pytest.raises(ValueError):
        FixtureContract.model_validate({"marker_json_path": []})
    with pytest.raises(ValueError):
        FixtureContract.model_validate({"unknown_key": 1})


def test_identities_must_be_distinct_and_safe_env_names_without_echoing_input(
    tmp_path: Path,
) -> None:
    payload = _valid_payload()
    payload["identity_b_ref"] = payload["identity_a_ref"]
    with pytest.raises(ValueError):
        TestCase.model_validate(payload)

    raw_secret = "Bearer LIVE_SECRET_DO_NOT_ECHO_999"
    payload2 = _valid_payload()
    payload2["identity_a_ref"] = raw_secret
    cfg = tmp_path / "leak.json"
    cfg.write_text(json.dumps(payload2), encoding="utf-8")
    with pytest.raises(ConfigError) as exc_info:
        load_test_case(cfg)
    assert raw_secret not in str(exc_info.value)


def test_resource_ids_and_markers_must_be_distinct_and_safe() -> None:
    payload = _valid_payload()
    payload["negative_resource_id"] = payload["resource_a_id"]
    with pytest.raises(ValueError):
        TestCase.model_validate(payload)

    payload2 = _valid_payload()
    payload2["resource_b_id"] = "../admin"
    with pytest.raises(ValueError):
        TestCase.model_validate(payload2)

    payload3 = _valid_payload()
    payload3["marker_b"] = payload3["marker_a"]
    with pytest.raises(ValueError):
        TestCase.model_validate(payload3)


def test_load_test_case_from_json_and_digest_is_deterministic(tmp_path: Path) -> None:
    cfg_file = tmp_path / "case.json"
    payload = _valid_payload()
    payload["id"] = "11111111-1111-4111-8111-111111111111"
    payload["created_at"] = "2026-12-12T17:00:00Z"
    cfg_file.write_text(json.dumps(payload), encoding="utf-8")

    tc1 = load_test_case(cfg_file)
    tc2 = load_test_case(cfg_file)
    assert tc1 == tc2
    assert compute_config_digest(tc1) == compute_config_digest(tc2)
    assert len(compute_config_digest(tc1)) == 64


def test_load_test_case_fails_closed_on_missing_malformed_non_utf8_or_deep_json(
    tmp_path: Path,
) -> None:
    with pytest.raises(ConfigError):
        load_test_case(tmp_path / "does_not_exist.json")

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_test_case(bad_file)

    dup_file = tmp_path / "dup.json"
    dup_file.write_text('{"schema_version": 1, "schema_version": 2}', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_test_case(dup_file)

    nan_file = tmp_path / "nan.json"
    nan_file.write_text('{"schema_version": NaN}', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_test_case(nan_file)

    arr_file = tmp_path / "arr.json"
    arr_file.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_test_case(arr_file)

    non_utf8 = tmp_path / "binary.json"
    non_utf8.write_bytes(b"\xff\xfe\x00invalid")
    with pytest.raises(ConfigError):
        load_test_case(non_utf8)

    deep = tmp_path / "deep.json"
    deep.write_text('{"a":' * 3000 + "1" + "}" * 3000, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_test_case(deep)
