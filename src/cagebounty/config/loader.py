"""Strict JSON configuration loader and deterministic config digest."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from cagebounty.config.schema import TestCase


class ConfigError(ValueError):
    """Raised when a test-case configuration cannot be safely loaded or validated."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError(f"Duplicate JSON key in configuration: {key!r}")
        result[key] = value
    return result


def _reject_non_standard_constants(token: str) -> Any:
    raise ConfigError(f"Non-standard JSON constant is not allowed: {token!r}")


def load_test_case(path: Path) -> TestCase:
    """Load and validate a JSON TestCase file, failing closed on any error."""
    if not path.is_file():
        raise ConfigError(f"Configuration file not found: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"Unable to read configuration file as UTF-8: {exc}") from exc

    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_standard_constants,
        )
    except ConfigError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ConfigError(f"Invalid JSON in configuration file: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ConfigError("Test-case configuration root must be a JSON object")

    try:
        return TestCase.model_validate(parsed)
    except ValidationError as exc:
        raise ConfigError(f"Configuration validation failed: {exc}") from exc


def compute_config_digest(test_case: TestCase) -> str:
    """Compute a deterministic SHA-256 digest over the canonical JSON TestCase."""
    payload = test_case.model_dump(mode="json")
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
