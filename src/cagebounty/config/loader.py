"""Strict JSON configuration loader and deterministic config digest."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from cagebounty.config.schema import TestCase, TestSuiteManifest

_MAX_SUITE_BYTES = 256 * 1024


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


def _load_json_object(path: Path, *, label: str) -> dict[str, Any]:
    if path.is_symlink():
        raise ConfigError(f"Refusing symlinked {label} file: {path}")
    if not path.is_file():
        raise ConfigError(f"{label.capitalize()} file not found: {path}")
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"Unable to read {label} file: {exc}") from exc
    if len(raw_bytes) > _MAX_SUITE_BYTES:
        raise ConfigError(f"{label.capitalize()} file exceeds maximum size ({_MAX_SUITE_BYTES}B)")
    try:
        raw_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"Unable to read {label} file as UTF-8: {exc}") from exc

    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_standard_constants,
        )
    except ConfigError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ConfigError(f"Invalid JSON in {label} file: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ConfigError(f"{label.capitalize()} root must be a JSON object")
    return parsed


def load_test_case(path: Path) -> TestCase:
    """Load and validate a JSON TestCase file, failing closed on any error."""
    parsed = _load_json_object(path, label="configuration")
    try:
        return TestCase.model_validate(parsed)
    except ValidationError as exc:
        raise ConfigError(f"Configuration validation failed: {exc}") from exc


def load_test_suite(path: Path) -> tuple[TestSuiteManifest, tuple[tuple[Path, TestCase], ...]]:
    """Load a local suite manifest and strictly validate every referenced TestCase."""
    parsed = _load_json_object(path, label="suite")
    try:
        manifest = TestSuiteManifest.model_validate(parsed)
    except ValidationError as exc:
        raise ConfigError(f"Suite manifest validation failed: {exc}") from exc

    base_dir = path.parent.resolve()
    resolved_cases: list[tuple[Path, TestCase]] = []
    for raw_entry in manifest.test_cases:
        entry_path = Path(raw_entry)
        candidate = entry_path if entry_path.is_absolute() else (base_dir / entry_path)
        if candidate.is_symlink():
            raise ConfigError(f"Suite references symlinked test case: {raw_entry}")
        resolved_cases.append((candidate, load_test_case(candidate)))
    return manifest, tuple(resolved_cases)


def compute_config_digest(test_case: TestCase) -> str:
    """Compute a deterministic SHA-256 digest over the canonical JSON TestCase."""
    payload = test_case.model_dump(mode="json")
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
