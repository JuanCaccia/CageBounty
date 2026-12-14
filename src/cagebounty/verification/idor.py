"""Pure deterministic IDOR verifier (FR-05, FR-07, ADR-0003, ADR-0009)."""

from __future__ import annotations

import hmac
import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from cagebounty.config.schema import (
    FixtureContract,
    JsonPathSegment,
    TestCase,
    render_canonical_url,
    render_request_body_bytes,
)
from cagebounty.evidence.hashing import sha256_bytes, verify_evidence_record
from cagebounty.evidence.models import ControlType, EvidenceRecord
from cagebounty.verification.verdicts import VerdictResult, VerdictStatus

VERIFIER_VERSION = "0.2.0"


@dataclass(frozen=True, slots=True)
class EvidenceItem:
    """Pairs an EvidenceRecord with its bounded redacted response bytes for verification."""

    record: EvidenceRecord
    body_bytes: bytes | None


class _JsonContractError(ValueError):
    """Internal error for strict JSON parsing failures."""


class _TextContractError(ValueError):
    """Internal error for strict UTF-8 text parsing failures."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise _JsonContractError("duplicate_json_key")
        obj[key] = value
    return obj


def _reject_constants(token: str) -> Any:
    raise _JsonContractError(f"invalid_json_constant:{token}")


def _decode_utf8_text(body_bytes: bytes | None) -> str:
    if body_bytes is None:
        raise _TextContractError("missing_body")
    try:
        return body_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise _TextContractError("invalid_utf8") from exc


def _parse_json_object(body_bytes: bytes | None) -> tuple[dict[str, Any], str]:
    if body_bytes is None:
        raise _JsonContractError("missing_body")
    try:
        text = body_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise _JsonContractError("invalid_utf8") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constants,
        )
    except (_JsonContractError, json.JSONDecodeError, RecursionError) as exc:
        raise _JsonContractError("invalid_json") from exc
    if not isinstance(parsed, dict):
        raise _JsonContractError("json_root_not_object")
    return parsed, text


_MISSING = object()


def _extract_value_at_path(
    data: Any,
    path: tuple[JsonPathSegment, ...],
) -> Any:
    current: Any = data
    for segment in path:
        if isinstance(segment, int) and not isinstance(segment, bool):
            if not isinstance(current, list) or segment < 0 or segment >= len(current):
                return _MISSING
            current = current[segment]
        elif isinstance(segment, str):
            if not isinstance(current, dict) or segment not in current:
                return _MISSING
            current = current[segment]
        else:
            return _MISSING
    return current


def _has_explicit_empty_value_at_path(
    data: dict[str, Any],
    path: tuple[JsonPathSegment, ...],
) -> bool:
    """Return True only if path exists in JSON and its value is explicitly null, [], or {}."""
    value = _extract_value_at_path(data, path)
    if value is _MISSING:
        return False
    return value is None or value == [] or value == {}


def _extract_string_at_path(
    data: dict[str, Any],
    path: tuple[JsonPathSegment, ...],
    *,
    allow_int_coercion: bool = False,
) -> str | None:
    value = _extract_value_at_path(data, path)
    if value is _MISSING:
        return None
    if isinstance(value, str):
        return value
    if allow_int_coercion and type(value) is int:
        return str(value)
    return None


def _contains_marker_in_decoded_json(node: Any, marker: str) -> bool:
    """Iteratively search all decoded JSON keys and string values (defeats \\uXXXX bypasses)."""
    stack: list[Any] = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if marker in current:
                return True
        elif isinstance(current, dict):
            for k, v in current.items():
                if isinstance(k, str) and marker in k:
                    return True
                stack.append(v)
        elif isinstance(current, list):
            stack.extend(current)
    return False


def _marker_present_anywhere(
    *,
    marker: str,
    raw_text: str,
    parsed_json: dict[str, Any] | None,
    record: EvidenceRecord,
) -> bool:
    if marker in raw_text:
        return True
    if parsed_json is not None and _contains_marker_in_decoded_json(parsed_json, marker):
        return True
    return any(marker in val for val in record.response_headers_redacted.values())


def _has_expected_content_type(record: EvidenceRecord, contract: FixtureContract) -> bool:
    content_type = record.response_headers_redacted.get("content-type", "")
    if "," in content_type:
        return False
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type == contract.expected_content_type_prefix


def _resource_id_for_control(test_case: TestCase, control_type: ControlType) -> str:
    return {
        ControlType.POSITIVE: test_case.resource_a_id,
        ControlType.NEGATIVE: test_case.negative_resource_id,
        ControlType.CROSS_IDENTITY: test_case.resource_b_id,
    }[control_type]


def _expected_url_for_control(test_case: TestCase, control_type: ControlType) -> str:
    resource_id = _resource_id_for_control(test_case, control_type)
    return render_canonical_url(
        test_case.target_origin,
        test_case.resource_path_template,
        test_case.query_template,
        resource_id,
    )


def _expected_request_body_digest_for_control(
    test_case: TestCase,
    control_type: ControlType,
) -> str | None:
    if test_case.request_body_template is None:
        return None
    resource_id = _resource_id_for_control(test_case, control_type)
    return sha256_bytes(render_request_body_bytes(test_case.request_body_template, resource_id))


def _check_transport_health(item: EvidenceItem, contract: FixtureContract) -> str | None:
    rec = item.record
    if rec.transport_error is not None:
        return f"TRANSPORT_ERROR_{rec.control_type.value}"
    if rec.response_truncated:
        return f"RESPONSE_TRUNCATED_{rec.control_type.value}"
    if item.body_bytes is not None and len(item.body_bytes) > contract.max_response_bytes:
        return f"RESPONSE_EXCEEDS_MAX_BYTES_{rec.control_type.value}"
    if rec.response_status is None:
        return f"MISSING_RESPONSE_STATUS_{rec.control_type.value}"
    if 300 <= rec.response_status < 400:
        return f"UNEXPECTED_REDIRECT_{rec.control_type.value}"
    return None


class IdorVerifier:
    """Deterministic evaluator implementing the three-control IDOR verdict matrix."""

    def evaluate(
        self,
        run_id: UUID,
        test_case: TestCase,
        evidence_items: Sequence[EvidenceItem],
    ) -> VerdictResult:
        """Return CONFIRMED, DISPROVEN, or UNRESOLVED strictly from verified evidence."""
        evidence_ids = tuple(item.record.id for item in evidence_items)

        def _result(
            status: VerdictStatus, rule_id: str, *reasons: str
        ) -> VerdictResult:
            return VerdictResult(
                run_id=run_id,
                status=status,
                rule_id=rule_id,
                evidence_ids=evidence_ids,
                reason_codes=reasons,
                verifier_version=VERIFIER_VERSION,
            )

        # 1. Integrity and run ownership check on every item first.
        for item in evidence_items:
            if item.record.run_id != run_id:
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "IDOR-UNRESOLVED-RUN-MISMATCH",
                    "EVIDENCE_RUN_ID_MISMATCH",
                )
            if not verify_evidence_record(item.record, body_bytes=item.body_bytes):
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "IDOR-UNRESOLVED-INTEGRITY",
                    "EVIDENCE_INTEGRITY_MISMATCH",
                )

        # 2. Require exactly one POSITIVE, one NEGATIVE, and one CROSS_IDENTITY control.
        by_control: dict[ControlType, EvidenceItem] = {}
        for item in evidence_items:
            if item.record.control_type in by_control:
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "IDOR-UNRESOLVED-DUPLICATE-CONTROL",
                    f"DUPLICATE_CONTROL_{item.record.control_type.value}",
                )
            by_control[item.record.control_type] = item

        required = (ControlType.POSITIVE, ControlType.NEGATIVE, ControlType.CROSS_IDENTITY)
        missing = [c.value for c in required if c not in by_control]
        if missing:
            return _result(
                VerdictStatus.UNRESOLVED,
                "IDOR-UNRESOLVED-MISSING-CONTROLS",
                *(f"MISSING_CONTROL_{name}" for name in missing),
            )

        positive = by_control[ControlType.POSITIVE]
        negative = by_control[ControlType.NEGATIVE]
        cross = by_control[ControlType.CROSS_IDENTITY]
        contract = test_case.fixture_contract

        # 3. Verify each control's method/URL/body digest matches TestCase and transport health.
        for item in (positive, negative, cross):
            if item.record.request_method not in test_case.allowed_methods:
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "IDOR-UNRESOLVED-CONTROL-BINDING",
                    f"DISALLOWED_METHOD_{item.record.control_type.value}",
                )
            expected_url = _expected_url_for_control(test_case, item.record.control_type)
            if item.record.request_url_redacted != expected_url:
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "IDOR-UNRESOLVED-CONTROL-BINDING",
                    f"UNEXPECTED_URL_{item.record.control_type.value}",
                )
            expected_req_digest = _expected_request_body_digest_for_control(
                test_case, item.record.control_type
            )
            if expected_req_digest is not None:
                actual_req_digest = item.record.request_body_digest
                if actual_req_digest is None or not hmac.compare_digest(
                    actual_req_digest, expected_req_digest
                ):
                    return _result(
                        VerdictStatus.UNRESOLVED,
                        "IDOR-UNRESOLVED-CONTROL-BINDING",
                        f"UNEXPECTED_REQUEST_BODY_{item.record.control_type.value}",
                    )
            health_error = _check_transport_health(item, contract)
            if health_error is not None:
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "IDOR-UNRESOLVED-TRANSPORT",
                    health_error,
                )

        # 4. Validate positive control (A -> A's resource exposes exact marker_a).
        if not self._is_positive_control_valid(positive, test_case, contract):
            return _result(
                VerdictStatus.UNRESOLVED,
                "IDOR-UNRESOLVED-POSITIVE-CONTROL",
                "POSITIVE_CONTROL_INVALID",
            )

        # 5. Validate negative control (nonexistent resource matches expected 4xx without markers).
        if not self._is_negative_control_valid(negative, test_case, contract):
            return _result(
                VerdictStatus.UNRESOLVED,
                "IDOR-UNRESOLVED-NEGATIVE-CONTROL",
                "NEGATIVE_CONTROL_INVALID",
            )

        # 6. Evaluate cross-identity observation (A -> B's resource).
        if not _has_expected_content_type(cross.record, contract):
            return _result(
                VerdictStatus.UNRESOLVED,
                "IDOR-UNRESOLVED-CROSS-CONTENT-TYPE",
                "CROSS_IDENTITY_UNEXPECTED_CONTENT_TYPE",
            )

        if contract.response_mode == "text_exact":
            return self._evaluate_cross_text_exact(
                run_id=run_id,
                evidence_ids=evidence_ids,
                cross=cross,
                test_case=test_case,
                contract=contract,
            )

        try:
            cross_json, cross_text = _parse_json_object(cross.body_bytes)
        except _JsonContractError:
            return _result(
                VerdictStatus.UNRESOLVED,
                "IDOR-UNRESOLVED-CROSS-MALFORMED",
                "CROSS_IDENTITY_MALFORMED_JSON",
            )

        extracted_marker = _extract_string_at_path(cross_json, contract.marker_json_path)
        extracted_id = (
            _extract_string_at_path(
                cross_json,
                contract.resource_id_json_path,
                allow_int_coercion=True,
            )
            if contract.resource_id_json_path is not None
            else test_case.resource_b_id
        )

        if (
            cross.record.response_status == contract.cross_identity_confirmed_status
            and extracted_marker == test_case.marker_b
        ):
            if extracted_id == test_case.resource_b_id:
                return _result(
                    VerdictStatus.CONFIRMED,
                    "IDOR-CONFIRMED-001",
                    "POSITIVE_CONTROL_VALID",
                    "NEGATIVE_CONTROL_VALID",
                    "EXACT_MARKER_B_AT_CONTRACT_PATH",
                )
            return _result(
                VerdictStatus.UNRESOLVED,
                "IDOR-UNRESOLVED-RESOURCE-ID-MISMATCH",
                "CROSS_IDENTITY_RESOURCE_ID_MISMATCH",
            )

        # Prevent false DISPROVEN if marker_b leaked anywhere (raw, decoded JSON, or headers).
        if _marker_present_anywhere(
            marker=test_case.marker_b,
            raw_text=cross_text,
            parsed_json=cross_json,
            record=cross.record,
        ):
            return _result(
                VerdictStatus.UNRESOLVED,
                "IDOR-UNRESOLVED-OFF-CONTRACT-MARKER",
                "MARKER_B_OBSERVED_OUTSIDE_CONTRACT_FIELD",
            )

        if (
            cross.record.response_status in contract.disproven_expected_statuses
            and extracted_marker != test_case.marker_b
        ):
            return _result(
                VerdictStatus.DISPROVEN,
                "IDOR-DISPROVEN-001",
                "POSITIVE_CONTROL_VALID",
                "NEGATIVE_CONTROL_VALID",
                "CROSS_IDENTITY_DENIED_WITHOUT_MARKER_B",
            )

        if (
            contract.disproven_empty_json_path is not None
            and cross.record.response_status is not None
            and 200 <= cross.record.response_status < 300
            and _has_explicit_empty_value_at_path(cross_json, contract.disproven_empty_json_path)
        ):
            return _result(
                VerdictStatus.DISPROVEN,
                "IDOR-DISPROVEN-EMPTY-001",
                "POSITIVE_CONTROL_VALID",
                "NEGATIVE_CONTROL_VALID",
                "CROSS_IDENTITY_EMPTY_AT_CONTRACT_PATH",
            )

        return _result(
            VerdictStatus.UNRESOLVED,
            "IDOR-UNRESOLVED-INCONCLUSIVE",
            "CROSS_IDENTITY_INCONCLUSIVE_RESPONSE",
        )

    @staticmethod
    def _evaluate_cross_text_exact(
        *,
        run_id: UUID,
        evidence_ids: tuple[UUID, ...],
        cross: EvidenceItem,
        test_case: TestCase,
        contract: FixtureContract,
    ) -> VerdictResult:
        def _make(status: VerdictStatus, rule_id: str, *reasons: str) -> VerdictResult:
            return VerdictResult(
                run_id=run_id,
                status=status,
                rule_id=rule_id,
                evidence_ids=evidence_ids,
                reason_codes=reasons,
                verifier_version=VERIFIER_VERSION,
            )

        try:
            cross_text = _decode_utf8_text(cross.body_bytes)
        except _TextContractError:
            return _make(
                VerdictStatus.UNRESOLVED,
                "IDOR-UNRESOLVED-CROSS-MALFORMED",
                "CROSS_IDENTITY_INVALID_UTF8",
            )

        if (
            cross.record.response_status == contract.cross_identity_confirmed_status
            and test_case.marker_b in cross_text
        ):
            return _make(
                VerdictStatus.CONFIRMED,
                "IDOR-CONFIRMED-TEXT-001",
                "POSITIVE_CONTROL_VALID",
                "NEGATIVE_CONTROL_VALID",
                "EXACT_MARKER_B_IN_TEXT_BODY",
            )

        if _marker_present_anywhere(
            marker=test_case.marker_b,
            raw_text=cross_text,
            parsed_json=None,
            record=cross.record,
        ):
            return _make(
                VerdictStatus.UNRESOLVED,
                "IDOR-UNRESOLVED-OFF-CONTRACT-MARKER",
                "MARKER_B_OBSERVED_OUTSIDE_CONTRACT_FIELD",
            )

        if cross.record.response_status in contract.disproven_expected_statuses:
            return _make(
                VerdictStatus.DISPROVEN,
                "IDOR-DISPROVEN-001",
                "POSITIVE_CONTROL_VALID",
                "NEGATIVE_CONTROL_VALID",
                "CROSS_IDENTITY_DENIED_WITHOUT_MARKER_B",
            )

        return _make(
            VerdictStatus.UNRESOLVED,
            "IDOR-UNRESOLVED-INCONCLUSIVE",
            "CROSS_IDENTITY_INCONCLUSIVE_RESPONSE",
        )

    @staticmethod
    def _is_positive_control_valid(
        item: EvidenceItem, test_case: TestCase, contract: FixtureContract
    ) -> bool:
        if item.record.response_status != contract.positive_expected_status:
            return False
        if not _has_expected_content_type(item.record, contract):
            return False
        if contract.response_mode == "text_exact":
            try:
                raw_text = _decode_utf8_text(item.body_bytes)
            except _TextContractError:
                return False
            if test_case.marker_a not in raw_text:
                return False
            return not _marker_present_anywhere(
                marker=test_case.marker_b,
                raw_text=raw_text,
                parsed_json=None,
                record=item.record,
            )

        try:
            parsed, _ = _parse_json_object(item.body_bytes)
        except _JsonContractError:
            return False
        marker = _extract_string_at_path(parsed, contract.marker_json_path)
        if marker != test_case.marker_a:
            return False
        if contract.resource_id_json_path is not None:
            resource_id = _extract_string_at_path(
                parsed,
                contract.resource_id_json_path,
                allow_int_coercion=True,
            )
            if resource_id != test_case.resource_a_id:
                return False
        return True

    @staticmethod
    def _is_negative_control_valid(
        item: EvidenceItem, test_case: TestCase, contract: FixtureContract
    ) -> bool:
        status = item.record.response_status
        is_expected_4xx = status in contract.negative_expected_statuses
        is_soft_2xx_candidate = (
            contract.response_mode == "json_path"
            and contract.negative_empty_json_path is not None
            and status is not None
            and 200 <= status < 300
        )
        if not (is_expected_4xx or is_soft_2xx_candidate):
            return False
        if not _has_expected_content_type(item.record, contract):
            return False
        if contract.response_mode == "text_exact":
            try:
                raw_text = _decode_utf8_text(item.body_bytes)
            except _TextContractError:
                return False
            if _marker_present_anywhere(
                marker=test_case.marker_a,
                raw_text=raw_text,
                parsed_json=None,
                record=item.record,
            ):
                return False
            return not _marker_present_anywhere(
                marker=test_case.marker_b,
                raw_text=raw_text,
                parsed_json=None,
                record=item.record,
            )

        try:
            parsed, raw_text = _parse_json_object(item.body_bytes)
        except _JsonContractError:
            return False
        if _marker_present_anywhere(
            marker=test_case.marker_a,
            raw_text=raw_text,
            parsed_json=parsed,
            record=item.record,
        ):
            return False
        if _marker_present_anywhere(
            marker=test_case.marker_b,
            raw_text=raw_text,
            parsed_json=parsed,
            record=item.record,
        ):
            return False
        if is_soft_2xx_candidate and not is_expected_4xx:
            assert contract.negative_empty_json_path is not None
            return _has_explicit_empty_value_at_path(parsed, contract.negative_empty_json_path)
        return True
