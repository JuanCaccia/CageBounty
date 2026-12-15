"""Pure deterministic IDOR verifier (FR-05, FR-07, ADR-0003, ADR-0009)."""

from __future__ import annotations

import hmac
import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from cagebounty.config.graphql import GraphqlFieldAuthContract
from cagebounty.config.schema import (
    FixtureContract,
    JsonPathSegment,
    TestCase,
    render_canonical_url,
    render_request_body_bytes,
)
from cagebounty.evidence.hashing import sha256_bytes, verify_evidence_record
from cagebounty.evidence.models import ControlType, EvidenceRecord
from cagebounty.verification.graphql import (
    evaluate_graphql_field_denial,
    find_fail_closed_graphql_error,
    is_graphql_envelope,
    is_graphql_negative_control_valid,
)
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


JsonDocument = dict[str, Any] | list[Any]


def _parse_json_document(body_bytes: bytes | None) -> tuple[JsonDocument, str]:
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
    if not isinstance(parsed, (dict, list)):
        raise _JsonContractError("json_root_not_object_or_array")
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
    data: JsonDocument,
    path: tuple[JsonPathSegment, ...],
) -> bool:
    """Return True only if path exists in JSON and its value is explicitly null, [], or {}."""
    value = _extract_value_at_path(data, path)
    if value is _MISSING:
        return False
    return value is None or value == [] or value == {}


def _extract_string_at_path(
    data: Any,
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


def _resolve_target_node(
    data: JsonDocument,
    contract: FixtureContract,
    expected_resource_id: str,
) -> Any:
    """Resolve the node from which marker/id paths are read (supports array_lookup_id_field)."""
    if contract.array_lookup_id_field is None:
        return data
    container: Any = (
        data
        if contract.array_lookup_path is None
        else _extract_value_at_path(data, contract.array_lookup_path)
    )
    if not isinstance(container, list):
        return _MISSING
    id_field_path: tuple[JsonPathSegment, ...] = (contract.array_lookup_id_field,)
    matches = [
        elem
        for elem in container
        if isinstance(elem, dict)
        and _extract_string_at_path(elem, id_field_path, allow_int_coercion=True)
        == expected_resource_id
    ]
    if len(matches) != 1:
        return _MISSING
    return matches[0]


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
    parsed_json: JsonDocument | None,
    record: EvidenceRecord,
) -> bool:
    if marker in raw_text:
        return True
    if parsed_json is not None and _contains_marker_in_decoded_json(parsed_json, marker):
        return True
    return any(marker in val for val in record.response_headers_redacted.values())


def _extract_media_type(record: EvidenceRecord) -> str | None:
    content_type = record.response_headers_redacted.get("content-type", "")
    if "," in content_type:
        return None
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type or None


def _is_json_media_type(media_type: str | None) -> bool:
    return media_type == "application/json" or (
        media_type is not None and media_type.endswith("+json")
    )


def _has_expected_content_type(
    record: EvidenceRecord,
    contract: FixtureContract,
    *,
    is_error_response: bool = False,
) -> bool:
    media_type = _extract_media_type(record)
    if media_type is None:
        return False
    if media_type == contract.expected_content_type_prefix:
        return True
    if is_error_response and contract.error_content_type_prefixes is not None:
        return media_type in contract.error_content_type_prefixes
    return False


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
        is_cross_error_status = cross.record.response_status in contract.disproven_expected_statuses
        if not _has_expected_content_type(
            cross.record, contract, is_error_response=is_cross_error_status
        ):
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

        cross_media = _extract_media_type(cross.record)
        cross_is_non_json_error = is_cross_error_status and not _is_json_media_type(cross_media)
        if cross_is_non_json_error:
            try:
                cross_text = _decode_utf8_text(cross.body_bytes)
            except _TextContractError:
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "IDOR-UNRESOLVED-CROSS-MALFORMED",
                    "CROSS_IDENTITY_INVALID_UTF8",
                )
            if _marker_present_anywhere(
                marker=test_case.marker_b,
                raw_text=cross_text,
                parsed_json=None,
                record=cross.record,
            ):
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "IDOR-UNRESOLVED-OFF-CONTRACT-MARKER",
                    "MARKER_B_OBSERVED_OUTSIDE_CONTRACT_FIELD",
                )
            return _result(
                VerdictStatus.DISPROVEN,
                "IDOR-DISPROVEN-001",
                "POSITIVE_CONTROL_VALID",
                "NEGATIVE_CONTROL_VALID",
                "CROSS_IDENTITY_DENIED_WITHOUT_MARKER_B",
            )

        try:
            cross_json, cross_text = _parse_json_document(cross.body_bytes)
        except _JsonContractError:
            return _result(
                VerdictStatus.UNRESOLVED,
                "IDOR-UNRESOLVED-CROSS-MALFORMED",
                "CROSS_IDENTITY_MALFORMED_JSON",
            )

        gql_contract: GraphqlFieldAuthContract | None = (
            test_case.graphql_contract
            if test_case.graphql_contract is not None
            else (GraphqlFieldAuthContract() if test_case.graphql_operation is not None else None)
        )

        target_node = _resolve_target_node(cross_json, contract, test_case.resource_b_id)
        extracted_marker = (
            None
            if target_node is _MISSING
            else _extract_string_at_path(target_node, contract.marker_json_path)
        )
        extracted_id = (
            (
                None
                if target_node is _MISSING
                else _extract_string_at_path(
                    target_node,
                    contract.resource_id_json_path,
                    allow_int_coercion=True,
                )
            )
            if contract.resource_id_json_path is not None
            else test_case.resource_b_id
        )

        if (
            cross.record.response_status == contract.cross_identity_confirmed_status
            and extracted_marker == test_case.marker_b
        ):
            if extracted_id == test_case.resource_b_id:
                rule_id = (
                    "GQL-IDOR-CONFIRMED-001" if gql_contract is not None else "IDOR-CONFIRMED-001"
                )
                return _result(
                    VerdictStatus.CONFIRMED,
                    rule_id,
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

        if gql_contract is not None and isinstance(cross_json, dict):
            fail_err = find_fail_closed_graphql_error(cross_json, gql_contract)
            if fail_err is not None:
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "GQL-IDOR-UNRESOLVED-QUERY-ERROR",
                    f"GRAPHQL_FAIL_CLOSED_ERROR_{fail_err}",
                )

        if (
            is_cross_error_status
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
            cross.record.response_status is not None
            and 200 <= cross.record.response_status < 300
            and (
                (contract.disproven_empty_root_array and cross_json == [])
                or (
                    contract.disproven_empty_json_path is not None
                    and _has_explicit_empty_value_at_path(
                        cross_json, contract.disproven_empty_json_path
                    )
                )
            )
        ):
            return _result(
                VerdictStatus.DISPROVEN,
                "IDOR-DISPROVEN-EMPTY-001",
                "POSITIVE_CONTROL_VALID",
                "NEGATIVE_CONTROL_VALID",
                "CROSS_IDENTITY_EMPTY_AT_CONTRACT_PATH",
            )

        if (
            gql_contract is not None
            and cross.record.response_status is not None
            and 200 <= cross.record.response_status < 300
        ):
            gql_denied, gql_reasons = evaluate_graphql_field_denial(
                cross_json,
                marker_path=contract.marker_json_path,
                contract=gql_contract,
            )
            if gql_denied:
                return _result(
                    VerdictStatus.DISPROVEN,
                    "GQL-IDOR-DISPROVEN-FIELD-001",
                    "POSITIVE_CONTROL_VALID",
                    "NEGATIVE_CONTROL_VALID",
                    *gql_reasons,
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
        if not _has_expected_content_type(item.record, contract, is_error_response=False):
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
            parsed, _ = _parse_json_document(item.body_bytes)
        except _JsonContractError:
            return False
        gql_contract = (
            test_case.graphql_contract
            if test_case.graphql_contract is not None
            else (GraphqlFieldAuthContract() if test_case.graphql_operation is not None else None)
        )
        if gql_contract is not None:
            if not is_graphql_envelope(parsed):
                return False
            assert isinstance(parsed, dict)
            if find_fail_closed_graphql_error(parsed, gql_contract) is not None:
                return False
        target_node = _resolve_target_node(parsed, contract, test_case.resource_a_id)
        if target_node is _MISSING:
            return False
        marker = _extract_string_at_path(target_node, contract.marker_json_path)
        if marker != test_case.marker_a:
            return False
        if contract.resource_id_json_path is not None:
            resource_id = _extract_string_at_path(
                target_node,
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
        gql_contract = (
            test_case.graphql_contract
            if test_case.graphql_contract is not None
            else (GraphqlFieldAuthContract() if test_case.graphql_operation is not None else None)
        )
        is_expected_4xx = status in contract.negative_expected_statuses
        is_soft_2xx_candidate = (
            contract.response_mode == "json_path"
            and (
                contract.negative_empty_json_path is not None
                or contract.negative_empty_root_array
                or gql_contract is not None
            )
            and status is not None
            and 200 <= status < 300
        )
        if not (is_expected_4xx or is_soft_2xx_candidate):
            return False
        if not _has_expected_content_type(
            item.record, contract, is_error_response=is_expected_4xx
        ):
            return False
        neg_media = _extract_media_type(item.record)
        treat_as_text = contract.response_mode == "text_exact" or (
            is_expected_4xx and not _is_json_media_type(neg_media)
        )
        if treat_as_text:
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
            parsed, raw_text = _parse_json_document(item.body_bytes)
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
            if contract.negative_empty_root_array and parsed == []:
                return True
            if contract.negative_empty_json_path is not None and _has_explicit_empty_value_at_path(
                parsed, contract.negative_empty_json_path
            ):
                return True
            if gql_contract is not None:
                return is_graphql_negative_control_valid(
                    parsed,
                    marker_path=contract.marker_json_path,
                    contract=gql_contract,
                )
            return False
        return True


def _describe_json_shape(node: Any, *, depth: int = 0) -> str:
    """Describe JSON structure (keys and types ONLY — never values or PII)."""
    if node is None:
        return "null"
    if isinstance(node, bool):
        return "bool"
    if isinstance(node, int):
        return "int"
    if isinstance(node, float):
        return "float"
    if isinstance(node, str):
        return "str"
    if isinstance(node, list):
        if not node:
            return "array(len=0)"
        if depth >= 2:
            return f"array(len={len(node)})"
        item_shape = _describe_json_shape(node[0], depth=depth + 1)
        return f"array(len={len(node)}, item0={item_shape})"
    if isinstance(node, dict):
        if not node:
            return "object{}"
        if depth >= 2:
            return f"object(keys={len(node)})"
        items: list[str] = []
        keys = sorted(str(k) for k in node)
        for k in keys[:12]:
            items.append(f"{k}:{_describe_json_shape(node[k], depth=depth + 1)}")
        suffix = ", ..." if len(keys) > 12 else ""
        return "object{" + ", ".join(items) + suffix + "}"
    return type(node).__name__


def summarize_json_structure(body_bytes: bytes | None) -> str:
    """Return a value-free structural summary of a response body for CLI diagnostics."""
    if body_bytes is None:
        return "no_body"
    if not body_bytes:
        return "empty_body"
    try:
        parsed, _ = _parse_json_document(body_bytes)
    except _JsonContractError:
        return f"non_json(bytes={len(body_bytes)})"
    return _describe_json_shape(parsed, depth=0)


@dataclass(frozen=True, slots=True)
class ControlDiagnostic:
    """Safe, value-free diagnostic explanation for an UNRESOLVED verification control."""

    control_type: str
    status: int | None
    content_type: str | None
    json_structure: str
    cause: str
    suggestion: str | None = None


def _suggest_for_negative(
    item: EvidenceItem,
    contract: FixtureContract,
) -> tuple[str, str | None]:
    status = item.record.response_status
    media = _extract_media_type(item.record)
    if status is not None and 400 <= status <= 499:
        if status not in contract.negative_expected_statuses:
            existing = ",".join(
                str(s) for s in sorted({*contract.negative_expected_statuses, status})
            )
            return (
                f"status {status} not in negative_expected_statuses "
                f"{list(contract.negative_expected_statuses)}",
                f"consider --negative-statuses {existing}",
            )
        if not _has_expected_content_type(item.record, contract, is_error_response=True):
            hint = f"consider --error-content-types {media}" if media else None
            return (
                f"content-type {media!r} did not match expected "
                f"{contract.expected_content_type_prefix!r}",
                hint,
            )
        return (
            "negative control leaked a synthetic marker or had malformed body",
            "verify target error payload does not echo marker_a/marker_b",
        )
    if status is not None and 200 <= status < 300:
        try:
            parsed, _ = _parse_json_document(item.body_bytes)
        except _JsonContractError:
            return (
                f"soft-404 status {status} returned non-JSON or malformed body",
                None,
            )
        if parsed == [] and not contract.negative_empty_root_array:
            return (
                f"status {status} returned empty root JSON array []",
                "consider --negative-empty-root-array",
            )
        if isinstance(parsed, dict):
            empty_keys = [
                k for k, v in sorted(parsed.items()) if v is None or v == [] or v == {}
            ]
            if empty_keys and contract.negative_empty_json_path is None:
                return (
                    f"status {status} returned soft-404 JSON with empty key(s) {empty_keys}",
                    f"consider --negative-empty-json-path {empty_keys[0]}",
                )
        return (
            f"status {status} is 2xx instead of expected 4xx "
            f"{list(contract.negative_expected_statuses)}",
            "confirm negative_resource_id does not exist or configure --negative-empty-json-path",
        )
    return (
        f"unexpected status {status} (expected {list(contract.negative_expected_statuses)})",
        None,
    )


def diagnose_unresolved_run(
    test_case: TestCase,
    evidence_items: Sequence[EvidenceItem],
    verdict: VerdictResult,
) -> tuple[ControlDiagnostic, ...]:
    """Generate safe, value-free diagnostics for an UNRESOLVED VerdictResult."""
    if verdict.status is not VerdictStatus.UNRESOLVED:
        return ()
    by_control = {item.record.control_type: item for item in evidence_items}
    contract = test_case.fixture_contract
    diagnostics: list[ControlDiagnostic] = []

    if verdict.rule_id == "IDOR-UNRESOLVED-POSITIVE-CONTROL":
        pos = by_control.get(ControlType.POSITIVE)
        if pos is not None:
            status = pos.record.response_status
            media = _extract_media_type(pos.record)
            if status != contract.positive_expected_status:
                cause = (
                    f"status {status} != positive_expected_status "
                    f"{contract.positive_expected_status}"
                )
                suggestion = (
                    "check runtime credentials / auth_profile / extra_headers"
                    if status in (401, 403)
                    else None
                )
            elif not _has_expected_content_type(pos.record, contract):
                cause = (
                    f"content-type {media!r} != expected {contract.expected_content_type_prefix!r}"
                )
                suggestion = f"consider --expected-content-type {media}" if media else None
            else:
                cause = (
                    f"marker_a or resource_a_id did not match contract path "
                    f"{list(contract.marker_json_path)}"
                )
                suggestion = (
                    "check --marker-json-path / --resource-id-json-path against JSON structure"
                )
            diagnostics.append(
                ControlDiagnostic(
                    control_type=ControlType.POSITIVE.value,
                    status=status,
                    content_type=media,
                    json_structure=summarize_json_structure(pos.body_bytes),
                    cause=cause,
                    suggestion=suggestion,
                )
            )
    elif verdict.rule_id == "IDOR-UNRESOLVED-NEGATIVE-CONTROL":
        neg = by_control.get(ControlType.NEGATIVE)
        if neg is not None:
            cause, suggestion = _suggest_for_negative(neg, contract)
            diagnostics.append(
                ControlDiagnostic(
                    control_type=ControlType.NEGATIVE.value,
                    status=neg.record.response_status,
                    content_type=_extract_media_type(neg.record),
                    json_structure=summarize_json_structure(neg.body_bytes),
                    cause=cause,
                    suggestion=suggestion,
                )
            )
    elif verdict.rule_id in (
        "IDOR-UNRESOLVED-CROSS-CONTENT-TYPE",
        "IDOR-UNRESOLVED-CROSS-MALFORMED",
        "IDOR-UNRESOLVED-INCONCLUSIVE",
        "IDOR-UNRESOLVED-RESOURCE-ID-MISMATCH",
        "IDOR-UNRESOLVED-OFF-CONTRACT-MARKER",
    ):
        cross = by_control.get(ControlType.CROSS_IDENTITY)
        if cross is not None:
            status = cross.record.response_status
            media = _extract_media_type(cross.record)
            suggestion = None
            if verdict.rule_id == "IDOR-UNRESOLVED-CROSS-CONTENT-TYPE":
                cause = (
                    f"content-type {media!r} did not match "
                    f"{contract.expected_content_type_prefix!r}"
                )
                if status is not None and 400 <= status <= 499 and media:
                    suggestion = f"consider --error-content-types {media}"
            elif verdict.rule_id == "IDOR-UNRESOLVED-OFF-CONTRACT-MARKER":
                cause = "marker_b appeared outside the declared marker_json_path"
                suggestion = "inspect JSON structure and adjust --marker-json-path if intended"
            elif verdict.rule_id == "IDOR-UNRESOLVED-RESOURCE-ID-MISMATCH":
                cause = "marker_b matched, but resource_id_json_path did not equal resource_b_id"
                suggestion = "check --resource-id-json-path or set --resource-id-json-path none"
            elif status is not None and 400 <= status <= 499:
                existing = ",".join(
                    str(s) for s in sorted({*contract.disproven_expected_statuses, status})
                )
                cause = (
                    f"status {status} not in disproven_expected_statuses "
                    f"{list(contract.disproven_expected_statuses)}"
                )
                suggestion = f"consider --disproven-statuses {existing}"
            else:
                cause = f"status {status} neither confirmed marker_b nor matched denial contract"
                suggestion = (
                    "check --disproven-empty-json-path / --disproven-empty-root-array "
                    "if target returns empty 2xx on denial"
                )
            diagnostics.append(
                ControlDiagnostic(
                    control_type=ControlType.CROSS_IDENTITY.value,
                    status=status,
                    content_type=media,
                    json_structure=summarize_json_structure(cross.body_bytes),
                    cause=cause,
                    suggestion=suggestion,
                )
            )
    return tuple(diagnostics)

