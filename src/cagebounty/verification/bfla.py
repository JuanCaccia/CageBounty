"""Pure deterministic BFLA (Broken Function Level Authorization) verifier (Phase 9.4).

Cleanly separated from IdorVerifier (BOLA). Evaluates three fixed vertical access-control
observations:
  1. PRIVILEGED_POSITIVE     : privileged role executes operation -> exact privileged_marker
  2. UNAUTHENTICATED         : no credentials -> rejected (or BFLA-CONFIRMED-UNAUTH-001 if leaked)
  3. LOW_PRIVILEGE_CROSS_ROLE: low-privilege role attempts operation -> CONFIRMED / DISPROVEN
"""

from __future__ import annotations

import hmac
from collections.abc import Sequence
from uuid import UUID

from cagebounty.config.bfla_schema import (
    BflaContract,
    BflaTestCase,
    render_bfla_body_bytes,
    render_bfla_url,
)
from cagebounty.config.graphql import GraphqlFieldAuthContract
from cagebounty.evidence.hashing import sha256_bytes, verify_evidence_record
from cagebounty.evidence.models import ControlType, EvidenceRecord
from cagebounty.verification.graphql import (
    evaluate_graphql_field_denial,
    find_fail_closed_graphql_error,
    is_graphql_envelope,
)
from cagebounty.verification.idor import (
    EvidenceItem,
    _decode_utf8_text,
    _extract_media_type,
    _extract_string_at_path,
    _has_explicit_empty_value_at_path,
    _is_json_media_type,
    _JsonContractError,
    _marker_present_anywhere,
    _parse_json_document,
    _TextContractError,
)
from cagebounty.verification.verdicts import VerdictResult, VerdictStatus

BFLA_VERIFIER_VERSION = "0.1.0"

_REQUIRED_BFLA_CONTROLS = (
    (1, ControlType.PRIVILEGED_POSITIVE),
    (2, ControlType.UNAUTHENTICATED),
    (3, ControlType.LOW_PRIVILEGE_CROSS_ROLE),
)


def _has_bfla_content_type(
    record: EvidenceRecord,
    contract: BflaContract,
    *,
    is_error_response: bool = False,
) -> bool:
    media = _extract_media_type(record)
    if media is None:
        return False
    if media == contract.expected_content_type_prefix:
        return True
    if is_error_response and contract.error_content_type_prefixes is not None:
        return media in contract.error_content_type_prefixes
    return False


def _check_bfla_health(item: EvidenceItem, contract: BflaContract) -> str | None:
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


class BflaVerifier:
    """Deterministic evaluator for vertical privilege escalation (BFLA)."""

    def evaluate(
        self,
        run_id: UUID,
        test_case: BflaTestCase,
        evidence_items: Sequence[EvidenceItem],
    ) -> VerdictResult:
        evidence_ids = tuple(item.record.id for item in evidence_items)

        def _result(status: VerdictStatus, rule_id: str, *reasons: str) -> VerdictResult:
            return VerdictResult(
                run_id=run_id,
                status=status,
                rule_id=rule_id,
                evidence_ids=evidence_ids,
                reason_codes=reasons,
                verifier_version=BFLA_VERIFIER_VERSION,
            )

        # 1. Exact three-control sequence check
        if len(evidence_items) != 3:
            return _result(
                VerdictStatus.UNRESOLVED,
                "BFLA-UNRESOLVED-INCOMPLETE-CONTROLS",
                "MISSING_REQUIRED_BFLA_CONTROLS",
            )
        ordered = tuple(sorted(evidence_items, key=lambda item: item.record.sequence_number))
        for item, (expected_seq, expected_ctrl) in zip(
            ordered, _REQUIRED_BFLA_CONTROLS, strict=True
        ):
            if (
                item.record.sequence_number != expected_seq
                or item.record.control_type is not expected_ctrl
            ):
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "BFLA-UNRESOLVED-CONTROL-ORDER",
                    "UNEXPECTED_CONTROL_SEQUENCE",
                )

        # 2. Integrity + method/URL/body digest consistency
        expected_url = render_bfla_url(test_case)
        expected_body = render_bfla_body_bytes(test_case)
        expected_body_digest = None if expected_body is None else sha256_bytes(expected_body)
        contract = test_case.bfla_contract

        for item in ordered:
            rec = item.record
            if rec.run_id != run_id:
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "BFLA-UNRESOLVED-RUN-MISMATCH",
                    "EVIDENCE_RUN_ID_MISMATCH",
                )
            if not verify_evidence_record(rec, body_bytes=item.body_bytes):
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "BFLA-UNRESOLVED-INTEGRITY",
                    f"EVIDENCE_INTEGRITY_FAILED_{rec.control_type.value}",
                )
            if rec.request_method != test_case.method:
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "BFLA-UNRESOLVED-REQUEST-MISMATCH",
                    f"UNEXPECTED_HTTP_METHOD_{rec.control_type.value}",
                )
            if rec.request_url_redacted != expected_url:
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "BFLA-UNRESOLVED-REQUEST-MISMATCH",
                    f"UNEXPECTED_REQUEST_URL_{rec.control_type.value}",
                )
            if expected_body_digest is None:
                if rec.request_body_digest is not None:
                    return _result(
                        VerdictStatus.UNRESOLVED,
                        "BFLA-UNRESOLVED-REQUEST-MISMATCH",
                        f"UNEXPECTED_REQUEST_BODY_{rec.control_type.value}",
                    )
            elif rec.request_body_digest is None or not hmac.compare_digest(
                rec.request_body_digest, expected_body_digest
            ):
                return _result(
                    VerdictStatus.UNRESOLVED,
                    "BFLA-UNRESOLVED-REQUEST-MISMATCH",
                    f"UNEXPECTED_REQUEST_BODY_{rec.control_type.value}",
                )

            health_err = _check_bfla_health(item, contract)
            if health_err is not None:
                return _result(VerdictStatus.UNRESOLVED, "BFLA-UNRESOLVED-TRANSPORT", health_err)

        privileged, unauth, low_priv = ordered
        gql_contract: GraphqlFieldAuthContract | None = (
            test_case.graphql_contract
            if test_case.graphql_contract is not None
            else (GraphqlFieldAuthContract() if test_case.graphql_operation is not None else None)
        )

        # 3. Validate privileged baseline (admin/high role MUST succeed with privileged_marker)
        if not self._matches_privileged_success(
            privileged, test_case, contract, gql_contract=gql_contract
        ):
            return _result(
                VerdictStatus.UNRESOLVED,
                "BFLA-UNRESOLVED-PRIVILEGED-CONTROL",
                "PRIVILEGED_CONTROL_INVALID",
            )

        # 4. Evaluate unauthenticated observation
        if self._matches_privileged_success(
            unauth, test_case, contract, gql_contract=gql_contract
        ):
            rule_id = (
                "GQL-BFLA-CONFIRMED-UNAUTH-001"
                if gql_contract is not None
                else "BFLA-CONFIRMED-UNAUTH-001"
            )
            return _result(
                VerdictStatus.CONFIRMED,
                rule_id,
                "PRIVILEGED_CONTROL_VALID",
                "UNAUTHENTICATED_PRIVILEGED_ACCESS",
            )
        unauth_ok, unauth_leaked = self._is_denied_without_marker(
            unauth,
            test_case,
            contract,
            expected_statuses=contract.unauthenticated_expected_statuses,
            allow_empty_2xx=False,
            gql_contract=gql_contract,
        )
        if unauth_leaked:
            return _result(
                VerdictStatus.UNRESOLVED,
                "BFLA-UNRESOLVED-UNAUTH-MARKER-LEAK",
                "PRIVILEGED_MARKER_OBSERVED_UNAUTHENTICATED",
            )
        if not unauth_ok:
            return _result(
                VerdictStatus.UNRESOLVED,
                "BFLA-UNRESOLVED-UNAUTH-CONTROL",
                "UNAUTHENTICATED_CONTROL_INVALID",
            )

        # 5. Evaluate low-privilege cross-role observation
        if self._matches_privileged_success(
            low_priv, test_case, contract, gql_contract=gql_contract
        ):
            rule_id = "GQL-BFLA-CONFIRMED-001" if gql_contract is not None else "BFLA-CONFIRMED-001"
            return _result(
                VerdictStatus.CONFIRMED,
                rule_id,
                "PRIVILEGED_CONTROL_VALID",
                "UNAUTHENTICATED_CONTROL_VALID",
                "LOW_PRIVILEGE_EXECUTED_PRIVILEGED_OPERATION",
            )

        denied_ok, low_leaked = self._is_denied_without_marker(
            low_priv,
            test_case,
            contract,
            expected_statuses=contract.denied_expected_statuses,
            allow_empty_2xx=True,
            gql_contract=gql_contract,
        )
        if low_leaked:
            return _result(
                VerdictStatus.UNRESOLVED,
                "BFLA-UNRESOLVED-OFF-CONTRACT-MARKER",
                "PRIVILEGED_MARKER_OBSERVED_OUTSIDE_CONTRACT_FIELD",
            )
        if denied_ok:
            is_2xx = (
                low_priv.record.response_status is not None
                and 200 <= low_priv.record.response_status < 300
            )
            if is_2xx and gql_contract is not None:
                return _result(
                    VerdictStatus.DISPROVEN,
                    "GQL-BFLA-DISPROVEN-FIELD-001",
                    "PRIVILEGED_CONTROL_VALID",
                    "UNAUTHENTICATED_CONTROL_VALID",
                    "GRAPHQL_FIELD_DENIED_WITHOUT_MARKER",
                )
            if is_2xx:
                return _result(
                    VerdictStatus.DISPROVEN,
                    "BFLA-DISPROVEN-EMPTY-001",
                    "PRIVILEGED_CONTROL_VALID",
                    "UNAUTHENTICATED_CONTROL_VALID",
                    "LOW_PRIVILEGE_EMPTY_AT_CONTRACT_PATH",
                )
            return _result(
                VerdictStatus.DISPROVEN,
                "BFLA-DISPROVEN-001",
                "PRIVILEGED_CONTROL_VALID",
                "UNAUTHENTICATED_CONTROL_VALID",
                "LOW_PRIVILEGE_DENIED_WITHOUT_MARKER",
            )

        return _result(
            VerdictStatus.UNRESOLVED,
            "BFLA-UNRESOLVED-INCONCLUSIVE",
            "LOW_PRIVILEGE_INCONCLUSIVE_RESPONSE",
        )

    @staticmethod
    def _matches_privileged_success(
        item: EvidenceItem,
        test_case: BflaTestCase,
        contract: BflaContract,
        *,
        gql_contract: GraphqlFieldAuthContract | None = None,
    ) -> bool:
        if item.record.response_status != contract.privileged_expected_status:
            return False
        if not _has_bfla_content_type(item.record, contract, is_error_response=False):
            return False
        if contract.response_mode == "text_exact":
            try:
                raw_text = _decode_utf8_text(item.body_bytes)
            except _TextContractError:
                return False
            return test_case.privileged_marker in raw_text
        try:
            parsed, _ = _parse_json_document(item.body_bytes)
        except _JsonContractError:
            return False
        if gql_contract is not None:
            if not is_graphql_envelope(parsed):
                return False
            assert isinstance(parsed, dict)
            if find_fail_closed_graphql_error(parsed, gql_contract) is not None:
                return False
        extracted = _extract_string_at_path(parsed, contract.privileged_marker_json_path)
        return extracted == test_case.privileged_marker

    @staticmethod
    def _is_denied_without_marker(
        item: EvidenceItem,
        test_case: BflaTestCase,
        contract: BflaContract,
        *,
        expected_statuses: tuple[int, ...],
        allow_empty_2xx: bool,
        gql_contract: GraphqlFieldAuthContract | None = None,
    ) -> tuple[bool, bool]:
        """Return (is_valid_denial, marker_leaked_anywhere)."""
        status = item.record.response_status
        is_expected_4xx = status in expected_statuses
        is_gql_2xx_candidate = (
            gql_contract is not None
            and contract.response_mode == "json_path"
            and status is not None
            and 200 <= status < 300
        )
        is_empty_2xx_candidate = (
            allow_empty_2xx
            and contract.response_mode == "json_path"
            and (contract.denied_empty_json_path is not None or contract.denied_empty_root_array)
            and status is not None
            and 200 <= status < 300
        )

        media = _extract_media_type(item.record)
        treat_as_text = contract.response_mode == "text_exact" or (
            is_expected_4xx and not _is_json_media_type(media)
        )

        parsed = None
        if treat_as_text:
            try:
                raw_text = _decode_utf8_text(item.body_bytes)
            except _TextContractError:
                return False, False
        else:
            try:
                parsed, raw_text = _parse_json_document(item.body_bytes)
            except _JsonContractError:
                # Even on malformed JSON, check raw bytes for leaked marker before returning
                try:
                    raw_fallback = _decode_utf8_text(item.body_bytes)
                except _TextContractError:
                    return False, False
                leaked = _marker_present_anywhere(
                    marker=test_case.privileged_marker,
                    raw_text=raw_fallback,
                    parsed_json=None,
                    record=item.record,
                )
                return False, leaked

        if _marker_present_anywhere(
            marker=test_case.privileged_marker,
            raw_text=raw_text,
            parsed_json=parsed,
            record=item.record,
        ):
            return False, True

        if not (is_expected_4xx or is_empty_2xx_candidate or is_gql_2xx_candidate):
            return False, False
        if not _has_bfla_content_type(item.record, contract, is_error_response=is_expected_4xx):
            return False, False

        if not is_expected_4xx:
            assert parsed is not None
            if is_empty_2xx_candidate:
                if contract.denied_empty_root_array and parsed == []:
                    return True, False
                if contract.denied_empty_json_path is not None and (
                    _has_explicit_empty_value_at_path(parsed, contract.denied_empty_json_path)
                ):
                    return True, False
            if is_gql_2xx_candidate and gql_contract is not None:
                denied, _reasons = evaluate_graphql_field_denial(
                    parsed,
                    marker_path=contract.privileged_marker_json_path,
                    contract=gql_contract,
                )
                return denied, False
            return False, False

        return True, False
