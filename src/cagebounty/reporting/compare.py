"""Verified multi-run evidence comparison and renderers (ROADMAP Phase 5)."""

from __future__ import annotations

import json
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from cagebounty.evidence.hashing import INTEGRITY_LIMITATION_NOTE
from cagebounty.evidence.models import ControlType
from cagebounty.evidence.store import (
    RunIntegrityReport,
    StoredRunBundle,
    effective_verdict_for_run,
)
from cagebounty.policy.redaction import Redactor, sanitize_untrusted_text
from cagebounty.verification.verdicts import VerdictStatus

_CONTROL_ORDER = (
    ControlType.POSITIVE,
    ControlType.NEGATIVE,
    ControlType.CROSS_IDENTITY,
)


def _md_cell(value: object) -> str:
    return (
        sanitize_untrusted_text(value)
        .replace("|", "\\|")
        .replace("`", "'")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


class ControlDiff(BaseModel):
    """Per-control observation diff between two verified runs."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_type: ControlType
    status_a: int | None
    status_b: int | None
    status_changed: bool
    body_digest_a: str | None
    body_digest_b: str | None
    body_digest_changed: bool
    truncated_a: bool
    truncated_b: bool
    error_a: str | None
    error_b: str | None


class RunComparison(BaseModel):
    """Deterministic, integrity-checked comparison of two persisted local runs."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_a_id: UUID
    run_b_id: UUID
    run_a_verdict: VerdictStatus
    run_b_verdict: VerdictStatus
    run_a_rule_id: str
    run_b_rule_id: str
    run_a_integrity_valid: bool
    run_b_integrity_valid: bool
    both_integrity_valid: bool
    verdict_changed: bool
    config_changed: bool
    config_digest_a: str
    config_digest_b: str
    control_diffs: tuple[ControlDiff, ...]
    summary_note: str
    integrity_limitation_note: str = INTEGRITY_LIMITATION_NOTE


def compare_runs(
    bundle_a: StoredRunBundle,
    integrity_a: RunIntegrityReport,
    bundle_b: StoredRunBundle,
    integrity_b: RunIntegrityReport,
) -> RunComparison:
    """Compare two persisted runs using their integrity-verified effective verdicts."""
    if integrity_a.run_id != bundle_a.run.id:
        raise ValueError("integrity_a.run_id does not match bundle_a.run.id")
    if integrity_b.run_id != bundle_b.run.id:
        raise ValueError("integrity_b.run_id does not match bundle_b.run.id")

    redactor = Redactor()
    verdict_a = effective_verdict_for_run(bundle_a, integrity_a)
    verdict_b = effective_verdict_for_run(bundle_b, integrity_b)

    by_ctrl_a = {item.record.control_type: item.record for item in bundle_a.evidence_items}
    by_ctrl_b = {item.record.control_type: item.record for item in bundle_b.evidence_items}

    diffs: list[ControlDiff] = []
    for ctrl in _CONTROL_ORDER:
        rec_a = by_ctrl_a.get(ctrl)
        rec_b = by_ctrl_b.get(ctrl)
        status_a = None if rec_a is None else rec_a.response_status
        status_b = None if rec_b is None else rec_b.response_status
        digest_a = None if rec_a is None else rec_a.response_body_digest
        digest_b = None if rec_b is None else rec_b.response_body_digest
        err_a = (
            None
            if rec_a is None or rec_a.transport_error is None
            else redactor.redact_and_sanitize(rec_a.transport_error)
        )
        err_b = (
            None
            if rec_b is None or rec_b.transport_error is None
            else redactor.redact_and_sanitize(rec_b.transport_error)
        )
        diffs.append(
            ControlDiff(
                control_type=ctrl,
                status_a=status_a,
                status_b=status_b,
                status_changed=status_a != status_b,
                body_digest_a=digest_a,
                body_digest_b=digest_b,
                body_digest_changed=digest_a != digest_b,
                truncated_a=False if rec_a is None else rec_a.response_truncated,
                truncated_b=False if rec_b is None else rec_b.response_truncated,
                error_a=err_a,
                error_b=err_b,
            )
        )

    both_valid = integrity_a.all_valid and integrity_b.all_valid
    semantic_a = bundle_a.test_case.model_dump(mode="json", exclude={"id", "created_at"})
    semantic_b = bundle_b.test_case.model_dump(mode="json", exclude={"id", "created_at"})
    config_changed = (
        semantic_a != semantic_b
        or not integrity_a.config_digest_valid
        or not integrity_b.config_digest_valid
    )
    if not both_valid:
        summary_note = (
            "Integrity verification failed on one or both runs; affected verdict(s) were "
            "forced to UNRESOLVED."
        )
    elif bundle_a.run.id == bundle_b.run.id:
        summary_note = (
            f"Run A and Run B refer to the same run ID ({verdict_a.status.value}); "
            "no cross-run delta."
        )
    elif (
        verdict_a.status is VerdictStatus.CONFIRMED
        and verdict_b.status is VerdictStatus.DISPROVEN
    ):
        if config_changed:
            summary_note = (
                "Verdict changed CONFIRMED -> DISPROVEN across DIFFERENT test-case "
                "configurations; remediation is not verified under identical config."
            )
        else:
            summary_note = (
                "Verdict transitioned CONFIRMED -> DISPROVEN (remediation verified under "
                "identical config and valid controls)."
            )
    elif (
        verdict_a.status is VerdictStatus.DISPROVEN
        and verdict_b.status is VerdictStatus.CONFIRMED
    ):
        caveat = " (Note: test-case configurations differ.)" if config_changed else ""
        summary_note = (
            "Verdict regressed DISPROVEN -> CONFIRMED "
            f"(cross-identity marker B newly observed).{caveat}"
        )
    elif verdict_a.status is not verdict_b.status:
        caveat = " across different test-case configurations" if config_changed else ""
        summary_note = (
            f"Verdict changed: {verdict_a.status.value} -> {verdict_b.status.value}{caveat}."
        )
    else:
        caveat = " (test-case configurations differ)" if config_changed else ""
        summary_note = f"Verdict unchanged ({verdict_a.status.value}){caveat}."

    return RunComparison(
        run_a_id=bundle_a.run.id,
        run_b_id=bundle_b.run.id,
        run_a_verdict=verdict_a.status,
        run_b_verdict=verdict_b.status,
        run_a_rule_id=redactor.redact_and_sanitize(verdict_a.rule_id),
        run_b_rule_id=redactor.redact_and_sanitize(verdict_b.rule_id),
        run_a_integrity_valid=integrity_a.all_valid,
        run_b_integrity_valid=integrity_b.all_valid,
        both_integrity_valid=both_valid,
        verdict_changed=verdict_a.status is not verdict_b.status,
        config_changed=config_changed,
        config_digest_a=bundle_a.run.config_digest,
        config_digest_b=bundle_b.run.config_digest,
        control_diffs=tuple(diffs),
        summary_note=summary_note,
    )


def render_comparison_text(comp: RunComparison) -> str:
    """Render a concise sanitized terminal summary of a two-run comparison."""
    lines = [
        f"Run A         : {comp.run_a_id} ({comp.run_a_verdict.value}, "
        f"integrity={'VALID' if comp.run_a_integrity_valid else 'CORRUPT'})",
        f"Run B         : {comp.run_b_id} ({comp.run_b_verdict.value}, "
        f"integrity={'VALID' if comp.run_b_integrity_valid else 'CORRUPT'})",
        f"Verdict Diff  : {comp.run_a_verdict.value} -> {comp.run_b_verdict.value} "
        f"(changed={comp.verdict_changed})",
        f"Config Diff   : {'CHANGED' if comp.config_changed else 'IDENTICAL'}",
        f"Summary       : {sanitize_untrusted_text(comp.summary_note)}",
        "",
        "Control Comparison:",
    ]
    for d in comp.control_diffs:
        st_a = "NONE" if d.status_a is None else str(d.status_a)
        st_b = "NONE" if d.status_b is None else str(d.status_b)
        dig_status = "CHANGED" if d.body_digest_changed else "SAME"
        extras: list[str] = []
        if d.truncated_a or d.truncated_b:
            extras.append(f"truncated={d.truncated_a}->{d.truncated_b}")
        if d.error_a is not None or d.error_b is not None:
            extras.append(f"error={d.error_a or 'None'}->{d.error_b or 'None'}")
        suffix = f"  [{'; '.join(extras)}]" if extras else ""
        lines.append(
            f"  {d.control_type.value:<14} status: {st_a:<4} -> {st_b:<4}  "
            f"body_digest: {dig_status}{suffix}"
        )
    lines.append(f"\nNote: {comp.integrity_limitation_note}")
    return "\n".join(lines) + "\n"


def render_comparison_json(comp: RunComparison) -> str:
    """Render a deterministic JSON representation of a two-run comparison."""
    serialized = json.dumps(
        comp.model_dump(mode="json"), indent=2, sort_keys=True, ensure_ascii=True
    )
    return serialized + "\n"


def render_comparison_markdown(comp: RunComparison) -> str:
    """Render a sanitized Markdown report comparing two persisted runs."""
    lines = [
        "# CageBounty Run Comparison",
        "",
        f"- **Run A:** `{comp.run_a_id}` — `{comp.run_a_verdict.value}` "
        f"(`{_md_cell(comp.run_a_rule_id)}`, integrity=`{comp.run_a_integrity_valid}`)",
        f"- **Run B:** `{comp.run_b_id}` — `{comp.run_b_verdict.value}` "
        f"(`{_md_cell(comp.run_b_rule_id)}`, integrity=`{comp.run_b_integrity_valid}`)",
        f"- **Verdict Transition:** `{comp.run_a_verdict.value} -> {comp.run_b_verdict.value}`",
        f"- **Config Changed:** `{comp.config_changed}`",
        f"- **Summary:** `{_md_cell(comp.summary_note)}`",
        "",
        "| Control | Status A | Status B | Status Changed | Body Digest Changed "
        "| Truncated (A->B) | Errors (A->B) |",
        "|---|---|---|---|---|---|---|",
    ]
    for d in comp.control_diffs:
        st_a = "NONE" if d.status_a is None else str(d.status_a)
        st_b = "NONE" if d.status_b is None else str(d.status_b)
        err_cell = _md_cell(f"{d.error_a or 'None'} -> {d.error_b or 'None'}")
        lines.append(
            f"| `{d.control_type.value}` | `{st_a}` | `{st_b}` | "
            f"`{d.status_changed}` | `{d.body_digest_changed}` | "
            f"`{d.truncated_a} -> {d.truncated_b}` | `{err_cell}` |"
        )
    lines.extend(["", f"> {comp.integrity_limitation_note}", ""])
    return "\n".join(lines)
