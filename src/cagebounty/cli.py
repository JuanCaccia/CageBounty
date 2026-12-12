"""Minimal argparse CLI for CageBounty (FR-09, ADR-0001)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from cagebounty import __version__
from cagebounty.config.loader import ConfigError, compute_config_digest, load_test_case
from cagebounty.config.schema import TestCase


def resolve_data_dir(override: Path | None = None) -> Path:
    """Resolve local CageBounty data directory using XDG Data Directory by default."""
    if override is not None:
        return override
    xdg_data_home = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg_data_home) if xdg_data_home else Path.home() / ".local" / "share"
    return base / "cagebounty"


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level CLI parser with help for every subcommand."""
    parser = argparse.ArgumentParser(
        prog="cagebounty",
        description=(
            "CageBounty — local-first, evidence-first deterministic IDOR verification assistant "
            "(MVP local mock target 127.0.0.1 only)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Override local XDG data directory for SQLite and bounded evidence artifacts.",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser(
        "init",
        help="Generate a validated local-only MVP test-case JSON template (no secrets).",
    )
    p_init.add_argument("--output", type=Path, required=True, help="Output JSON file path.")
    p_init.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Exact local mock target port on 127.0.0.1 (default: 8765).",
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite the output file if it already exists.",
    )

    p_validate = sub.add_parser(
        "validate",
        help="Validate a test-case JSON configuration and print its canonical digest.",
    )
    p_validate.add_argument("--config", type=Path, required=True, help="Test-case JSON path.")

    p_run = sub.add_parser(
        "run",
        help="Execute the fixed three-control IDOR workflow against the local mock target.",
    )
    p_run.add_argument("--config", type=Path, required=True, help="Test-case JSON path.")

    sub.add_parser("runs", help="List recorded local test runs.")

    p_inspect = sub.add_parser(
        "inspect",
        help="Inspect redacted evidence records for a local run.",
    )
    p_inspect.add_argument("--run-id", required=True, help="UUID of the run to inspect.")

    p_verify = sub.add_parser(
        "verify",
        help="Verify SHA-256 digests of stored redacted evidence records and body artifacts.",
    )
    p_verify.add_argument("--run-id", required=True, help="UUID of the run to verify.")

    p_export = sub.add_parser(
        "export",
        help="Export a sanitized Markdown or JSON report for a completed run.",
    )
    p_export.add_argument("--run-id", required=True, help="UUID of the run to export.")
    p_export.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Report format (default: markdown).",
    )
    p_export.add_argument("--output", type=Path, required=True, help="Report output path.")

    p_purge = sub.add_parser(
        "purge",
        help="Purge local test evidence (requires explicit target selection and --confirm).",
    )
    target_group = p_purge.add_mutually_exclusive_group(required=True)
    target_group.add_argument("--run-id", help="Purge a single run by UUID.")
    target_group.add_argument("--all", action="store_true", help="Purge all local evidence data.")
    p_purge.add_argument(
        "--confirm",
        action="store_true",
        help="Explicitly confirm deletion of selected local evidence.",
    )

    return parser


def _cmd_init(output: Path, port: int, force: bool) -> int:
    if output.exists() and not force:
        print(
            f"Error: {output} already exists. Pass --force to overwrite.",
            file=sys.stderr,
        )
        return 2

    try:
        template = TestCase.model_validate(
            {
                "schema_version": 1,
                "name": "Local mock IDOR test case",
                "target_origin": f"http://127.0.0.1:{port}",
                "allowed_paths": ["/api/v1/resources/{resource_id}"],
                "resource_path_template": "/api/v1/resources/{resource_id}",
                "allowed_methods": ["GET"],
                "identity_a_ref": "CAGEBOUNTY_TOKEN_A",
                "identity_b_ref": "CAGEBOUNTY_TOKEN_B",
                "resource_a_id": "resource-a",
                "resource_b_id": "resource-b",
                "negative_resource_id": "resource-nonexistent",
                "marker_a": "SYNTH_MARKER_A_REPLACE_ME",
                "marker_b": "SYNTH_MARKER_B_REPLACE_ME",
            }
        )
    except ValueError as exc:
        print(f"Error: invalid template parameters: {exc}", file=sys.stderr)
        return 2

    output.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(template.model_dump(mode="json"), indent=2) + "\n"
    output.write_text(serialized, encoding="utf-8")
    print(f"Initialized local test case at {output} targeting {template.target_origin}")
    return 0


def _cmd_validate(config_path: Path) -> int:
    try:
        test_case = load_test_case(config_path)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    digest = compute_config_digest(test_case)
    print(f"Valid TestCase: {test_case.name}")
    print(f"Target origin : {test_case.target_origin} (MVP 127.0.0.1-only)")
    print(f"Config digest : {digest}")
    return 0


def _cmd_run(config_path: Path) -> int:
    try:
        test_case = load_test_case(config_path)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(f"Selected local target: {test_case.target_origin}", file=sys.stderr)
    print(
        "Error: execution transport and orchestrator are scheduled for Phase 2 "
        "(no outbound networking code exists in Phase 1).",
        file=sys.stderr,
    )
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning an integer exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "init":
        return _cmd_init(output=args.output, port=args.port, force=args.force)
    if args.command == "validate":
        return _cmd_validate(config_path=args.config)
    if args.command == "run":
        return _cmd_run(config_path=args.config)

    print(
        f"Error: command '{args.command}' requires the Phase 3 evidence store "
        f"(data dir: {resolve_data_dir(args.data_dir)}).",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
