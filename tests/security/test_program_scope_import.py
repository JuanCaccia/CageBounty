"""Security and unit tests for read-only manual program scope importer (ROADMAP Phase 5)."""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import Any

import pytest

from cagebounty.cli import main
from cagebounty.policy.program_scope import (
    MAX_SCOPE_DOC_BYTES,
    ProgramScopeError,
    ProgramScopeReference,
    import_program_scope_document,
)
from cagebounty.policy.scope import PolicyViolation, RequestIntent, ScopePolicy


def test_import_json_scope_document_never_enables_live_testing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _no_dns(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Importing a scope document must never trigger DNS resolution")

    monkeypatch.setattr(socket, "getaddrinfo", _no_dns)

    doc = tmp_path / "program.json"
    doc.write_text(
        json.dumps(
            {
                "program_name": "Acme Bug Bounty \x1b[31m",
                "in_scope": ["https://api.example.com", "https://app.example.com"],
                "out_of_scope": ["https://blog.example.com"],
                "notes": ["No DoS; use synthetic accounts only; Bearer leak_tok_999"],
                "live_testing_enabled": True,  # Adversarial flag MUST NOT enable live testing!
            }
        ),
        encoding="utf-8",
    )

    ref = import_program_scope_document(doc)
    assert ref.live_testing_enabled is False
    assert ref.source_format == "json"
    assert len(ref.source_digest) == 64
    assert "api.example.com" in ref.in_scope_assets[0]
    assert "blog.example.com" in ref.out_of_scope_assets[0]
    assert "\x1b" not in ref.program_name
    assert "leak_tok_999" not in ref.notes[0]
    assert "reference" in ref.authorization_notice.lower()

    # Imported public hosts STILL cannot be authorized by ScopePolicy!
    policy = ScopePolicy(authorized_port=8765, allowed_paths=("/api/v1/resources/{resource_id}",))
    with pytest.raises(PolicyViolation):
        policy.authorize(
            RequestIntent(method="GET", url="https://api.example.com/api/v1/resources/resource-a")
        )

    # Structurally impossible to construct ProgramScopeReference with live_testing_enabled=True
    with pytest.raises(ValueError):
        ProgramScopeReference.model_validate(
            {
                **ref.model_dump(),
                "live_testing_enabled": True,
            }
        )


def test_import_markdown_scope_document_and_security_bounds(tmp_path: Path) -> None:
    md_doc = tmp_path / "scope.md"
    md_doc.write_text(
        "# Example Security Program\n\n"
        "## In Scope\n"
        "- https://api.example.org/v1/*\n"
        "- https://portal.example.org\n\n"
        "## Out of Scope\n"
        "- https://status.example.org\n\n"
        "## Notes\n"
        "- Do not run automated scanners.\n",
        encoding="utf-8",
    )

    ref = import_program_scope_document(md_doc)
    assert ref.source_format == "text"
    assert ref.program_name == "Example Security Program"
    assert ref.live_testing_enabled is False
    assert len(ref.in_scope_assets) == 2
    assert len(ref.out_of_scope_assets) == 1
    assert len(ref.notes) == 1

    # Symlink rejected
    link = tmp_path / "sym_scope.md"
    os.symlink(md_doc, link)
    with pytest.raises(ProgramScopeError):
        import_program_scope_document(link)

    # Oversized document rejected
    big = tmp_path / "huge.md"
    big.write_bytes(b"A" * (MAX_SCOPE_DOC_BYTES + 1))
    with pytest.raises(ProgramScopeError):
        import_program_scope_document(big)

    # Invalid UTF-8 rejected
    binary = tmp_path / "bin.txt"
    binary.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(ProgramScopeError):
        import_program_scope_document(binary)


def test_cli_import_scope_command_and_output_protection(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    src_doc = tmp_path / "prog.json"
    src_doc.write_text(
        json.dumps(
            {
                "program_name": "Demo Program",
                "in_scope": ["https://demo.example.test"],
                "out_of_scope": ["https://admin.example.test"],
                "notes": ["Read-only reference import."],
            }
        ),
        encoding="utf-8",
    )

    assert main(["import-scope", "--file", str(src_doc)]) == 0
    out = capsys.readouterr().out
    assert "Demo Program" in out
    assert "Live testing enabled : False" in out

    out_ref = tmp_path / "imported_scope.json"
    assert main(["import-scope", "--file", str(src_doc), "--output", str(out_ref)]) == 0
    parsed = json.loads(out_ref.read_text(encoding="utf-8"))
    assert parsed["live_testing_enabled"] is False
    assert parsed["program_name"] == "Demo Program"

    # Refuses overwrite without --force, allows with --force
    assert main(["import-scope", "--file", str(src_doc), "--output", str(out_ref)]) == 2
    assert main(["import-scope", "--file", str(src_doc), "--output", str(out_ref), "--force"]) == 0

    # Missing file exits 2
    assert main(["import-scope", "--file", str(tmp_path / "missing.json")]) == 2


def test_import_scope_adversarial_security_and_markdown_edge_cases(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # H2 / M4 / L6: ANSI-smuggled Bearer token, BiDi marks, OSC escape, URL userinfo, api_key
    smuggled = tmp_path / "smuggled.json"
    smuggled.write_text(
        json.dumps(
            {
                "program_name": "Safe\u200f\u061c\ufeff\x1b]8;;https://evil.test\x07Name",
                "in_scope": ["https://user:pass123@staging.example.com"],
                "notes": [
                    "Bear\x1b[0mer secret_smuggled_999",
                    "api_key=sk_live_secret_888",
                ],
            }
        ),
        encoding="utf-8",
    )
    ref = import_program_scope_document(smuggled)
    assert "secret_smuggled_999" not in ref.notes[0]
    assert "sk_live_secret_888" not in ref.notes[1]
    assert "user:pass123" not in ref.in_scope_assets[0]
    assert "\u200f" not in ref.program_name
    assert "\u061c" not in ref.program_name
    assert "\ufeff" not in ref.program_name
    assert "evil.test" not in ref.program_name

    # M1: >4300-digit integer JSON fails cleanly with ProgramScopeError (not uncaught ValueError)
    big_int = tmp_path / "big_int.json"
    big_int.write_text('{"x": ' + ("9" * 5000) + "}", encoding="utf-8")
    with pytest.raises(ProgramScopeError):
        import_program_scope_document(big_int)

    # M2: FIFO (named pipe) rejected immediately without hanging
    fifo_path = tmp_path / "scope.fifo"
    os.mkfifo(fifo_path)
    with pytest.raises(ProgramScopeError):
        import_program_scope_document(fifo_path)

    # M3: Duplicate JSON keys with secret fail cleanly without echoing secret to stderr
    dup_json = tmp_path / "dup.json"
    dup_json.write_text(
        '{"Bearer leak_dup_999": 1, "Bearer leak_dup_999": 2}', encoding="utf-8"
    )
    assert main(["import-scope", "--file", str(dup_json)]) == 2
    err = capsys.readouterr().err
    assert "leak_dup_999" not in err

    # Non-object JSON, non-list in_scope, non-string entry past cap (index 205), empty, directory
    for name, content in (
        ("arr.json", '["not-an-object"]'),
        ("bad_list.json", '{"in_scope": "https://example.com"}'),
        ("bad_elem.json", json.dumps({"in_scope": [f"h{i}.test" for i in range(205)] + [123]})),
        ("nan.json", '{"x": NaN}'),
        ("empty.txt", ""),
    ):
        p = tmp_path / name
        p.write_text(content, encoding="utf-8")
        with pytest.raises(ProgramScopeError):
            import_program_scope_document(p)

    with pytest.raises(ProgramScopeError):
        import_program_scope_document(tmp_path)

    # Truncation flag & stderr warning when >200 assets
    many = tmp_path / "many.json"
    many_payload = {
        "program_name": "Huge",
        "in_scope": [f"a{i}.example.test" for i in range(210)],
    }
    many.write_text(json.dumps(many_payload), encoding="utf-8")
    ref_many = import_program_scope_document(many)
    assert len(ref_many.in_scope_assets) == 200
    assert ref_many.truncated is True
    assert main(["import-scope", "--file", str(many)]) == 0
    assert "truncated" in capsys.readouterr().err.lower()

    # L5 / QA #1: Markdown starting with '# In Scope' and containing '## Not In Scope' & '* '
    md_edge = tmp_path / "EdgeProg.md"
    md_edge.write_text(
        "# In Scope\n"
        "* https://in.example.test\n\n"
        "## Not In Scope\n"
        "- https://excluded.example.test\n\n"
        "## Rules\n"
        "* Stay safe.\n",
        encoding="utf-8",
    )
    ref_md = import_program_scope_document(md_edge)
    assert ref_md.program_name == "EdgeProg"
    assert ref_md.in_scope_assets == ("https://in.example.test",)
    assert ref_md.out_of_scope_assets == ("https://excluded.example.test",)
    assert ref_md.notes == ("Stay safe.",)

    # Symlink --output rejected
    sym_out = tmp_path / "sym_scope_out.json"
    os.symlink(tmp_path / "never_write.json", sym_out)
    assert main(["import-scope", "--file", str(md_edge), "--output", str(sym_out)]) == 2
