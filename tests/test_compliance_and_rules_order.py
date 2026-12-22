"""Tests for canonical rules.toml field ordering and deterministic OWASP / NIST AI RMF compliance map."""
from __future__ import annotations

import pathlib

from ai_sec_gate.cli import main
from ai_sec_gate.compliance import (
    render_compliance_markdown,
    validate_rules_toml_field_order,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_rules_toml_canonical_field_order_and_nist_coverage() -> None:
    violations = validate_rules_toml_field_order()
    assert violations == [], f"rules.toml schema/order violations: {violations}"


def test_rules_toml_field_order_rejects_swapped_keys(tmp_path: pathlib.Path) -> None:
    bad_rules = tmp_path / "rules.toml"
    bad_rules.write_text(
        '[rule_docs.PY-TEST-001]\n'
        'cwe = "CWE-20"\n'
        'title = "Wrong order"\n'
        'owasp = "OWASP A03:2021 Injection"\n'
        'why = "Because."\n'
        'action = "Fix it."\n'
        '[posture_docs.POSTURE-ENV]\n'
        'title = "Env"\n'
        'why = "Why"\n'
        'fix = "Fix"\n',
        encoding="utf-8",
    )
    violations = validate_rules_toml_field_order(bad_rules)
    assert any("PY-TEST-001" in v and "key order" in v for v in violations)


def test_committed_compliance_map_matches_rules_toml_zero_drift() -> None:
    committed = REPO_ROOT / "COMPLIANCE.md"
    assert committed.is_file(), "COMPLIANCE.md must exist at repository root"
    expected = render_compliance_markdown()
    assert committed.read_text(encoding="utf-8") == expected
    assert "NIST AI RMF 1.0" in expected
    assert "OWASP LLM01:2025 Prompt Injection" in expected
    assert "PY-URL-001" in expected
    assert "JS-URL-001" in expected


def test_compliance_cli_write_and_check(tmp_path: pathlib.Path) -> None:
    out_file = tmp_path / "COMPLIANCE.md"
    assert main(["compliance", "--write", str(out_file)]) == 0
    assert main(["compliance", "--check", str(out_file)]) == 0

    out_file.write_text("# stale\n", encoding="utf-8")
    assert main(["compliance", "--check", str(out_file)]) == 1
