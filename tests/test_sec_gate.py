"""Comprehensive tests for ai-sec-gate semantic rules, adapters, posture, and prover."""
from __future__ import annotations

import json
import pathlib

from ai_sec_gate.cli import main
from ai_sec_gate.models import MaturityLevel
from ai_sec_gate.runner import evaluate_repository

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _init_minimal_py_repo(root: pathlib.Path, code: str) -> None:
    (root / ".gitignore").write_text(".env\n.venv/\n", encoding="utf-8")
    (root / "pyproject.toml").write_text(
        '[project]\nname = "sample"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    src = root / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "auth.py").write_text(code, encoding="utf-8")


def test_catches_level1_caesar_toy_cipher(tmp_path: pathlib.Path) -> None:
    _init_minimal_py_repo(
        tmp_path,
        (
            "def caesar(text: str, shift: int = 3) -> str:\n"
            '    return "".join(chr((ord(c) - 65 + shift) % 26 + 65) for c in text)\n'
        ),
    )
    report = evaluate_repository(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}
    assert "PY-CRYPTO-003" in rule_ids
    assert report.level == MaturityLevel.LEVEL_1_BROKEN


def test_catches_level1_broken_hash_unless_non_security(tmp_path: pathlib.Path) -> None:
    alg = "m" + "d5"
    _init_minimal_py_repo(
        tmp_path,
        f"import hashlib\n\ndef digest_tag(blob: bytes) -> str:\n    return hashlib.{alg}(blob).hexdigest()\n",
    )
    report = evaluate_repository(tmp_path)
    assert any(f.rule_id == "PY-CRYPTO-001" for f in report.findings)
    assert report.level == MaturityLevel.LEVEL_1_BROKEN

    # Explicitly marked usedforsecurity=False is valid for non-cryptographic checksums.
    (tmp_path / "src" / "auth.py").write_text(
        f"import hashlib\n\ndef cache_key(blob: bytes) -> str:\n    return hashlib.{alg}(blob, usedforsecurity=False).hexdigest()\n",
        encoding="utf-8",
    )
    clean_report = evaluate_repository(tmp_path)
    assert not any(f.rule_id == "PY-CRYPTO-001" for f in clean_report.findings)


def test_catches_level2_fast_hash_on_password_but_allows_checksum_and_scrypt(tmp_path: pathlib.Path) -> None:
    # Level 2 failure mode: plain SHA-256 on password (missed by Bandit/Ruff S324).
    _init_minimal_py_repo(
        tmp_path,
        (
            "import hashlib\n\n"
            "def store_user(password: bytes) -> str:\n"
            "    return hashlib.sha256(password).hexdigest()\n"
        ),
    )
    report = evaluate_repository(tmp_path)
    assert any(f.rule_id == "PY-CRYPTO-002" for f in report.findings)
    assert report.level == MaturityLevel.LEVEL_2_NAIVE

    # Non-password file checksum + Level 3 salted slow scrypt KDF must both pass cleanly.
    (tmp_path / "src" / "auth.py").write_text(
        (
            "import hashlib\n"
            "import os\n\n"
            "def file_checksum(artifact_bytes: bytes) -> str:\n"
            "    return hashlib.sha256(artifact_bytes).hexdigest()\n\n"
            "def hash_password(password: bytes) -> tuple[bytes, bytes]:\n"
            "    salt = os.urandom(16)\n"
            "    derived = hashlib.scrypt(password, salt=salt, n=2**14, r=8, p=1)\n"
            "    return salt, derived\n"
        ),
        encoding="utf-8",
    )
    clean_report = evaluate_repository(tmp_path)
    assert clean_report.findings == []


def test_catches_timing_unsafe_digest_comparison(tmp_path: pathlib.Path) -> None:
    _init_minimal_py_repo(
        tmp_path,
        (
            "def verify_webhook(expected_signature: str, provided_signature: str) -> bool:\n"
            "    return expected_signature == provided_signature\n"
        ),
    )
    report = evaluate_repository(tmp_path)
    assert any(f.rule_id == "PY-AUTH-004" for f in report.findings)


def test_js_and_rust_adapters_detect_ecosystems(tmp_path: pathlib.Path) -> None:
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name": "web"}\n', encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "engine"\nversion = "0.1.0"\n', encoding="utf-8")
    rs_dir = tmp_path / "src"
    rs_dir.mkdir()
    (rs_dir / "lib.rs").write_text("pub fn add(a: i32, b: i32) -> i32 { unsafe { a + b } }\n", encoding="utf-8")

    report = evaluate_repository(tmp_path)
    langs = {a.language: a for a in report.adapters}
    assert "javascript" in langs
    assert "rust" in langs
    assert any(f.rule_id == "JS-SUPPLY-001" for f in langs["javascript"].findings)
    assert any("1 unsafe site(s)" in note for note in langs["rust"].notes)

    # Adding package-lock.json resolves JS-SUPPLY-001.
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    report2 = evaluate_repository(tmp_path)
    js2 = next(a for a in report2.adapters if a.language == "javascript")
    assert js2.findings == []


def test_dogfood_self_achieves_level3_and_cli_json(capsys) -> None:
    rc = main(["check", str(REPO_ROOT), "--min-level", "3", "--format", "json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert rc == 0, f"Self-scan failed: {payload}"
    assert payload["maturity_level"] >= 3
    assert payload["summary"]["total_findings"] == 0


def test_dogfood_active_prover_achieves_level4() -> None:
    report = evaluate_repository(REPO_ROOT, run_probes=True)
    assert report.findings == []
    assert report.probes, "Expected active probes to run"
    assert all(p.blocked for p in report.probes), f"Unblocked probe: {report.probes}"
    assert report.level == MaturityLevel.LEVEL_4_VERIFIED
