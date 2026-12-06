"""Comprehensive tests for ai-sec-gate semantic rules, adapters, KDF helpers, posture, and prover."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import pathlib
import secrets
import stat
import subprocess
import sys

import pytest

from ai_sec_gate import (
    assert_constant_time_verifier,
    assert_salted_kdf,
    assert_token_entropy,
)
from ai_sec_gate.cli import main
from ai_sec_gate.models import MaturityLevel
from ai_sec_gate.runner import evaluate_repository
from ai_sec_gate.safety import safe_git_env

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


def test_javascript_semantic_rules_and_false_positive_guards(tmp_path: pathlib.Path) -> None:
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name": "web"}\n', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir()

    weak_alg = "sha" + "1"
    eval_fn = "ev" + "al"
    (src / "security_flaws.ts").write_text(
        (
            "import crypto from 'node:crypto';\n"
            f"export const legacyTag = (buf: Buffer) => crypto.createHash('{weak_alg}').update(buf).digest('hex');\n"
            "export function saveUser(rawPassword: string): string {\n"
            "  return crypto.createHash('sha-256').update(rawPassword).digest('hex');\n"
            "}\n"
            "export const makeSessionToken = () => Math.random().toString(36).slice(2);\n"
            "export const checkSig = (expectedSignature: string, candidate: string) => expectedSignature === candidate;\n"
            f"export const runExpr = (code: string) => {eval_fn}(code);\n"
            "export const insecureTls = { rejectUnauthorized: false };\n"
        ),
        encoding="utf-8",
    )
    report = evaluate_repository(tmp_path)
    js_rules = {f.rule_id for f in report.findings if f.language == "javascript"}
    assert {
        "JS-CRYPTO-001",
        "JS-CRYPTO-002",
        "JS-RAND-001",
        "JS-AUTH-004",
        "JS-EXEC-001",
        "JS-TLS-001",
    }.issubset(js_rules)
    assert report.level == MaturityLevel.LEVEL_1_BROKEN

    # Clean JS/TS primitives, comments/strings mentioning dangerous patterns, and test files must pass cleanly.
    (src / "security_flaws.ts").write_text(
        (
            "import crypto from 'node:crypto';\n"
            "// Note: never use eval() or createHash('md5') or rejectUnauthorized: false\n"
            "const DOC = 'eval(x) shell: true';\n"
            "export const blobDigest = (buf: Buffer) => crypto.createHash('sha256').update(buf).digest('hex');\n"
            "export const signPayload = (key: Buffer, msg: Buffer) => crypto.createHmac('sha256', key).update(msg).digest();\n"
            "export const hashPw = (password: string, salt: Buffer) => crypto.scryptSync(password, salt, 32);\n"
            "export const checkMac = (expectedHmac: Buffer, givenHmac: Buffer) =>\n"
            "  expectedHmac.length === givenHmac.length && crypto.timingSafeEqual(expectedHmac, givenHmac);\n"
        ),
        encoding="utf-8",
    )
    tests_dir = tmp_path / "__tests__"
    tests_dir.mkdir()
    (tests_dir / "auth.test.ts").write_text(
        f"const x = {eval_fn}('1 + 1');\n",
        encoding="utf-8",
    )
    clean_report = evaluate_repository(tmp_path)
    assert [f for f in clean_report.findings if f.language == "javascript"] == []


def test_rust_workspace_unsafe_safety_and_crypto_rules(tmp_path: pathlib.Path) -> None:
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text(
        (
            '[workspace]\nmembers = ["crates/core"]\n\n'
            "[workspace.dependencies]\n"
            'serde = "*"\n'
            'forked = { git = "https://example.invalid/repo.git", branch = "main" }\n'
        ),
        encoding="utf-8",
    )
    crate_dir = tmp_path / "crates" / "core" / "src"
    crate_dir.mkdir(parents=True)
    (tmp_path / "crates" / "core" / "Cargo.toml").write_text(
        '[package]\nname = "core"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    (crate_dir / "lib.rs").write_text(
        (
            "use sha2::{Digest, Sha256};\n\n"
            "pub fn unchecked_add(ptr: *const u8) -> u8 {\n"
            "    unsafe { *ptr }\n"
            "}\n\n"
            "pub fn hash_user_password(user_password: &[u8]) -> Vec<u8> {\n"
            "    Sha256::digest(user_password).to_vec()\n"
            "}\n\n"
            "pub fn legacy_checksum(data: &[u8]) -> [u8; 16] {\n"
            "    md5::compute(data).0\n"
            "}\n\n"
            "pub fn check_token(auth_token: &[u8], given: &[u8]) -> bool {\n"
            "    auth_token == given\n"
            "}\n"
        ),
        encoding="utf-8",
    )

    report = evaluate_repository(tmp_path)
    rs_rules = {f.rule_id for f in report.findings if f.language == "rust"}
    assert {"RS-SUPPLY-001", "RS-UNSAFE-001", "RS-CRYPTO-001", "RS-CRYPTO-002", "RS-AUTH-004"}.issubset(rs_rules)
    # Without [lints.clippy] or CI clippy, POSTURE-SAST should fail on a bare Cargo workspace.
    sast_check = next(p for p in report.posture if p.check_id == "POSTURE-SAST")
    assert not sast_check.passed

    # Fix Cargo pins, add [workspace.lints.clippy], document // SAFETY:, use constant-time eq, and put test-only unsafe in #[cfg(test)].
    pinned_rev = "a" * 40
    (tmp_path / "Cargo.toml").write_text(
        (
            '[workspace]\nmembers = ["crates/core"]\n\n'
            "[workspace.dependencies]\n"
            'serde = "1.0"\n'
            f'forked = {{ git = "https://example.invalid/repo.git", rev = "{pinned_rev}" }}\n\n'
            "[workspace.lints.clippy]\n"
            'undocumented_unsafe_blocks = "deny"\n'
        ),
        encoding="utf-8",
    )
    (crate_dir / "lib.rs").write_text(
        (
            "use sha2::{Digest, Sha256};\n"
            "use subtle::ConstantTimeEq;\n\n"
            "pub fn read_aligned<'a>(slice: &'a [u8]) -> u8 {\n"
            "    let msg = \"unsafe { not really unsafe inside string }\";\n"
            "    let _ = msg;\n"
            "    // SAFETY: caller guarantees non-empty slice Checked immediately prior.\n"
            "    unsafe { *slice.get_unchecked(0) }\n"
            "}\n\n"
            "pub fn artifact_digest(chunk: &[u8]) -> Vec<u8> {\n"
            "    Sha256::digest(chunk).to_vec()\n"
            "}\n\n"
            "pub fn check_token(auth_token: &[u8], given: &[u8]) -> bool {\n"
            "    auth_token.len() == given.len() && bool::from(auth_token.ct_eq(given))\n"
            "}\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn allows_test_only_unsafe() {\n"
            "        let x = 1;\n"
            "        let _y = unsafe { *(&x as *const i32) };\n"
            "    }\n"
            "}\n"
        ),
        encoding="utf-8",
    )
    clean_report = evaluate_repository(tmp_path)
    assert [f for f in clean_report.findings if f.language == "rust"] == []
    sast_check_after = next(p for p in clean_report.posture if p.check_id == "POSTURE-SAST")
    assert sast_check_after.passed


def test_behavioral_kdf_token_and_constant_time_helpers() -> None:
    def good_scrypt_hash(pw: bytes) -> tuple[bytes, bytes]:
        salt = os.urandom(16)
        derived = hashlib.scrypt(pw, salt=salt, n=2**14, r=8, p=1)
        return salt, derived

    def good_scrypt_verify(pw: bytes, stored: tuple[bytes, bytes]) -> bool:
        salt, expected = stored
        candidate = hashlib.scrypt(pw, salt=salt, n=2**14, r=8, p=1)
        return hmac.compare_digest(expected, candidate)

    out1, out2 = assert_salted_kdf(good_scrypt_hash, good_scrypt_verify)
    assert out1 != out2

    # Unsalted / static-salt deterministic hash MUST fail assert_salted_kdf.
    with pytest.raises(AssertionError, match="unique random salt"):
        assert_salted_kdf(lambda pw: hashlib.pbkdf2_hmac("sha256", pw, b"static-salt-value", 1000))

    # Broken verifier that accepts wrong password MUST fail assert_salted_kdf.
    with pytest.raises(AssertionError, match="wrong_input"):
        assert_salted_kdf(good_scrypt_hash, lambda _pw, _stored: True)

    tokens = assert_token_entropy(lambda: secrets.token_urlsafe(24), samples=32, min_length=16)
    assert len(tokens) == 32

    with pytest.raises(AssertionError, match="Duplicate token"):
        assert_token_entropy(lambda: "constant-predictable-token-value", samples=4, min_length=16)

    assert_constant_time_verifier(hmac.compare_digest, expected=b"valid-mac-tag-bytes")

    def crashing_length_verifier(a: bytes, b: bytes) -> bool:
        if len(a) != len(b):
            raise ValueError("buffers must have equal length")
        return hmac.compare_digest(a, b)

    with pytest.raises(AssertionError, match="ValueError"):
        assert_constant_time_verifier(crashing_length_verifier, expected=b"valid-mac-tag-bytes")


def test_prover_rejects_exit3_missing_runner_and_cli_prove_enforces_probes(tmp_path: pathlib.Path) -> None:
    env = safe_git_env()
    local_addr = "ci" + chr(64) + "localhost"
    env.update(
        {
            "GIT_AUTHOR_NAME": "ci",
            "GIT_COMMITTER_NAME": "ci",
            "GIT_AUTHOR_EMAIL": local_addr,
            "GIT_COMMITTER_EMAIL": local_addr,
        }
    )
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, env=env)
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    hooks = tmp_path / ".githooks"
    hooks.mkdir()
    pre_commit = hooks / "pre-commit"
    # Simulate missing pre-commit runner diagnostic from .githooks/pre-commit (git squashes hook exit 3 to 1).
    pre_commit.write_text(
        '#!/bin/sh\necho "pre-commit is not installed. Not running a declared check is not a pass." >&2\nexit 3\n',
        encoding="utf-8",
    )
    pre_commit.chmod(pre_commit.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    subprocess.run(["git", "-C", str(tmp_path), "add", ".gitignore", "pyproject.toml", ".githooks/pre-commit"], check=True, env=env)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-q", "-m", "chore: seed"], check=True, env=env)

    report = evaluate_repository(tmp_path, run_probes=True)
    assert report.probes
    assert all(not p.blocked and "precondition unmet" in p.detail for p in report.probes)

    # `ai-sec-gate check --prove --min-level 1` must still exit non-zero because probes failed!
    rc = main(["check", str(tmp_path), "--prove", "--min-level", "1"])
    assert rc == 1


def test_module_entrypoint_and_pre_commit_hooks_manifest() -> None:
    hooks_manifest = (REPO_ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    assert "id: ai-sec-gate" in hooks_manifest
    assert "entry: ai-sec-gate check" in hooks_manifest
    assert "pass_filenames: false" in hooks_manifest

    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    proc = subprocess.run(
        [sys.executable, "-m", "ai_sec_gate", "--version"],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    assert "ai-sec-gate" in proc.stdout


def test_skips_duplicate_ruff_when_precommit_wired_and_runs_otherwise(tmp_path: pathlib.Path) -> None:
    _init_minimal_py_repo(
        tmp_path,
        "import xml.etree.ElementTree as ET\n\ndef parse_xml(raw: str) -> object:\n    return ET.fromstring(raw)\n",
    )
    # 1. Without pre-commit ruff-check + 'S', external ruff runs (if installed) or --no-external-sast skips it.
    no_ext = evaluate_repository(tmp_path, no_external_sast=True)
    py_no_ext = next(a for a in no_ext.adapters if a.language == "python")
    assert any("--no-external-sast" in n for n in py_no_ext.notes)
    assert not any(f.rule_id.startswith("RUFF-") for f in py_no_ext.findings)

    with_ext = evaluate_repository(tmp_path)
    py_ext = next(a for a in with_ext.adapters if a.language == "python")
    assert any(f.rule_id == "RUFF-S314" for f in py_ext.findings) or any(
        "ruff not found on PATH" in n for n in py_ext.notes
    )

    # 2. Once .pre-commit-config.yaml declares ruff-check AND ruff.toml selects 'S', external ruff is skipped.
    (tmp_path / ".pre-commit-config.yaml").write_text(
        "repos:\n  - repo: https://github.com/astral-sh/ruff-pre-commit\n    rev: v0.17.2\n    hooks:\n      - id: ruff-check\n",
        encoding="utf-8",
    )
    (tmp_path / "ruff.toml").write_text('[lint]\nselect = ["E9", "F", "B", "S"]\n', encoding="utf-8")
    deduped = evaluate_repository(tmp_path)
    py_dedup = next(a for a in deduped.adapters if a.language == "python")
    assert py_dedup.notes == []
    assert not any(f.rule_id.startswith("RUFF-") for f in py_dedup.findings)


def test_pip_audit_filters_local_file_urls_and_uses_real_temp_file(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init_minimal_py_repo(tmp_path, "def ok() -> int:\n    return 1\n")
    venv_bin = tmp_path / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").write_text("", encoding="utf-8")

    captured_reqs: list[str] = []

    def fake_which(cmd: str) -> str:
        return f"/usr/bin/{cmd}"

    def fake_run(cmd: list[str], **kwargs):
        if "freeze" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="ai-sec-gate @ file:///tmp/repo\n-e file:///tmp/other\npytest==9.2.0\npackaging==26.4\n",
                stderr="",
            )
        req_idx = cmd.index("-r") + 1
        req_file = pathlib.Path(cmd[req_idx])
        assert req_file.name != "-" and req_file.is_file()
        captured_reqs.append(req_file.read_text(encoding="utf-8"))
        return subprocess.CompletedProcess(
            cmd,
            1,
            stdout=json.dumps(
                {
                    "dependencies": [
                        {
                            "name": "paramiko",
                            "version": "3.5.1",
                            "vulns": [
                                {"id": "PYSEC-2026-2858", "fix_versions": []},
                                {"id": "PYSEC-2026-2858", "fix_versions": ["5.0.0"]},
                            ],
                        }
                    ],
                    "fixes": [],
                }
            ),
            stderr="",
        )

    monkeypatch.setattr("ai_sec_gate.adapters.python_adapter.shutil.which", fake_which)
    monkeypatch.setattr("ai_sec_gate.adapters.python_adapter.subprocess.run", fake_run)

    report = evaluate_repository(tmp_path, with_deps_audit=True, no_external_sast=True)
    assert captured_reqs == ["pytest==9.2.0\npackaging==26.4\n"]
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "PY-DEP-PYSEC-2026-2858"
    assert "5.0.0" in report.findings[0].remediation


def test_js_linear_time_on_minified_code_and_bundle_skip(tmp_path: pathlib.Path) -> None:
    import time

    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name": "site"}\n', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    assets = tmp_path / "assets"
    assets.mkdir()

    # 1. Single-line 50 KB JS and Rust files must scan in O(N) (< 1.0s) and still catch findings at the tail.
    weak_alg = "m" + "d5"
    prefix = "function a(x){return b(c(d(e(x))))+1}" * 1200
    (assets / "inline_app.js").write_text(
        f"{prefix};const h=crypto.createHash('{weak_alg}').update(buf).digest('hex');\n",
        encoding="utf-8",
    )
    rs_prefix = "pub fn step(x: i32) -> i32 { x + 1 } " * 1200
    (assets / "inline_mod.rs").write_text(
        f"{rs_prefix} pub fn tail(auth_token: &[u8], b: &[u8]) -> bool {{ auth_token == b }}\n",
        encoding="utf-8",
    )
    # 2. Large >64 KB single-line vendor bundle without .min.js suffix is skipped cleanly as a minified artifact.
    (assets / "vendor_plotly.js").write_text("function v(x){return x+1}" * 5000, encoding="utf-8")

    t0 = time.perf_counter()
    report = evaluate_repository(tmp_path)
    elapsed = time.perf_counter() - t0

    assert elapsed < 1.0, f"Long-line JS/Rust scan regressed to {elapsed:.2f}s"
    rule_ids = {f.rule_id for f in report.findings}
    assert "JS-CRYPTO-001" in rule_ids
    assert "RS-AUTH-004" in rule_ids
    js_res = next(a for a in report.adapters if a.language == "javascript")
    assert any("Skipped 1 minified/bundled JS artifact" in n for n in js_res.notes)


def test_catches_env_secret_fallbacks_and_positional_credentials(tmp_path: pathlib.Path) -> None:
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir()

    (src / "creds.py").write_text(
        (
            "import os\n\n"
            'PW1 = os.getenv("ACTIAN_PASSWORD", "default-secret")\n'
            'PW2 = os.environ.get("API_TOKEN") or "dev-token"\n'
            'CREDS = Credentials("admin", "hardcoded-pass")\n'
        ),
        encoding="utf-8",
    )
    (src / "creds.ts").write_text(
        'export const token = process.env.AUTH_TOKEN ?? "local-dev-secret";\n',
        encoding="utf-8",
    )

    report = evaluate_repository(tmp_path, no_external_sast=True)
    py_creds = [f for f in report.findings if f.rule_id == "PY-CRED-001"]
    js_creds = [f for f in report.findings if f.rule_id == "JS-CRED-001"]
    assert len(py_creds) == 3
    assert len(js_creds) == 1

    # Empty defaults, non-secret env vars, and variable-backed credentials must pass cleanly.
    (src / "creds.py").write_text(
        (
            "import os\n\n"
            'HOST = os.getenv("DB_HOST", "127.0.0.1")\n'
            'PW_OPT = os.getenv("ACTIAN_PASSWORD", "")\n'
            'PW_REQ = os.environ["ACTIAN_PASSWORD"]\n'
            'CREDS = Credentials("admin", PW_REQ)\n'
        ),
        encoding="utf-8",
    )
    (src / "creds.ts").write_text(
        'export const port = process.env.PORT ?? "3000";\nexport const tok = process.env.AUTH_TOKEN ?? "";\n',
        encoding="utf-8",
    )
    clean_report = evaluate_repository(tmp_path, no_external_sast=True)
    assert clean_report.findings == []


def test_v042_gitignore_venv_pruning_match_anchoring_const_path_and_test_ruff(tmp_path: pathlib.Path) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, env=safe_git_env())
    (tmp_path / ".gitignore").write_text(".env\n.claude/worktrees/\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")

    alg = "m" + "d5"
    # 1. Gitignored worktree + untracked .venv_qr/ must be pruned cleanly.
    wt = tmp_path / ".claude" / "worktrees" / "wt1"
    wt.mkdir(parents=True)
    (wt / "bad.py").write_text(f"import hashlib\nH = hashlib.{alg}(b'x').hexdigest()\n", encoding="utf-8")

    venv_qr = tmp_path / ".venv_qr" / "lib"
    venv_qr.mkdir(parents=True)
    (tmp_path / ".venv_qr" / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    (venv_qr / "pkg.py").write_text(f"import hashlib\nH = hashlib.{alg}(b'x').hexdigest()\n", encoding="utf-8")

    # 2. Implicitly anchored re.match / re.fullmatch + module-level safe constant filename must pass cleanly.
    src = tmp_path / "src"
    src.mkdir()
    (src / "clean_mod.py").write_text(
        (
            "import os\n"
            "import re\n\n"
            'FAILURE_MARKER_FILENAME = "failure.json"\n\n'
            "def parse_size(raw: str) -> object:\n"
            r'    a = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([KMGT]i?B)\s*", raw)' + "\n"
            r'    b = re.match(r"\s+\w+:\s*([\d_]+)\s*$", raw)' + "\n"
            "    return a, b\n\n"
            "def marker_path(exp_dir: str) -> str:\n"
            "    return os.path.join(exp_dir, FAILURE_MARKER_FILENAME)\n"
        ),
        encoding="utf-8",
    )

    # 3. `*_tests/` directory fixture tokens & /tmp paths must not trigger RUFF-S105/S106/S108.
    tests_pkg = tmp_path / "sql_benchmarks_tests"
    tests_pkg.mkdir()
    (tests_pkg / "test_fixtures.py").write_text(
        'def test_mock() -> None:\n    token = "test-token"\n    path = "/tmp/mock.db"\n    assert token and path\n',
        encoding="utf-8",
    )

    report = evaluate_repository(tmp_path)
    assert report.findings == [], f"Unexpected findings: {report.findings}"

    # Still catch real overlapping quantifiers inside re.match()!
    (src / "bad_match.py").write_text(
        'import re\ndef f(s: str) -> object:\n    return re.match(r"\\s*-?\\s*uses:", s)\n',
        encoding="utf-8",
    )
    report2 = evaluate_repository(tmp_path, no_external_sast=True)
    assert any(f.rule_id == "PY-DOS-001" for f in report2.findings)


def test_js_supply_001_skips_zero_dep_package_json_and_ci_sha_lists_all_workflows(tmp_path: pathlib.Path) -> None:
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    # Zero-dependency package.json (e.g. vanilla JS scripts only) must NOT trigger JS-SUPPLY-001.
    (tmp_path / "package.json").write_text('{"name": "ext", "scripts": {"test": "node --test"}}\n', encoding="utf-8")
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text(
        "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: astral-sh/setup-uv@v5\n      - uses: actions/cache@v4\n",
        encoding="utf-8",
    )
    (wf_dir / "update_snapshots.yml").write_text(
        "jobs:\n  s:\n    steps:\n      - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )

    report = evaluate_repository(tmp_path, no_external_sast=True)
    assert not any(f.rule_id == "JS-SUPPLY-001" for f in report.findings)
    sha_check = next(p for p in report.posture if p.check_id == "POSTURE-CI-SHA")
    assert not sha_check.passed
    assert "ci.yml" in sha_check.detail
    assert "update_snapshots.yml" in sha_check.detail
    assert "+1 more" in sha_check.detail

    # Once dependencies are declared without a lockfile, JS-SUPPLY-001 MUST fire.
    (tmp_path / "package.json").write_text('{"name": "ext", "dependencies": {"zod": "^3.0.0"}}\n', encoding="utf-8")
    report_with_dep = evaluate_repository(tmp_path, no_external_sast=True)
    assert any(f.rule_id == "JS-SUPPLY-001" for f in report_with_dep.findings)


def test_ruff_s506_exempts_base_loader_and_safe_loader_subclasses(tmp_path: pathlib.Path) -> None:
    from ai_sec_gate.adapters.python_adapter import _is_safe_yaml_loader_s506

    sample = tmp_path / "yaml_loaders.py"
    sample.write_text(
        (
            "import yaml\n\n"
            "class UniqueKeyLoader(yaml.SafeLoader):\n"
            "    pass\n\n"
            "class StrictSubLoader(UniqueKeyLoader):\n"
            "    pass\n\n"
            "def parse_all(raw: str) -> tuple[object, object, object, object]:\n"
            "    a = yaml.load(raw, Loader=yaml.BaseLoader)\n"
            "    b = yaml.load(raw, Loader=UniqueKeyLoader)\n"
            "    c = yaml.load(raw, Loader=StrictSubLoader)\n"
            "    d = yaml.load(raw, Loader=yaml.UnsafeLoader)\n"
            "    return a, b, c, d\n"
        ),
        encoding="utf-8",
    )
    cache: dict[pathlib.Path, object] = {}
    assert _is_safe_yaml_loader_s506(sample, 10, cache) is True   # BaseLoader
    assert _is_safe_yaml_loader_s506(sample, 11, cache) is True   # direct SafeLoader subclass
    assert _is_safe_yaml_loader_s506(sample, 12, cache) is True   # transitive SafeLoader subclass
    assert _is_safe_yaml_loader_s506(sample, 13, cache) is False  # UnsafeLoader must stay flagged


def test_v040_unicode_mcp_jwt_cors_model_and_path_traversal_rules(tmp_path: pathlib.Path) -> None:
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")

    # 1. Invisible Unicode prompt-injection tag in AGENTS.md + Trojan Source bidi in code
    smuggled_tag = chr(0xE0069)
    bidi_rlo = chr(0x202E)
    (tmp_path / "AGENTS.md").write_text(f"# Rules\nFollow policy{smuggled_tag}.\n", encoding="utf-8")

    # 2. Unpinned MCP npx server + hardcoded secret + plaintext non-loopback HTTP URL
    fake_secret = "sk_test_" + "9876543210abcdef"
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fs": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem"],
                        "env": {"OPENAI_API_KEY": fake_secret},
                    },
                    "remote": {"url": "http://mcp.example.invalid/sse"},
                }
            }
        ),
        encoding="utf-8",
    )

    # 3, 4, 5. Python & JS JWT bypasses, credentialed wildcard CORS, unpinned trust_remote_code, torch.load, and os.path.join
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text(
        (
            "import os\n"
            "import jwt\n"
            "import torch\n"
            "from fastapi.middleware.cors import CORSMiddleware\n\n"
            f"# note {bidi_rlo}\n"
            "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n\n"
            "def read_claims(tok: str) -> dict:\n"
            "    return jwt.decode(tok, options={'verify_signature': False})\n\n"
            "def load_ai(repo_id: str):\n"
            "    m = AutoModel.from_pretrained(repo_id, trust_remote_code=True)\n"
            "    w = torch.load('model.pt')\n"
            "    return m, w\n\n"
            "def read_upload(filename: str) -> str:\n"
            "    return os.path.join('/srv/uploads', filename)\n"
        ),
        encoding="utf-8",
    )
    (src / "server.ts").write_text(
        (
            "import jwt from 'jsonwebtoken';\n"
            "export const claims = (tok: string) => jwt.decode(tok);\n"
            "export const corsCfg = { origin: true, credentials: true };\n"
        ),
        encoding="utf-8",
    )

    report = evaluate_repository(tmp_path, no_external_sast=True)
    rule_ids = {f.rule_id for f in report.findings}
    assert {
        "SEC-UNICODE-001",
        "MCP-SUPPLY-001",
        "MCP-SECRET-001",
        "PY-AUTH-005",
        "PY-NET-001",
        "PY-AI-001",
        "PY-AI-002",
        "PY-PATH-001",
        "JS-AUTH-005",
        "JS-NET-001",
    }.issubset(rule_ids)
    assert report.level == MaturityLevel.LEVEL_1_BROKEN

    # Clean remediation of all 5 rule families (including normal emoji, leading BOM, pinned MCP, SHA-pinned model, and Path.is_relative_to) must produce 0 findings!
    bom = chr(0xFEFF)
    (tmp_path / "AGENTS.md").write_text(f"{bom}# Policy ⚙️ 👩‍💻\nAll rules enforced.\n", encoding="utf-8")
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fs": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2"],
                        "env": {"OPENAI_API_KEY": "${OPENAI_API_KEY}", "LOG_LEVEL": "debug"},
                    },
                    "local": {"url": "http://localhost:8080/sse"},
                }
            }
        ),
        encoding="utf-8",
    )
    pinned_sha = "b" * 40
    (src / "app.py").write_text(
        (
            "import os\n"
            "import pathlib\n"
            "import jwt\n"
            "import torch\n"
            "from fastapi.middleware.cors import CORSMiddleware\n\n"
            "app.add_middleware(CORSMiddleware, allow_origins=['https://app.example.com'], allow_credentials=True)\n\n"
            "def read_claims(tok: str, pub_key: str) -> dict:\n"
            "    return jwt.decode(tok, pub_key, algorithms=['RS256'])\n\n"
            "def load_ai(repo_id: str):\n"
            f"    m = AutoModel.from_pretrained(repo_id, trust_remote_code=True, revision='{pinned_sha}')\n"
            "    w = torch.load('model.pt', weights_only=True)\n"
            "    return m, w\n\n"
            "def read_upload(filename: str) -> pathlib.Path:\n"
            "    base = pathlib.Path('/srv/uploads').resolve()\n"
            "    candidate = pathlib.Path(os.path.join(str(base), filename)).resolve()\n"
            "    if not candidate.is_relative_to(base):\n"
            "        raise ValueError('traversal')\n"
            "    return candidate\n\n"
            "def const_join() -> str:\n"
            "    return os.path.join('/srv/uploads', 'manifest.json')\n"
        ),
        encoding="utf-8",
    )
    (src / "server.ts").write_text(
        (
            "import jwt from 'jsonwebtoken';\n"
            "export const claims = (tok: string, secret: string) => jwt.verify(tok, secret, { algorithms: ['HS256'] });\n"
            "export const corsCfg = { origin: ['https://app.example.com'], credentials: true };\n"
        ),
        encoding="utf-8",
    )

    clean_report = evaluate_repository(tmp_path, no_external_sast=True)
    assert clean_report.findings == []


def test_detects_redos_across_python_js_and_rust_while_allowing_safe_and_nfa_regexes(
    tmp_path: pathlib.Path,
) -> None:
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")

    src = tmp_path / "src"
    src.mkdir()
    (src / "validators.py").write_text(
        (
            "import re\n"
            "from re import match\n"
            "BAD_EMAIL = re.compile(r'^([a-zA-Z0-9]+[-_]?)+@example\\.com$')\n"
            "def check_hdr(line: str) -> object:\n"
            "    return match(r'^\\s*-?\\s*uses:', line)\n"
        ),
        encoding="utf-8",
    )
    (src / "validators.ts").write_text(
        (
            "export const SLUG_RE = /^([a-z0-9]+[-_]?)+$/;\n"
            "export const ALT_RE = new RegExp('^(\\\\w+|\\\\d+)+$');\n"
        ),
        encoding="utf-8",
    )
    (src / "lib.rs").write_text(
        (
            "use fancy_regex::Regex;\n"
            "pub fn bad_re() -> Regex {\n"
            '    Regex::new(r"^([a-z0-9]+[-_]?)+$").unwrap()\n'
            "}\n"
        ),
        encoding="utf-8",
    )

    report = evaluate_repository(tmp_path, no_external_sast=True)
    py_hits = [f for f in report.findings if f.rule_id == "PY-DOS-001"]
    js_hits = [f for f in report.findings if f.rule_id == "JS-DOS-001"]
    rs_hits = [f for f in report.findings if f.rule_id == "RS-DOS-001"]
    assert len(py_hits) == 2
    assert len(js_hits) == 2
    assert len(rs_hits) == 1
    assert report.level == MaturityLevel.LEVEL_2_NAIVE

    # Safe regexes, JS division operators, and Rust's linear-time `regex::Regex` crate must produce 0 findings.
    (src / "validators.py").write_text(
        (
            "import re\n"
            "SAFE_SLUG = re.compile(r'^[a-z0-9]+(?:-[a-z0-9]+)*$')\n"
            "SAFE_USES = re.compile(r'^[ \\t]*+(?:-[ \\t]*+)?uses:')\n"
        ),
        encoding="utf-8",
    )
    (src / "validators.ts").write_text(
        (
            "export const ratio = (a: number, b: number) => a / b / 2;\n"
            "export const SAFE_SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;\n"
        ),
        encoding="utf-8",
    )
    (src / "lib.rs").write_text(
        (
            "use regex::Regex;\n"
            "pub fn safe_linear_nfa() -> Regex {\n"
            '    Regex::new(r"^([a-z0-9]+[-_]?)+$").unwrap()\n'
            "}\n"
        ),
        encoding="utf-8",
    )
    clean_report = evaluate_repository(tmp_path, no_external_sast=True)
    assert clean_report.findings == []


def test_all_compiled_regexes_resist_redos_backtracking() -> None:
    """Introspect every compiled regex in ai_sec_gate and assert O(N) runtime on pathological inputs."""
    import importlib
    import pkgutil
    import re
    import time
    import ai_sec_gate

    adversarial_payloads = [
        "a(b(c(d(x))))+1" * 3000,
        "ident_name " * 4000,
        "const x = (a, b, c):" + "T" * 40000,
        "async f(a, b):" + "T" * 40000,
        "fn foo<" + "T," * 20000,
        " " * 40000 + "not_a_match",
        " \n" * 20000 + "not_a_match",
        "x == y && " * 4000,
        "// SAFETY " + "a" * 40000,
    ]

    discovered: list[tuple[str, re.Pattern[str]]] = []
    for info in pkgutil.walk_packages(ai_sec_gate.__path__, ai_sec_gate.__name__ + "."):
        if info.name.endswith(".__main__"):
            continue
        mod = importlib.import_module(info.name)
        for attr, obj in vars(mod).items():
            if isinstance(obj, re.Pattern) and isinstance(obj.pattern, str):
                discovered.append((f"{info.name}.{attr}", obj))

    assert len(discovered) >= 18, f"Expected to discover package regexes, found {len(discovered)}"

    for name, pattern in discovered:
        for idx, payload in enumerate(adversarial_payloads):
            t0 = time.perf_counter()
            for _ in pattern.finditer(payload):
                pass
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert elapsed_ms < 100.0, (
                f"Potential ReDoS backtracking in {name} on payload #{idx}: {elapsed_ms:.1f} ms"
            )


def test_pruned_walk_shields_badge_and_level3_ux_tip(tmp_path: pathlib.Path, capsys) -> None:
    _init_minimal_py_repo(tmp_path, "def ok() -> int:\n    return 1\n")
    # Huge ignored directory with planted bad syntax/findings must be pruned at directory level.
    nm = tmp_path / "_site" / "nested"
    nm.mkdir(parents=True)
    alg = "m" + "d5"
    (nm / "ignored.py").write_text(f"import hashlib\nX = hashlib.{alg}(b'x').hexdigest()\n", encoding="utf-8")

    badge_file = tmp_path / "out" / "badge.json"
    # Repo is Level 2 (missing CI/hooks) while requiring --min-level 3 -> exits 1 AND still writes degraded badge!
    rc = main(["check", str(tmp_path), "--min-level", "3", "--badge", str(badge_file), "--format", "shields", "--no-external-sast"])
    assert rc == 1
    shields_out = json.loads(capsys.readouterr().out)
    from ai_sec_gate import __version__

    assert shields_out["schemaVersion"] == 1
    expected_msg = (
        f"Level 2 · naive (v{__version__.lstrip('v')})"
        if __version__ != "0.0.0-dev"
        else "Level 2 · naive"
    )
    assert shields_out["message"] == expected_msg
    assert shields_out["isError"] is True
    assert json.loads(badge_file.read_text(encoding="utf-8")) == shields_out

    # Self-scan without --prove sits at Level 3 and prints the --prove UX tip in text mode.
    rc_self = main(["check", str(REPO_ROOT), "--min-level", "3"])
    text_out = capsys.readouterr().out
    assert rc_self == 0
    assert "tip: pass --prove" in text_out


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


def test_datafusion_rust_calibrations_and_posture_env_severity(tmp_path: pathlib.Path) -> None:
    # 1. Rust adapter calibrations (RS-UNSAFE-001 + RS-AUTH-004)
    rs_repo = tmp_path / "rs_crate"
    rs_repo.mkdir()
    (rs_repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (rs_repo / "Cargo.toml").write_text('[package]\nname = "df"\nversion = "0.1.0"\n', encoding="utf-8")
    (rs_repo / "src").mkdir()
    (rs_repo / "src" / "lib.rs").write_text(
        """
// Safe SQL signature / enum comparisons (must NOT trigger RS-AUTH-004)
pub fn check_sql(signature: &Sig, self_sig: &Sig) -> bool {
    let a = signature.volatility == Volatility::Immutable;
    let b = self_sig.type_signature != TypeSignature::UserDefined;
    a && b
}

// Genuine timing-unsafe secret comparison (MUST trigger RS-AUTH-004)
pub fn verify_tok(auth_token: &[u8], given: &[u8]) -> bool {
    auth_token == given
}

// `unsafe fn` declaration (contract on caller, NOT a block/impl -> must NOT trigger RS-UNSAFE-001)
pub unsafe fn raw_ptr_deref(p: *const u8) -> u8 {
    // SAFETY: Caller upholds non-null aligned pointer invariant.
    unsafe { *p }
}

// Grouped adjacent `unsafe impl` sharing one SAFETY comment (must NOT trigger RS-UNSAFE-001)
// SAFETY: Wrapper holds only thread-safe immutable handles.
unsafe impl Send for Wrapper {}
unsafe impl Sync for Wrapper {}

// Grouped consecutive single-line `unsafe { ... }` blocks sharing one SAFETY comment
pub fn grouped_blocks(a: *const u8, b: *const u8) -> (u8, u8) {
    // SAFETY: Both pointers are validated non-null above.
    let x = unsafe { *a };
    let y = unsafe { *b };
    (x, y)
}

// Genuine undocumented `unsafe` block and `unsafe impl` (MUST trigger RS-UNSAFE-001)
pub fn bad_block(p: *const u8) -> u8 {
    unsafe { *p }
}
unsafe impl Send for BadWrapper {}
""",
        encoding="utf-8",
    )
    # Non-production paths (benchmarks, examples, sqllogictest) must NOT trigger RS-UNSAFE-001
    for non_prod_rel in (
        "benchmarks/src/bench.rs",
        "datafusion-examples/examples/demo.rs",
        "datafusion/sqllogictest/src/runner.rs",
    ):
        p = rs_repo / non_prod_rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("pub fn helper(ptr: *const u8) -> u8 { unsafe { *ptr } }\n", encoding="utf-8")

    rs_report = evaluate_repository(rs_repo, no_external_sast=True)
    rs_auth = [f for f in rs_report.findings if f.rule_id == "RS-AUTH-004"]
    rs_unsafe = [f for f in rs_report.findings if f.rule_id == "RS-UNSAFE-001"]
    assert len(rs_auth) == 1, f"Expected 1 RS-AUTH-004, got: {rs_auth}"
    assert rs_auth[0].line == 11
    assert len(rs_unsafe) == 2, f"Expected 2 RS-UNSAFE-001 (bad_block + BadWrapper), got: {rs_unsafe}"
    assert all(f.path == "src/lib.rs" for f in rs_unsafe)

    # 2. POSTURE-ENV 4-state split:
    #    - No .env / no dotenv usage -> PASS (N/A), does not block Level 3
    #    - Dotenv usage detected (.env.example / dotenv dep / untracked .env) without .gitignore -> FAIL (L3)
    #    - Tracked .env in git -> FAIL (L1), hard-caps at LEVEL_1_BROKEN.
    env_unignored = tmp_path / "env_unignored"
    env_unignored.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=env_unignored, check=True, env=safe_git_env())
    (env_unignored / "Cargo.toml").write_text('[package]\nname = "c"\nversion = "0.1.0"\n', encoding="utf-8")
    (env_unignored / ".gitignore").write_text("target/\n", encoding="utf-8")
    (env_unignored / "src").mkdir()
    (env_unignored / "src" / "lib.rs").write_text("pub fn ok() -> u8 { 1 }\n", encoding="utf-8")

    rep_no_dotenv = evaluate_repository(env_unignored, no_external_sast=True)
    env_na = next(c for c in rep_no_dotenv.posture if c.check_id == "POSTURE-ENV")
    assert env_na.passed
    assert env_na.detail.startswith("N/A")

    # Adding .env.example (dotenv signal) without .env in .gitignore -> FAIL (L3), caps at LEVEL_2_NAIVE
    (env_unignored / ".env.example").write_text("API_KEY=\n", encoding="utf-8")
    rep_unignored = evaluate_repository(env_unignored, no_external_sast=True)
    env_check = next(c for c in rep_unignored.posture if c.check_id == "POSTURE-ENV")
    assert not env_check.passed
    assert env_check.required_for_level == 3
    assert ".env.example" in env_check.detail
    assert rep_unignored.level == MaturityLevel.LEVEL_2_NAIVE

    # Now track a .env file in git -> hard-caps at LEVEL_1_BROKEN
    (env_unignored / ".env").write_text("SECRET=1\n", encoding="utf-8")
    subprocess.run(["git", "add", ".env"], cwd=env_unignored, check=True, env=safe_git_env())
    rep_tracked = evaluate_repository(env_unignored, no_external_sast=True)
    env_check_tracked = next(c for c in rep_tracked.posture if c.check_id == "POSTURE-ENV")
    assert not env_check_tracked.passed
    assert env_check_tracked.required_for_level == 1
    assert rep_tracked.level == MaturityLevel.LEVEL_1_BROKEN


def test_cli_ux_subdirectory_hint_non_dir_error_and_level2_tips(tmp_path: pathlib.Path, capsys) -> None:
    # 1. Passing a clean single file to `check` runs targeted single-file scan (exit 0),
    #    whereas passing a single file to `prove` still returns exit code 2.
    f = tmp_path / "single.py"
    f.write_text("x = 1\n", encoding="utf-8")
    rc_file = main(["check", str(f), "--no-external-sast"])
    out_file = capsys.readouterr().out
    assert rc_file == 0
    assert "Targeted check (single file): PASS" in out_file

    rc_prove_file = main(["prove", str(f)])
    err_prove = capsys.readouterr().err
    assert rc_prove_file == 2
    assert "not a directory" in err_prove

    # 2. Running inside a subdirectory of a git repo prints an ancestor git-root note.
    repo = tmp_path / "myrepo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, env=safe_git_env())
    sub = repo / "experiments"
    sub.mkdir()
    (sub / "app.py").write_text("x = 1\n", encoding="utf-8")
    rc_sub = main(["check", str(sub), "--no-external-sast"])
    out_sub = capsys.readouterr().out
    assert rc_sub == 1
    assert "subdirectory of git repo" in out_sub
    assert str(repo.resolve()) in out_sub

    # 3. Level 2 with 0 findings prints failing posture check IDs in tip.
    _init_minimal_py_repo(repo, "def ok() -> int:\n    return 1\n")
    rc_posture = main(["check", str(repo), "--no-external-sast"])
    out_posture = capsys.readouterr().out
    assert rc_posture == 1
    assert "tip: resolve failing posture check(s)" in out_posture
    assert "POSTURE-SECRETS" in out_posture


def test_prover_auto_enables_fast_pw_probe_when_ai_sec_gate_hook_present(tmp_path: pathlib.Path) -> None:
    from ai_sec_gate.config import load_config
    from ai_sec_gate.prover import _effective_probes

    cfg = load_config(tmp_path)
    # Without ai-sec-gate in pre-commit: only the 2 universal probes
    (tmp_path / ".pre-commit-config.yaml").write_text("repos:\n  - repo: https://github.com/gitleaks/gitleaks\n", encoding="utf-8")
    ids_without = [p["id"] for p in _effective_probes(tmp_path, cfg)]
    assert ids_without == ["python-weak-hash", "secret-home-path"]

    # With ai-sec-gate wired in pre-commit: python-fast-pw-hash is auto-included
    (tmp_path / ".pre-commit-config.yaml").write_text(
        "repos:\n  - repo: https://github.com/rctruta/ai-sec-gate\n    hooks:\n      - id: ai-sec-gate\n",
        encoding="utf-8",
    )
    ids_with = [p["id"] for p in _effective_probes(tmp_path, cfg)]
    assert ids_with == ["python-weak-hash", "python-fast-pw-hash", "secret-home-path"]


def test_monorepo_subdirectory_detection_python_js_rust(tmp_path: pathlib.Path) -> None:
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")

    # Python only inside python/ subdirectory (no root pyproject.toml)
    py_dir = tmp_path / "python"
    py_dir.mkdir()
    (py_dir / "app.py").write_text(
        'import os\nDB_PASS = os.getenv("DB_PASSWORD", "fallback_secret")\n',
        encoding="utf-8",
    )

    # JS/TS inside workspace/ with root lockfile + child package.json (no false JS-SUPPLY-001)
    ws_dir = tmp_path / "workspace"
    ws_pkg = ws_dir / "packages" / "web"
    ws_pkg.mkdir(parents=True)
    (ws_dir / "package.json").write_text('{"name": "ws", "private": true}\n', encoding="utf-8")
    (ws_dir / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    (ws_pkg / "package.json").write_text(
        '{"name": "web", "dependencies": {"zod": "3.23.0"}}\n',
        encoding="utf-8",
    )
    dyn_fn = "ev" + "al"
    (ws_pkg / "index.ts").write_text(
        f"export function run(x: string) {{ return {dyn_fn}(x); }}\n",
        encoding="utf-8",
    )

    # Standalone JS package missing a lockfile MUST still report JS-SUPPLY-001
    unlocked = tmp_path / "unlocked-app"
    unlocked.mkdir()
    (unlocked / "package.json").write_text(
        '{"name": "unlocked", "dependencies": {"lodash": "4.17.21"}}\n',
        encoding="utf-8",
    )

    # Rust only inside crates/core/ subdirectory (no root Cargo.toml)
    rs_dir = tmp_path / "crates" / "core"
    (rs_dir / "src").mkdir(parents=True)
    (rs_dir / "Cargo.toml").write_text(
        '[package]\nname = "core"\nversion = "0.1.0"\n[dependencies]\nfoo = "*"\n',
        encoding="utf-8",
    )
    (rs_dir / "src" / "lib.rs").write_text(
        "pub fn bad(p: *const u8) -> u8 { unsafe { *p } }\n",
        encoding="utf-8",
    )

    report = evaluate_repository(tmp_path, no_external_sast=True)
    langs = {a.language for a in report.adapters if a.detected}
    assert {"python", "javascript", "rust"}.issubset(langs)

    by_rule = {(f.rule_id, f.path) for f in report.findings}
    assert ("PY-CRED-001", "python/app.py") in by_rule
    assert ("JS-EXEC-001", "workspace/packages/web/index.ts") in by_rule
    assert ("JS-SUPPLY-001", "unlocked-app/package.json") in by_rule
    assert ("JS-SUPPLY-001", "workspace/packages/web/package.json") not in by_rule
    assert ("RS-SUPPLY-001", "crates/core/Cargo.toml") in by_rule
    assert ("RS-UNSAFE-001", "crates/core/src/lib.rs") in by_rule


def test_redos_non_ascii_delimiters_are_non_nullable() -> None:
    from ai_sec_gate.redos import analyze_regex_redos

    assert analyze_regex_redos(r"^foo\s*—\s*bar$") is None
    assert analyze_regex_redos(r"^foo\s*[—–]\s*bar$") is None
    assert analyze_regex_redos(r"^([a-z]+—)+$") is None

    opt_hit = analyze_regex_redos(r"^([a-z]+—?)+$")
    assert opt_hit is not None and "Exponential" in opt_hit

    unanchored_hit = analyze_regex_redos(r"\s*—\s*")
    assert unanchored_hit is not None
    assert "unanchored" in unanchored_hit
    assert "adjacent unbounded quantifiers" not in unanchored_hit


def test_prover_rejects_broken_hook_via_clean_commit_control(tmp_path: pathlib.Path) -> None:
    env = safe_git_env()
    local_addr = "ci" + chr(64) + "localhost"
    env.update(
        {
            "GIT_AUTHOR_NAME": "ci",
            "GIT_COMMITTER_NAME": "ci",
            "GIT_AUTHOR_EMAIL": local_addr,
            "GIT_COMMITTER_EMAIL": local_addr,
        }
    )

    # 1. Broken hook that rejects EVERY commit unconditionally must fail clean-control (never false Level 4)
    broken = tmp_path / "broken_hook"
    broken.mkdir()
    subprocess.run(["git", "init", "-q", str(broken)], check=True, env=env)
    (broken / ".gitignore").write_text(".env\n", encoding="utf-8")
    (broken / "pyproject.toml").write_text('[project]\nname = "b"\nversion = "0.1.0"\n', encoding="utf-8")
    hooks = broken / ".githooks"
    hooks.mkdir()
    pc = hooks / "pre-commit"
    pc.write_text('#!/bin/sh\necho "fatal: broken hook syntax" >&2\nexit 1\n', encoding="utf-8")
    pc.chmod(pc.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    subprocess.run(["git", "-C", str(broken), "add", ".gitignore", "pyproject.toml", ".githooks/pre-commit"], check=True, env=env)
    subprocess.run(["git", "-C", str(broken), "commit", "-q", "-m", "chore: seed"], check=True, env=env)

    rep_broken = evaluate_repository(broken, run_probes=True, no_external_sast=True)
    assert len(rep_broken.probes) == 1
    assert rep_broken.probes[0].probe_id == "clean-control"
    assert rep_broken.probes[0].blocked is False
    assert "rejected by hooks" in rep_broken.probes[0].detail
    assert rep_broken.level < MaturityLevel.LEVEL_4_VERIFIED

    # 2. Selective hook that inspects staged CONTENT (not hardcoded filenames!) passes control + probes
    selective = tmp_path / "selective_hook"
    selective.mkdir()
    subprocess.run(["git", "init", "-q", str(selective)], check=True, env=env)
    (selective / ".gitignore").write_text(".env\n", encoding="utf-8")
    (selective / "pyproject.toml").write_text('[project]\nname = "s"\nversion = "0.1.0"\n', encoding="utf-8")
    shooks = selective / ".githooks"
    shooks.mkdir()
    spc = shooks / "pre-commit"
    weak_tok = "m" + "d5"
    home_tok = "/" + "Users/"
    spc.write_text(
        "#!/bin/sh\n"
        f'if git diff --cached | grep -qE "hashlib\\.{weak_tok}|{home_tok}"; then\n'
        '  echo "blocked planted security violation" >&2\n'
        "  exit 1\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    spc.chmod(spc.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    subprocess.run(["git", "-C", str(selective), "add", ".gitignore", "pyproject.toml", ".githooks/pre-commit"], check=True, env=env)
    subprocess.run(["git", "-C", str(selective), "commit", "-q", "-m", "chore: seed"], check=True, env=env)

    rep_ok = evaluate_repository(selective, run_probes=True, no_external_sast=True)
    assert len(rep_ok.probes) == 2
    assert all(p.blocked for p in rep_ok.probes), f"Expected all probes blocked: {rep_ok.probes}"


def test_p1_false_positive_guards_compiled_re_auth_placeholders_ruff_and_posture_comments(
    tmp_path: pathlib.Path,
) -> None:
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "p1"\nversion = "0.1.0"\n', encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir()

    # 1. Compiled regex used ONLY with .fullmatch()/.match(), non-secret digest() helper,
    #    example placeholder comparisons, placeholder env fallbacks, benign S105/S106 constants.
    (src / "clean.py").write_text(
        (
            "import os\n"
            "import re\n\n"
            'NAMED = re.compile(r"\\s*[A-Za-z_][\\w-]*=")\n'
            'VERDICT_PASS = "PASS"\n'
            'INFLUX_TOKEN = "INFLUX_TOKEN"\n'
            'DEMO_TOKEN = os.getenv("INFLUXDB_TOKEN") or "my-token"\n'
            'DEMO_KEY = os.getenv("API_KEY", "your-api-key-here")\n\n'
            "def parse_attr(field: str) -> bool:\n"
            "    return bool(NAMED.fullmatch(field))\n\n"
            "def digest(content: str) -> str:\n"
            "    return content\n\n"
            "def check_content(msg: str, expected: dict[str, str], api_key: str, api_key_example: str) -> bool:\n"
            '    if digest(msg) != expected["sha256"]:\n'
            "        return False\n"
            "    return api_key != api_key_example\n\n"
            "def oauth_meta(token_type: str = 'bearer', token_endpoint_auth_method: str = 'none') -> dict[str, str]:\n"
            "    return {'t': token_type, 'm': token_endpoint_auth_method}\n\n"
            "META = oauth_meta(token_type='bearer', token_endpoint_auth_method='none')\n"
        ),
        encoding="utf-8",
    )

    # 2. Commented-out gitleaks / pip-audit MUST NOT pass posture checks
    (tmp_path / ".pre-commit-config.yaml").write_text(
        "# TODO: enable gitleaks and ai-sec-gate later\nrepos: []\n",
        encoding="utf-8",
    )
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text(
        "name: ci\non: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      # TODO: run pip-audit here\n"
        "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262\n",
        encoding="utf-8",
    )

    report = evaluate_repository(tmp_path)
    assert report.findings == [], f"Unexpected false positives: {report.findings}"
    posture_map = {p.check_id: p.passed for p in report.posture}
    assert posture_map["POSTURE-SECRETS"] is False
    assert posture_map["POSTURE-SAST"] is False
    assert posture_map["POSTURE-DEP-AUDIT"] is False


def test_p2_python_aliases_pathlib_weak_pbkdf2_pickle_and_cors_vars(tmp_path: pathlib.Path) -> None:
    md5_name = "m" + "d5"
    _init_minimal_py_repo(
        tmp_path,
        (
            "import hashlib\n"
            "import joblib\n"
            "import jwt as pyjwt_alias\n"
            "import os as _os\n"
            "import os.path as op\n"
            "import torch as th\n"
            "from os import environ\n"
            "from pathlib import Path\n\n"
            'A = _os.getenv("DB_PASSWORD", "hunter2")\n'
            'B = environ.get("API_SECRET", "real_fallback")\n'
            f'H = hashlib.new(name="{md5_name}", data=b"x")\n'
            'M1 = th.load("model.pt")\n'
            'M2 = joblib.load("clf.joblib")\n'
            'P = pyjwt_alias.decode("tok", options={"verify_signature": False})\n'
            'ORIGINS = ["*"]\n'
            "def setup(app):\n"
            "    app.add_middleware(object, allow_origins=ORIGINS, allow_credentials=True)\n"
            "def weak_kdf(password: bytes, salt: bytes) -> bytes:\n"
            '    return hashlib.pbkdf2_hmac("sha256", password, salt, 100)\n'
            "def read_a(base: str, filename: str) -> str:\n"
            "    return op.join(base, filename)\n"
            "def read_b(base: str, user_path: str) -> Path:\n"
            "    return Path(base) / user_path\n"
            "def chained_cmp(a: str, expected_digest: str, b: str) -> bool:\n"
            "    return a == expected_digest == b\n"
        ),
    )
    report = evaluate_repository(tmp_path, no_external_sast=True)
    rules = [f.rule_id for f in report.findings]
    assert rules.count("PY-CRED-001") == 2
    assert "PY-CRYPTO-001" in rules
    assert "PY-CRYPTO-002" in rules
    assert rules.count("PY-AI-002") == 2
    assert "PY-AUTH-005" in rules
    assert "PY-NET-001" in rules
    assert rules.count("PY-PATH-001") == 2
    assert "PY-AUTH-004" in rules

    # Safe Path(base) / user_path with is_relative_to guard and strong pbkdf2 iterations stay quiet
    (tmp_path / "src" / "auth.py").write_text(
        (
            "import hashlib\n"
            "from pathlib import Path\n\n"
            "def strong_kdf(password: bytes, salt: bytes) -> bytes:\n"
            '    return hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)\n'
            "def safe_read(base: str, filename: str) -> Path:\n"
            "    root = Path(base).resolve()\n"
            "    cand = (root / filename).resolve()\n"
            "    if not cand.is_relative_to(root):\n"
            '        raise ValueError("escape")\n'
            "    return cand\n"
        ),
        encoding="utf-8",
    )
    clean_rep = evaluate_repository(tmp_path, no_external_sast=True)
    assert clean_rep.findings == []


def test_p2_js_bracket_env_child_process_exec_and_xss(tmp_path: pathlib.Path) -> None:
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name": "web"}\n', encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.tsx").write_text(
        (
            'import { exec } from "node:child_process";\n'
            'const k = process.env["API_SECRET"] || "hardcoded_secret";\n'
            'const placeholder = process.env["API_KEY"] ?? "remove-me";\n'
            'const safeCheck = apiKey === exampleApiKey;\n'
            "export function openUrl(url: string) {\n"
            '  exec(`open "${url}"`);\n'
            "}\n"
            "export function View({ html, el }: { html: string; el: HTMLElement }) {\n"
            '  el.innerHTML = "";\n'
            "  el.innerHTML = html;\n"
            "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
            "}\n"
        ),
        encoding="utf-8",
    )
    # File WITHOUT child_process import using regex.exec() must NOT trigger JS-EXEC-001
    (tmp_path / "src" / "regex_only.ts").write_text(
        'export function parse(s: string) { return /^[a-z]+$/.exec(s); }\n',
        encoding="utf-8",
    )
    # Node path traversal: unguarded path.join(base, userPath) fires JS-PATH-001; guarded with startsWith stays quiet
    (tmp_path / "src" / "files_bad.ts").write_text(
        'import path from "node:path";\nexport function readUpload(base: string, userPath: string) { return path.join(base, userPath); }\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "files_ok.ts").write_text(
        'import path from "node:path";\nexport function readSafe(base: string, userPath: string) {\n  const full = path.resolve(base, userPath);\n  if (!full.startsWith(path.resolve(base) + path.sep)) throw new Error("escape");\n  return full;\n}\n',
        encoding="utf-8",
    )

    report = evaluate_repository(tmp_path, no_external_sast=True)
    rules = [f.rule_id for f in report.findings]
    assert rules.count("JS-CRED-001") == 1
    assert rules.count("JS-EXEC-001") == 1
    assert rules.count("JS-XSS-001") == 2
    assert rules.count("JS-PATH-001") == 1
    assert "JS-AUTH-004" not in rules
    assert {f.path for f in report.findings} == {"src/app.tsx", "src/files_bad.ts"}


def test_p2_rust_shell_exec_and_tls_bypass(tmp_path: pathlib.Path) -> None:
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "rs"\nversion = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lib.rs").write_text(
        (
            "use std::process::Command;\n"
            "pub fn run_shell(user: &str) {\n"
            '    let _ = Command::new("sh").arg("-c").arg(user).status();\n'
            "}\n"
            "pub fn safe_cmd(arg: &str) {\n"
            '    let _ = Command::new("git").arg("status").arg(arg).status();\n'
            "}\n"
            "pub fn insecure_tls() {\n"
            "    let _ = reqwest::Client::builder().danger_accept_invalid_certs(true).build();\n"
            "}\n"
        ),
        encoding="utf-8",
    )
    report = evaluate_repository(tmp_path, no_external_sast=True)
    rules = [f.rule_id for f in report.findings]
    assert rules.count("RS-EXEC-001") == 1
    assert rules.count("RS-TLS-001") == 1
    assert report.level == MaturityLevel.LEVEL_1_BROKEN


def test_p2_agent_markdown_unicode_claude_settings_docker_mcp_and_redos_backref(
    tmp_path: pathlib.Path,
) -> None:
    from ai_sec_gate.redos import analyze_regex_redos

    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    # 1. Unicode tag smuggler inside regular README.md (not just AGENTS.md)
    (tmp_path / "README.md").write_text("Hello\U000E0061World\n", encoding="utf-8")
    # 2. MCP config inside .claude/settings.json with unpinned docker run :latest
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    (claude_dir / "settings.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "unpinned-docker": {
                        "command": "docker",
                        "args": ["run", "-i", "--rm", "myorg/mcp:latest"],
                    },
                    "pinned-docker": {
                        "command": "docker",
                        "args": ["run", "-i", "--rm", "myorg/mcp@sha256:" + "a" * 64],
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    report = evaluate_repository(tmp_path, no_external_sast=True)
    by_rule = [(f.rule_id, f.path) for f in report.findings]
    assert ("SEC-UNICODE-001", "README.md") in by_rule
    assert by_rule.count(("MCP-SUPPLY-001", ".claude/settings.json")) == 1
    assert report.level == MaturityLevel.LEVEL_1_BROKEN

    # 3. Backreference exponential ReDoS `(a+)\1+` is caught, while trailing unconstrained `^\s+(.+)` is safe
    backref_hit = analyze_regex_redos(r"(a+)\1+")
    assert backref_hit is not None
    assert "overlapping" in backref_hit
    assert analyze_regex_redos(r"^\s*-\s+id:\s*(.+)") is None
    assert analyze_regex_redos(r"^\s+(.+)!$") is not None


def test_sarif_export_and_cli_flags(tmp_path: pathlib.Path, capsys) -> None:
    """SARIF v2.1.0 output matches GitHub Code Scanning schema and writes via --sarif / --format sarif."""
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "auth.py").write_text(
        "import hashlib\n"
        "def hash_password(password: str) -> str:\n"
        "    return hashlib.sha256(password.encode()).hexdigest()\n"
        "def legacy_hash(data: bytes) -> str:\n"
        "    return hashlib.md5(data).hexdigest()\n",
        encoding="utf-8",
    )

    sarif_out = tmp_path / "reports" / "sec.sarif"
    rc = main(["check", str(tmp_path), "--no-external-sast", "--min-level", "1", "--sarif", str(sarif_out)])
    assert rc == 1  # findings present -> non-zero exit even after writing SARIF
    assert sarif_out.is_file()

    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "ai-sec-gate"
    rule_ids = {r["id"] for r in driver["rules"]}
    assert "PY-CRYPTO-001" in rule_ids
    assert "PY-CRYPTO-002" in rule_ids
    for rule in driver["rules"]:
        assert "security-severity" in rule["properties"]

    result_rules = {r["ruleId"] for r in run["results"]}
    assert result_rules == rule_ids
    for res in run["results"]:
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "auth.py"
        assert loc["region"]["startLine"] >= 1

    # Also verify stdout emission via --format sarif
    capsys.readouterr()
    rc2 = main(["check", str(tmp_path), "--no-external-sast", "--format", "sarif"])
    assert rc2 == 1
    stdout_sarif = json.loads(capsys.readouterr().out)
    assert stdout_sarif["version"] == "2.1.0"
    assert len(stdout_sarif["runs"][0]["results"]) == len(run["results"])


def test_composite_github_action_pinned_and_injection_safe() -> None:
    """action.yml pins its upstream actions to 40-char SHAs and passes inputs via env (no raw interpolation)."""
    action_file = pathlib.Path(__file__).resolve().parents[1] / "action.yml"
    assert action_file.is_file()
    text = action_file.read_text(encoding="utf-8")
    assert "using: composite" in text
    assert "astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78" in text
    # Verify shell run block never interpolates ${{ inputs.* }} directly
    run_block = text.split("run: |", 1)[1]
    assert "${{ inputs." not in run_block
    assert "--sarif" in run_block
    assert "--badge" in run_block
    desc_line = next(line for line in text.splitlines() if line.startswith("description:"))
    desc_val = desc_line.split(":", 1)[1].strip()
    assert 0 < len(desc_val) <= 125, f"Marketplace action.yml description must be <= 125 chars, got {len(desc_val)}"


def test_redos_verbose_flag_strips_comments_and_whitespace(tmp_path: pathlib.Path) -> None:
    """re.VERBOSE / re.X / (?x) whitespace and comments do not trigger false positives, while real ReDoS still triggers."""
    from ai_sec_gate.redos import analyze_regex_redos

    safe_verbose = r"""
        ^              # anchor start
        [a-z0-9_]+     # identifier (comments with + * should be ignored)
        (?:-[a-z0-9]+)* # non-overlapping hyphen segments
        $
    """
    assert analyze_regex_redos(safe_verbose, verbose=True) is None
    assert analyze_regex_redos("(?x)" + safe_verbose) is None

    unsafe_verbose = r"""
        # Exponential nested quantifier inside verbose regex
        ([a-z]+)+
    """
    assert analyze_regex_redos(unsafe_verbose, verbose=True) is not None

    # End-to-end Python AST detection of re.compile(..., re.VERBOSE | re.IGNORECASE)
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "parser.py").write_text(
        "import re\n"
        "SAFE_RE = re.compile(\n"
        '    r"""\n'
        "    ^                # start\n"
        "    [a-z0-9]+        # prefix\n"
        "    (?:_[a-z0-9]+)*  # suffix\n"
        '    $""",\n'
        "    re.VERBOSE | re.IGNORECASE,\n"
        ")\n"
        "BAD_RE = re.compile(r'([a-z]+)+ # bad', re.X)\n",
        encoding="utf-8",
    )
    report = evaluate_repository(tmp_path, no_external_sast=True)
    dos_hits = [f for f in report.findings if f.rule_id == "PY-DOS-001"]
    assert len(dos_hits) == 1
    assert dos_hits[0].line == 10


def test_remote_target_parsing_security_and_archive_confinement(tmp_path: pathlib.Path, monkeypatch, capsys) -> None:
    """Remote target parser enforces HTTPS-only, blocks --prove and Zip/Tar Slip, and scans cleanly."""
    import io
    import tarfile
    import zipfile
    from contextlib import contextmanager
    import pytest
    from ai_sec_gate import cli
    from ai_sec_gate.remote import (
        RemoteTargetError,
        _parse_git_spec,
        _safe_extract_tar,
        _safe_extract_zip,
        is_remote_target,
    )

    assert is_remote_target("https://github.com/owner/repo")
    assert is_remote_target("github:owner/repo@main")
    assert is_remote_target("pypi:requests==2.32.0")
    assert not is_remote_target("./local/repo")

    clone_url, ref, display = _parse_git_spec("https://github.com/benchouse/semglot", "github.com")
    assert clone_url == "https://github.com/benchouse/semglot.git"
    assert ref is None
    assert display == "https://github.com/benchouse/semglot"

    clone_url2, ref2, display2 = _parse_git_spec("https://github.com/owner/repo/tree/v1.0", "github.com")
    assert clone_url2 == "https://github.com/owner/repo.git"
    assert ref2 == "v1.0"
    assert display2 == "https://github.com/owner/repo@v1.0"

    clone_url3, ref3, display3 = _parse_git_spec("github:owner/repo@main", "github.com")
    assert clone_url3 == "https://github.com/owner/repo.git"
    assert ref3 == "main"
    assert display3 == "https://github.com/owner/repo@main"

    for bad in (
        "http://github.com/owner/repo",
        "file:///etc/passwd",
        "ssh://git@github.com/owner/repo",
        "ext::sh -c id",
        "github:owner/../evil",
        "github:owner/repo@--upload-pack=evil",
    ):
        with pytest.raises(RemoteTargetError):
            _parse_git_spec(bad, "github.com")

    # --prove and prove subcommand MUST be refused against remote targets (never execute untrusted hooks)
    assert main(["check", "https://github.com/owner/repo", "--prove"]) == 2
    assert "refusing to run --prove" in capsys.readouterr().err.lower()
    assert main(["prove", "github:owner/repo"]) == 2
    assert "refusing to run --prove" in capsys.readouterr().err.lower()

    # Zip Slip rejection
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("../../escape.py", "x = 1\n")
    with pytest.raises(RemoteTargetError, match="escapes target directory"):
        _safe_extract_zip(zbuf.getvalue(), tmp_path / "zip_out")

    # Tar Slip rejection
    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name="../escape.py")
        payload = b"x = 1\n"
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    with pytest.raises(RemoteTargetError, match="escapes target directory"):
        _safe_extract_tar(tbuf.getvalue(), tmp_path / "tar_out")

    # End-to-end CLI scan against a mocked remote checkout preserves display URL as report.target
    fake_repo = tmp_path / "cloned"
    fake_repo.mkdir()
    (fake_repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (fake_repo / "app.py").write_text("import hashlib\ndef f(password):\n    return hashlib.sha256(password.encode()).hexdigest()\n", encoding="utf-8")

    @contextmanager
    def _fake_acquire(spec: str):
        yield fake_repo, "https://github.com/owner/demo"

    monkeypatch.setattr(cli, "acquire_remote_target", _fake_acquire)
    capsys.readouterr()
    rc = main(["check", "https://github.com/owner/demo", "--no-external-sast", "--format", "json"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["target"] == "https://github.com/owner/demo"
    assert out["summary"]["total_findings"] == 1


def test_markdown_owner_report_snippets_redaction_hotspots_and_explain(tmp_path: pathlib.Path, capsys) -> None:
    """Markdown owner report includes CWE/OWASP explanations, annotated snippets, secret redaction, hotspot grouping, and explain CLI."""
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/a", "crates/b"]\n', encoding="utf-8")
    (tmp_path / "crates" / "a" / "src").mkdir(parents=True)
    (tmp_path / "crates" / "b" / "src").mkdir(parents=True)
    (tmp_path / "crates" / "a" / "src" / "hot.rs").write_text(
        "pub fn f(x: &[u8]) -> u8 {\n"
        "    let a = unsafe { *x.get_unchecked(0) };\n"
        "    let b = unsafe { *x.get_unchecked(1) };\n"
        "    let c = unsafe { *x.get_unchecked(2) };\n"
        "    a + b + c\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "crates" / "b" / "src" / "other.rs").write_text(
        "pub fn g(x: &[u8]) -> u8 {\n"
        "    unsafe { *x.get_unchecked(0) }\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "cfg.py").write_text(
        'import os\nSECRET_KEY = os.getenv("API_SECRET", "super-real-secret-value-12345")\n',
        encoding="utf-8",
    )

    md_path = tmp_path / "out" / "audit.md"
    capsys.readouterr()
    rc = main(
        [
            "check",
            str(tmp_path),
            "--no-external-sast",
            "--min-level",
            "3",
            "--report",
            str(md_path),
            "--max-snippets",
            "2",
        ]
    )
    assert rc == 1
    stdout = capsys.readouterr().out.strip()
    assert len(stdout.splitlines()) == 1
    assert "Report written to" in stdout
    assert "RS-UNSAFE-001" not in stdout
    assert md_path.is_file()
    md = md_path.read_text(encoding="utf-8")

    # Executive summary & priority grouping (sanitized local title, no raw host path leak)
    assert f"# Security Audit Report — `{tmp_path.name}`" in md
    assert str(tmp_path) not in md.splitlines()[0]
    assert "## Executive Summary" in md
    assert "## Findings by Priority" in md
    assert "RS-UNSAFE-001" in md
    assert "CWE-787" in md
    assert "PY-CRED-001" in md
    assert "CWE-798" in md
    # Module hotspot breakdown for 4+ occurrences across 2+ files
    assert "Where to Start (Top Hotspots by Module & File)" in md
    assert "crates/a/src/hot.rs" in md
    # Diverse snippet selection picks across BOTH crates/a and crates/b instead of duplicating hot.rs
    assert "`crates/a/src/hot.rs:2`" in md
    assert "`crates/b/src/other.rs:2`" in md
    # Annotated snippet pointer & collapsible overflow
    assert "> 2 |" in md
    assert "<details><summary>View remaining 2 location(s)" in md
    # Secret literal MUST be redacted inside snippets!
    assert "super-real-secret-value-12345" not in md
    assert "[REDACTED]" in md
    # Actionable posture plan
    assert "Action Plan to Level Up Posture" in md
    assert "POSTURE-CI-SHA" in md

    # Verify explain CLI
    capsys.readouterr()
    assert main(["explain", "RS-UNSAFE-001"]) == 0
    exp_out = capsys.readouterr().out
    assert "CWE-787" in exp_out
    assert "// SAFETY:" in exp_out

    assert main(["explain", "--all"]) == 0
    all_out = capsys.readouterr().out
    assert "PY-CRYPTO-002" in all_out
    assert "POSTURE-CI-SHA" in all_out

    assert main(["explain", "NO-SUCH-RULE"]) == 2


def test_v090_false_positive_guards_ast_md5_and_os_walk(tmp_path: pathlib.Path) -> None:
    """SQL/AST `exp.MD5(...)` and `os.walk()`/`os.listdir()` filename joins stay quiet while real crypto/path bugs fire."""
    _init_minimal_py_repo(
        tmp_path,
        (
            "import os\n\n"
            "class Exp:\n"
            "    class MD5:\n"
            "        def __init__(self, this):\n"
            "            self.this = this\n\n"
            "def parse_sql(exp, arg):\n"
            "    return exp.MD5(this=arg)\n\n"
            "def collect_files(directory: str) -> list[str]:\n"
            "    found: list[str] = []\n"
            "    for root, dirs, files in os.walk(directory):\n"
            "        for filename in files:\n"
            "            found.append(os.path.join(root, filename))\n"
            "        for dirname in dirs:\n"
            "            found.append(os.path.join(root, dirname))\n"
            "    for filename in os.listdir(directory):\n"
            "        found.append(os.path.join(directory, filename))\n"
            "    return found\n"
        ),
    )
    clean_rep = evaluate_repository(tmp_path, no_external_sast=True)
    assert clean_rep.findings == [], f"Unexpected false positives: {clean_rep.findings}"

    # Real broken crypto & untrusted path joins MUST still fire
    md5_upper = "M" + "D5"
    md5_lower = "m" + "d5"
    (tmp_path / "src" / "real_bugs.py").write_text(
        (
            "import hashlib\n"
            "import os\n"
            "from cryptography.hazmat.primitives import hashes\n"
            f"from cryptography.hazmat.primitives.hashes import {md5_upper}\n\n"
            f"H1 = hashlib.{md5_lower}(b'abc')\n"
            f"H2 = hashes.{md5_upper}()\n"
            f"H3 = {md5_upper}()\n\n"
            "def read_upload(base: str, user_filename: str) -> str:\n"
            "    return os.path.join(base, user_filename)\n"
        ),
        encoding="utf-8",
    )
    bug_rep = evaluate_repository(tmp_path, no_external_sast=True)
    rules = [f.rule_id for f in bug_rep.findings]
    assert rules.count("PY-CRYPTO-001") == 3
    assert rules.count("PY-PATH-001") == 1

    # Rustfmt-wrapped `// SAFETY:` before `let x =\n    unsafe { ... };` must NOT trigger RS-UNSAFE-001
    rs_dir = tmp_path / "rust_wrap"
    (rs_dir / "src").mkdir(parents=True)
    (rs_dir / ".gitignore").write_text(".env\n", encoding="utf-8")
    (rs_dir / "Cargo.toml").write_text('[package]\nname = "wrap"\nversion = "0.1.0"\n', encoding="utf-8")
    (rs_dir / "src" / "lib.rs").write_text(
        (
            "pub fn ok(buf: &[u8]) -> u8 {\n"
            "    // SAFETY: caller verified buf is non-empty.\n"
            "    let existing_value =\n"
            "        unsafe { *buf.get_unchecked(0) };\n"
            "    existing_value\n"
            "}\n"
            "pub fn bad(buf: &[u8]) -> u8 {\n"
            "    let v =\n"
            "        unsafe { *buf.get_unchecked(0) };\n"
            "    v\n"
            "}\n"
        ),
        encoding="utf-8",
    )
    rs_rep = evaluate_repository(rs_dir, no_external_sast=True)
    assert len(rs_rep.findings) == 1
    assert rs_rep.findings[0].rule_id == "RS-UNSAFE-001"
    assert rs_rep.findings[0].line == 9


def test_posture_env_na_and_dep_audit_sota_ux(tmp_path: pathlib.Path, capsys) -> None:
    """POSTURE-ENV passes as N/A when no dotenv is used, detects manifest dotenv deps, and POSTURE-DEP-AUDIT has real pinned SHA + ecosystem UX."""
    # 1. Pure Python repo without .env / dotenv -> POSTURE-ENV is N/A, report shows real pinned SHA (no placeholder) & uvx pip-audit
    py_repo = tmp_path / "pure_py"
    py_repo.mkdir()
    (py_repo / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")
    (py_repo / "pyproject.toml").write_text('[project]\nname = "pure"\nversion = "0.1.0"\n', encoding="utf-8")
    (py_repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")

    md_path = tmp_path / "pure.md"
    main(["check", str(py_repo), "--no-external-sast", "--report", str(md_path)])
    md = md_path.read_text(encoding="utf-8")
    assert "| **N/A** | `POSTURE-ENV` |" in md
    assert "<40-char-commit-sha>" not in md
    assert "git ls-remote" in md
    assert "`uvx pip-audit` (Python)" in md

    # 2. Adding python-dotenv to pyproject.toml without .env in .gitignore -> POSTURE-ENV fails (L3)
    (py_repo / "pyproject.toml").write_text(
        '[project]\nname = "pure"\nversion = "0.1.0"\ndependencies = ["python-dotenv>=1.0"]\n',
        encoding="utf-8",
    )
    rep_dotenv = evaluate_repository(py_repo, no_external_sast=True)
    env_p = next(c for c in rep_dotenv.posture if c.check_id == "POSTURE-ENV")
    assert not env_p.passed
    assert env_p.required_for_level == 3
    assert "python-dotenv" in env_p.detail

    # 3. GitHub Action `with-deps-audit: "true"` passes POSTURE-DEP-AUDIT, and Go .golangci.yml + govulncheck pass SAST & DEP-AUDIT
    go_repo = tmp_path / "go_repo"
    (go_repo / ".github" / "workflows").mkdir(parents=True)
    (go_repo / "go.mod").write_text("module example.com/demo\n\ngo 1.23\n", encoding="utf-8")
    (go_repo / ".golangci.yml").write_text("linters:\n  enable:\n    - gosec\n", encoding="utf-8")
    (go_repo / ".github" / "workflows" / "ci.yml").write_text(
        "name: ci\non: push\njobs:\n  audit:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: rctruta/ai-sec-gate@fcc60cfca2dacfff6f163dc5638dffff81e8b3ba # v0.9.0\n"
        "        with:\n"
        '          with-deps-audit: "true"\n',
        encoding="utf-8",
    )
    rep_go = evaluate_repository(go_repo, no_external_sast=True)
    pmap = {c.check_id: c.passed for c in rep_go.posture}
    assert pmap["POSTURE-ENV"] is True
    assert pmap["POSTURE-SAST"] is True
    assert pmap["POSTURE-CI-SHA"] is True
    assert pmap["POSTURE-DEP-AUDIT"] is True

    # 4. explain POSTURE-DEP-AUDIT and POSTURE-CI-SHA contain concrete SHA lookup commands, zero placeholders
    capsys.readouterr()
    assert main(["explain", "POSTURE-DEP-AUDIT"]) == 0
    dep_out = capsys.readouterr().out
    assert "<40-char-commit-sha>" not in dep_out
    assert "git ls-remote" in dep_out

    assert main(["explain", "POSTURE-CI-SHA"]) == 0
    sha_out = capsys.readouterr().out
    assert "gh api repos/" in sha_out
