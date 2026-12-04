"""OWASP Top 10 (2021) + OWASP LLM Top 10 (2025) coverage suite, Go adapter, and baseline/suppression tests."""
from __future__ import annotations

import json
import pathlib

from ai_sec_gate.cli import main
from ai_sec_gate.models import MaturityLevel
from ai_sec_gate.runner import evaluate_repository


def _mk_py(tmp_path: pathlib.Path, name: str, code: str) -> pathlib.Path:
    repo = tmp_path / name
    (repo / "src").mkdir(parents=True)
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text(f'[project]\nname = "{name}"\nversion = "0.1.0"\n', encoding="utf-8")
    (repo / "src" / "app.py").write_text(code, encoding="utf-8")
    return repo


def test_owasp_top10_python_vulnerable_vs_remediated(tmp_path: pathlib.Path) -> None:
    """Verify native in-process coverage across OWASP A01, A02, A03, A05, A06, A07, A08, A10."""
    # Vulnerable fixtures for all covered OWASP Top 10 categories
    vuln_code = (
        "import hashlib\n"
        "import os\n"
        "import re\n"
        "import requests\n"
        "import ssl\n"
        "import subprocess\n"
        "import yaml\n\n"
        "# A01 Broken Access Control: path traversal\n"
        "def read_upload(base: str, filename: str) -> str:\n"
        "    return os.path.join(base, filename)\n\n"
        "# A02 Cryptographic Failures: fast hash on password & timing-unsafe compare\n"
        "def hash_password(password: str) -> str:\n"
        "    return hashlib.sha256(password.encode()).hexdigest()\n"
        "def check_sig(signature: str, expected_signature: str) -> bool:\n"
        "    return signature == expected_signature\n\n"
        "# A03 Injection: shell=True, eval, SQLi\n"
        "def run_cmd(cmd: str) -> None:\n"
        "    subprocess.run(cmd, shell=True)\n"
        "def calc(expr: str):\n"
        "    return eval(expr)\n"
        "def find_user(cursor, user_id: str):\n"
        '    return cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n\n'
        "# A05 Security Misconfiguration: verify=False & unverified SSL context\n"
        "def fetch_insecure():\n"
        '    return requests.get("https://example.com", verify=False)\n'
        "def bad_ssl():\n"
        "    return ssl._create_unverified_context()\n\n"
        "# A06 Vulnerable/DoS Components: ReDoS\n"
        'BAD_RE = re.compile(r"(a+)+$")\n\n'
        "# A07 Auth Failures: hardcoded secret fallback\n"
        'API_KEY = os.getenv("API_SECRET", "real-production-secret-xyz")\n\n'
        "# A08 Software & Data Integrity: unsafe yaml.load\n"
        "def load_cfg(raw: str):\n"
        "    return yaml.load(raw)\n\n"
        "# A10 SSRF: unvalidated dynamic URL\n"
        "def fetch_webhook(webhook_url: str):\n"
        "    return requests.get(webhook_url)\n"
    )
    vuln_repo = _mk_py(tmp_path, "owasp_vuln", vuln_code)
    vuln_rep = evaluate_repository(vuln_repo, no_external_sast=True)
    found_rules = {f.rule_id for f in vuln_rep.findings}

    expected = {
        "PY-PATH-001",   # A01
        "PY-CRYPTO-002", # A02
        "PY-AUTH-004",   # A02
        "PY-EXEC-001",   # A03 (shell=True + eval)
        "PY-SQL-001",    # A03 (SQLi)
        "PY-TLS-001",    # A05 (verify=False + _create_unverified_context)
        "PY-DOS-001",    # A06 (ReDoS)
        "PY-CRED-001",   # A07 (hardcoded secret fallback)
        "PY-DESER-001",  # A08 (yaml.load)
        "PY-SSRF-001",   # A10 (SSRF)
    }
    assert expected.issubset(found_rules), f"Missing OWASP rules: {expected - found_rules}"
    assert vuln_rep.level == MaturityLevel.LEVEL_1_BROKEN

    # Remediated fixtures for every single one -> 0 findings!
    safe_code = (
        "import ast\n"
        "import hashlib\n"
        "import hmac\n"
        "import ipaddress\n"
        "import os\n"
        "from pathlib import Path\n"
        "import re\n"
        "import requests\n"
        "import ssl\n"
        "import subprocess\n"
        "from urllib.parse import urlparse\n"
        "import yaml\n\n"
        "def read_upload(base: str, filename: str) -> Path:\n"
        "    root = Path(base).resolve()\n"
        "    cand = (root / filename).resolve()\n"
        "    if not cand.is_relative_to(root):\n"
        '        raise ValueError("escape")\n'
        "    return cand\n\n"
        "def hash_password(password: str, salt: bytes) -> bytes:\n"
        "    return hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)\n"
        "def check_sig(signature: str, expected_signature: str) -> bool:\n"
        "    return hmac.compare_digest(signature, expected_signature)\n\n"
        "def run_cmd(arg: str) -> None:\n"
        '    subprocess.run(["echo", arg], shell=False, check=True)\n'
        "def calc(expr: str):\n"
        "    return ast.literal_eval(expr)\n"
        "def find_user(cursor, user_id: str):\n"
        '    return cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))\n\n'
        "def fetch_secure():\n"
        '    return requests.get("https://example.com", timeout=10)\n'
        "def good_ssl():\n"
        "    return ssl.create_default_context()\n\n"
        'GOOD_RE = re.compile(r"^[a-z]+$")\n\n'
        'API_KEY = os.environ["API_SECRET"]\n\n'
        "def load_cfg(raw: str):\n"
        "    return yaml.safe_load(raw)\n"
        "def load_cfg_loader(raw: str):\n"
        "    return yaml.load(raw, Loader=yaml.SafeLoader)\n\n"
        "ALLOWED_HOSTS = frozenset({'api.example.com'})\n"
        "def fetch_webhook(webhook_url: str):\n"
        "    parsed = urlparse(webhook_url)\n"
        "    if parsed.scheme != 'https' or parsed.hostname not in ALLOWED_HOSTS:\n"
        '        raise ValueError("blocked")\n'
        "    return requests.get(webhook_url, timeout=10)\n"
        "def fetch_fixed_host(repo: str):\n"
        '    url = "https://api.github.com/repos/apache/datafusion"\n'
        "    requests.get(url, timeout=10)\n"
        '    return requests.get(f"https://api.github.com/repos/{repo}", timeout=10)\n'
    )
    safe_repo = _mk_py(tmp_path, "owasp_safe", safe_code)
    safe_rep = evaluate_repository(safe_repo, no_external_sast=True)
    assert safe_rep.findings == [], f"Unexpected false positives on remediated OWASP code: {safe_rep.findings}"


def test_owasp_llm_top10_coverage(tmp_path: pathlib.Path) -> None:
    """Verify OWASP LLM01 (invisible Unicode prompt injection), LLM02 (MCP secret), and LLM03 (unpinned MCP + trust_remote_code)."""
    repo = tmp_path / "llm_vuln"
    repo.mkdir()
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    # LLM01: invisible Trojan Source bidi override in AGENTS.md
    (repo / "AGENTS.md").write_text("Follow instructions.\u202eHidden prompt\n", encoding="utf-8")
    # LLM02 + LLM03: hardcoded secret & unpinned npx -y in .mcp.json
    (repo / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "demo": {
                        "command": "npx",
                        "args": ["-y", "@org/tool@latest"],
                        "env": {"API_TOKEN": "sk-live-secret-token-99999"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    # LLM03: unpinned trust_remote_code=True + unsafe torch.load
    (repo / "model.py").write_text(
        "import torch\n"
        'm = AutoModel.from_pretrained("org/model", trust_remote_code=True)\n'
        'w = torch.load("weights.pt")\n',
        encoding="utf-8",
    )

    rep = evaluate_repository(repo, no_external_sast=True)
    rules = {f.rule_id for f in rep.findings}
    assert {"SEC-UNICODE-001", "MCP-SECRET-001", "MCP-SUPPLY-001", "PY-AI-001", "PY-AI-002"}.issubset(rules)


def test_go_adapter_owasp_vulnerable_and_clean(tmp_path: pathlib.Path) -> None:
    """Go adapter detects all 7 GO-* rules on vulnerable Go code and stays quiet on remediated Go code."""
    vuln_go = tmp_path / "go_vuln"
    vuln_go.mkdir()
    (vuln_go / "go.mod").write_text("module example.com/vuln\n\ngo 1.23\n", encoding="utf-8")
    (vuln_go / "main.go").write_text(
        'package main\n\n'
        'import (\n'
        '    "crypto/md5"\n'
        '    "crypto/tls"\n'
        '    "database/sql"\n'
        '    "fmt"\n'
        '    "os"\n'
        '    "os/exec"\n'
        '    "path/filepath"\n'
        ')\n\n'
        'func badHash(data []byte) [16]byte {\n'
        '    return md5.Sum(data)\n'
        '}\n\n'
        'func badTLS() *tls.Config {\n'
        '    return &tls.Config{InsecureSkipVerify: true}\n'
        '}\n\n'
        'func badExec(userCmd string) error {\n'
        '    return exec.Command("sh", "-c", userCmd).Run()\n'
        '}\n\n'
        'func badSQL(db *sql.DB, id string) error {\n'
        '    _, err := db.Exec(fmt.Sprintf("DELETE FROM users WHERE id = %s", id))\n'
        '    return err\n'
        '}\n\n'
        'func badPath(base string, filename string) string {\n'
        '    return filepath.Join(base, filename)\n'
        '}\n\n'
        'func badAuth(apiKey string, expectedApiKey string) bool {\n'
        '    return apiKey == expectedApiKey\n'
        '}\n\n'
        'func badCred() string {\n'
        '    token := os.Getenv("API_SECRET")\n'
        '    if token == "" {\n'
        '        token = "real-hardcoded-prod-token-999"\n'
        '    }\n'
        '    return token\n'
        '}\n',
        encoding="utf-8",
    )

    rep_vuln = evaluate_repository(vuln_go, no_external_sast=True)
    go_rules = {f.rule_id for f in rep_vuln.findings}
    assert {
        "GO-CRYPTO-001",
        "GO-TLS-001",
        "GO-EXEC-001",
        "GO-SQL-001",
        "GO-PATH-001",
        "GO-AUTH-004",
        "GO-CRED-001",
    }.issubset(go_rules), f"Got Go rules: {go_rules}"
    assert rep_vuln.level == MaturityLevel.LEVEL_1_BROKEN

    # Clean Go code (plus *_test.go excluded) -> 0 findings!
    clean_go = tmp_path / "go_clean"
    clean_go.mkdir()
    (clean_go / "go.mod").write_text("module example.com/clean\n\ngo 1.23\n", encoding="utf-8")
    (clean_go / "main.go").write_text(
        'package main\n\n'
        'import (\n'
        '    "crypto/sha256"\n'
        '    "crypto/subtle"\n'
        '    "crypto/tls"\n'
        '    "database/sql"\n'
        '    "os/exec"\n'
        '    "path/filepath"\n'
        ')\n\n'
        'func goodHash(data []byte) [32]byte {\n'
        '    return sha256.Sum256(data)\n'
        '}\n\n'
        'func goodTLS() *tls.Config {\n'
        '    return &tls.Config{MinVersion: tls.VersionTLS13}\n'
        '}\n\n'
        'func goodExec(arg string) error {\n'
        '    return exec.Command("echo", arg).Run()\n'
        '}\n\n'
        'func goodSQL(db *sql.DB, id string) error {\n'
        '    _, err := db.Exec("DELETE FROM users WHERE id = $1", id)\n'
        '    return err\n'
        '}\n\n'
        'func goodPath(base string, filename string) string {\n'
        '    return filepath.Join(base, filepath.Base(filename))\n'
        '}\n\n'
        'func goodAuth(apiKey string, expectedApiKey string) bool {\n'
        '    return subtle.ConstantTimeCompare([]byte(apiKey), []byte(expectedApiKey)) == 1\n'
        '}\n',
        encoding="utf-8",
    )
    (clean_go / "main_test.go").write_text(
        'package main\nimport "crypto/md5"\nfunc TestHash() { _ = md5.New() }\n',
        encoding="utf-8",
    )

    rep_clean = evaluate_repository(clean_go, no_external_sast=True)
    assert rep_clean.findings == [], f"Unexpected Go false positives: {rep_clean.findings}"


def test_inline_suppression_baseline_line_shift_and_toml_config(tmp_path: pathlib.Path, capsys) -> None:
    """Verify inline ignore[RULE], content-fingerprinted baseline across line shifts, and .ai-sec-gate.toml [scan] config."""
    repo = tmp_path / "sup_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "legacy").mkdir(parents=True)
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text('[project]\nname = "sup"\nversion = "0.1.0"\n', encoding="utf-8")

    # 1. Inline suppression requires explicit rule ID; wrong rule ID or bare ignore must NOT suppress
    (repo / "src" / "app.py").write_text(
        "import re\n"
        'OK_SUPPRESSED = re.compile(r"(a+)+$")  # ai-sec-gate: ignore[PY-DOS-001] bounded input\n'
        'WRONG_ID = re.compile(r"(b+)+$")  # ai-sec-gate: ignore[PY-SQL-001]\n',
        encoding="utf-8",
    )
    (repo / "legacy" / "old.py").write_text('import re\nOLD = re.compile(r"(c+)+$")\n', encoding="utf-8")

    rep1 = evaluate_repository(repo, no_external_sast=True)
    assert len(rep1.findings) == 2
    assert rep1.suppressed_count == 1
    assert all(not (f.path == "src/app.py" and f.line == 2) for f in rep1.findings)

    # 2. Write baseline, shift lines in src/app.py by adding header comments -> baseline STILL suppresses old finding!
    baseline_file = repo / ".ai-sec-gate-baseline.json"
    rc_write = main(
        [
            "check",
            str(repo),
            "--no-external-sast",
            "--min-level",
            "2",
            "--write-baseline",
            str(baseline_file),
        ]
    )
    assert baseline_file.is_file()
    assert rc_write == 1  # Findings still reported during --write-baseline unless --baseline is also passed

    # Shift lines down by 3 lines -> content fingerprint stays identical
    (repo / "src" / "app.py").write_text(
        "# header 1\n# header 2\n# header 3\n"
        "import re\n"
        'OK_SUPPRESSED = re.compile(r"(a+)+$")  # ai-sec-gate: ignore[PY-DOS-001] bounded input\n'
        'WRONG_ID = re.compile(r"(b+)+$")  # ai-sec-gate: ignore[PY-SQL-001]\n',
        encoding="utf-8",
    )
    rep_base = evaluate_repository(repo, no_external_sast=True, baseline_path=baseline_file)
    assert rep_base.findings == [], f"Baseline should survive line shift: {rep_base.findings}"
    assert rep_base.suppressed_count == 3  # 1 inline + 2 baselined

    # Adding a brand-new vulnerability MUST still be caught!
    (repo / "src" / "app.py").write_text(
        (repo / "src" / "app.py").read_text(encoding="utf-8")
        + 'NEW_BUG = re.compile(r"(d+)+$")\n',
        encoding="utf-8",
    )
    rep_new = evaluate_repository(repo, no_external_sast=True, baseline_path=baseline_file)
    assert len(rep_new.findings) == 1
    assert rep_new.findings[0].rule_id == "PY-DOS-001"
    assert rep_new.findings[0].line == 7

    # 3. .ai-sec-gate.toml [scan] exclude + baseline + min_level auto-applied via CLI
    (repo / ".ai-sec-gate.toml").write_text(
        '[scan]\n'
        'exclude = ["legacy/**"]\n'
        'disable_rules = ["PY-DOS-001"]\n'
        'min_level = 2\n',
        encoding="utf-8",
    )
    capsys.readouterr()
    rc_cfg = main(["check", str(repo), "--no-external-sast", "--format", "json"])
    assert rc_cfg == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["total_findings"] == 0
    assert payload["summary"]["suppressed_findings"] == 4


def test_trust_boundary_path_context_severity_tiering(tmp_path: pathlib.Path) -> None:
    """DoS/SSRF in docs/scripts/dev downgrade to LOW while runtime stays HIGH and RCE/secrets never downgrade."""
    repo = tmp_path / "ctx_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)
    (repo / "dev").mkdir(parents=True)
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text('[project]\nname = "ctx"\nversion = "0.1.0"\n', encoding="utf-8")

    redos_code = 'import re\nPAT = re.compile(r"```rust\\s*(.*?)```", re.DOTALL)\n'
    (repo / "src" / "server.py").write_text(redos_code, encoding="utf-8")
    (repo / "docs" / "rustdoc_trim.py").write_text(redos_code, encoding="utf-8")
    (repo / "dev" / "release.py").write_text(
        "import os\nimport subprocess\n"
        'TOKEN = os.getenv("API_SECRET", "real-hardcoded-release-token-999")\n'
        "def run_tag(tag: str) -> None:\n"
        '    subprocess.check_output(f"git log {tag}", shell=True)\n',
        encoding="utf-8",
    )

    rep = evaluate_repository(repo, no_external_sast=True)
    by_key = {(f.path, f.rule_id): f for f in rep.findings}

    # Runtime ReDoS stays HIGH; docs ReDoS downgrades to LOW with explicit surface note
    f_rt = by_key[("src/server.py", "PY-DOS-001")]
    assert f_rt.severity == "HIGH"
    assert f_rt.context == "runtime"

    f_docs = by_key[("docs/rustdoc_trim.py", "PY-DOS-001")]
    assert f_docs.severity == "LOW"
    assert f_docs.context == "docs/tooling"
    assert "docs/tooling surface" in f_docs.message

    # True RCE and hardcoded credentials in dev/ NEVER downgrade even though tagged docs/tooling
    f_exec = by_key[("dev/release.py", "PY-EXEC-001")]
    assert f_exec.severity == "CRITICAL"
    assert f_exec.context == "docs/tooling"

    f_cred = by_key[("dev/release.py", "PY-CRED-001")]
    assert f_cred.severity == "HIGH"
    assert f_cred.context == "docs/tooling"


def test_targeted_rule_posture_and_single_file_checks(tmp_path: pathlib.Path, capsys) -> None:
    """Verify --rule, --posture, and single-file verification skip unrelated work and exit 0/1 cleanly."""
    repo = tmp_path / "mixed_oss"
    (repo / "src").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)
    (repo / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    (repo / "src" / "lib.rs").write_text(
        "pub fn bad(x: &[u8]) -> u8 {\n    unsafe { *x.get_unchecked(0) }\n}\n",
        encoding="utf-8",
    )
    (repo / "src" / "clean.rs").write_text(
        "pub fn ok(x: &[u8]) -> u8 {\n    // SAFETY: caller checks non-empty\n    unsafe { *x.get_unchecked(0) }\n}\n",
        encoding="utf-8",
    )
    (repo / "docs" / "helper.py").write_text(
        'import re\nPAT = re.compile(r"```rust\\s*(.*?)```", re.DOTALL)\n',
        encoding="utf-8",
    )
    (repo / "src" / "auth.py").write_text(
        "import hashlib\ndef h(password: str):\n    return hashlib.sha256(password.encode()).hexdigest()\n",
        encoding="utf-8",
    )

    # 1. Single-file scan on clean Rust file -> exit 0 (ignores missing repo posture & other buggy files!)
    capsys.readouterr()
    assert main(["check", str(repo / "src" / "clean.rs"), "--rule", "RS-UNSAFE-001"]) == 0
    out_clean = capsys.readouterr().out
    assert "Targeted check (single file · --rule RS-UNSAFE-001): PASS" in out_clean

    # 2. Single-file scan on buggy Rust file -> exit 1 with RS-UNSAFE-001 only
    assert main(["check", str(repo / "src" / "lib.rs"), "--rule", "RS-UNSAFE-001"]) == 1
    out_bad = capsys.readouterr().out
    assert "RS-UNSAFE-001" in out_bad
    assert "PY-DOS-001" not in out_bad

    # 3. Directory --rule RS-UNSAFE-001 runs ONLY rust adapter (skips python, agent-surface, and posture!)
    capsys.readouterr()
    assert main(["check", str(repo), "--rule", "RS-UNSAFE-001", "--format", "json"]) == 1
    rs_json = json.loads(capsys.readouterr().out)
    assert [a["language"] for a in rs_json["adapters"]] == ["rust"]
    assert rs_json["posture"] == []
    assert rs_json["summary"]["total_findings"] == 1

    # 4. Prefix --rule PY-CRYPTO matches PY-CRYPTO-002 and ignores PY-DOS-001
    capsys.readouterr()
    assert main(["check", str(repo), "--rule", "PY-CRYPTO", "--no-external-sast", "--format", "json"]) == 1
    py_json = json.loads(capsys.readouterr().out)
    assert [a["language"] for a in py_json["adapters"]] == ["python"]
    assert py_json["summary"]["total_findings"] == 1
    assert py_json["adapters"][0]["findings"][0]["rule_id"] == "PY-CRYPTO-002"

    # 5. --posture ENV (short alias!) skips ALL code adapters and passes as N/A (exit 0)
    capsys.readouterr()
    assert main(["check", str(repo), "--posture", "ENV", "--format", "json"]) == 0
    p_json = json.loads(capsys.readouterr().out)
    assert p_json["adapters"] == []
    assert [p["check_id"] for p in p_json["posture"]] == ["POSTURE-ENV"]
    assert p_json["posture"][0]["passed"] is True

    # 6. --posture CI-SHA fails cleanly (exit 1) when no workflows exist; unknown posture -> exit 2
    assert main(["check", str(repo), "--posture", "CI-SHA"]) == 1
    capsys.readouterr()
    assert main(["check", str(repo), "--posture", "NO-SUCH-POSTURE"]) == 2
    assert "unknown posture check" in capsys.readouterr().err.lower()
