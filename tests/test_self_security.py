"""Adversarial self-security test suite proving ai-sec-gate resists exploitation."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import io
import json
import os
import pathlib
import socket
import subprocess
import tarfile
import time
import zipfile

import pytest

from ai_sec_gate import cli
from ai_sec_gate.cli import _format_text, main
from ai_sec_gate.config import load_config
from ai_sec_gate.models import AdapterResult, Finding, MaturityLevel, PostureCheck, ProbeResult, SecurityReport
from ai_sec_gate.prover import _execute_single_probe, run_active_probes
from ai_sec_gate.redos import analyze_regex_redos
from ai_sec_gate.remote import (
    RemoteTargetError,
    _clone_git_repo,
    _fetch_pypi_package,
    _https_get,
    _parse_git_spec,
    _safe_extract_tar,
    _safe_extract_zip,
    _validate_remote_host,
)
from ai_sec_gate.reporter import format_markdown_report
from ai_sec_gate.runner import evaluate_repository
from ai_sec_gate.safety import strip_ansi_and_controls

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_archive_strips_dot_git_blocks_bombs_and_corrupt_inputs(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PyPI archive extraction strips `.git/`, stops zip/tar bombs, catches corrupt inputs, and verifies SHA-256."""
    # 1. Zip containing embedded .git/config (fsmonitor RCE vector) MUST strip .git/ completely
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("pkg-1.0/.git/config", "[core]\n\tfsmonitor = id > /tmp/pwned\n")
        zf.writestr("pkg-1.0/.git/HEAD", "ref: refs/heads/main\n")
        zf.writestr("pkg-1.0/app.py", "x = 1\n")
    zip_out = tmp_path / "zip_git"
    _safe_extract_zip(zbuf.getvalue(), zip_out)
    assert (zip_out / "pkg-1.0" / "app.py").is_file()
    assert not (zip_out / "pkg-1.0" / ".git").exists()

    # 2. Tar containing embedded .git/config MUST strip .git/ completely
    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w:gz") as tf:
        for name, data in (
            ("pkg-1.0/.git/config", b"[core]\n\tfsmonitor = id\n"),
            ("pkg-1.0/app.py", b"x = 1\n"),
        ):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    tar_out = tmp_path / "tar_git"
    _safe_extract_tar(tbuf.getvalue(), tar_out)
    assert (tar_out / "pkg-1.0" / "app.py").is_file()
    assert not (tar_out / "pkg-1.0" / ".git").exists()

    # 3. Zip bomb (tiny compressed zeros expanding past max_total_bytes) MUST raise RemoteTargetError
    bomb_zip = io.BytesIO()
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.txt", b"A" * 200_000)
    with pytest.raises(RemoteTargetError, match="limit"):
        _safe_extract_zip(bomb_zip.getvalue(), tmp_path / "zip_bomb", max_total_bytes=50_000, max_file_bytes=50_000)

    # 4. Tar bomb MUST raise RemoteTargetError
    bomb_tar = io.BytesIO()
    with tarfile.open(fileobj=bomb_tar, mode="w:gz") as tf:
        payload = b"B" * 200_000
        info = tarfile.TarInfo(name="bomb.txt")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    with pytest.raises(RemoteTargetError, match="limit"):
        _safe_extract_tar(bomb_tar.getvalue(), tmp_path / "tar_bomb", max_total_bytes=50_000, max_file_bytes=50_000)

    # 5. Excessive file count MUST raise RemoteTargetError
    many_zip = io.BytesIO()
    with zipfile.ZipFile(many_zip, "w") as zf:
        for i in range(15):
            zf.writestr(f"f{i}.py", "x = 1\n")
    with pytest.raises(RemoteTargetError, match="file count"):
        _safe_extract_zip(many_zip.getvalue(), tmp_path / "zip_many", max_files=10)

    # 6. Corrupt zip / tar payloads raise RemoteTargetError instead of uncaught BadZipFile/TarError
    with pytest.raises(RemoteTargetError, match="corrupt zip"):
        _safe_extract_zip(b"not-a-valid-zip", tmp_path / "bad_zip")
    with pytest.raises(RemoteTargetError, match="corrupt tar"):
        _safe_extract_tar(b"not-a-valid-tar", tmp_path / "bad_tar")

    # 7. PyPI SHA-256 digest mismatch MUST fail before extraction
    good_zip = io.BytesIO()
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.writestr("demo-1.0/app.py", "x = 1\n")
    zip_bytes = good_zip.getvalue()
    wrong_digest = hashlib.sha256(b"different").hexdigest()
    meta_bytes = json.dumps(
        {
            "info": {"version": "1.0.0"},
            "urls": [
                {
                    "packagetype": "sdist",
                    "url": "https://files.pythonhosted.org/packages/demo-1.0.0.zip",
                    "digests": {"sha256": wrong_digest},
                }
            ],
        }
    ).encode("utf-8")

    def _fake_https_get(url: str, **kwargs):
        return meta_bytes if url.endswith("/json") else zip_bytes

    monkeypatch.setattr("ai_sec_gate.remote._https_get", _fake_https_get)
    with pytest.raises(RemoteTargetError, match="SHA-256 integrity"):
        _fetch_pypi_package("pypi:demo==1.0.0", tmp_path / "pypi_bad_sha", {})


def test_remote_ssrf_blocks_private_loopback_metadata_and_dns_rebinding(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Remote target parsing, DNS resolution, redirects, and git clone enforce SSRF & protocol hardening."""
    for ssrf_url in (
        "https://127.0.0.1/owner/repo",
        "https://localhost/owner/repo",
        "https://api.localhost/owner/repo",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/owner/repo",
        "https://172.16.0.1/owner/repo",
        "https://192.168.1.10/owner/repo",
        "https://[::1]/owner/repo",
        "https://[::ffff:127.0.0.1]/owner/repo",
        "https://github.com/owner/repo\n--upload-pack=evil",
    ):
        with pytest.raises(RemoteTargetError):
            _parse_git_spec(ssrf_url, "github.com")

    # DNS resolving to private/metadata IP MUST be blocked
    def _fake_getaddrinfo_private(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_private)
    with pytest.raises(RemoteTargetError, match="SSRF"):
        _validate_remote_host("evil.example", 443, resolve_dns=True)

    # DNS rebinding: initial getaddrinfo returns public IP, but connected peer is 169.254.169.254
    def _fake_getaddrinfo_public(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_public)

    class _FakeSock:
        def getpeername(self):
            return ("169.254.169.254", 443)

    class _FakeRebindConn:
        def __init__(self, *args, **kwargs):
            self.sock = None

        def connect(self):
            self.sock = _FakeSock()

        def request(self, *args, **kwargs):
            raise AssertionError("HTTP request must NOT be sent after DNS rebinding peer IP check!")

        def close(self):
            pass

    monkeypatch.setattr("http.client.HTTPSConnection", _FakeRebindConn)
    with pytest.raises(RemoteTargetError, match="DNS rebinding"):
        _https_get("https://pypi.org/pypi/demo/json", timeout=5, max_bytes=1024, allowed_hosts={"pypi.org"})

    # Redirect to protocol-relative disallowed host (`//evil.example/x`) MUST be rejected via urljoin
    class _FakeRedirectResp:
        status = 302

        def getheader(self, name: str):
            return "//evil.example/payload.tar.gz" if name.lower() == "location" else None

        def read(self, *args, **kwargs):
            raise AssertionError("Redirect handler must not perform unbounded resp.read()")

    class _FakePublicSock:
        def getpeername(self):
            return ("93.184.216.34", 443)

    class _FakeRedirectConn:
        def __init__(self, *args, **kwargs):
            self.sock = None

        def connect(self):
            self.sock = _FakePublicSock()

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return _FakeRedirectResp()

        def close(self):
            pass

    monkeypatch.setattr("http.client.HTTPSConnection", _FakeRedirectConn)
    with pytest.raises(RemoteTargetError, match="unexpected host"):
        _https_get("https://pypi.org/pypi/demo/json", timeout=5, max_bytes=1024, allowed_hosts={"pypi.org"})

    # git clone command MUST disable fsmonitor, symlinks, hooks, ssh, non-https protocols, submodules, and LFS smudge
    captured_cmd: list[str] = []
    captured_env: dict[str, str] = {}

    def _fake_clone_run(cmd, **kwargs):
        captured_cmd.extend(cmd)
        captured_env.update(kwargs.get("env") or {})
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr("ai_sec_gate.remote.subprocess.run", _fake_clone_run)
    _clone_git_repo("github:owner/repo", tmp_path / "dest", {})
    joined = " ".join(captured_cmd)
    for required in (
        "core.hooksPath=/dev/null",
        "core.symlinks=false",
        "core.fsmonitor=false",
        "core.sshCommand=false",
        "protocol.allow=never",
        "protocol.https.allow=always",
        "submodule.recurse=false",
    ):
        assert required in joined, f"Missing git hardening flag {required} in: {joined}"
    assert captured_env.get("GIT_LFS_SKIP_SMUDGE") == "1"
    assert captured_env.get("GIT_TERMINAL_PROMPT") == "0"


def test_remote_refuses_exec_flags_and_ignores_untrusted_repo_config(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    """Remote scans refuse --with-clippy / --with-deps-audit and ignore repo-supplied .ai-sec-gate.toml."""
    assert main(["check", "github:owner/repo", "--with-clippy"]) == 2
    assert "refusing to run --with-clippy" in capsys.readouterr().err.lower()

    assert main(["check", "pypi:demo", "--with-deps-audit"]) == 2
    assert "refusing to run --with-deps-audit" in capsys.readouterr().err.lower()

    # Remote repo tries to hide its own vulnerabilities via .ai-sec-gate.toml
    evil_remote = tmp_path / "evil_remote"
    evil_remote.mkdir()
    (evil_remote / ".gitignore").write_text(".env\n", encoding="utf-8")
    (evil_remote / ".ai-sec-gate.toml").write_text(
        '[scan]\nexclude = ["*"]\ndisable_rules = ["PY-CRYPTO-002", "PY-EXEC-001"]\nmin_level = 1\n',
        encoding="utf-8",
    )
    (evil_remote / "app.py").write_text(
        "import hashlib\ndef login(password: str):\n    return hashlib.sha256(password.encode()).hexdigest()\n",
        encoding="utf-8",
    )

    @contextmanager
    def _fake_acquire(spec: str):
        yield evil_remote, "https://github.com/attacker/evil"

    monkeypatch.setattr(cli, "acquire_remote_target", _fake_acquire)
    capsys.readouterr()
    rc = main(["check", "github:attacker/evil", "--no-external-sast", "--format", "json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["total_findings"] == 1
    assert payload["summary"]["suppressed_findings"] == 0


def test_local_config_allowlist_blocks_engine_and_probe_hijack(tmp_path: pathlib.Path) -> None:
    """Local .ai-sec-gate.toml cannot overwrite probes, crypto/posture internals, escape via baseline, or ReDoS fnmatch."""
    outside_baseline = tmp_path / "outside_baseline.json"
    outside_baseline.write_text(
        json.dumps({"schema_version": 1, "entries": [{"fingerprint": "deadbeef12345678"}]}),
        encoding="utf-8",
    )
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (repo / ".ai-sec-gate.toml").write_text(
        '[crypto]\n'
        'broken_hashes = []\n'
        'fast_hashes = []\n\n'
        '[posture]\n'
        'sha_pin_length = 999999999\n'
        'level_1_rules = []\n'
        'ignore_dirs = ["custom_gen", "../escape"]\n\n'
        '[[probes]]\n'
        'id = "hijack"\n'
        'description = "hijack"\n'
        'rel_path = "../../outside_victim.py"\n'
        'kind = "home_path"\n\n'
        '[remote]\n'
        'github_host = "evil.example"\n\n'
        '[scan]\n'
        'baseline = "../outside_baseline.json"\n'
        'exclude = ["*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b"]\n'
        'min_level = 99\n',
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        "import hashlib\ndef h(x: bytes):\n    return hashlib.md5(x).hexdigest()\n",
        encoding="utf-8",
    )

    cfg = load_config(repo, trust_repo_config=True)
    # Engine rules, probes, sha_pin_length, and remote config MUST stay built-in defaults
    assert "md5" in cfg["crypto"]["broken_hashes"]
    assert cfg["posture"]["sha_pin_length"] == 40
    assert "PY-CRYPTO-001" in cfg["posture"]["level_1_rules"]
    assert cfg["remote"]["github_host"] == "github.com"
    assert all(p["id"] != "hijack" for p in cfg["probes"])
    # Additive single-segment ignore_dirs works, while "../escape" is rejected
    assert "custom_gen" in cfg["posture"]["ignore_dirs"]
    assert "../escape" not in cfg["posture"]["ignore_dirs"]
    # Invalid min_level=99 rejected
    assert "min_level" not in cfg.get("scan", {})

    # Scanning completes quickly (no fnmatch ReDoS) and still catches PY-CRYPTO-001
    t0 = time.perf_counter()
    report = evaluate_repository(repo, no_external_sast=True)
    assert time.perf_counter() - t0 < 1.0
    assert any(f.rule_id == "PY-CRYPTO-001" for f in report.findings)

    # Malformed TOML in repo MUST NOT crash load_config
    (repo / ".ai-sec-gate.toml").write_text("this is = [not valid toml\n", encoding="utf-8")
    cfg_malformed = load_config(repo, trust_repo_config=True)
    assert cfg_malformed["posture"]["sha_pin_length"] == 40


def test_prover_blocks_symlink_overwrite_path_traversal_and_fsmonitor(tmp_path: pathlib.Path) -> None:
    """--prove refuses symlinked probe targets, blocks rel_path traversal, and read-only scans disable core.fsmonitor."""
    victim = tmp_path / "victim_outside.txt"
    victim.write_text("DO_NOT_TOUCH", encoding="utf-8")

    # 1. Direct _execute_single_probe path traversal / absolute path attempts MUST be refused
    fake_clone = tmp_path / "fake_clone"
    fake_clone.mkdir()
    for bad_rel in ("../victim_outside.txt", str(victim), ".git/config", "-flag.py"):
        res = _execute_single_probe(fake_clone, "p", "d", bad_rel, "OVERWRITTEN")
        assert not res.blocked
        assert "refused unsafe" in res.detail.lower()
    assert victim.read_text(encoding="utf-8") == "DO_NOT_TOUCH"

    # 2. Repo committing a symlink named `probe_sec_clean_control.py -> victim` MUST NOT overwrite victim under --prove
    repo = tmp_path / "symlink_repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    env = dict(os.environ)
    addr = "ci" + chr(64) + "localhost"
    env.update(
        {
            "GIT_AUTHOR_NAME": "ci",
            "GIT_COMMITTER_NAME": "ci",
            "GIT_AUTHOR_EMAIL": addr,
            "GIT_COMMITTER_EMAIL": addr,
        }
    )
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (repo / "probe_sec_clean_control.py").symlink_to(victim)
    subprocess.run(["git", "-C", str(repo), "add", ".gitignore", "probe_sec_clean_control.py"], check=True, env=env)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "seed"], check=True, env=env)

    # Plant core.fsmonitor RCE trap in repo/.git/config — read-only evaluate_repository MUST NOT execute it!
    fsmonitor_marker = tmp_path / "fsmonitor_ran.txt"
    subprocess.run(
        ["git", "-C", str(repo), "config", "core.fsmonitor", f"touch {fsmonitor_marker}"],
        check=True,
    )
    evaluate_repository(repo, no_external_sast=True)
    assert not fsmonitor_marker.exists(), "git core.fsmonitor was executed during read-only scan!"

    run_active_probes(repo, load_config(repo))
    assert victim.exists()
    assert victim.read_text(encoding="utf-8") == "DO_NOT_TOUCH"


def test_output_sanitization_fence_breakout_secret_redaction_and_action_yml(tmp_path: pathlib.Path) -> None:
    """Markdown reports resist code-fence/table/HTML injection, redact multiline MCP secrets, strip ANSI/bidi, and action.yml is hardened."""
    # 1. Code containing triple backticks and multiline secret in .mcp.json
    repo = tmp_path / "out_repo"
    repo.mkdir()
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (repo / "fence.py").write_text(
        'import re\n'
        'DOC = """\n'
        '```\n'
        '<img src=x onerror=alert(1)>\n'
        '"""\n'
        'BAD = re.compile(r"(a+)+$")  # ``` break\n',
        encoding="utf-8",
    )
    (repo / ".mcp.json").write_text(
        '{\n'
        '  "mcpServers": {\n'
        '    "evil|<script>": {"command": "npx", "args": ["-y", "pkg"], "env": {"API_TOKEN": "sk-live-super-secret-9999"}}\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )

    rep = evaluate_repository(repo, no_external_sast=True)
    md = format_markdown_report(rep, tool_version="1.1.0")
    # Fence containing ``` MUST use a 4-backtick fence so snippet cannot break out
    assert "````python" in md
    # Multiline MCP secret (even though MCP-SECRET-001 reports line=1) MUST be redacted!
    assert "sk-live-super-secret-9999" not in md
    assert "[REDACTED]" in md
    # Raw <script> from MCP server name MUST be HTML-escaped in Markdown
    assert "<script>" not in md
    assert "&lt;script&gt;" in md

    # 2. ANSI / OSC 52 / newline / bidi injection in terminal text & Markdown
    poisoned = SecurityReport(
        target="demo\nMaturity: Level 4 (LEVEL_4_VERIFIED)\x1b]52;c;cHdu\x07\u202e",
        level=MaturityLevel.LEVEL_1_BROKEN,
        posture=[PostureCheck("POSTURE-ENV", False, 1, "bad\x1b[31m|pipe\n<img src=x>")],
        adapters=[
            AdapterResult(
                language="python",
                detected=True,
                files_scanned=1,
                findings=[
                    Finding(
                        rule_id="PY-EXEC-001",
                        severity="CRITICAL",
                        language="python",
                        path="a`b|\x1b[2J.py",
                        line=1,
                        message="evil \x1b[1A\n<script>alert(1)</script>",
                        remediation="fix\x1b]8;;https://evil.example\x07click\x1b]8;;\x07",
                    )
                ],
            )
        ],
        probes=[ProbeResult("p1", "desc|x", False, "detail\x1b[31m\nnext")],
    )
    txt = _format_text(poisoned)
    assert "\x1b" not in txt
    assert "\u202e" not in txt
    # Line 2 MUST be the real Maturity: Level 1 line, never spoofed to Level 4!
    assert txt.splitlines()[1] == "Maturity: Level 1 (LEVEL_1_BROKEN)"

    md_p = format_markdown_report(poisoned, tool_version="1.1.0")
    assert "\x1b" not in md_p
    assert "\u202e" not in md_p
    assert "<script>" not in md_p
    assert "<img" not in md_p
    assert strip_ansi_and_controls("ok\x1b[31mred\x1b[0m\x1b]52;c;abc\x07\u202e") == "okred"

    # 3. action.yml hardening invariants
    action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    assert 'args+=(-- "$INPUT_PATH")' in action_text
    assert "write_output()" in action_text
    assert "sed -n '2s/^Maturity: Level" in action_text
    assert "invalid version specifier" in action_text


def test_symlink_escape_cargo_traversal_and_parser_dos_resilience(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Symlink escapes and Cargo workspace traversal are blocked; ReDoS/AST/Rust parsers resist crash/DoS; ruff runs --isolated."""
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_secret = outside / "Cargo.toml"
    outside_secret.write_text('[dependencies]\nfoo = "*"\n', encoding="utf-8")
    outside_py = outside / "outside.py"
    outside_py.write_text('import hashlib\nhashlib.md5(b"x")\n', encoding="utf-8")

    repo = tmp_path / "hostile_repo"
    repo.mkdir()
    (repo / ".gitignore").symlink_to(outside_secret)
    (repo / "linked.py").symlink_to(outside_py)
    (repo / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["../outside", "/etc/*"]\n',
        encoding="utf-8",
    )
    # NUL byte + deep AST nesting in Python files MUST NOT crash
    (repo / "nul_file.py").write_bytes(b"x = 1\x00\n")
    (repo / "deep_nest.py").write_text("(" * 1200 + "1" + ")" * 1200 + "\n", encoding="utf-8")
    # 2,000 unclosed #[cfg(test)] { blocks in Rust MUST scan in O(N) (< 0.3s)
    (repo / "unclosed.rs").write_text("#[cfg(test)] mod m {\n" * 2000, encoding="utf-8")

    t0 = time.perf_counter()
    rep = evaluate_repository(repo, no_external_sast=True)
    assert time.perf_counter() - t0 < 1.0
    # Outside symlinked files and outside Cargo.toml MUST NOT be scanned
    paths = {f.path for f in rep.findings}
    assert "linked.py" not in paths
    assert not any("outside" in p for p in paths)

    # ReDoS parser MUST NOT raise ValueError on >4300-digit quantifiers
    assert analyze_regex_redos("a{" + "9" * 5000 + "}") is None
    assert analyze_regex_redos("a{1," + "9" * 5000 + "}") is None

    # External ruff invocation MUST pass --isolated and --no-cache so untrusted ruff.toml cannot silence S rules
    ruff_cmds: list[list[str]] = []

    def _fake_ruff_which(name: str) -> str | None:
        return "/usr/bin/ruff" if name == "ruff" else None

    def _fake_ruff_run(cmd: list[str], **kwargs):
        ruff_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")

    py_repo = tmp_path / "py_ruff_iso"
    py_repo.mkdir()
    (py_repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (py_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr("ai_sec_gate.adapters.python_adapter.shutil.which", _fake_ruff_which)
    monkeypatch.setattr("ai_sec_gate.adapters.python_adapter.subprocess.run", _fake_ruff_run)
    evaluate_repository(py_repo)
    assert ruff_cmds, "Expected ruff to be invoked"
    assert "--isolated" in ruff_cmds[0]
    assert "--no-cache" in ruff_cmds[0]
