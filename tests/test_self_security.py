"""Adversarial self-security test suite proving ai-sec-gate resists exploitation."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import io
import json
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
from ai_sec_gate.safety import safe_git_env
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
    env = safe_git_env()
    assert "GIT_DIR" not in safe_git_env({"GIT_DIR": str(tmp_path / "leaked"), "PATH": "/usr/bin"})
    addr = "ci" + chr(64) + "localhost"
    env.update(
        {
            "GIT_AUTHOR_NAME": "ci",
            "GIT_COMMITTER_NAME": "ci",
            "GIT_AUTHOR_EMAIL": addr,
            "GIT_COMMITTER_EMAIL": addr,
        }
    )
    subprocess.run(["git", "init", "-q", str(repo)], check=True, env=env)
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (repo / "probe_sec_clean_control.py").symlink_to(victim)
    subprocess.run(["git", "-C", str(repo), "add", ".gitignore", "probe_sec_clean_control.py"], check=True, env=env)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "seed"], check=True, env=env)

    # Plant core.fsmonitor RCE trap in repo/.git/config — read-only evaluate_repository MUST NOT execute it!
    fsmonitor_marker = tmp_path / "fsmonitor_ran.txt"
    subprocess.run(
        ["git", "-C", str(repo), "config", "core.fsmonitor", f"touch {fsmonitor_marker}"],
        check=True,
        env=env,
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


def test_non_git_app_cache_guard_and_broad_directory_refusal(tmp_path: pathlib.Path, capsys) -> None:
    """Non-git scan guard skips browser/IDE caches, caps walk size, and refuses scanning ~ or / directly."""
    from ai_sec_gate.adapters.base import iter_repo_files
    from ai_sec_gate.cli import _broad_non_git_target_reason

    # 1. App-data directory (like ~/.gemini) containing browser profile + cache JS with ReDoS MUST skip caches cleanly
    app_dir = tmp_path / "app_data"
    (app_dir / "browser_root" / "Default" / "Code Cache").mkdir(parents=True)
    (app_dir / "browser_root" / "Local State").write_text("{}", encoding="utf-8")
    (app_dir / "browser_root" / "Default" / "Code Cache" / "cached.js").write_text(
        "const r = /(a+)+$/;\n",
        encoding="utf-8",
    )
    (app_dir / "custom_prof" / "IndexedDB").mkdir(parents=True)
    (app_dir / "custom_prof" / "Preferences").write_text("{}", encoding="utf-8")
    (app_dir / "custom_prof" / "cached_ext.js").write_text("const r = /(b+)+$/;\n", encoding="utf-8")
    # Legitimate non-browser `Default/` source directory MUST still be scanned!
    (app_dir / "Default").mkdir(parents=True)
    (app_dir / "Default" / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")

    rep = evaluate_repository(app_dir, no_external_sast=True)
    assert rep.findings == []
    py_adapter = next(a for a in rep.adapters if a.language == "python")
    assert py_adapter.files_scanned == 1

    capsys.readouterr()
    main(["check", str(app_dir), "--no-external-sast"])
    out = capsys.readouterr().out
    assert "target is not a git repository" in out

    # 2. Non-git file walk enforces max_non_git_files cap
    many_dir = tmp_path / "many"
    many_dir.mkdir()
    for i in range(12):
        (many_dir / f"f{i}.py").write_text("x = 1\n", encoding="utf-8")
    capped = iter_repo_files(many_dir, set(), max_non_git_files=5)
    assert len(capped) == 5

    # 3. Root / and home directory ~ MUST be refused cleanly (exit 2)
    assert _broad_non_git_target_reason(pathlib.Path("/")) == "filesystem root directory"
    assert _broad_non_git_target_reason(pathlib.Path.home()) == "home directory"
    capsys.readouterr()
    assert main(["check", str(pathlib.Path.home())]) == 2
    assert "refusing to scan home directory" in capsys.readouterr().err.lower()


def test_py_archive_001_zip_tar_slip_vulnerable_vs_remediated(tmp_path: pathlib.Path, capsys) -> None:
    """PY-ARCHIVE-001 flags unguarded tarfile/zipfile extractall/extract and stays quiet on filter='data' or confined extraction."""
    vuln = tmp_path / "archive_vuln"
    vuln.mkdir()
    (vuln / ".gitignore").write_text(".env\n", encoding="utf-8")
    (vuln / "unpack.py").write_text(
        "import tarfile\n"
        "import zipfile\n\n"
        "def bad_tar(path: str, dest: str) -> None:\n"
        "    with tarfile.open(path) as tf:\n"
        "        tf.extractall(dest)\n\n"
        "def bad_zip(path: str, dest: str) -> None:\n"
        "    with zipfile.ZipFile(path) as zf:\n"
        "        zf.extractall(dest)\n\n"
        "def bad_tar_single(path: str, member, dest: str) -> None:\n"
        "    with tarfile.open(path) as tf:\n"
        "        tf.extract(member, dest)\n",
        encoding="utf-8",
    )
    rep_vuln = evaluate_repository(vuln, no_external_sast=True)
    archive_hits = [f for f in rep_vuln.findings if f.rule_id == "PY-ARCHIVE-001"]
    assert len(archive_hits) == 3

    safe = tmp_path / "archive_safe"
    safe.mkdir()
    (safe / ".gitignore").write_text(".env\n", encoding="utf-8")
    (safe / "unpack_safe.py").write_text(
        "from pathlib import Path\n"
        "import tarfile\n"
        "import zipfile\n\n"
        "def safe_tar_str(path: str, dest: str) -> None:\n"
        "    with tarfile.open(path) as tf:\n"
        '        tf.extractall(dest, filter="data")\n\n'
        "def safe_tar_fn(path: str, dest: str) -> None:\n"
        "    with tarfile.open(path) as tf:\n"
        "        tf.extractall(dest, filter=tarfile.data_filter)\n\n"
        "def safe_zip(path: str, dest: Path) -> None:\n"
        "    root = dest.resolve()\n"
        "    with zipfile.ZipFile(path) as zf:\n"
        "        for m in zf.infolist():\n"
        "            cand = (root / m.filename).resolve()\n"
        "            if not cand.is_relative_to(root):\n"
        '                raise ValueError("escape")\n'
        "            zf.extract(m, root)\n\n"
        "def unrelated_df_extract(df):\n"
        '    return df.str.extract(r"([a-z]+)")\n',
        encoding="utf-8",
    )
    rep_safe = evaluate_repository(safe, no_external_sast=True)
    assert [f for f in rep_safe.findings if f.rule_id == "PY-ARCHIVE-001"] == []

    capsys.readouterr()
    assert main(["explain", "PY-ARCHIVE-001"]) == 0
    exp = capsys.readouterr().out
    assert "CWE-22" in exp
    assert "filter='data'" in exp


def test_ci_inject_001_github_actions_script_injection_and_security_md(tmp_path: pathlib.Path, capsys) -> None:
    """CI-INJECT-001 catches untrusted ${{ github.event.* / inputs.* }} in run: blocks and stays quiet on env: bindings."""
    vuln = tmp_path / "gha_vuln"
    (vuln / ".github" / "workflows").mkdir(parents=True)
    (vuln / ".gitignore").write_text(".env\n", encoding="utf-8")
    (vuln / ".github" / "workflows" / "triage.yml").write_text(
        "name: triage\n"
        "on: [issues, pull_request]\n"
        "jobs:\n"
        "  greet:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo '${{ github.event.pull_request.head.ref }}'\n"
        "      - name: Block run\n"
        "        run: |\n"
        "          TITLE=\"${{ github.event.issue.title }}\"\n"
        "          echo \"$TITLE\"\n",
        encoding="utf-8",
    )
    (vuln / "action.yml").write_text(
        "name: demo\n"
        "runs:\n"
        "  using: composite\n"
        "  steps:\n"
        "    - shell: bash\n"
        "      run: |\n"
        "        echo ${{ inputs.target_path }}\n",
        encoding="utf-8",
    )

    rep_vuln = evaluate_repository(vuln, no_external_sast=True)
    ci_hits = [f for f in rep_vuln.findings if f.rule_id == "CI-INJECT-001"]
    assert len(ci_hits) == 3
    assert rep_vuln.level == MaturityLevel.LEVEL_1_BROKEN

    # Targeted --rule CI-INJECT-001 works on single workflow file
    assert main(["check", str(vuln / "action.yml"), "--rule", "CI-INJECT-001"]) == 1

    # Safe workflow binding untrusted inputs through env: MUST produce 0 CI-INJECT-001 findings
    safe = tmp_path / "gha_safe"
    (safe / ".github" / "workflows").mkdir(parents=True)
    (safe / ".gitignore").write_text(".env\n", encoding="utf-8")
    (safe / ".github" / "workflows" / "safe.yml").write_text(
        "name: safe\n"
        "on: [issues]\n"
        "jobs:\n"
        "  greet:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Safe env binding\n"
        "        env:\n"
        "          ISSUE_TITLE: ${{ github.event.issue.title }}\n"
        "        run: |\n"
        "          printf '%s\\n' \"$ISSUE_TITLE\"\n",
        encoding="utf-8",
    )
    rep_safe = evaluate_repository(safe, no_external_sast=True)
    assert [f for f in rep_safe.findings if f.rule_id == "CI-INJECT-001"] == []

    # explain CLI documents CI-INJECT-001 and public SECURITY.md exists with threat model
    capsys.readouterr()
    assert main(["explain", "CI-INJECT-001"]) == 0
    assert "CWE-78" in capsys.readouterr().out

    sec_md = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "Threat Model" in sec_md
    assert "Private Vulnerability Reporting" in sec_md


def test_v130_shell_wrapper_ssrf_ci_perm_and_check_wheel(tmp_path: pathlib.Path, capsys) -> None:
    """v1.3.0 closes shell-wrapper RCE bypasses (PY/JS), dynamic urlopen SSRF, CI-PERM-001, randomized prover names, and check-wheel."""
    from ai_sec_gate.prover import _randomize_probe_rel_path
    from ai_sec_gate.wheel import verify_wheel

    # 1. Python list-form shell wrapper (`subprocess.run(["/bin/sh", "-c", src])`) + dynamic `urlopen(src)`
    py_repo = tmp_path / "py_shell_ssrf"
    py_repo.mkdir()
    (py_repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (py_repo / "verify.py").write_text(
        "import subprocess\n"
        "import urllib.request\n\n"
        "def run_check(src: str) -> str:\n"
        '    out = subprocess.run(["/bin/sh", "-c", src], capture_output=True, text=True).stdout\n'
        "    body = urllib.request.urlopen(src, timeout=10).read()\n"
        "    return out + str(body)\n\n"
        "def safe_calls() -> None:\n"
        '    subprocess.run(["git", "status"], check=True)\n'
        '    subprocess.run(["/bin/sh", "-c", "echo static"], check=True)\n'
        '    urllib.request.urlopen("https://example.com/static", timeout=10)\n'
        '    urllib.request.urlopen(urllib.request.Request("https://example.com/api"), timeout=10)\n',
        encoding="utf-8",
    )
    rep_py = evaluate_repository(py_repo, no_external_sast=True)
    py_hits = {(f.rule_id, f.line) for f in rep_py.findings}
    assert ("PY-EXEC-001", 5) in py_hits
    assert ("PY-SSRF-001", 6) in py_hits
    assert len(py_hits) == 2

    # 2. JS/TS array-form shell wrapper (`spawn("bash", ["-c", userCmd])`)
    js_repo = tmp_path / "js_shell"
    js_repo.mkdir()
    (js_repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (js_repo / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
    (js_repo / "run.js").write_text(
        "const { spawn } = require('node:child_process');\n"
        "function bad(cmd) { return spawn('/bin/sh', ['-c', cmd]); }\n"
        "function ok() { return spawn('git', ['status']); }\n",
        encoding="utf-8",
    )
    rep_js = evaluate_repository(js_repo, no_external_sast=True)
    js_exec = [f for f in rep_js.findings if f.rule_id == "JS-EXEC-001"]
    assert len(js_exec) == 1
    assert js_exec[0].line == 2

    # 3. CI-PERM-001 catches write-all and PR-triggered contents: write, stays quiet on isolated main-only jobs & CodeQL
    ci_repo = tmp_path / "ci_perm"
    (ci_repo / ".github" / "workflows").mkdir(parents=True)
    (ci_repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (ci_repo / ".github" / "workflows" / "bad.yml").write_text(
        "name: bad\n"
        "on:\n"
        "  pull_request:\n"
        "  push:\n"
        "    branches: [main]\n"
        "permissions: write-all\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    permissions:\n"
        "      contents: write\n"
        "    steps:\n"
        "      - run: echo ok\n",
        encoding="utf-8",
    )
    (ci_repo / ".github" / "workflows" / "good.yml").write_text(
        "name: good\n"
        "on:\n"
        "  pull_request:\n"
        "  push:\n"
        "    branches: [main]\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo ok\n"
        "  badge:\n"
        "    if: github.ref == 'refs/heads/main' && github.event_name == 'push'\n"
        "    runs-on: ubuntu-latest\n"
        "    permissions:\n"
        "      contents: write\n"
        "    steps:\n"
        "      - run: echo badge\n",
        encoding="utf-8",
    )
    rep_ci = evaluate_repository(ci_repo, no_external_sast=True)
    perm_hits = [f for f in rep_ci.findings if f.rule_id == "CI-PERM-001"]
    assert len(perm_hits) == 2
    assert all(f.path.endswith("bad.yml") for f in perm_hits)

    # 4. Prover probe filenames are randomized per invocation (anti-hook-gaming)
    r1 = _randomize_probe_rel_path("probe_sec_weak_hash.py")
    r2 = _randomize_probe_rel_path("probe_sec_weak_hash.py")
    assert r1 != r2
    assert r1.endswith(".py") and "weak_hash" not in r1

    # 5. Built-in `ai-sec-gate check-wheel` catches stray files, .env, and leaked home paths while passing clean wheels
    good_whl = tmp_path / "demo_pkg-1.0.0-py3-none-any.whl"
    with zipfile.ZipFile(good_whl, "w") as zf:
        zf.writestr("demo_pkg/__init__.py", "VERSION = '1.0.0'\n")
        zf.writestr("demo_pkg-1.0.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: demo-pkg\nVersion: 1.0.0\n")
    assert verify_wheel(good_whl).passed
    assert main(["check-wheel", str(good_whl)]) == 0

    bad_whl = tmp_path / "bad_pkg-1.0.0-py3-none-any.whl"
    leaked_home = "/" + "Users" + "/alice/secret.txt"
    with zipfile.ZipFile(bad_whl, "w") as zf:
        zf.writestr("bad_pkg/__init__.py", f'PATH = "{leaked_home}"\n')
        zf.writestr("bad_pkg/.env", "TOKEN=secret\n")
        zf.writestr("tests/test_x.py", "assert True\n")
        zf.writestr("bad_pkg-1.0.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: bad-pkg\nVersion: 1.0.0\n")
    bad_rep = verify_wheel(bad_whl)
    assert not bad_rep.passed
    codes = {i.code for i in bad_rep.issues}
    assert {"WHEEL-STRAY", "WHEEL-SECRET-FILE", "WHEEL-HOME-PATH"}.issubset(codes)
    capsys.readouterr()
    assert main(["check-wheel", str(bad_whl), "--format", "json"]) == 1
    out_json = json.loads(capsys.readouterr().out)
    assert out_json[0]["passed"] is False


def test_check_wheel_allows_declared_top_level_import_package_and_blocks_forbidden(tmp_path: pathlib.Path) -> None:
    """v1.4.4: PyPI dist name != import package (e.g. sqlbenchdag -> sql_benchmarks) passes via top_level.txt,
    while forbidden top-level dirs (tests, scratch) and undeclared stray dirs remain blocked."""
    from ai_sec_gate.wheel import verify_wheel

    # Clean wheel where dist name ('sqlbenchdag') differs from import package ('sql_benchmarks')
    aliased_whl = tmp_path / "sqlbenchdag-0.3.0-py3-none-any.whl"
    with zipfile.ZipFile(aliased_whl, "w") as zf:
        zf.writestr("sql_benchmarks/__init__.py", "__version__ = '0.3.0'\n")
        zf.writestr(
            "sqlbenchdag-0.3.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: sqlbenchdag\nVersion: 0.3.0\n",
        )
        zf.writestr("sqlbenchdag-0.3.0.dist-info/top_level.txt", "sql_benchmarks\n")
    assert verify_wheel(aliased_whl).passed

    # Forbidden dir ('tests' or 'scratch') must STILL fail even if listed in top_level.txt
    leaky_whl = tmp_path / "sqlbenchdag-0.3.0-py3-none-any.whl"
    with zipfile.ZipFile(leaky_whl, "w") as zf:
        zf.writestr("sql_benchmarks/__init__.py", "__version__ = '0.3.0'\n")
        zf.writestr("tests/test_leak.py", "assert True\n")
        zf.writestr("stray_dir/extra.py", "X = 1\n")
        zf.writestr(
            "sqlbenchdag-0.3.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: sqlbenchdag\nVersion: 0.3.0\n",
        )
        zf.writestr("sqlbenchdag-0.3.0.dist-info/top_level.txt", "sql_benchmarks\ntests\n")
    rep = verify_wheel(leaky_whl)
    assert not rep.passed
    stray_members = {i.member for i in rep.issues if i.code == "WHEEL-STRAY"}
    assert stray_members == {"tests/test_leak.py", "stray_dir/extra.py"}
