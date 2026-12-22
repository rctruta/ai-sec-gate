"""Regression tests for CodeQL-parity rules (PY-URL-001, JS-URL-001, PY-PATH-001, PY-TLS-001)."""
from __future__ import annotations

import pathlib

from ai_sec_gate.runner import evaluate_repository


def _rule_ids(repo: pathlib.Path) -> list[str]:
    report = evaluate_repository(repo)
    return [f.rule_id for a in report.adapters for f in a.findings]


def test_py_url_001_flags_domain_substring_in_src_and_tests(tmp_path: pathlib.Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "links.py").write_text(
        'def is_gh(url: str) -> bool:\n    return "github.com/" in url\n',
        encoding="utf-8",
    )
    (tmp_path / "tests" / "test_links.py").write_text(
        'def test_no_gh(dirs: list[str]) -> None:\n    assert not any("github.com" in d for d in dirs)\n',
        encoding="utf-8",
    )
    rules = _rule_ids(tmp_path)
    assert rules.count("PY-URL-001") == 2


def test_py_url_001_allows_urlparse_and_container_allowlist(tmp_path: pathlib.Path) -> None:
    (tmp_path / "safe.py").write_text(
        "from urllib.parse import urlparse\n"
        "def is_gh(url: str) -> bool:\n"
        "    p = urlparse(url)\n"
        '    return p.scheme == "https" and (p.hostname or "").lower() == "github.com"\n'
        "def is_known(host: str) -> bool:\n"
        '    return "github.com" in ("github.com", "gitlab.com") and ".py" in host\n',
        encoding="utf-8",
    )
    assert "PY-URL-001" not in _rule_ids(tmp_path)


def test_js_url_001_flags_includes_and_allows_url_parse(tmp_path: pathlib.Path) -> None:
    (tmp_path / "bad.js").write_text(
        'export function isGh(url) { return url.includes("github.com/"); }\n',
        encoding="utf-8",
    )
    assert "JS-URL-001" in _rule_ids(tmp_path)

    (tmp_path / "bad.js").unlink()
    (tmp_path / "good.js").write_text(
        'export function isGh(url) { return new URL(url).hostname === "github.com"; }\n',
        encoding="utf-8",
    )
    assert "JS-URL-001" not in _rule_ids(tmp_path)


def test_py_path_001_rejects_commonpath_only_and_accepts_startswith_sep(tmp_path: pathlib.Path) -> None:
    (tmp_path / "commonpath_only.py").write_text(
        "import os\n"
        "def read_upload(root_dir: str, user_path: str) -> str:\n"
        "    full = os.path.realpath(os.path.join(root_dir, user_path))\n"
        "    if os.path.commonpath([root_dir, full]) != root_dir:\n"
        "        raise ValueError('escape')\n"
        "    return full\n",
        encoding="utf-8",
    )
    assert "PY-PATH-001" in _rule_ids(tmp_path)

    (tmp_path / "commonpath_only.py").unlink()
    (tmp_path / "startswith_guard.py").write_text(
        "import os\n"
        "def read_upload(root_dir: str, user_path: str) -> str:\n"
        "    root_real = os.path.realpath(root_dir)\n"
        "    full = os.path.realpath(os.path.join(root_real, user_path))\n"
        "    if not full.startswith(root_real + os.sep):\n"
        "        raise ValueError('escape')\n"
        "    return full\n",
        encoding="utf-8",
    )
    assert "PY-PATH-001" not in _rule_ids(tmp_path)


def test_py_tls_001_flags_paramiko_autoaddpolicy(tmp_path: pathlib.Path) -> None:
    (tmp_path / "ssh.py").write_text(
        "import paramiko\n"
        "def connect():\n"
        "    c = paramiko.SSHClient()\n"
        "    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())\n",
        encoding="utf-8",
    )
    assert "PY-TLS-001" in _rule_ids(tmp_path)

    (tmp_path / "ssh.py").write_text(
        "import paramiko\n"
        "def connect():\n"
        "    c = paramiko.SSHClient()\n"
        "    c.load_system_host_keys()\n"
        "    c.set_missing_host_key_policy(paramiko.RejectPolicy())\n",
        encoding="utf-8",
    )
    assert "PY-TLS-001" not in _rule_ids(tmp_path)
