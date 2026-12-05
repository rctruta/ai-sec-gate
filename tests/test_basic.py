"""Workspace hook and pre-commit security wiring assertions."""
from __future__ import annotations

import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_security_hooks_and_configs_are_present() -> None:
    """Required security hooks, configs, and policy files exist."""
    for rel in (
        ".githooks/pre-commit",
        ".githooks/pre-push",
        ".pre-commit-config.yaml",
        ".gitleaks.toml",
        "ruff.toml",
        "SECURITY.md",
        ".github/CODEOWNERS",
    ):
        assert (ROOT / rel).is_file(), f"Missing required security file: {rel}"


def test_hooks_are_wired() -> None:
    """A hook git does not know about is a file, not a gate."""
    r = subprocess.run(
        ["git", "config", "core.hooksPath"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert r.stdout.strip() == ".githooks", (
        "core.hooksPath is not .githooks, so the pre-commit gate never runs"
    )
