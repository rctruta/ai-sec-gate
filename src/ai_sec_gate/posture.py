"""Repository-level security posture checks (secrets, SAST, CI SHA pins, dep audit)."""
from __future__ import annotations

import pathlib
import re
import subprocess
import tomllib
from typing import Any

from ai_sec_gate.adapters.base import strip_yaml_comments
from ai_sec_gate.models import PostureCheck

USES_RE = re.compile(r"^[ \t]*+(?:-[ \t]*+)?uses:[ \t]*+([^\s#]+)", re.MULTILINE)


def evaluate_posture(root: pathlib.Path, cfg: dict[str, Any]) -> list[PostureCheck]:
    sha_len = int(cfg["posture"]["sha_pin_length"])
    return [
        _check_env_hygiene(root),
        _check_secret_scanning(root),
        _check_sast_configured(root),
        _check_ci_sha_pinning(root, sha_len),
        _check_ci_dep_audit(root),
    ]


def _check_env_hygiene(root: pathlib.Path) -> PostureCheck:
    gitignore = root / ".gitignore"
    ignored = False
    if gitignore.is_file():
        lines = [ln.strip() for ln in gitignore.read_text(encoding="utf-8", errors="ignore").splitlines()]
        ignored = ".env" in lines or ".env*" in lines

    tracked = False
    if (root / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(root), "ls-files", "--error-unmatch", ".env"],
                capture_output=True,
                timeout=10,
            )
            tracked = proc.returncode == 0
        except (OSError, subprocess.SubprocessError):
            tracked = False

    if tracked:
        return PostureCheck("POSTURE-ENV", False, 1, ".env is tracked in git.")
    if not ignored:
        return PostureCheck("POSTURE-ENV", False, 3, ".env is missing from .gitignore.")
    return PostureCheck("POSTURE-ENV", True, 2, ".env is gitignored and untracked.")


def _check_secret_scanning(root: pathlib.Path) -> PostureCheck:
    pre_commit = root / ".pre-commit-config.yaml"
    if pre_commit.is_file():
        text = strip_yaml_comments(pre_commit.read_text(encoding="utf-8", errors="ignore")).lower()
        if "gitleaks" in text or "detect-secrets" in text or "trufflehog" in text:
            return PostureCheck("POSTURE-SECRETS", True, 3, "Secret scanner declared in .pre-commit-config.yaml.")
    pre_push = root / ".githooks" / "pre-push"
    if pre_push.is_file():
        text = strip_yaml_comments(pre_push.read_text(encoding="utf-8", errors="ignore"))
        if "gitleaks" in text:
            return PostureCheck("POSTURE-SECRETS", True, 3, "gitleaks guard present in .githooks/pre-push.")
    return PostureCheck("POSTURE-SECRETS", False, 3, "No secret scanner (e.g. gitleaks) wired in hooks.")


def _check_sast_configured(root: pathlib.Path) -> PostureCheck:
    ruff_toml = root / "ruff.toml"
    if ruff_toml.is_file():
        try:
            data = tomllib.loads(ruff_toml.read_text(encoding="utf-8"))
            selected = data.get("lint", {}).get("select", [])
            if any(rule == "S" or str(rule).startswith("S") for rule in selected):
                return PostureCheck("POSTURE-SAST", True, 3, "Ruff Bandit ('S') rules enabled in ruff.toml.")
        except tomllib.TOMLDecodeError:
            pass

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            selected = data.get("tool", {}).get("ruff", {}).get("lint", {}).get("select", [])
            if any(rule == "S" or str(rule).startswith("S") for rule in selected):
                return PostureCheck("POSTURE-SAST", True, 3, "Ruff Bandit ('S') rules enabled in pyproject.toml.")
            if "bandit" in data.get("tool", {}):
                return PostureCheck("POSTURE-SAST", True, 3, "Bandit configured in pyproject.toml.")
        except tomllib.TOMLDecodeError:
            pass

    cargo_toml = root / "Cargo.toml"
    if cargo_toml.is_file():
        try:
            cdata = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
            has_clippy_table = bool(
                cdata.get("lints", {}).get("clippy")
                or cdata.get("workspace", {}).get("lints", {}).get("clippy")
            )
            if has_clippy_table:
                return PostureCheck("POSTURE-SAST", True, 3, "Clippy lints configured in Cargo.toml.")
        except tomllib.TOMLDecodeError:
            pass
        for wf in _workflow_files(root):
            if "clippy" in strip_yaml_comments(wf.read_text(encoding="utf-8", errors="ignore")):
                return PostureCheck("POSTURE-SAST", True, 3, f"cargo clippy enforced in {wf.name}.")

    pre_commit = root / ".pre-commit-config.yaml"
    if pre_commit.is_file() and "ai-sec-gate" in strip_yaml_comments(pre_commit.read_text(encoding="utf-8", errors="ignore")):
        return PostureCheck("POSTURE-SAST", True, 3, "ai-sec-gate wired in .pre-commit-config.yaml.")

    for js_cfg in ("eslint.config.js", "eslint.config.mjs", ".eslintrc.json", ".eslintrc.js", "biome.json"):
        if (root / js_cfg).is_file():
            return PostureCheck("POSTURE-SAST", True, 3, f"JS/TS static analyzer configured ({js_cfg}).")

    return PostureCheck("POSTURE-SAST", False, 3, "No SAST rule set (Ruff 'S', Clippy lints, ESLint/Biome, or ai-sec-gate hook) configured.")


def _workflow_files(root: pathlib.Path) -> list[pathlib.Path]:
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []
    return sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))


def _check_ci_sha_pinning(root: pathlib.Path, sha_len: int) -> PostureCheck:
    workflows = _workflow_files(root)
    if not workflows:
        return PostureCheck("POSTURE-CI-SHA", False, 3, "No GitHub Actions workflows found under .github/workflows/.")

    unpinned: list[str] = []
    hex_re = re.compile(rf"^[0-9a-f]{{{sha_len}}}$")
    for wf in workflows:
        text = wf.read_text(encoding="utf-8", errors="ignore")
        for match in USES_RE.finditer(text):
            ref = match.group(1).strip("'\"")
            if ref.startswith("./"):
                continue
            if "@" not in ref:
                unpinned.append(f"{wf.name}:{ref}")
                continue
            _, rev = ref.rsplit("@", 1)
            if not hex_re.fullmatch(rev):
                unpinned.append(f"{wf.name}:{ref}")

    if unpinned:
        affected_wfs = list(dict.fromkeys(item.split(":", 1)[0] for item in unpinned))
        sample = ", ".join(unpinned[:3])
        extra = f" (+{len(unpinned) - 3} more)" if len(unpinned) > 3 else ""
        return PostureCheck(
            "POSTURE-CI-SHA",
            False,
            3,
            f"{len(unpinned)} unpinned GitHub Action reference(s) across {len(affected_wfs)} workflow(s) ({', '.join(affected_wfs)}): {sample}{extra}",
        )
    return PostureCheck("POSTURE-CI-SHA", True, 3, f"All {len(workflows)} workflow(s) pin actions to {sha_len}-char SHAs.")


def _check_ci_dep_audit(root: pathlib.Path) -> PostureCheck:
    workflows = _workflow_files(root)
    audit_tokens = (
        "pip-audit",
        "npm audit",
        "pnpm audit",
        "yarn npm audit",
        "cargo audit",
        "cargo-audit",
        "--with-deps-audit",
    )
    for wf in workflows:
        text = strip_yaml_comments(wf.read_text(encoding="utf-8", errors="ignore"))
        for tok in audit_tokens:
            if tok in text:
                return PostureCheck("POSTURE-DEP-AUDIT", True, 4, f"CI dependency audit ('{tok}') found in {wf.name}.")
    return PostureCheck("POSTURE-DEP-AUDIT", False, 4, "No dependency vulnerability audit found in CI workflows.")
