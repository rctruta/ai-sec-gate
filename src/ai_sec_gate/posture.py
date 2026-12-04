"""Repository-level security posture checks (secrets, SAST, CI SHA pins, dep audit)."""
from __future__ import annotations

import pathlib
import re
import subprocess
import tomllib
from typing import Any

from ai_sec_gate.adapters.base import strip_yaml_comments
from ai_sec_gate.models import PostureCheck
from ai_sec_gate.safety import (
    MAX_CONFIG_FILE_BYTES,
    is_confined_path,
    is_confined_regular_file,
    safe_git_env,
    safe_git_read_cmd,
    safe_read_text,
)

USES_RE = re.compile(r"^[ \t]*+(?:-[ \t]*+)?uses:[ \t]*+([^\s#]+)", re.MULTILINE)

POSTURE_CHECK_IDS: tuple[str, ...] = (
    "POSTURE-ENV",
    "POSTURE-SECRETS",
    "POSTURE-SAST",
    "POSTURE-CI-SHA",
    "POSTURE-DEP-AUDIT",
)


def normalize_posture_filters(raw_items: list[str]) -> tuple[list[str], list[str]]:
    """Normalize `--posture` values (accepts full IDs, short names like `CI-SHA`, or `all`).

    Returns `(valid_ids, unknown_tokens)`.
    """
    valid: list[str] = []
    unknown: list[str] = []
    seen: set[str] = set()
    for raw in raw_items:
        for tok in raw.split(","):
            key = tok.strip().upper()
            if not key:
                continue
            if key == "ALL":
                for cid in POSTURE_CHECK_IDS:
                    if cid not in seen:
                        valid.append(cid)
                        seen.add(cid)
                continue
            cand = key if key.startswith("POSTURE-") else f"POSTURE-{key}"
            if cand in POSTURE_CHECK_IDS:
                if cand not in seen:
                    valid.append(cand)
                    seen.add(cand)
            else:
                unknown.append(tok.strip())
    return valid, unknown


def evaluate_posture(
    root: pathlib.Path,
    cfg: dict[str, Any],
    *,
    only: set[str] | None = None,
) -> list[PostureCheck]:
    raw_sha_len = int(cfg["posture"]["sha_pin_length"])
    sha_len = max(1, min(128, raw_sha_len))
    checks = (
        ("POSTURE-ENV", lambda: _check_env_hygiene(root)),
        ("POSTURE-SECRETS", lambda: _check_secret_scanning(root)),
        ("POSTURE-SAST", lambda: _check_sast_configured(root)),
        ("POSTURE-CI-SHA", lambda: _check_ci_sha_pinning(root, sha_len)),
        ("POSTURE-DEP-AUDIT", lambda: _check_ci_dep_audit(root)),
    )
    return [fn() for cid, fn in checks if only is None or cid in only]


_DOTENV_MANIFEST_TOKENS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("pyproject.toml", ("python-dotenv", "django-environ", "pydantic-settings", "environs")),
    ("requirements.txt", ("python-dotenv", "django-environ", "pydantic-settings", "environs")),
    ("requirements-dev.txt", ("python-dotenv", "django-environ", "pydantic-settings", "environs")),
    ("package.json", ('"dotenv"', '"dotenv-expand"', '"dotenv-flow"', '"dotenv-cli"')),
    ("Cargo.toml", ("dotenvy", "dotenv")),
    ("go.mod", ("godotenv",)),
)
_COMPOSE_FILES: tuple[str, ...] = (
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
)


def _gitignore_ignores_env(root: pathlib.Path) -> bool:
    text = safe_read_text(root / ".gitignore", root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
    if text is None:
        return False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        if line in (".env", "/.env", ".env*", "/.env*", "*.env"):
            return True
    return False


def _detect_dotenv_usage(root: pathlib.Path) -> str | None:
    """Return a concise description of detected .env/dotenv usage, or None if repo does not use dotenv."""
    try:
        entries = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError:
        entries = []

    for entry in entries:
        if (entry.name == ".env" or entry.name.startswith(".env.")) and is_confined_regular_file(root, entry):
            return f"found `{entry.name}`"

    for compose_name in _COMPOSE_FILES:
        raw_compose = safe_read_text(root / compose_name, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
        if raw_compose is not None:
            text = strip_yaml_comments(raw_compose)
            if "env_file:" in text:
                return f"`env_file:` in `{compose_name}`"

    for manifest_name, tokens in _DOTENV_MANIFEST_TOKENS:
        raw_manifest = safe_read_text(root / manifest_name, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
        if raw_manifest is not None:
            text = raw_manifest.lower()
            for tok in tokens:
                if tok in text:
                    clean_tok = tok.strip('"')
                    return f"`{clean_tok}` in `{manifest_name}`"
    return None


def _check_env_hygiene(root: pathlib.Path) -> PostureCheck:
    ignored = _gitignore_ignores_env(root)

    tracked = False
    if (root / ".git").exists():
        try:
            proc = subprocess.run(
                safe_git_read_cmd("git", root, "ls-files", "--error-unmatch", "--", ".env"),
                capture_output=True,
                timeout=10,
                env=safe_git_env(),
            )
            tracked = proc.returncode == 0
        except (OSError, subprocess.SubprocessError):
            tracked = False

    if tracked:
        return PostureCheck("POSTURE-ENV", False, 1, ".env is tracked in git.")
    if ignored:
        return PostureCheck("POSTURE-ENV", True, 2, ".env is gitignored and untracked.")

    dotenv_signal = _detect_dotenv_usage(root)
    if dotenv_signal is not None:
        return PostureCheck(
            "POSTURE-ENV",
            False,
            3,
            f"Dotenv usage detected ({dotenv_signal}), but .env is missing from .gitignore.",
        )
    return PostureCheck(
        "POSTURE-ENV",
        True,
        2,
        "N/A — no .env file or dotenv usage detected (optional: add '.env' to .gitignore as defense-in-depth).",
    )


def _check_secret_scanning(root: pathlib.Path) -> PostureCheck:
    pc_raw = safe_read_text(root / ".pre-commit-config.yaml", root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
    if pc_raw is not None:
        text = strip_yaml_comments(pc_raw).lower()
        if "gitleaks" in text or "detect-secrets" in text or "trufflehog" in text:
            return PostureCheck("POSTURE-SECRETS", True, 3, "Secret scanner declared in .pre-commit-config.yaml.")
    pp_raw = safe_read_text(root / ".githooks" / "pre-push", root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
    if pp_raw is not None:
        text = strip_yaml_comments(pp_raw)
        if "gitleaks" in text:
            return PostureCheck("POSTURE-SECRETS", True, 3, "gitleaks guard present in .githooks/pre-push.")
    return PostureCheck("POSTURE-SECRETS", False, 3, "No secret scanner (e.g. gitleaks) wired in hooks.")


def _check_sast_configured(root: pathlib.Path) -> PostureCheck:
    ruff_raw = safe_read_text(root / "ruff.toml", root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
    if ruff_raw is not None:
        try:
            data = tomllib.loads(ruff_raw)
            selected = data.get("lint", {}).get("select", [])
            if isinstance(selected, list) and any(rule == "S" or str(rule).startswith("S") for rule in selected):
                return PostureCheck("POSTURE-SAST", True, 3, "Ruff Bandit ('S') rules enabled in ruff.toml.")
        except tomllib.TOMLDecodeError:
            pass

    pyp_raw = safe_read_text(root / "pyproject.toml", root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
    if pyp_raw is not None:
        try:
            data = tomllib.loads(pyp_raw)
            selected = data.get("tool", {}).get("ruff", {}).get("lint", {}).get("select", [])
            if isinstance(selected, list) and any(rule == "S" or str(rule).startswith("S") for rule in selected):
                return PostureCheck("POSTURE-SAST", True, 3, "Ruff Bandit ('S') rules enabled in pyproject.toml.")
            tool_tbl = data.get("tool", {})
            if isinstance(tool_tbl, dict) and "bandit" in tool_tbl:
                return PostureCheck("POSTURE-SAST", True, 3, "Bandit configured in pyproject.toml.")
        except tomllib.TOMLDecodeError:
            pass

    cargo_raw = safe_read_text(root / "Cargo.toml", root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
    if cargo_raw is not None:
        try:
            cdata = tomllib.loads(cargo_raw)
            has_clippy_table = bool(
                cdata.get("lints", {}).get("clippy")
                or cdata.get("workspace", {}).get("lints", {}).get("clippy")
            )
            if has_clippy_table:
                return PostureCheck("POSTURE-SAST", True, 3, "Clippy lints configured in Cargo.toml.")
        except tomllib.TOMLDecodeError:
            pass
        for wf in _workflow_files(root):
            wf_raw = safe_read_text(wf, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
            if wf_raw is not None and "clippy" in strip_yaml_comments(wf_raw):
                return PostureCheck("POSTURE-SAST", True, 3, f"cargo clippy enforced in {wf.name}.")

    pc_raw = safe_read_text(root / ".pre-commit-config.yaml", root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
    if pc_raw is not None and "ai-sec-gate" in strip_yaml_comments(pc_raw):
        return PostureCheck("POSTURE-SAST", True, 3, "ai-sec-gate wired in .pre-commit-config.yaml.")

    for js_cfg in ("eslint.config.js", "eslint.config.mjs", ".eslintrc.json", ".eslintrc.js", "biome.json"):
        if is_confined_regular_file(root, root / js_cfg):
            return PostureCheck("POSTURE-SAST", True, 3, f"JS/TS static analyzer configured ({js_cfg}).")

    for go_cfg in (".golangci.yml", ".golangci.yaml"):
        if is_confined_regular_file(root, root / go_cfg):
            return PostureCheck("POSTURE-SAST", True, 3, f"Go static analyzer configured ({go_cfg}).")
    if is_confined_regular_file(root, root / "go.mod"):
        for wf in _workflow_files(root):
            wf_raw = safe_read_text(wf, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
            if wf_raw is not None:
                wf_text = strip_yaml_comments(wf_raw)
                if "gosec" in wf_text or "golangci-lint" in wf_text:
                    return PostureCheck("POSTURE-SAST", True, 3, f"Go SAST configured in {wf.name}.")

    return PostureCheck("POSTURE-SAST", False, 3, "No SAST rule set (Ruff 'S', Clippy lints, ESLint/Biome, golangci-lint/gosec, or ai-sec-gate hook) configured.")


def _workflow_files(root: pathlib.Path) -> list[pathlib.Path]:
    gh_dir = root / ".github"
    wf_dir = gh_dir / "workflows"
    if (
        gh_dir.is_symlink()
        or wf_dir.is_symlink()
        or not wf_dir.is_dir()
        or not is_confined_path(root, wf_dir)
    ):
        return []
    candidates = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
    return [wf for wf in candidates if is_confined_regular_file(root, wf)]


def _check_ci_sha_pinning(root: pathlib.Path, sha_len: int) -> PostureCheck:
    workflows = _workflow_files(root)
    if not workflows:
        return PostureCheck("POSTURE-CI-SHA", False, 3, "No GitHub Actions workflows found under .github/workflows/.")

    unpinned: list[str] = []
    hex_re = re.compile(rf"^[0-9a-f]{{{sha_len}}}$")
    for wf in workflows:
        text = safe_read_text(wf, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
        if text is None:
            continue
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
        "govulncheck",
        "--with-deps-audit",
    )
    action_audit_re = re.compile(r"with-deps-audit\s*:\s*['\"]?true['\"]?", re.IGNORECASE)
    for wf in workflows:
        wf_raw = safe_read_text(wf, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
        if wf_raw is None:
            continue
        text = strip_yaml_comments(wf_raw)
        for tok in audit_tokens:
            if tok in text:
                return PostureCheck("POSTURE-DEP-AUDIT", True, 4, f"CI dependency audit ('{tok}') found in {wf.name}.")
        if action_audit_re.search(text):
            return PostureCheck("POSTURE-DEP-AUDIT", True, 4, f"CI dependency audit ('with-deps-audit: true') found in {wf.name}.")
    return PostureCheck("POSTURE-DEP-AUDIT", False, 4, "No dependency vulnerability audit found in CI workflows.")
