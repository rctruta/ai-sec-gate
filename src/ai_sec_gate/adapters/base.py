"""Language-agnostic adapter contract and shared lexical helpers for ai-sec-gate."""
from __future__ import annotations

import abc
import os
import pathlib
import subprocess
from typing import Any

from ai_sec_gate.models import AdapterResult
from ai_sec_gate.safety import is_confined_regular_file, safe_git_env, safe_git_read_cmd

MAX_NON_GIT_FILES = 25_000

DEFAULT_IGNORE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "site-packages",
        "worktrees",
        "node_modules",
        "target",
        "dist",
        "build",
        "out",
        "_site",
        ".next",
        ".nuxt",
        ".astro",
        ".svelte-kit",
        ".jekyll-cache",
        ".parcel-cache",
        ".turbo",
        ".cache",
        "vendor",
        "coverage",
        "scratch",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".gates",
        # Browser-profile, Electron, IDE, and package-manager app-data caches
        "Cache",
        "Code Cache",
        "GPUCache",
        "GrShaderCache",
        "ShaderCache",
        "DawnCache",
        "DawnGraphiteCache",
        "DawnWebGPUCache",
        "IndexedDB",
        "Local Storage",
        "Session Storage",
        "Service Worker",
        "blob_storage",
        "WebStorage",
        "Crashpad",
        "CachedData",
        "CachedExtensions",
        "CachedExtensionVSIXs",
        "browser_profile",
        "User Data",
        "user-data",
        ".npm",
        ".pnpm-store",
        ".yarn",
        ".cargo",
        ".rustup",
        ".gradle",
        ".m2",
    }
)


class LanguageAdapter(abc.ABC):
    """Base interface implemented by every language security analyzer."""

    language: str = "unknown"

    @abc.abstractmethod
    def detect(self, root: pathlib.Path) -> bool:
        """Return True if the target repository contains this language ecosystem."""

    @abc.abstractmethod
    def scan(
        self,
        root: pathlib.Path,
        cfg: dict[str, Any],
        *,
        with_deps_audit: bool = False,
        with_clippy: bool = False,
        no_external_sast: bool = False,
    ) -> AdapterResult:
        """Scan files and (optionally) dependencies/linters for this language."""

    def scan_file(
        self,
        root: pathlib.Path,
        file_path: pathlib.Path,
        cfg: dict[str, Any],
        *,
        no_external_sast: bool = False,
    ) -> AdapterResult | None:
        """Scan a single file if applicable to this adapter, or return None."""
        return None


def _is_app_cache_or_browser_dir(full_path: pathlib.Path) -> bool:
    """Return True if `full_path` contains Chromium/Electron browser-profile or IDE cache markers."""
    try:
        if (full_path / "Local State").is_file() and (full_path / "Default").is_dir():
            return True
        if (full_path / "Preferences").is_file() and any(
            (full_path / marker).is_dir()
            for marker in ("Cache", "Code Cache", "GPUCache", "IndexedDB", "Service Worker")
        ):
            return True
    except OSError:
        return False
    return False


def _is_ignored_dir_name(name: str, ignore_dirs: set[str], full_path: pathlib.Path | None = None) -> bool:
    if name in ignore_dirs or name in DEFAULT_IGNORE_DIRS:
        return True
    if name.startswith((".venv", "venv")) or name == "site-packages":
        return True
    if full_path is not None:
        if (full_path / "pyvenv.cfg").is_file():
            return True
        if _is_app_cache_or_browser_dir(full_path):
            return True
    return False


def _git_visible_files(root: pathlib.Path) -> list[pathlib.Path] | None:
    """Return tracked + untracked non-gitignored files via `git ls-files`, or None if not a git repo."""
    if not (root / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            safe_git_read_cmd("git", root, "ls-files", "--cached", "--others", "--exclude-standard", "-z"),
            capture_output=True,
            timeout=15,
            env=safe_git_env(),
        )
        if proc.returncode != 0:
            return None
    except (OSError, subprocess.SubprocessError):
        return None

    out: list[pathlib.Path] = []
    for raw in proc.stdout.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="ignore")
        p = root / rel
        if is_confined_regular_file(root, p, allow_symlinks=False):
            out.append(p)
    return sorted(out)


def iter_repo_files(
    root: pathlib.Path,
    ignore_dirs: set[str],
    *,
    max_non_git_files: int = MAX_NON_GIT_FILES,
) -> list[pathlib.Path]:
    """Enumerate non-gitignored files in `root`, pruning ignored dirs, virtualenvs, browser caches, and symlinks."""
    git_files = _git_visible_files(root)
    if git_files is not None:
        matched: list[pathlib.Path] = []
        for entry in git_files:
            rel_parts = entry.relative_to(root).parts
            if any(_is_ignored_dir_name(part, ignore_dirs) for part in rel_parts[:-1]):
                continue
            matched.append(entry)
        return matched

    matched = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur = pathlib.Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if not _is_ignored_dir_name(d, ignore_dirs, cur / d) and not (cur / d).is_symlink()
        )
        for fname in sorted(filenames):
            entry = cur / fname
            if is_confined_regular_file(root, entry, allow_symlinks=False):
                matched.append(entry)
                if len(matched) >= max_non_git_files:
                    dirnames.clear()
                    return matched
    return matched


def iter_source_files(
    root: pathlib.Path,
    suffixes: tuple[str, ...],
    ignore_dirs: set[str],
) -> list[pathlib.Path]:
    """Walk target repository respecting .gitignore and pruning ignored directories/venvs/symlinks."""
    return [entry for entry in iter_repo_files(root, ignore_dirs) if entry.name.endswith(suffixes)]


def has_repo_files(
    root: pathlib.Path,
    *,
    filenames: tuple[str, ...] = (),
    suffixes: tuple[str, ...] = (),
    ignore_dirs: set[str] | frozenset[str] = DEFAULT_IGNORE_DIRS,
) -> bool:
    """Return True if any non-ignored file in `root` (including subdirectories) matches names or suffixes."""
    if not root.is_dir():
        return False
    for fname in filenames:
        if is_confined_regular_file(root, root / fname):
            return True
    name_set = set(filenames)
    ign = set(ignore_dirs)
    for entry in iter_repo_files(root, ign):
        if (name_set and entry.name in name_set) or (suffixes and entry.name.endswith(suffixes)):
            return True
    return False


def normalize_ident(name: str) -> str:
    """Normalize snake_case and camelCase identifiers for keyword matching."""
    return name.lower().replace("_", "").replace("-", "")


def matches_normalized(identifiers: set[str], keywords: list[str]) -> bool:
    """Return True if any identifier contains any configured keyword (snake/camel agnostic)."""
    norm_kws = [normalize_ident(k) for k in keywords]
    for ident in identifiers:
        norm_id = normalize_ident(ident)
        if any(kw in norm_id for kw in norm_kws):
            return True
    return False


PLACEHOLDER_SECRET_MARKERS: tuple[str, ...] = (
    "YOUR_",
    "YOUR-",
    "MY-TOKEN",
    "MY_TOKEN",
    "MY-API-KEY",
    "MY_API_KEY",
    "REPLACE_",
    "REPLACE-",
    "CHANGE_ME",
    "CHANGE-ME",
    "REMOVE_ME",
    "REMOVE-ME",
    "EXAMPLE",
    "PLACEHOLDER",
    "TODO",
    "DUMMY",
    "INSERT_",
    "<",
    "${",
    "$",
)


def is_placeholder_secret(val: str) -> bool:
    """Return True if `val` is an obvious non-secret placeholder (e.g. 'your-token', 'remove-me')."""
    stripped = val.strip()
    if not stripped:
        return True
    if stripped.startswith(("$", "{", "<", "env:")):
        return True
    upper = stripped.upper()
    return any(tok in upper for tok in PLACEHOLDER_SECRET_MARKERS)


def strip_yaml_comments(text: str) -> str:
    """Strip `#` comments outside quotes from YAML/config lines while preserving line count."""
    out_lines: list[str] = []
    for line in text.splitlines():
        in_single = False
        in_double = False
        cut = len(line)
        for idx, ch in enumerate(line):
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                if idx == 0 or line[idx - 1].isspace():
                    cut = idx
                    break
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def strip_c_comments(
    source: str,
    *,
    blank_strings: bool = False,
    single_quote_strings: bool = True,
) -> str:
    """Strip // and /* */ comments while preserving exact line numbers.

    When blank_strings is True, characters inside string/template literals are
    replaced with spaces (preserving newlines) so structural keyword scans
    never match inside literals. Set single_quote_strings=False for Rust so
    lifetimes like `'a` and `'static` are never treated as unclosed strings.
    """
    out: list[str] = []
    n = len(source)
    i = 0
    quotes = ('"', "`", "'") if single_quote_strings else ('"',)

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            continue

        if ch in quotes:
            quote = ch
            out.append(" " if blank_strings else ch)
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    if blank_strings:
                        out.append("\n" if c == "\n" else " ")
                        out.append("\n" if source[i + 1] == "\n" else " ")
                    else:
                        out.append(c)
                        out.append(source[i + 1])
                    i += 2
                    continue
                if c == quote:
                    out.append(" " if blank_strings else c)
                    i += 1
                    break
                out.append(c if (c == "\n" or not blank_strings) else " ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)
