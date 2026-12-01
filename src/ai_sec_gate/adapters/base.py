"""Language-agnostic adapter contract and shared lexical helpers for ai-sec-gate."""
from __future__ import annotations

import abc
import os
import pathlib
from typing import Any

from ai_sec_gate.models import AdapterResult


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


def iter_source_files(
    root: pathlib.Path,
    suffixes: tuple[str, ...],
    ignore_dirs: set[str],
) -> list[pathlib.Path]:
    """Walk target repository pruning ignored directories and symlinks top-down."""
    matched: list[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur = pathlib.Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames if d not in ignore_dirs and not (cur / d).is_symlink()
        )
        for fname in sorted(filenames):
            if not fname.endswith(suffixes):
                continue
            entry = cur / fname
            if entry.is_symlink():
                continue
            matched.append(entry)
    return matched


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
