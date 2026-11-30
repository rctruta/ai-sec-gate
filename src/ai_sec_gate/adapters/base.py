"""Language-agnostic adapter contract for ai-sec-gate."""
from __future__ import annotations

import abc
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
    ) -> AdapterResult:
        """Scan files and (optionally) dependencies for this language."""


def iter_source_files(
    root: pathlib.Path,
    suffixes: tuple[str, ...],
    ignore_dirs: set[str],
) -> list[pathlib.Path]:
    """Walk target repository skipping configured ignored directories and symlinks."""
    matched: list[pathlib.Path] = []
    for entry in sorted(root.rglob("*")):
        if entry.is_symlink():
            continue
        rel_parts = entry.relative_to(root).parts
        if any(part in ignore_dirs for part in rel_parts[:-1]):
            continue
        if entry.is_file() and entry.suffix in suffixes:
            matched.append(entry)
    return matched
