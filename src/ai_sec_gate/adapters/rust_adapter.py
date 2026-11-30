"""Rust / Cargo security adapter skeleton (unsafe inventory + cargo-audit hook)."""
from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
from typing import Any

from ai_sec_gate.adapters.base import LanguageAdapter, iter_source_files
from ai_sec_gate.models import AdapterResult, Finding

UNSAFE_BLOCK_RE = re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b)")


class RustAdapter(LanguageAdapter):
    language = "rust"

    def detect(self, root: pathlib.Path) -> bool:
        return (root / "Cargo.toml").is_file()

    def scan(
        self,
        root: pathlib.Path,
        cfg: dict[str, Any],
        *,
        with_deps_audit: bool = False,
    ) -> AdapterResult:
        ignore_dirs = set(cfg["posture"]["ignore_dirs"])
        rs_files = iter_source_files(root, (".rs",), ignore_dirs)
        result = AdapterResult(language=self.language, detected=True, files_scanned=len(rs_files))

        unsafe_sites = 0
        for path in rs_files:
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            unsafe_sites += len(UNSAFE_BLOCK_RE.findall(text))

        result.notes.append(
            f"Rust adapter skeleton active ({len(rs_files)} .rs files, {unsafe_sites} unsafe site(s) inventoried)."
        )

        if with_deps_audit:
            self._run_cargo_audit(root, result)
        return result

    def _run_cargo_audit(self, root: pathlib.Path, result: AdapterResult) -> None:
        cargo_bin = shutil.which("cargo")
        if not cargo_bin or not (root / "Cargo.lock").is_file():
            result.notes.append("cargo audit skipped (requires cargo and Cargo.lock).")
            return
        try:
            proc = subprocess.run(
                [cargo_bin, "audit", "--json"],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=120,
            )
            data = json.loads(proc.stdout) if proc.stdout.strip() else {}
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            result.notes.append("cargo-audit not installed or failed to run.")
            return

        for item in data.get("vulnerabilities", {}).get("list", []):
            adv = item.get("advisory", {})
            pkg = item.get("package", {})
            adv_id = adv.get("id", "RUSTSEC-UNKNOWN")
            result.findings.append(
                Finding(
                    rule_id=f"RS-DEP-{adv_id}",
                    severity="HIGH",
                    language=self.language,
                    path="Cargo.lock",
                    line=1,
                    message=f"Vulnerable crate {pkg.get('name')}=={pkg.get('version')} ({adv_id}: {adv.get('title', '')}).",
                    remediation="Upgrade the crate to a patched version declared in the RUSTSEC advisory.",
                )
            )
