"""JavaScript / TypeScript security adapter (lockfile hygiene + npm audit integration)."""
from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
from typing import Any

from ai_sec_gate.adapters.base import LanguageAdapter, iter_source_files
from ai_sec_gate.models import AdapterResult, Finding

LOCKFILES = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")


class JavaScriptAdapter(LanguageAdapter):
    language = "javascript"

    def detect(self, root: pathlib.Path) -> bool:
        return (root / "package.json").is_file()

    def scan(
        self,
        root: pathlib.Path,
        cfg: dict[str, Any],
        *,
        with_deps_audit: bool = False,
    ) -> AdapterResult:
        ignore_dirs = set(cfg["posture"]["ignore_dirs"])
        js_files = iter_source_files(root, (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"), ignore_dirs)
        result = AdapterResult(language=self.language, detected=True, files_scanned=len(js_files))

        if not any((root / lf).is_file() for lf in LOCKFILES):
            result.findings.append(
                Finding(
                    rule_id="JS-SUPPLY-001",
                    severity="MEDIUM",
                    language=self.language,
                    path="package.json",
                    line=1,
                    message="No dependency lockfile committed alongside package.json.",
                    remediation="Commit package-lock.json (or pnpm-lock.yaml / yarn.lock) to pin transitive dependencies.",
                )
            )

        result.notes.append("JS/TS adapter v1 active (lockfile check + npm audit; AST rules extensible here).")
        if with_deps_audit:
            self._run_npm_audit(root, result)
        return result

    def _run_npm_audit(self, root: pathlib.Path, result: AdapterResult) -> None:
        npm_bin = shutil.which("npm")
        if not npm_bin or not (root / "package-lock.json").is_file():
            result.notes.append("npm audit skipped (requires npm and package-lock.json).")
            return
        try:
            proc = subprocess.run(
                [npm_bin, "audit", "--json", "--audit-level=high"],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=120,
            )
            data = json.loads(proc.stdout) if proc.stdout.strip() else {}
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            result.notes.append("npm audit execution failed.")
            return

        vulns = data.get("vulnerabilities", {})
        if isinstance(vulns, dict):
            for pkg_name, meta in vulns.items():
                sev = str(meta.get("severity", "medium")).upper()
                if sev in ("HIGH", "CRITICAL"):
                    result.findings.append(
                        Finding(
                            rule_id="JS-DEP-AUDIT",
                            severity=sev,
                            language=self.language,
                            path="package-lock.json",
                            line=1,
                            message=f"npm audit reported {sev} vulnerability in '{pkg_name}'.",
                            remediation="Run 'npm audit fix' or upgrade the affected dependency.",
                        )
                    )
