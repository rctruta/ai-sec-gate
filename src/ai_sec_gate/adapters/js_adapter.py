"""JavaScript / TypeScript semantic security adapter + lockfile/audit checks."""
from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
from typing import Any

from ai_sec_gate.adapters.base import (
    LanguageAdapter,
    iter_source_files,
    matches_normalized,
    normalize_ident,
    strip_c_comments,
)
from ai_sec_gate.models import AdapterResult, Finding

LOCKFILES = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
IDENT_RE = re.compile(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b")
HASH_CALL_RE = re.compile(
    r"(?:\bcreateHash|\bsubtle\.digest)\s*\(\s*['\"`]([A-Za-z0-9_-]+)['\"`]"
)
FN_HEADER_RE = re.compile(
    r"(?:\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)"
    r"|(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*(?::[^=]+)?=>"
    r"|(?:async\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)\s*(?::[^{;]+)?\{)"
)
MATH_RANDOM_RE = re.compile(r"\bMath\s*\.\s*random\s*\(")
COMPARE_RE = re.compile(r"([^=!;,\n]+?)\s*(===|!==|==|!=)\s*([^=;\n]+)")
EXEC_DANGER_RE = re.compile(r"(?:\beval\s*\(|\bnew\s+Function\s*\(|\bshell\s*:\s*true\b)")
TLS_BYPASS_PROP_RE = re.compile(r"\brejectUnauthorized\s*:\s*false\b")
TLS_BYPASS_ENV_RE = re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"`]?0['\"`]?")

NULLISH_TOKENS = {"null", "undefined", "true", "false", "0", "''", '""', "``"}
CONTROL_KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "typeof", "export", "async", "function"}


def _is_js_test_file(rel: str, name: str) -> bool:
    parts = rel.split("/")
    if any(seg in ("test", "tests", "__tests__", "__mocks__") for seg in parts[:-1]):
        return True
    lower = name.lower()
    return any(tok in lower for tok in (".test.", ".spec.", "_test."))


def _stmt_window(st_lines: list[str], idx: int) -> str:
    """Extract current JS statement without crossing `;` or `}` into unrelated declarations."""
    parts: list[str] = []
    if idx > 0 and not st_lines[idx - 1].rstrip().endswith((";", "{", "}")) and st_lines[idx - 1].strip():
        parts.append(st_lines[idx - 1])
    parts.append(st_lines[idx])
    cur = idx
    while cur + 1 < len(st_lines) and cur < idx + 3 and ";" not in st_lines[cur] and "}" not in st_lines[cur]:
        cur += 1
        parts.append(st_lines[cur])
    return "\n".join(parts)


def _compute_line_fn_scopes(st_lines: list[str]) -> list[set[str]]:
    """Track active `{ ... }` function header identifiers per line, popping on closing `}`."""
    scopes_per_line: list[set[str]] = []
    stack: list[tuple[int, set[str]]] = []
    brace_depth = 0
    pending_fn_idents: set[str] | None = None

    for line in st_lines:
        m = FN_HEADER_RE.search(line)
        if m and m.group(1) not in CONTROL_KEYWORDS and m.group(5) not in CONTROL_KEYWORDS:
            fn_idents: set[str] = set()
            for grp in m.groups():
                if grp:
                    fn_idents.update(tok for tok in IDENT_RE.findall(grp) if tok not in CONTROL_KEYWORDS)
            pending_fn_idents = fn_idents

        for ch in line:
            if ch == "{":
                brace_depth += 1
                if pending_fn_idents is not None:
                    stack.append((brace_depth, pending_fn_idents))
                    pending_fn_idents = None
            elif ch == "}":
                while stack and stack[-1][0] == brace_depth:
                    stack.pop()
                brace_depth = max(0, brace_depth - 1)

        if ";" in line:
            pending_fn_idents = None

        active: set[str] = set()
        for _, ids in stack:
            active.update(ids)
        scopes_per_line.append(active)

    return scopes_per_line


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
        with_clippy: bool = False,
        no_external_sast: bool = False,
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

        for path in js_files:
            rel = path.relative_to(root).as_posix()
            if _is_js_test_file(rel, path.name):
                continue
            try:
                raw = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            result.findings.extend(self._scan_js_source(rel, raw, cfg))

        if with_deps_audit:
            self._run_js_audit(root, result)
        return result

    def _scan_js_source(self, rel: str, raw: str, cfg: dict[str, Any]) -> list[Finding]:
        findings: list[Finding] = []
        crypto_cfg = cfg["crypto"]
        broken_hashes = {normalize_ident(h) for h in crypto_cfg["broken_hashes"]}
        fast_hashes = {normalize_ident(h) for h in crypto_cfg["fast_hashes"]}
        approved_kdfs = list(crypto_cfg["approved_kdfs"])
        pw_kws = list(crypto_cfg["password_identifiers"])
        cmp_kws = list(crypto_cfg["secret_compare_identifiers"])
        rand_kws = list(crypto_cfg["random_secret_identifiers"])

        no_comments = strip_c_comments(raw, blank_strings=False, single_quote_strings=True)
        structural = strip_c_comments(raw, blank_strings=True, single_quote_strings=True)

        nc_lines = no_comments.splitlines()
        st_lines = structural.splitlines()
        line_scopes = _compute_line_fn_scopes(st_lines)

        for idx, (nc_line, st_line) in enumerate(zip(nc_lines, st_lines, strict=False)):
            lineno = idx + 1
            fn_scope = line_scopes[idx] if idx < len(line_scopes) else set()

            # 1. Hash primitives (JS-CRYPTO-001 broken hash, JS-CRYPTO-002 fast password hash)
            for hm in HASH_CALL_RE.finditer(nc_line):
                alg_raw = hm.group(1)
                alg_norm = normalize_ident(alg_raw)
                if alg_norm in broken_hashes:
                    findings.append(
                        Finding(
                            rule_id="JS-CRYPTO-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=lineno,
                            message=f"Broken cryptographic hash '{alg_raw}' used in JS/TS.",
                            remediation="Use SHA-256 for checksums or crypto.scrypt / argon2 / bcrypt for passwords.",
                        )
                    )
                    continue

                if alg_norm in fast_hashes and "createHmac" not in st_line:
                    stmt = _stmt_window(st_lines, idx)
                    local_idents = set(IDENT_RE.findall(stmt)) | fn_scope
                    if matches_normalized(local_idents, pw_kws):
                        kdfs = ", ".join(approved_kdfs[:4])
                        findings.append(
                            Finding(
                                rule_id="JS-CRYPTO-002",
                                severity="HIGH",
                                language=self.language,
                                path=rel,
                                line=lineno,
                                message=f"Fast hash '{alg_raw}' applied to password material (Level 2 brute-forceable hash).",
                                remediation=f"Use a salted slow KDF ({kdfs}, e.g. crypto.scrypt) instead of plain SHA.",
                            )
                        )

            # 2. Math.random() on secrets/tokens/nonces (JS-RAND-001)
            if MATH_RANDOM_RE.search(st_line):
                rand_idents = set(IDENT_RE.findall(_stmt_window(st_lines, idx))) | fn_scope
                if matches_normalized(rand_idents, rand_kws):
                    findings.append(
                        Finding(
                            rule_id="JS-RAND-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=lineno,
                            message="Non-cryptographic Math.random() used to generate secret, token, or nonce material.",
                            remediation="Use crypto.randomBytes(), crypto.randomUUID(), or crypto.getRandomValues().",
                        )
                    )

            # 3. Timing-unsafe secret comparison (JS-AUTH-004)
            for cm in COMPARE_RE.finditer(st_line):
                lhs, rhs = cm.group(1).strip(), cm.group(3).strip()
                if lhs in NULLISH_TOKENS or rhs in NULLISH_TOKENS:
                    continue
                if ".length" in lhs or ".length" in rhs or "typeof " in lhs or "typeof " in rhs:
                    continue
                nc_cm = COMPARE_RE.search(nc_line)
                if nc_cm and (nc_cm.group(1).strip() in NULLISH_TOKENS or nc_cm.group(3).strip() in NULLISH_TOKENS):
                    continue
                cmp_idents = set(IDENT_RE.findall(lhs)) | set(IDENT_RE.findall(rhs))
                if matches_normalized(cmp_idents, cmp_kws):
                    findings.append(
                        Finding(
                            rule_id="JS-AUTH-004",
                            severity="MEDIUM",
                            language=self.language,
                            path=rel,
                            line=lineno,
                            message="Direct equality comparison on secret/digest variable leaks timing side-channels.",
                            remediation="Compare digests, signatures, and tokens with crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b)).",
                        )
                    )
                    break

            # 4. Dynamic execution / shell=true (JS-EXEC-001)
            if EXEC_DANGER_RE.search(st_line):
                findings.append(
                    Finding(
                        rule_id="JS-EXEC-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message="Unsafe dynamic code execution (eval / new Function / shell: true) detected.",
                        remediation="Avoid eval/Function and spawn child processes with argument arrays (shell: false).",
                    )
                )

            # 5. TLS verification bypass (JS-TLS-001)
            if TLS_BYPASS_PROP_RE.search(st_line) or TLS_BYPASS_ENV_RE.search(nc_line):
                findings.append(
                    Finding(
                        rule_id="JS-TLS-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message="TLS certificate validation disabled (rejectUnauthorized: false / NODE_TLS_REJECT_UNAUTHORIZED=0).",
                        remediation="Keep TLS certificate verification enabled and configure custom CA bundles via 'ca' if needed.",
                    )
                )

        return findings

    def _run_js_audit(self, root: pathlib.Path, result: AdapterResult) -> None:
        if (root / "package-lock.json").is_file() and shutil.which("npm"):
            self._run_npm_like_audit(
                root, result, [shutil.which("npm") or "npm", "audit", "--json", "--audit-level=high"], "package-lock.json"
            )
        elif (root / "pnpm-lock.yaml").is_file() and shutil.which("pnpm"):
            self._run_npm_like_audit(
                root, result, [shutil.which("pnpm") or "pnpm", "audit", "--json", "--audit-level", "high"], "pnpm-lock.yaml"
            )
        elif (root / "yarn.lock").is_file() and shutil.which("yarn"):
            self._run_yarn_audit(root, result)
        else:
            result.notes.append("JS dependency audit skipped (requires npm/pnpm/yarn and matching lockfile).")

    def _run_npm_like_audit(
        self,
        root: pathlib.Path,
        result: AdapterResult,
        cmd: list[str],
        lockfile_name: str,
    ) -> None:
        try:
            proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=120)
            data = json.loads(proc.stdout) if proc.stdout.strip() else {}
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            result.notes.append(f"{cmd[0]} audit execution failed.")
            return

        vulns = data.get("vulnerabilities", {})
        if isinstance(vulns, dict):
            for pkg_name, meta in vulns.items():
                if not isinstance(meta, dict):
                    continue
                sev = str(meta.get("severity", "medium")).upper()
                if sev in ("HIGH", "CRITICAL"):
                    result.findings.append(
                        Finding(
                            rule_id="JS-DEP-AUDIT",
                            severity=sev,
                            language=self.language,
                            path=lockfile_name,
                            line=1,
                            message=f"Dependency audit reported {sev} vulnerability in '{pkg_name}'.",
                            remediation="Upgrade the affected dependency and regenerate the lockfile.",
                        )
                    )

    def _run_yarn_audit(self, root: pathlib.Path, result: AdapterResult) -> None:
        yarn_bin = shutil.which("yarn")
        if not yarn_bin:
            return
        try:
            proc = subprocess.run(
                [yarn_bin, "npm", "audit", "--json", "--severity", "high"],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=120,
            )
            for raw_line in proc.stdout.splitlines():
                if not raw_line.strip():
                    continue
                item = json.loads(raw_line)
                if isinstance(item, dict) and str(item.get("severity", "")).upper() in ("HIGH", "CRITICAL"):
                    sev = str(item["severity"]).upper()
                    pkg = item.get("value") or item.get("module_name") or "package"
                    result.findings.append(
                        Finding(
                            rule_id="JS-DEP-AUDIT",
                            severity=sev,
                            language=self.language,
                            path="yarn.lock",
                            line=1,
                            message=f"yarn audit reported {sev} vulnerability in '{pkg}'.",
                            remediation="Upgrade the affected package in package.json and yarn.lock.",
                        )
                    )
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            result.notes.append("yarn audit execution failed.")
