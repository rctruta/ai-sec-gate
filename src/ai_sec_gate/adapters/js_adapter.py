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
    has_repo_files,
    is_placeholder_secret,
    iter_repo_files,
    matches_normalized,
    normalize_ident,
    strip_c_comments,
)
from ai_sec_gate.models import AdapterResult, Finding
from ai_sec_gate.redos import analyze_regex_redos
from ai_sec_gate.safety import (
    MAX_CONFIG_FILE_BYTES,
    MAX_SOURCE_FILE_BYTES,
    is_confined_regular_file,
    safe_read_text,
)

LOCKFILES = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
IDENT_RE = re.compile(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b")
HASH_CALL_RE = re.compile(
    r"(?:\bcreateHash|\bsubtle\.digest)\s*\(\s*['\"`]([A-Za-z0-9_-]+)['\"`]"
)
# Word-anchored possessive quantifiers (Python 3.11+) guarantee O(N) zero-backtracking scans.
FN_HEADER_RE = re.compile(
    r"(?:\bfunction\s++([A-Za-z_$][A-Za-z0-9_$]*+)\s*+\(([^()]{0,240}+)\)"
    r"|\b(?:const|let|var)\s++([A-Za-z_$][A-Za-z0-9_$]*+)\s*+=\s*+(?:async\s++)?\(([^()]{0,240}+)\)\s*+(?::[^=;\n]{0,120}+)?=>"
    r"|\b(?:async\s++)?([A-Za-z_$][A-Za-z0-9_$]*+)\s*+\(([^()]{0,240}+)\)\s*+(?::[^{;()\n]{0,120}+)?\{)"
)
MATH_RANDOM_RE = re.compile(r"\bMath\s*\.\s*random\s*\(")
JS_EQ_OP_RE = re.compile(r"(?<![=!<>])(?:===|!==|==|!=)(?!=)")
EXPR_SPLIT_LEFT_RE = re.compile(r"[;,({?&|:\n]")
EXPR_SPLIT_RIGHT_RE = re.compile(r"[;,)}?&|:\n]")
EXEC_DANGER_RE = re.compile(r"(?:\beval\s*\(|\bnew\s+Function\s*\(|\bshell\s*:\s*true\b)")
CHILD_PROCESS_IMPORT_RE = re.compile(r"\b(?:node:)?child_process\b")
CHILD_PROCESS_EXEC_RE = re.compile(
    r"(?:(?<!\.)\bexec(?:Sync)?\s*+\(|\b(?:cp|child_process|childProcess)\s*+\.\s*+exec(?:Sync)?\s*+\()"
)
CHILD_PROCESS_SHELL_ARR_RE = re.compile(
    r"\b(?:spawn|execFile)(?:Sync)?\s*+\(\s*+['\"`](?:/bin/|/usr/bin/)?(?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?)['\"`]\s*+,\s*+\[\s*+['\"`](?:-c|/[cC]|-Command)['\"`]\s*+,\s*+([^\],]{1,200}+)"
)
XSS_DANGEROUS_HTML_RE = re.compile(r"\bdangerouslySetInnerHTML\b")
XSS_INNER_HTML_RE = re.compile(r"\.\s*+innerHTML\s*+=(?!=)\s*+(?!['\"`]\s*+['\"`])")
JS_PATH_JOIN_RE = re.compile(r"\bpath\s*+\.\s*+(?:join|resolve)\s*+\(([^()]{1,240}+)\)")
JS_PATH_GUARD_RE = re.compile(r"\b(?:startsWith|basename|relative)\s*+\(")
JS_URL_SUBSTR_RE = re.compile(
    r"\.\s*+(?:includes|indexOf)\s*+\(\s*+['\"`](?:https?://)?(?:[a-z0-9-]++\.)++(?:com|org|net|io|ai|dev|edu|gov|co|app)/?['\"`]",
    re.IGNORECASE,
)
JS_EXAMPLE_IDENT_HINTS = ("example", "placeholder", "default", "sample", "template")
TLS_BYPASS_PROP_RE = re.compile(r"\brejectUnauthorized\s*:\s*false\b")
TLS_BYPASS_ENV_RE = re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"`]?0['\"`]?")
JWT_DECODE_RE = re.compile(r"\b(?:jwt\s*+\.\s*+decode|decodeJwt)\s*+\(")
JWT_VERIFY_RE = re.compile(r"\b(?:jwt\s*+\.\s*+verify|jwtVerify)\b")
JWT_ALG_NONE_RE = re.compile(r"\balgorithms\s*+:\s*+\[[^\]]{0,120}?['\"`][Nn][Oo][Nn][Ee]['\"`]")
CORS_CRED_RE = re.compile(r"\bcredentials\s*+:\s*+true\b")
CORS_WILDCARD_RE = re.compile(r"\borigin\s*+:\s*+(?:true\b|['\"`]\*['\"`])")
ENV_FALLBACK_RE = re.compile(
    r"\bprocess\s*+\.\s*+env(?:\s*+\.\s*+([A-Za-z_][A-Za-z0-9_]*+)|\[\s*+(['\"`])([A-Za-z_][A-Za-z0-9_]*+)\2\s*+\])\s*+(?:\|\||\?\?)\s*+(['\"`])([^'\"`\n]{1,200}+)\4"
)
REGEXP_CTOR_RE = re.compile(r"\bRegExp\s*+\(\s*+(['\"`])((?:\\.|(?!\1)[^\\\n]){1,500}+)\1")
REGEX_PRECEDERS = frozenset("=(,[!:&|?{;~+-")


def _extract_js_regex_patterns(nc_line: str) -> list[str]:
    """Extract JS `/pattern/flags` literals and `RegExp('pattern')` strings in O(N) time."""
    patterns: list[str] = []
    if len(nc_line) <= MAX_SCOPE_LINE_LEN and "/" in nc_line:
        n = len(nc_line)
        i = 0
        last_non_ws = ""
        last_word = ""
        while i < n:
            ch = nc_line[i]
            if ch in ("'", '"', "`"):
                quote = ch
                i += 1
                while i < n:
                    if nc_line[i] == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if nc_line[i] == quote:
                        i += 1
                        break
                    i += 1
                last_non_ws = quote
                last_word = ""
                continue
            if ch == "/" and i + 1 < n and nc_line[i + 1] not in ("/", "*", " ", "="):
                if last_non_ws == "" or last_non_ws in REGEX_PRECEDERS or last_word in ("return", "case", "throw"):
                    j = i + 1
                    in_cls = False
                    while j < n:
                        c = nc_line[j]
                        if c == "\\" and j + 1 < n:
                            j += 2
                            continue
                        if c == "[":
                            in_cls = True
                        elif c == "]":
                            in_cls = False
                        elif c == "/" and not in_cls:
                            pat = nc_line[i + 1 : j]
                            if pat:
                                patterns.append(pat)
                            j += 1
                            while j < n and nc_line[j].isalpha():
                                j += 1
                            break
                        j += 1
                    i = j
                    last_non_ws = "/"
                    last_word = ""
                    continue
            if ch.isalpha() or ch == "_":
                last_word += ch
                last_non_ws = ch
            elif not ch.isspace():
                last_non_ws = ch
                last_word = ""
            i += 1

    if "RegExp" in nc_line:
        for m in REGEXP_CTOR_RE.finditer(nc_line):
            raw_pat = m.group(2).replace("\\\\", "\\")
            if raw_pat:
                patterns.append(raw_pat)
    return patterns

NULLISH_TOKENS = {"null", "undefined", "true", "false", "0", "''", '""', "``"}
CONTROL_KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "typeof", "export", "async", "function"}
MINIFIED_SUFFIXES = (".min.js", ".min.mjs", ".min.cjs", ".bundle.js")
MAX_SCOPE_LINE_LEN = 2000


def _is_js_test_or_minified(rel: str, name: str) -> bool:
    parts = rel.split("/")
    if any(seg in ("test", "tests", "__tests__", "__mocks__") for seg in parts[:-1]):
        return True
    lower = name.lower()
    if lower.endswith(MINIFIED_SUFFIXES):
        return True
    if lower.startswith("test_"):
        return True
    return any(tok in lower for tok in (".test.", ".spec.", "_test."))


def _stmt_window(st_lines: list[str], idx: int) -> str:
    """Extract current JS statement without crossing `;` or `}` into unrelated declarations."""
    if len(st_lines[idx]) > MAX_SCOPE_LINE_LEN:
        return st_lines[idx][:MAX_SCOPE_LINE_LEN]
    parts: list[str] = []
    if (
        idx > 0
        and len(st_lines[idx - 1]) <= MAX_SCOPE_LINE_LEN
        and not st_lines[idx - 1].rstrip().endswith((";", "{", "}"))
        and st_lines[idx - 1].strip()
    ):
        parts.append(st_lines[idx - 1])
    parts.append(st_lines[idx])
    cur = idx
    while (
        cur + 1 < len(st_lines)
        and cur < idx + 3
        and ";" not in st_lines[cur]
        and "}" not in st_lines[cur]
        and len(st_lines[cur + 1]) <= MAX_SCOPE_LINE_LEN
    ):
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
        if len(line) <= MAX_SCOPE_LINE_LEN and "(" in line and ("function" in line or "=>" in line or "{" in line):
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


def _package_json_has_dependencies(pkg_path: pathlib.Path, *, root: pathlib.Path | None = None) -> bool:
    raw = safe_read_text(pkg_path, root=root, max_bytes=MAX_CONFIG_FILE_BYTES, errors="strict")
    if raw is None:
        return True
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return True
    if not isinstance(data, dict):
        return True
    for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(field)
        if isinstance(deps, dict) and len(deps) > 0:
            return True
    return False


def _has_lockfile_in_ancestors(pkg_dir: pathlib.Path, root: pathlib.Path) -> bool:
    """Return True if any supported JS lockfile exists in `pkg_dir` or an ancestor up to `root`."""
    resolved_root = root.resolve()
    cur = pkg_dir.resolve()
    if not cur.is_relative_to(resolved_root):
        return False
    while True:
        if any(is_confined_regular_file(resolved_root, cur / lf) for lf in LOCKFILES):
            return True
        if cur == resolved_root or cur.parent == cur:
            return False
        cur = cur.parent


class JavaScriptAdapter(LanguageAdapter):
    language = "javascript"

    def detect(self, root: pathlib.Path) -> bool:
        return has_repo_files(
            root,
            filenames=("package.json",),
            suffixes=(".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
        )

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
        repo_files = iter_repo_files(root, ignore_dirs)
        js_suffixes = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")
        js_files = [p for p in repo_files if p.name.endswith(js_suffixes)]
        pkg_manifests = [p for p in repo_files if p.name == "package.json"]
        result = AdapterResult(language=self.language, detected=True, files_scanned=len(js_files))

        for pkg_path in pkg_manifests:
            if _package_json_has_dependencies(pkg_path, root=root) and not _has_lockfile_in_ancestors(pkg_path.parent, root):
                rel_pkg = pkg_path.relative_to(root).as_posix()
                result.findings.append(
                    Finding(
                        rule_id="JS-SUPPLY-001",
                        severity="MEDIUM",
                        language=self.language,
                        path=rel_pkg,
                        line=1,
                        message=f"No dependency lockfile committed alongside {rel_pkg}.",
                        remediation="Commit package-lock.json (or pnpm-lock.yaml / yarn.lock) to pin transitive dependencies.",
                    )
                )

        skipped_minified = 0
        for path in js_files:
            rel = path.relative_to(root).as_posix()
            if _is_js_test_or_minified(rel, path.name):
                continue
            raw = safe_read_text(path, root=root, max_bytes=MAX_SOURCE_FILE_BYTES)
            if raw is None:
                continue
            if len(raw) > 65_536 and (len(raw) // max(1, raw.count("\n") + 1)) > 500:
                skipped_minified += 1
                continue
            result.findings.extend(self._scan_js_source(rel, raw, cfg))

        if skipped_minified:
            result.notes.append(f"Skipped {skipped_minified} minified/bundled JS artifact(s).")

        if with_deps_audit:
            self._run_js_audit(root, result)
        return result

    def scan_file(
        self,
        root: pathlib.Path,
        file_path: pathlib.Path,
        cfg: dict[str, Any],
        *,
        no_external_sast: bool = False,
    ) -> AdapterResult | None:
        js_suffixes = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")
        if file_path.name == "package.json":
            result = AdapterResult(language=self.language, detected=True, files_scanned=1)
            if _package_json_has_dependencies(file_path, root=root) and not _has_lockfile_in_ancestors(file_path.parent, root):
                rel_pkg = file_path.relative_to(root).as_posix()
                result.findings.append(
                    Finding(
                        rule_id="JS-SUPPLY-001",
                        severity="MEDIUM",
                        language=self.language,
                        path=rel_pkg,
                        line=1,
                        message=f"No dependency lockfile committed alongside {rel_pkg}.",
                        remediation="Commit package-lock.json (or pnpm-lock.yaml / yarn.lock) to pin transitive dependencies.",
                    )
                )
            return result
        if not file_path.name.endswith(js_suffixes):
            return None
        rel = file_path.relative_to(root).as_posix()
        result = AdapterResult(language=self.language, detected=True, files_scanned=1)
        if _is_js_test_or_minified(rel, file_path.name):
            return result
        raw = safe_read_text(file_path, root=root, max_bytes=MAX_SOURCE_FILE_BYTES)
        if raw is None:
            return result
        result.findings.extend(self._scan_js_source(rel, raw, cfg))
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
        env_secret_kws = list(crypto_cfg["secret_env_identifiers"])
        untrusted_path_kws = list(crypto_cfg["untrusted_path_identifiers"])

        no_comments = strip_c_comments(raw, blank_strings=False, single_quote_strings=True)
        structural = strip_c_comments(raw, blank_strings=True, single_quote_strings=True)
        file_has_jwt_verify = bool(JWT_VERIFY_RE.search(structural))
        file_uses_child_process = bool(CHILD_PROCESS_IMPORT_RE.search(no_comments))
        file_has_path_guard = bool(JS_PATH_GUARD_RE.search(structural))

        nc_lines = no_comments.splitlines()
        st_lines = structural.splitlines()
        line_scopes = _compute_line_fn_scopes(st_lines)

        for idx, (nc_line, st_line) in enumerate(zip(nc_lines, st_lines, strict=False)):
            lineno = idx + 1
            fn_scope = line_scopes[idx] if idx < len(line_scopes) else set()

            # 1. Hash primitives (JS-CRYPTO-001 broken hash, JS-CRYPTO-002 fast password hash)
            if "createHash" in nc_line or "digest" in nc_line:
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
            if "random" in st_line and "Math" in st_line and MATH_RANDOM_RE.search(st_line):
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

            # 3. Timing-unsafe secret comparison (JS-AUTH-004) — O(N) operator-anchored scan
            if "==" in st_line or "!=" in st_line:
                for cm in JS_EQ_OP_RE.finditer(st_line):
                    lhs = EXPR_SPLIT_LEFT_RE.split(st_line[max(0, cm.start() - 120) : cm.start()])[-1].strip()
                    rhs = EXPR_SPLIT_RIGHT_RE.split(st_line[cm.end() : cm.end() + 120])[0].strip()
                    if not lhs or not rhs or lhs in NULLISH_TOKENS or rhs in NULLISH_TOKENS:
                        continue
                    if ".length" in lhs or ".length" in rhs or "typeof " in lhs or "typeof " in rhs:
                        continue
                    nc_lhs = EXPR_SPLIT_LEFT_RE.split(nc_line[max(0, cm.start() - 120) : cm.start()])[-1].strip()
                    nc_rhs = EXPR_SPLIT_RIGHT_RE.split(nc_line[cm.end() : cm.end() + 120])[0].strip()
                    if nc_lhs in NULLISH_TOKENS or nc_rhs in NULLISH_TOKENS:
                        continue
                    cmp_idents = set(IDENT_RE.findall(lhs)) | set(IDENT_RE.findall(rhs))
                    if any(
                        any(h in normalize_ident(cid) for h in JS_EXAMPLE_IDENT_HINTS)
                        for cid in cmp_idents
                    ):
                        continue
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

            # 4. Dynamic execution / shell=true / implicit-shell child_process.exec / spawn("sh", ["-c", dynamic]) (JS-EXEC-001)
            is_danger_exec = ("eval" in st_line or "Function" in st_line or "shell" in st_line) and EXEC_DANGER_RE.search(st_line)
            is_cp_exec = file_uses_child_process and "exec" in st_line and CHILD_PROCESS_EXEC_RE.search(st_line)
            is_cp_shell_arr = False
            if file_uses_child_process and ("spawn" in nc_line or "execFile" in nc_line):
                sm = CHILD_PROCESS_SHELL_ARR_RE.search(nc_line)
                if sm:
                    arg_txt = sm.group(1).strip()
                    if not (
                        (arg_txt.startswith("'") and arg_txt.endswith("'"))
                        or (arg_txt.startswith('"') and arg_txt.endswith('"'))
                    ):
                        is_cp_shell_arr = True
            if is_danger_exec or is_cp_exec or is_cp_shell_arr:
                findings.append(
                    Finding(
                        rule_id="JS-EXEC-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message="Unsafe dynamic code or shell execution (eval / new Function / shell: true / child_process.exec) detected.",
                        remediation="Avoid eval/Function and spawn child processes with execFile/spawn argument arrays (shell: false).",
                    )
                )

            # 4b. DOM XSS sinks: dangerouslySetInnerHTML / non-empty .innerHTML assignment (JS-XSS-001)
            if (
                ("dangerouslySetInnerHTML" in st_line and XSS_DANGEROUS_HTML_RE.search(st_line))
                or ("innerHTML" in nc_line and XSS_INNER_HTML_RE.search(nc_line))
            ):
                findings.append(
                    Finding(
                        rule_id="JS-XSS-001",
                        severity="MEDIUM",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message="Unsafe HTML injection sink (`dangerouslySetInnerHTML` / `.innerHTML =`) can enable XSS.",
                        remediation="Prefer safe text rendering (`textContent` / JSX text) or sanitize HTML with DOMPurify before rendering.",
                    )
                )

            # 5. TLS verification bypass (JS-TLS-001)
            if (
                ("rejectUnauthorized" in st_line and TLS_BYPASS_PROP_RE.search(st_line))
                or ("NODE_TLS_REJECT_UNAUTHORIZED" in nc_line and TLS_BYPASS_ENV_RE.search(nc_line))
            ):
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

            # 6. Catastrophic regex backtracking / ReDoS (JS-DOS-001)
            if "/" in nc_line or "RegExp" in nc_line:
                for js_pat in _extract_js_regex_patterns(nc_line):
                    redos_msg = analyze_regex_redos(js_pat)
                    if redos_msg:
                        findings.append(
                            Finding(
                                rule_id="JS-DOS-001",
                                severity="HIGH",
                                language=self.language,
                                path=rel,
                                line=lineno,
                                message=f"ReDoS backtracking vulnerability (CWE-1333) in JS/TS regex: {redos_msg}",
                                remediation="Rewrite regex without nested/overlapping unbounded quantifiers, or validate length bounds before matching.",
                            )
                        )
                        break

            # 7. JWT verification bypass (JS-AUTH-005)
            if (
                not file_has_jwt_verify
                and ("decode" in st_line or "decodeJwt" in st_line)
                and JWT_DECODE_RE.search(st_line)
                and "complete" not in st_line
            ) or ("algorithms" in nc_line and JWT_ALG_NONE_RE.search(nc_line)):
                findings.append(
                    Finding(
                        rule_id="JS-AUTH-005",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message="Unverified JWT decoding (`jwt.decode` / `decodeJwt` without `verify` or `algorithms: ['none']`).",
                        remediation="Verify JWT cryptographic signatures with `jwt.verify(token, key, { algorithms: [...] })` or `jose.jwtVerify`.",
                    )
                )

            # 8. Credentialed wildcard or reflected-origin CORS (JS-NET-001)
            if "credentials" in st_line and CORS_CRED_RE.search(st_line):
                cors_window = "\n".join(nc_lines[max(0, idx - 3) : min(len(nc_lines), idx + 4)])
                if CORS_WILDCARD_RE.search(cors_window):
                    findings.append(
                        Finding(
                            rule_id="JS-NET-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=lineno,
                            message="CORS `credentials: true` combined with `origin: '*'` or unrestricted `origin: true`.",
                            remediation="Restrict `origin` to an explicit allowlist of trusted origins when `credentials: true` is enabled.",
                        )
                    )

            # 9. Hardcoded secret fallback in process.env.KEY || "literal" / process.env['KEY'] ?? "literal" (JS-CRED-001)
            if "process" in nc_line and "env" in nc_line and ("||" in nc_line or "??" in nc_line):
                for em in ENV_FALLBACK_RE.finditer(nc_line):
                    env_name = em.group(1) or em.group(3) or ""
                    fallback_val = em.group(5).strip()
                    if env_name and not is_placeholder_secret(fallback_val) and matches_normalized({env_name}, env_secret_kws):
                        findings.append(
                            Finding(
                                rule_id="JS-CRED-001",
                                severity="HIGH",
                                language=self.language,
                                path=rel,
                                line=lineno,
                                message=f"Hardcoded secret fallback literal for `process.env.{env_name}`.",
                                remediation="Throw an error when required secret environment variables are unset instead of falling back to a hardcoded string.",
                            )
                        )
                        break

            # 10. Node.js path.join / path.resolve with untrusted path argument without containment guard (JS-PATH-001)
            if not file_has_path_guard and "path" in st_line and ("join" in st_line or "resolve" in st_line):
                for pm in JS_PATH_JOIN_RE.finditer(st_line):
                    parts = [p.strip() for p in pm.group(1).split(",") if p.strip()]
                    if len(parts) < 2:
                        continue
                    tail_idents = set(IDENT_RE.findall(" ".join(parts[1:])))
                    if tail_idents and matches_normalized(tail_idents, untrusted_path_kws):
                        findings.append(
                            Finding(
                                rule_id="JS-PATH-001",
                                severity="HIGH",
                                language=self.language,
                                path=rel,
                                line=lineno,
                                message="`path.join()`/`path.resolve()` with untrusted path segment allows directory traversal (`..` or leading `/`).",
                                remediation="Resolve the candidate path and verify `resolved.startsWith(path.resolve(baseDir) + path.sep)` (or strip directory segments with `path.basename`).",
                            )
                        )
                        break

            # 11. Incomplete URL substring sanitization (JS-URL-001)
            if ("includes" in nc_line or "indexOf" in nc_line) and JS_URL_SUBSTR_RE.search(nc_line):
                findings.append(
                    Finding(
                        rule_id="JS-URL-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message="Incomplete URL substring check (`.includes()` / `.indexOf()` on a domain literal) can be bypassed by crafted URLs (CWE-20).",
                        remediation="Parse with `new URL(value)` and verify `parsed.protocol` and `parsed.hostname` explicitly.",
                    )
                )

        return findings

    def _run_js_audit(self, root: pathlib.Path, result: AdapterResult) -> None:
        if is_confined_regular_file(root, root / "package-lock.json") and shutil.which("npm"):
            self._run_npm_like_audit(
                root, result, [shutil.which("npm") or "npm", "audit", "--json", "--audit-level=high"], "package-lock.json"
            )
        elif is_confined_regular_file(root, root / "pnpm-lock.yaml") and shutil.which("pnpm"):
            self._run_npm_like_audit(
                root, result, [shutil.which("pnpm") or "pnpm", "audit", "--json", "--audit-level", "high"], "pnpm-lock.yaml"
            )
        elif is_confined_regular_file(root, root / "yarn.lock") and shutil.which("yarn"):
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
