"""Go security adapter: crypto, TLS, command/SQL injection, path traversal, auth timing, and govulncheck."""
from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
from typing import Any

from ai_sec_gate.adapters.base import (
    DEFAULT_IGNORE_DIRS,
    LanguageAdapter,
    has_repo_files,
    iter_source_files,
    matches_normalized,
    strip_c_comments,
)
from ai_sec_gate.models import AdapterResult, Finding
from ai_sec_gate.safety import MAX_SOURCE_FILE_BYTES, is_confined_regular_file, safe_read_text

GO_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
GO_FN_RE = re.compile(r"\bfunc\s++(?:\([^()]{0,120}+\)\s*+)?([A-Za-z_][A-Za-z0-9_]*+)\s*+\(([^()]{0,300}+)\)")
GO_IMPORT_MD5_RE = re.compile(r'"crypto/md5"')
GO_IMPORT_SHA1_RE = re.compile(r'"crypto/sha1"')
GO_WEAK_HASH_CALL_RE = re.compile(r"\b(md5|sha1)\s*+\.\s*+(?:New|Sum)\s*+\(")
GO_NON_CRYPTO_HINT_RE = re.compile(r"\b(?:non[-_ ]?crypto|checksum|etag|fingerprint|cache[-_ ]?key|usedforsecurity)\b", re.IGNORECASE)
GO_TLS_SKIP_RE = re.compile(r"\bInsecureSkipVerify\s*+:\s*+true\b")
GO_SHELL_EXEC_RE = re.compile(
    r"\bexec\s*+\.\s*+Command(?:Context)?\s*+\([^()\n]{0,120}?\"(?:sh|bash|zsh|dash|cmd(?:\.exe)?)\"\s*+,\s*+\"(?:-c|/C)\"\s*+,\s*+([^)\n]{1,200}+)\)"
)
GO_SQL_CALL_RE = re.compile(
    r"\.\s*+(?:Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext)\s*+\(([^\n]{1,300}+)"
)
GO_SQL_VERB_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER)\b", re.IGNORECASE)
GO_FILEPATH_JOIN_RE = re.compile(r"\bfilepath\s*+\.\s*+Join\s*+\(([^()\n]{1,200}+)\)")
GO_PATH_GUARD_RE = re.compile(r"\b(?:filepath\.Rel|filepath\.Base|strings\.HasPrefix|os\.OpenRoot)\b")
GO_CONST_TIME_RE = re.compile(r"\b(?:subtle\.ConstantTimeCompare|hmac\.Equal)\b")
GO_EQ_OP_RE = re.compile(r"(?<![=!<>:])(?:==|!=)(?!=)")
GO_GETENV_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*+)\s*+:?=\s*+os\s*+\.\s*+Getenv\s*+\(\s*+\"([A-Za-z0-9_]+)\"\s*+\)"
)
GO_FALLBACK_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*+)\s*+=\s*+\"([^\"\n]{4,120}+)\""
)
GO_PLACEHOLDER_HINTS = (
    "example",
    "placeholder",
    "changeme",
    "replace",
    "your-",
    "your_",
    "dummy",
    "sample",
    "fake",
    "test",
    "todo",
    "xxx",
    "localhost",
)
GO_NON_PROD_DIRS = frozenset({"testdata", "tests", "test", "examples", "example", "mocks", "mock", "bench", "benchmarks", "fuzz"})


def _is_go_non_prod_path(rel: str) -> bool:
    if rel.endswith("_test.go"):
        return True
    parts = rel.split("/")
    return any(seg.lower() in GO_NON_PROD_DIRS for seg in parts[:-1])


def _is_placeholder_literal(val: str) -> bool:
    low = val.strip().lower()
    if not low:
        return True
    return any(h in low for h in GO_PLACEHOLDER_HINTS)


def _compute_go_fn_scopes(st_lines: list[str]) -> tuple[list[set[str]], list[bool], list[bool]]:
    """Track enclosing Go function identifiers, path guards, and constant-time comparison guards per line."""
    n = len(st_lines)
    scopes: list[set[str]] = [set() for _ in range(n)]
    has_path_guard: list[bool] = [False] * n
    has_ct_guard: list[bool] = [False] * n

    fn_starts: list[tuple[int, set[str]]] = []
    for idx, line in enumerate(st_lines):
        if "func " in line and "(" in line and len(line) <= 1000:
            m = GO_FN_RE.search(line)
            if m:
                idents = set(GO_IDENT_RE.findall(m.group(1) + " " + m.group(2)))
                fn_starts.append((idx, idents))

    for pos, (start_idx, idents) in enumerate(fn_starts):
        end_idx = fn_starts[pos + 1][0] if pos + 1 < len(fn_starts) else n
        body = "\n".join(st_lines[start_idx:end_idx])
        p_guard = bool(GO_PATH_GUARD_RE.search(body))
        c_guard = bool(GO_CONST_TIME_RE.search(body))
        for k in range(start_idx, end_idx):
            scopes[k] = idents
            has_path_guard[k] = p_guard
            has_ct_guard[k] = c_guard

    return scopes, has_path_guard, has_ct_guard


def _scan_go_file(
    root: pathlib.Path,
    file_path: pathlib.Path,
    rel_path: str,
    cfg: dict[str, Any],
) -> list[Finding]:
    raw_text = safe_read_text(file_path, root=root, max_bytes=MAX_SOURCE_FILE_BYTES)
    if raw_text is None:
        return []

    raw_lines = raw_text.splitlines()
    stripped = strip_c_comments(raw_text)
    st_lines = stripped.splitlines()

    has_md5_import = bool(GO_IMPORT_MD5_RE.search(stripped))
    has_sha1_import = bool(GO_IMPORT_SHA1_RE.search(stripped))
    secret_cmp_kws = [k.lower() for k in cfg["crypto"]["secret_compare_identifiers"]]
    untrusted_path_kws = [k.lower() for k in cfg["crypto"]["untrusted_path_identifiers"]]
    secret_env_kws = [k.lower() for k in cfg["crypto"]["secret_env_identifiers"]]

    scopes, has_path_guard, has_ct_guard = _compute_go_fn_scopes(st_lines)
    findings: list[Finding] = []
    # Map var_name -> (env_key, line_idx) for recent `v := os.Getenv("SECRET_...")`
    recent_secret_env_vars: dict[str, tuple[str, int]] = {}

    for idx, line in enumerate(st_lines):
        lineno = idx + 1
        if len(line) > 2000:
            continue

        # 1. GO-CRYPTO-001: crypto/md5 or crypto/sha1 usage without explicit non-crypto note
        if (has_md5_import or has_sha1_import) and ("md5." in line or "sha1." in line):
            m = GO_WEAK_HASH_CALL_RE.search(line)
            if m:
                alg = m.group(1)
                if (alg == "md5" and has_md5_import) or (alg == "sha1" and has_sha1_import):
                    prev_raw = raw_lines[idx - 1] if idx > 0 else ""
                    cur_raw = raw_lines[idx] if idx < len(raw_lines) else ""
                    if not (GO_NON_CRYPTO_HINT_RE.search(cur_raw) or GO_NON_CRYPTO_HINT_RE.search(prev_raw)):
                        findings.append(
                            Finding(
                                rule_id="GO-CRYPTO-001",
                                severity="CRITICAL",
                                language="go",
                                path=rel_path,
                                line=lineno,
                                message=f"Broken cryptographic hash `crypto/{alg}` used without non-security justification.",
                                remediation="Use `crypto/sha256` or `golang.org/x/crypto/blake2b` for integrity, and `argon2id`/`bcrypt` for passwords.",
                            )
                        )

        # 2. GO-TLS-001: InsecureSkipVerify: true
        if "InsecureSkipVerify" in line and GO_TLS_SKIP_RE.search(line):
            findings.append(
                Finding(
                    rule_id="GO-TLS-001",
                    severity="CRITICAL",
                    language="go",
                    path=rel_path,
                    line=lineno,
                    message="TLS certificate verification disabled (`InsecureSkipVerify: true`).",
                    remediation="Remove `InsecureSkipVerify: true` and configure a trusted `RootCAs` pool.",
                )
            )

        # 3. GO-EXEC-001: exec.Command("sh", "-c", dynamic)
        if "Command" in line:
            m = GO_SHELL_EXEC_RE.search(line)
            if m:
                arg = m.group(1).strip()
                if not ((arg.startswith('"') and arg.endswith('"')) or (arg.startswith("`") and arg.endswith("`"))):
                    findings.append(
                        Finding(
                            rule_id="GO-EXEC-001",
                            severity="CRITICAL",
                            language="go",
                            path=rel_path,
                            line=lineno,
                            message="Dynamic command passed to shell via `exec.Command(\"sh\", \"-c\", ...)` (command injection risk).",
                            remediation="Invoke the target binary directly with separate argument parameters (`exec.Command(bin, arg1, arg2)`).",
                        )
                    )

        # 4. GO-SQL-001: SQL string formatting / concatenation in Query/Exec
        if "." in line and any(k in line for k in (".Query(", ".QueryRow(", ".QueryContext(", ".QueryRowContext(", ".Exec(", ".ExecContext(")):
            m = GO_SQL_CALL_RE.search(line)
            if m:
                sql_arg = m.group(1)
                has_dynamic = ("fmt.Sprintf" in sql_arg) or ("+" in sql_arg)
                if has_dynamic and GO_SQL_VERB_RE.search(sql_arg):
                    findings.append(
                        Finding(
                            rule_id="GO-SQL-001",
                            severity="CRITICAL",
                            language="go",
                            path=rel_path,
                            line=lineno,
                            message="Dynamic SQL query constructed via `fmt.Sprintf` or string concatenation (SQL injection risk).",
                            remediation="Use parameterized queries (`db.Query(\"SELECT ... WHERE id = $1\", id)` or `?` placeholders).",
                        )
                    )

        # 5. GO-PATH-001: unguarded filepath.Join(base, untrustedVar)
        if "filepath.Join" in line and not has_path_guard[idx]:
            m = GO_FILEPATH_JOIN_RE.search(line)
            if m:
                parts = [p.strip() for p in m.group(1).split(",")]
                tail_parts = parts[1:]
                non_lit_idents: set[str] = set()
                for part in tail_parts:
                    if (part.startswith('"') and part.endswith('"')) or (part.startswith("`") and part.endswith("`")):
                        continue
                    if "filepath.Base(" in part:
                        continue
                    non_lit_idents.update(GO_IDENT_RE.findall(part))
                if non_lit_idents and matches_normalized(non_lit_idents | scopes[idx], untrusted_path_kws):
                    findings.append(
                        Finding(
                            rule_id="GO-PATH-001",
                            severity="HIGH",
                            language="go",
                            path=rel_path,
                            line=lineno,
                            message="Unguarded `filepath.Join()` with untrusted path segment may escape base directory via `..`.",
                            remediation="Validate with `filepath.Rel(base, joined)` (rejecting `..`), `os.OpenRoot`, or `filepath.Base()`.",
                        )
                    )

        # 6. GO-AUTH-004: direct == / != comparison on secret/digest/signature identifiers
        if not has_ct_guard[idx] and ("==" in line or "!=" in line):
            for op_m in GO_EQ_OP_RE.finditer(line):
                left = line[: op_m.start()].rsplit("(", 1)[-1].rsplit("&&", 1)[-1].rsplit("||", 1)[-1].strip()
                right = line[op_m.end() :].split(")", 1)[0].split("&&", 1)[0].split("||", 1)[0].split("{", 1)[0].strip()
                if not left or not right:
                    continue
                if right in ("nil", '""', "``", "true", "false") or left in ("nil", '""', "``", "true", "false"):
                    continue
                if left.startswith("len(") or right.startswith("len("):
                    continue
                cmp_idents = set(GO_IDENT_RE.findall(left)) | set(GO_IDENT_RE.findall(right))
                if any("example" in i.lower() or "placeholder" in i.lower() for i in cmp_idents):
                    continue
                if matches_normalized(cmp_idents, secret_cmp_kws):
                    findings.append(
                        Finding(
                            rule_id="GO-AUTH-004",
                            severity="HIGH",
                            language="go",
                            path=rel_path,
                            line=lineno,
                            message="Non-constant-time `==`/`!=` comparison on secret/digest/token material.",
                            remediation="Use `subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1` or `hmac.Equal(a, b)`.",
                        )
                    )
                    break

        # 7. GO-CRED-001: hardcoded fallback secret after os.Getenv("...SECRET/TOKEN...")
        if "os.Getenv" in line:
            gm = GO_GETENV_ASSIGN_RE.search(line)
            if gm:
                var_name, env_key = gm.group(1), gm.group(2)
                if matches_normalized({env_key}, secret_env_kws):
                    recent_secret_env_vars[var_name] = (env_key, idx)
        elif recent_secret_env_vars and "=" in line and '"' in line:
            fm = GO_FALLBACK_ASSIGN_RE.search(line)
            if fm:
                var_name, lit_val = fm.group(1), fm.group(2)
                tracked = recent_secret_env_vars.get(var_name)
                if tracked is not None and (idx - tracked[1]) <= 4 and not _is_placeholder_literal(lit_val):
                    findings.append(
                        Finding(
                            rule_id="GO-CRED-001",
                            severity="HIGH",
                            language="go",
                            path=rel_path,
                            line=lineno,
                            message=f"Hardcoded fallback credential assigned when `os.Getenv(\"{tracked[0]}\")` is empty.",
                            remediation="Fail closed with an explicit error when required secret environment variables are missing.",
                        )
                    )
                    recent_secret_env_vars.pop(var_name, None)

    return findings


def _run_govulncheck(root: pathlib.Path) -> tuple[list[Finding], list[str]]:
    if not is_confined_regular_file(root, root / "go.mod"):
        return [], []
    if shutil.which("govulncheck") is None:
        return [], ["govulncheck not installed on PATH; skipping Go dependency audit."]
    try:
        proc = subprocess.run(
            ["govulncheck", "./..."],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return [], [f"govulncheck failed to execute: {exc}"]

    if proc.returncode == 0:
        return [], ["govulncheck passed with 0 known vulnerabilities."]
    summary_lines = [ln.strip() for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if "Vulnerability #" in ln or "GO-" in ln]
    detail = "; ".join(summary_lines[:3]) or "Known Go vulnerability detected by govulncheck."
    return [
        Finding(
            rule_id="GO-DEP-001",
            severity="HIGH",
            language="go",
            path="go.mod",
            line=1,
            message=f"Go dependency vulnerability reported by govulncheck: {detail}",
            remediation="Upgrade vulnerable Go modules in `go.mod` (`go get <module>@<fixed> && go mod tidy`).",
        )
    ], []


class GoAdapter(LanguageAdapter):
    """Static Go security analyzer + optional govulncheck dependency audit."""

    language = "go"

    def detect(self, root: pathlib.Path) -> bool:
        return has_repo_files(
            root,
            filenames=("go.mod",),
            suffixes=(".go",),
            ignore_dirs=DEFAULT_IGNORE_DIRS,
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
        ignore_dirs = set(cfg["posture"].get("ignore_dirs", []))
        go_files = iter_source_files(root, (".go",), ignore_dirs)
        prod_files = [
            p for p in go_files
            if not _is_go_non_prod_path(p.relative_to(root).as_posix())
        ]

        findings: list[Finding] = []
        notes: list[str] = []
        for gf in prod_files:
            rel = gf.relative_to(root).as_posix()
            findings.extend(_scan_go_file(root, gf, rel, cfg))

        if with_deps_audit:
            dep_findings, dep_notes = _run_govulncheck(root)
            findings.extend(dep_findings)
            notes.extend(dep_notes)

        return AdapterResult(
            language=self.language,
            detected=True,
            files_scanned=len(prod_files),
            findings=findings,
            notes=notes,
        )

    def scan_file(
        self,
        root: pathlib.Path,
        file_path: pathlib.Path,
        cfg: dict[str, Any],
        *,
        no_external_sast: bool = False,
    ) -> AdapterResult | None:
        if file_path.suffix.lower() != ".go":
            return None
        rel = file_path.relative_to(root).as_posix()
        result = AdapterResult(language=self.language, detected=True, files_scanned=1)
        if not _is_go_non_prod_path(rel):
            result.findings.extend(_scan_go_file(root, file_path, rel, cfg))
        return result
