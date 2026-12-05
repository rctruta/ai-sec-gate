"""Rust / Cargo workspace security adapter: Cargo hygiene, unsafe SAFETY comments, crypto/auth rules, and Clippy/cargo-audit."""
from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
import tomllib
from typing import Any

from ai_sec_gate.adapters.base import (
    LanguageAdapter,
    has_repo_files,
    iter_repo_files,
    iter_source_files,
    matches_normalized,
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

UNSAFE_ITEM_RE = re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b)")
UNSAFE_BLOCK_OR_IMPL_RE = re.compile(r"\bunsafe\s*(?:\{|impl\b)")
SAFETY_COMMENT_RE = re.compile(r"(?://|/\*|\*)\s*(?:SAFETY|#\s*Safety)\s*:?", re.IGNORECASE)
NON_SECRET_RS_SIGNATURE_FIELDS = frozenset({"type_signature", "volatility"})
RS_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
RS_FN_RE = re.compile(r"\bfn\s++([A-Za-z_][A-Za-z0-9_]*+)\s*+(?:<[^>]{0,200}+>)?\s*+\(([^()]{0,300}+)\)")
RS_BROKEN_HASH_RE = re.compile(
    r"(?:\bMd5\s*::\s*(?:new|digest)\b|\bmd5\s*::\s*compute\b|\bMd4\s*::\s*(?:new|digest)\b"
    r"|\bSha1\s*::\s*(?:new|digest)\b|\bsha1_smol\s*::)"
)
RS_FAST_HASH_RE = re.compile(
    r"\b(Sha224|Sha256|Sha384|Sha512|Sha3_256|Sha3_512|Blake2b|Blake2s|blake3)\s*::\s*(?:new|digest|hash)\b"
)
RS_EQ_OP_RE = re.compile(r"(?<![=!<>])(?:==|!=)(?!=)")
RS_SPLIT_LEFT_RE = re.compile(r"[;,({?&|\n]|(?<!:):(?!:)")
RS_SPLIT_RIGHT_RE = re.compile(r"[;,)}?&|\n]|(?<!:):(?!:)")
RS_REGEX_NEW_RE = re.compile(
    r"\bRegex\s*+::\s*+new\s*+\(\s*+(?:r#*\"([^\n\"]{1,500}+)\"#*|\"((?:\\.|[^\"\\\n]){1,500}+)\")"
)
RS_SHELL_CMD_RE = re.compile(
    r"\bCommand\s*+::\s*+new\s*+\(\s*+\"(?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?)\"\s*+\)"
)
RS_TLS_BYPASS_RE = re.compile(
    r"\.\s*+danger_accept_invalid_(?:certs|hostnames)\s*+\(\s*+true\s*+\)"
)
RS_BUILD_CMD_NEW_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*+)\s*+::\s*+new\s*+\(\s*+(?:\"([^\n\"]{1,120}+)\"|([^\"\n)][^\n)]{0,119}+))"
)
RS_USE_COMMAND_ALIAS_RE = re.compile(r"\bCommand\s++as\s++([A-Za-z_][A-Za-z0-9_]*+)\b")
RS_BUILD_NET_RE = re.compile(
    r"\b(?:TcpStream\s*+::\s*+connect|UdpSocket\s*+::\s*+bind|reqwest\s*+::|ureq\s*+::|hyper\s*+::|curl\s*+::)"
)
RS_BUILD_SENSITIVE_RE = re.compile(
    r"(?:\.ssh\b|\.aws\b|\.kube\b|\.npmrc\b|\.netrc\b|GITHUB_TOKEN|AWS_SECRET|AWS_ACCESS_KEY|NPM_TOKEN|CARGO_REGISTRY_TOKEN|/etc/passwd|/etc/shadow|\bid_rsa\b|\bid_ed25519\b)"
)
DANGEROUS_RS_BUILD_TOOLS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "curl",
        "wget",
        "fetch",
        "pip",
        "pip3",
        "uv",
        "uvx",
        "npm",
        "npx",
        "yarn",
        "pnpm",
        "bun",
        "bunx",
        "python",
        "python2",
        "python3",
        "node",
        "ruby",
        "perl",
        "nc",
        "ncat",
        "socat",
        "ssh",
        "scp",
    }
)
BENIGN_RS_BUILD_TOOL_TOKENS = frozenset(
    {
        "rustc",
        "cargo",
        "git",
        "cc",
        "cxx",
        "clang",
        "gcc",
        "cmake",
        "ninja",
        "pkg_config",
        "protoc",
        "llvm_config",
        "ar",
        "ld",
        "make",
        "nmake",
        "bindgen",
        "rustfmt",
    }
)
CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")


def _blank_cfg_test_modules(source: str) -> str:
    """Replace `#[cfg(test)] mod ... { ... }` bodies with spaces in strictly O(N) time, preserving newlines."""
    chars = list(source)
    n = len(source)
    high_water = 0
    for match in CFG_TEST_RE.finditer(source):
        if match.start() < high_water:
            continue
        i = match.end()
        # Advance to opening `{` of the annotated module/fn, skipping attributes/whitespace/keywords.
        while i < n and source[i] != "{":
            if source[i] == ";":
                break
            i += 1
        if i >= n:
            high_water = n
            break
        if source[i] != "{":
            high_water = i + 1
            continue
        depth = 0
        start = match.start()
        closed = False
        while i < n:
            if source[i] == "{":
                depth += 1
            elif source[i] == "}":
                depth -= 1
                if depth == 0:
                    for k in range(start, i + 1):
                        if chars[k] != "\n":
                            chars[k] = " "
                    high_water = i + 1
                    closed = True
                    break
            i += 1
        if not closed:
            high_water = n
            break
    return "".join(chars)


def _discover_cargo_manifests(root: pathlib.Path, ignore_dirs: set[str] | None = None) -> list[pathlib.Path]:
    manifests: list[pathlib.Path] = []
    root_manifest = root / "Cargo.toml"
    raw_root = safe_read_text(root_manifest, root=root, max_bytes=MAX_CONFIG_FILE_BYTES, errors="strict")
    if raw_root is not None:
        manifests.append(root_manifest)
        try:
            data = tomllib.loads(raw_root)
        except tomllib.TOMLDecodeError:
            data = {}

        members = data.get("workspace", {}).get("members", [])
        if isinstance(members, list):
            for pattern in members:
                if not isinstance(pattern, str):
                    continue
                norm_pat = pattern.strip().replace("\\", "/")
                if not norm_pat or norm_pat.startswith("/") or ".." in norm_pat.split("/") or "\x00" in norm_pat:
                    continue
                try:
                    matches = sorted(root.glob(norm_pat))
                except (OSError, ValueError, NotImplementedError):
                    continue
                for match in matches:
                    if match.is_symlink():
                        continue
                    candidate = match / "Cargo.toml" if match.is_dir() else match
                    if is_confined_regular_file(root, candidate) and candidate not in manifests:
                        manifests.append(candidate)

    for entry in iter_repo_files(root, ignore_dirs if ignore_dirs is not None else set()):
        if entry.name == "Cargo.toml" and entry not in manifests:
            manifests.append(entry)
    return manifests


def _is_rust_non_prod_path(rel: str) -> bool:
    parts = rel.split("/")
    for seg in parts[:-1]:
        low = seg.lower()
        if low in ("tests", "test", "benches", "benchmarks", "examples", "fuzz"):
            return True
        if low.endswith(("-examples", "_examples", "_tests", "_test")) or "sqllogictest" in low:
            return True
    return False


def _has_safety_comment(raw_lines: list[str], line_idx: int) -> bool:
    """Return True if the unsafe site or its immediately preceding comment/grouped unsafe block documents SAFETY."""
    if SAFETY_COMMENT_RE.search(raw_lines[line_idx]):
        return True
    j = line_idx - 1
    steps = 0
    while j >= 0 and steps < 15:
        stripped = raw_lines[j].strip()
        if not stripped:
            j -= 1
            steps += 1
            continue
        if SAFETY_COMMENT_RE.search(stripped):
            return True
        if stripped.startswith(("//", "/*", "*", "#[")):
            j -= 1
            steps += 1
            continue
        # Allow grouped adjacent `unsafe impl` or sibling single-line `unsafe { ... }` statements sharing one SAFETY comment.
        if UNSAFE_BLOCK_OR_IMPL_RE.search(stripped):
            j -= 1
            steps += 1
            continue
        # Allow rustfmt-wrapped statement headers directly preceding `unsafe { ... }` (e.g. `let x =\n    unsafe { ... };`).
        if stripped.endswith(("=", "=>", "(", ",")) or stripped in ("return", "Some(", "Ok("):
            j -= 1
            steps += 1
            continue
        break
    return False


def _compute_rs_fn_scopes(st_lines: list[str]) -> list[set[str]]:
    scopes_per_line: list[set[str]] = []
    stack: list[tuple[int, set[str]]] = []
    brace_depth = 0
    pending: set[str] | None = None

    for line in st_lines:
        if len(line) <= 2000 and "fn " in line and "(" in line:
            m = RS_FN_RE.search(line)
            if m:
                pending = set(RS_IDENT_RE.findall(m.group(1) + " " + m.group(2)))

        for ch in line:
            if ch == "{":
                brace_depth += 1
                if pending is not None:
                    stack.append((brace_depth, pending))
                    pending = None
            elif ch == "}":
                while stack and stack[-1][0] == brace_depth:
                    stack.pop()
                brace_depth = max(0, brace_depth - 1)

        if ";" in line and pending is not None and "{" not in line:
            pending = None

        active: set[str] = set()
        for _, ids in stack:
            active.update(ids)
        scopes_per_line.append(active)
    return scopes_per_line


def _rs_stmt_window(st_lines: list[str], idx: int) -> str:
    parts = [st_lines[idx]]
    cur = idx
    while cur + 1 < len(st_lines) and cur < idx + 3 and ";" not in st_lines[cur] and "}" not in st_lines[cur]:
        cur += 1
        parts.append(st_lines[cur])
    return "\n".join(parts)


class RustAdapter(LanguageAdapter):
    language = "rust"

    def detect(self, root: pathlib.Path) -> bool:
        return has_repo_files(
            root,
            filenames=("Cargo.toml",),
            suffixes=(".rs",),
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
        rs_files = iter_source_files(root, (".rs",), ignore_dirs)
        manifests = _discover_cargo_manifests(root, ignore_dirs)
        result = AdapterResult(language=self.language, detected=True, files_scanned=len(rs_files))

        for manifest in manifests:
            result.findings.extend(self._check_cargo_manifest(root, manifest))

        unsafe_sites = 0
        for path in rs_files:
            rel = path.relative_to(root).as_posix()
            is_test = _is_rust_non_prod_path(rel)
            raw = safe_read_text(path, root=root, max_bytes=MAX_SOURCE_FILE_BYTES)
            if raw is None:
                continue

            prod_raw = raw if is_test else _blank_cfg_test_modules(raw)
            structural = strip_c_comments(prod_raw, blank_strings=True, single_quote_strings=False)
            unsafe_sites += len(UNSAFE_ITEM_RE.findall(structural))

            if not is_test:
                result.findings.extend(self._scan_rs_source(rel, prod_raw, structural, cfg))

        result.notes.append(
            f"Rust workspace scanned ({len(manifests)} Cargo.toml manifest(s), {len(rs_files)} .rs file(s), {unsafe_sites} prod unsafe site(s))."
        )

        if with_clippy:
            self._run_cargo_clippy(root, result)
        if with_deps_audit:
            self._run_cargo_audit(root, result)
        return result

    def scan_file(
        self,
        root: pathlib.Path,
        file_path: pathlib.Path,
        cfg: dict[str, Any],
        *,
        no_external_sast: bool = False,
    ) -> AdapterResult | None:
        if file_path.name == "Cargo.toml":
            result = AdapterResult(language=self.language, detected=True, files_scanned=1)
            result.findings.extend(self._check_cargo_manifest(root, file_path))
            return result
        if file_path.suffix.lower() != ".rs":
            return None
        rel = file_path.relative_to(root).as_posix()
        result = AdapterResult(language=self.language, detected=True, files_scanned=1)
        is_test = _is_rust_non_prod_path(rel)
        raw = safe_read_text(file_path, root=root, max_bytes=MAX_SOURCE_FILE_BYTES)
        if raw is None:
            return result
        prod_raw = raw if is_test else _blank_cfg_test_modules(raw)
        structural = strip_c_comments(prod_raw, blank_strings=True, single_quote_strings=False)
        if not is_test:
            result.findings.extend(self._scan_rs_source(rel, prod_raw, structural, cfg))
        return result

    def _check_cargo_manifest(self, root: pathlib.Path, manifest: pathlib.Path) -> list[Finding]:
        findings: list[Finding] = []
        rel = manifest.relative_to(root).as_posix()
        raw = safe_read_text(manifest, root=root, max_bytes=MAX_CONFIG_FILE_BYTES, errors="strict")
        if raw is None:
            return findings
        try:
            data = tomllib.loads(raw)
        except tomllib.TOMLDecodeError:
            return findings

        dep_tables = [
            data.get("dependencies", {}),
            data.get("build-dependencies", {}),
            data.get("workspace", {}).get("dependencies", {}),
        ]
        for table in dep_tables:
            if not isinstance(table, dict):
                continue
            for crate, spec in table.items():
                if isinstance(spec, str) and spec.strip() == "*":
                    findings.append(
                        Finding(
                            rule_id="RS-SUPPLY-001",
                            severity="MEDIUM",
                            language=self.language,
                            path=rel,
                            line=1,
                            message=f"Wildcard '*' version constraint on crate '{crate}'.",
                            remediation="Pin an explicit SemVer requirement in Cargo.toml and commit Cargo.lock.",
                        )
                    )
                elif isinstance(spec, dict):
                    if str(spec.get("version", "")).strip() == "*":
                        findings.append(
                            Finding(
                                rule_id="RS-SUPPLY-001",
                                severity="MEDIUM",
                                language=self.language,
                                path=rel,
                                line=1,
                                message=f"Wildcard '*' version constraint on crate '{crate}'.",
                                remediation="Pin an explicit SemVer requirement in Cargo.toml.",
                            )
                        )
                    if "git" in spec and "rev" not in spec:
                        findings.append(
                            Finding(
                                rule_id="RS-SUPPLY-001",
                                severity="MEDIUM",
                                language=self.language,
                                path=rel,
                                line=1,
                                message=f"Git dependency '{crate}' is not pinned to an immutable 'rev' commit SHA.",
                                remediation="Specify `rev = \"<40-char-commit-sha>\"` on Cargo git dependencies.",
                            )
                        )
        return findings

    def _scan_rs_source(
        self,
        rel: str,
        prod_raw: str,
        structural: str,
        cfg: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        crypto_cfg = cfg["crypto"]
        approved_kdfs = list(crypto_cfg["approved_kdfs"])
        pw_kws = list(crypto_cfg["password_identifiers"])
        cmp_kws = list(crypto_cfg["secret_compare_identifiers"])

        is_build_rs = rel == "build.rs" or rel.endswith("/build.rs")
        uses_backtracking_regex_crate = "fancy_regex" in prod_raw or "pcre2" in prod_raw
        needs_no_comments = is_build_rs or uses_backtracking_regex_crate or "Command" in prod_raw
        no_comments = (
            strip_c_comments(prod_raw, blank_strings=False, single_quote_strings=False)
            if needs_no_comments
            else ""
        )
        nc_lines = no_comments.splitlines() if needs_no_comments else []
        cmd_aliases: set[str] = {"Command"}
        if is_build_rs:
            for nc_ln in nc_lines:
                if "use " in nc_ln and "Command" in nc_ln:
                    for am in RS_USE_COMMAND_ALIAS_RE.finditer(nc_ln):
                        cmd_aliases.add(am.group(1))
        raw_lines = prod_raw.splitlines()
        st_lines = structural.splitlines()
        rs_scopes = _compute_rs_fn_scopes(st_lines)

        for idx, st_line in enumerate(st_lines):
            lineno = idx + 1
            fn_scope = rs_scopes[idx] if idx < len(rs_scopes) else set()
            if uses_backtracking_regex_crate and idx < len(nc_lines) and "Regex" in nc_lines[idx]:
                for rm in RS_REGEX_NEW_RE.finditer(nc_lines[idx]):
                    pat = rm.group(1) or (rm.group(2) or "").replace("\\\\", "\\")
                    redos_msg = analyze_regex_redos(pat)
                    if redos_msg:
                        findings.append(
                            Finding(
                                rule_id="RS-DOS-001",
                                severity="HIGH",
                                language=self.language,
                                path=rel,
                                line=lineno,
                                message=f"ReDoS backtracking vulnerability (CWE-1333) in fancy_regex/pcre2 pattern: {redos_msg}",
                                remediation="Prefer Rust's linear-time `regex::Regex` crate, or remove nested/overlapping unbounded quantifiers.",
                            )
                        )
                        break

            # 0b. Shell command invocation (RS-EXEC-001) & TLS certificate bypass (RS-TLS-001)
            if idx < len(nc_lines) and "Command" in nc_lines[idx] and RS_SHELL_CMD_RE.search(nc_lines[idx]):
                cmd_window = "\n".join(nc_lines[idx : min(len(nc_lines), idx + 4)])
                if '"-c"' in cmd_window or '"/C"' in cmd_window or '"/c"' in cmd_window or '"-Command"' in cmd_window:
                    findings.append(
                        Finding(
                            rule_id="RS-EXEC-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=lineno,
                            message="Shell command invocation via `Command::new(shell)` with `-c`/`/C` enables command injection.",
                            remediation="Invoke the target binary directly with `Command::new(prog).args([...])` instead of through a shell.",
                        )
                    )

            # 0c. Cargo build.rs arbitrary execution / network / credential escape (RS-BUILD-001)
            if is_build_rs and idx < len(nc_lines):
                nc_line = nc_lines[idx]
                build_msg: str | None = None
                if any(alias in nc_line for alias in cmd_aliases):
                    nc_window = " ".join(nc_lines[idx : min(len(nc_lines), idx + 3)])
                    for cm in RS_BUILD_CMD_NEW_RE.finditer(nc_window):
                        if cm.start() >= len(nc_line):
                            break
                        alias_name = cm.group(1)
                        if alias_name not in cmd_aliases:
                            continue
                        lit_tool = cm.group(2)
                        dyn_arg = cm.group(3)
                        if lit_tool is not None:
                            tool_base = lit_tool.strip().rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
                            if tool_base in DANGEROUS_RS_BUILD_TOOLS:
                                build_msg = (
                                    f"Cargo `build.rs` invokes dangerous shell/network/package tool `{lit_tool}` via `{alias_name}::new()`."
                                )
                                break
                        elif dyn_arg is not None:
                            arg_tokens = {
                                tok.lower().replace("-", "_")
                                for tok in RS_IDENT_RE.findall(dyn_arg)
                            }
                            if not (arg_tokens & BENIGN_RS_BUILD_TOOL_TOKENS):
                                build_msg = (
                                    f"Cargo `build.rs` invokes dynamic/unverified executable via `{alias_name}::new()`."
                                )
                                break
                if build_msg is None and RS_BUILD_NET_RE.search(nc_line):
                    build_msg = "Cargo `build.rs` opens network socket or HTTP client during build."
                if build_msg is None and RS_BUILD_SENSITIVE_RE.search(nc_line):
                    build_msg = "Cargo `build.rs` accesses sensitive user credential path or secret token."
                if build_msg is not None:
                    findings.append(
                        Finding(
                            rule_id="RS-BUILD-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=lineno,
                            message=build_msg,
                            remediation="Keep `build.rs` deterministic and offline (`cc::Build`, `OUT_DIR`, `cargo:rerun-if-changed`) without shells, network I/O, or credential access.",
                        )
                    )

            if "danger_accept_invalid_" in st_line and RS_TLS_BYPASS_RE.search(st_line):
                findings.append(
                    Finding(
                        rule_id="RS-TLS-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message="TLS certificate or hostname verification disabled (`danger_accept_invalid_certs/hostnames(true)`).",
                        remediation="Remove `danger_accept_invalid_certs(true)` and trust a custom root CA certificate if needed.",
                    )
                )

            # 1. Undocumented unsafe blocks / impls (RS-UNSAFE-001; matches clippy::undocumented_unsafe_blocks)
            if UNSAFE_BLOCK_OR_IMPL_RE.search(st_line) and not _has_safety_comment(raw_lines, idx):
                findings.append(
                    Finding(
                        rule_id="RS-UNSAFE-001",
                        severity="MEDIUM",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message="Undocumented `unsafe` block/impl missing a preceding `// SAFETY:` invariant comment.",
                        remediation="Document why every precondition holds in a `// SAFETY: ...` comment (see clippy::undocumented_unsafe_blocks).",
                    )
                )

            # 2. Broken hashes (RS-CRYPTO-001)
            if RS_BROKEN_HASH_RE.search(st_line):
                findings.append(
                    Finding(
                        rule_id="RS-CRYPTO-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message="Broken cryptographic hash (MD4/MD5/SHA-1) invoked in Rust code.",
                        remediation="Use sha2::Sha256 or blake3 for integrity hashes, or argon2 / scrypt for passwords.",
                    )
                )

            # 3. Fast hash applied to password material (RS-CRYPTO-002)
            fm = RS_FAST_HASH_RE.search(st_line)
            if fm and "Hmac" not in st_line:
                stmt_window = _rs_stmt_window(st_lines, idx)
                idents = set(RS_IDENT_RE.findall(stmt_window)) | fn_scope
                if matches_normalized(idents, pw_kws):
                    kdfs = ", ".join(approved_kdfs[:4])
                    findings.append(
                        Finding(
                            rule_id="RS-CRYPTO-002",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=lineno,
                            message=f"Fast hash '{fm.group(1)}' applied to password material (Level 2 brute-forceable hash).",
                            remediation=f"Use a salted slow password KDF crate ({kdfs}, e.g. argon2::Argon2).",
                        )
                    )

            # 4. Timing-unsafe secret slice/token comparison (RS-AUTH-004) — O(N) operator-anchored scan
            if "==" in st_line or "!=" in st_line:
                for cm in RS_EQ_OP_RE.finditer(st_line):
                    lhs = RS_SPLIT_LEFT_RE.split(st_line[max(0, cm.start() - 120) : cm.start()])[-1].strip()
                    rhs = RS_SPLIT_RIGHT_RE.split(st_line[cm.end() : cm.end() + 120])[0].strip()
                    if not lhs or not rhs or rhs in ("None", "0", '""', 'b""') or lhs in ("None", "0"):
                        continue
                    if "::" in lhs or "::" in rhs:
                        continue
                    if ".len(" in lhs or ".len(" in rhs or ".is_empty(" in lhs or ".is_empty(" in rhs:
                        continue
                    if "signature." in lhs or "signature." in rhs:
                        continue
                    cmp_idents = (set(RS_IDENT_RE.findall(lhs)) | set(RS_IDENT_RE.findall(rhs))) - NON_SECRET_RS_SIGNATURE_FIELDS
                    if matches_normalized(cmp_idents, cmp_kws):
                        findings.append(
                            Finding(
                                rule_id="RS-AUTH-004",
                                severity="MEDIUM",
                                language=self.language,
                                path=rel,
                                line=lineno,
                                message="Direct '=='/'!=' comparison on secret/signature variable leaks timing side-channels.",
                                remediation="Compare secret slices in constant time via subtle::ConstantTimeEq (ct_eq) or ring::constant_time::verify_slices_are_equal.",
                            )
                        )
                        break

        return findings

    def _run_cargo_clippy(self, root: pathlib.Path, result: AdapterResult) -> None:
        cargo_bin = shutil.which("cargo")
        if not cargo_bin:
            result.notes.append("cargo clippy skipped (cargo not found on PATH).")
            return
        try:
            proc = subprocess.run(
                [
                    cargo_bin,
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--message-format=json",
                    "--",
                    "-W",
                    "clippy::undocumented_unsafe_blocks",
                    "-W",
                    "clippy::mem_forget",
                ],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=300,
            )
        except (OSError, subprocess.SubprocessError):
            result.notes.append("cargo clippy execution failed.")
            return

        seen = {(f.path, f.line) for f in result.findings}
        for raw_line in proc.stdout.splitlines():
            if not raw_line.strip():
                continue
            try:
                item = json.loads(raw_line)
            except json.JSONDecodeError:
                continue
            if item.get("reason") != "compiler-message":
                continue
            msg = item.get("message", {})
            code_obj = msg.get("code") or {}
            code = str(code_obj.get("code") or "")
            if not code.startswith("clippy::"):
                continue
            spans = msg.get("spans") or []
            primary = next((s for s in spans if s.get("is_primary")), spans[0] if spans else None)
            if not primary:
                continue
            rel = str(primary.get("file_name", "Cargo.toml"))
            line = int(primary.get("line_start", 1))
            if (rel, line) in seen:
                continue
            seen.add((rel, line))
            short_code = code.split("::", 1)[-1].upper()
            result.findings.append(
                Finding(
                    rule_id=f"RS-CLIPPY-{short_code}",
                    severity="MEDIUM",
                    language=self.language,
                    path=rel,
                    line=line,
                    message=str(msg.get("message", f"Clippy lint {code}")),
                    remediation=f"Resolve {code} reported by cargo clippy.",
                )
            )

    def _run_cargo_audit(self, root: pathlib.Path, result: AdapterResult) -> None:
        cargo_bin = shutil.which("cargo")
        if not cargo_bin or not is_confined_regular_file(root, root / "Cargo.lock"):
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
