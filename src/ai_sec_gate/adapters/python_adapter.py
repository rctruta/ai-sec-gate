"""Python security adapter: semantic crypto/auth AST analyzer + ruff S / pip-audit."""
from __future__ import annotations

import ast
import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import tomllib
from typing import Any

from ai_sec_gate.adapters.base import LanguageAdapter, iter_source_files
from ai_sec_gate.models import AdapterResult, Finding
from ai_sec_gate.redos import analyze_regex_redos

TOY_CIPHER_FN_HINTS = ("caesar", "cipher", "encrypt", "obfuscate", "rot13")
RE_CALL_NAMES = frozenset({"compile", "search", "match", "fullmatch", "sub", "subn", "split", "findall", "finditer"})


def _names_in_node(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            names.add(child.id.lower())
        elif isinstance(child, ast.Attribute):
            names.add(child.attr.lower())
        elif isinstance(child, ast.Constant) and isinstance(child.value, (str, bytes)):
            val = child.value.decode("utf-8", errors="ignore") if isinstance(child.value, bytes) else child.value
            names.add(val.lower())
    return names


def _matches_any(identifiers: set[str], keywords: list[str]) -> bool:
    return any(kw in ident for ident in identifiers for kw in keywords)


def _has_usedforsecurity_false(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
            return True
    return False


class _SecurityASTVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str, cfg: dict[str, Any], *, is_test_file: bool) -> None:
        self.rel_path = rel_path
        self.is_test_file = is_test_file
        crypto = cfg["crypto"]
        self.fast_hashes: set[str] = {h.lower() for h in crypto["fast_hashes"]}
        self.broken_hashes: set[str] = {h.lower() for h in crypto["broken_hashes"]}
        self.approved_kdfs: list[str] = list(crypto["approved_kdfs"])
        self.pw_keywords: list[str] = [k.lower() for k in crypto["password_identifiers"]]
        self.secret_cmp_keywords: list[str] = [k.lower() for k in crypto["secret_compare_identifiers"]]
        self.fn_scope_names: list[set[str]] = []
        self.fn_names: list[str] = []
        self.assign_targets: list[set[str]] = []
        self.re_module_aliases: set[str] = set()
        self.re_direct_funcs: set[str] = set()
        self.findings: list[Finding] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name == "re":
                self.re_module_aliases.add(alias.asname or "re")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "re":
            for alias in node.names:
                if alias.name in RE_CALL_NAMES:
                    self.re_direct_funcs.add(alias.asname or alias.name)
        self.generic_visit(node)

    def _visit_fn(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        arg_names = {a.arg.lower() for a in node.args.args + node.args.kwonlyargs}
        arg_names.add(node.name.lower())
        self.fn_scope_names.append(arg_names)
        self.fn_names.append(node.name.lower())

        if not self.is_test_file and self._looks_like_toy_cipher(node, arg_names):
            self.findings.append(
                Finding(
                    rule_id="PY-CRYPTO-003",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message=f"Toy character-shift/XOR cipher detected in '{node.name}()' (Level 1 broken encryption).",
                    remediation="Use authenticated encryption (e.g. cryptography.fernet.Fernet or AESGCM) or a salted KDF for passwords.",
                )
            )

        self.generic_visit(node)
        self.fn_scope_names.pop()
        self.fn_names.pop()

    visit_FunctionDef = _visit_fn
    visit_AsyncFunctionDef = _visit_fn

    def _looks_like_toy_cipher(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        arg_names: set[str],
    ) -> bool:
        fn_hint = any(h in node.name.lower() for h in TOY_CIPHER_FN_HINTS) or _matches_any(
            arg_names, self.pw_keywords
        )
        if not fn_hint:
            return False
        has_ord = False
        has_mod_or_xor = False
        for child in ast.walk(node):
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Name) and child.func.id == "ord":
                has_ord = True
            if isinstance(child, ast.BinOp) and isinstance(child.op, (ast.Mod, ast.BitXor)):
                has_mod_or_xor = True
        return has_ord and has_mod_or_xor

    def visit_Assign(self, node: ast.Assign) -> None:
        targets: set[str] = set()
        for t in node.targets:
            targets.update(_names_in_node(t))
        self.assign_targets.append(targets)
        self.generic_visit(node)
        self.assign_targets.pop()

    def visit_Call(self, node: ast.Call) -> None:
        if not self.is_test_file:
            func_name = self._resolve_hash_call(node)
            if func_name:
                self._check_hash_call(node, func_name)
            regex_pat = self._resolve_regex_pattern(node)
            if regex_pat is not None:
                redos_msg = analyze_regex_redos(regex_pat)
                if redos_msg:
                    self.findings.append(
                        Finding(
                            rule_id="PY-DOS-001",
                            severity="HIGH",
                            language="python",
                            path=self.rel_path,
                            line=node.lineno,
                            message=f"ReDoS backtracking vulnerability (CWE-1333) in regex: {redos_msg}",
                            remediation="Anchor with `^`/`\\b`, require non-overlapping delimiters inside repeated groups, or use Python 3.11+ possessive quantifiers (`*+`, `++`).",
                        )
                    )
        self.generic_visit(node)

    def _resolve_regex_pattern(self, node: ast.Call) -> str | None:
        if not node.args or not (isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            return None
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.re_module_aliases
            and node.func.attr in RE_CALL_NAMES
        ):
            return node.args[0].value
        if isinstance(node.func, ast.Name) and node.func.id in self.re_direct_funcs:
            return node.args[0].value
        return None

    def _resolve_hash_call(self, node: ast.Call) -> str | None:
        # Matches hashlib.sha256(...), sha256(...), or hashlib.new("sha256", ...)
        if isinstance(node.func, ast.Attribute):
            attr = node.func.attr.lower()
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "hmac":
                return None
            if attr in self.fast_hashes:
                return attr
            if attr == "new" and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                alg = node.args[0].value.lower().replace("-", "_")
                if alg in self.fast_hashes or alg in self.broken_hashes:
                    return alg
        elif isinstance(node.func, ast.Name):
            name = node.func.id.lower()
            if name in self.fast_hashes:
                return name
        return None

    def _check_hash_call(self, node: ast.Call, alg: str) -> None:
        if alg in self.broken_hashes and not _has_usedforsecurity_false(node):
            self.findings.append(
                Finding(
                    rule_id="PY-CRYPTO-001",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message=f"Broken cryptographic hash '{alg}' used without usedforsecurity=False.",
                    remediation="Use sha256/blake2b for integrity checksums, or scrypt/bcrypt/argon2 for passwords.",
                )
            )
            return

        call_names = set()
        for arg in node.args:
            call_names.update(_names_in_node(arg))
        scope_names = set(call_names)
        if self.fn_scope_names:
            scope_names.update(self.fn_scope_names[-1])
        if self.assign_targets:
            scope_names.update(self.assign_targets[-1])

        if _matches_any(scope_names, self.pw_keywords):
            kdfs = ", ".join(self.approved_kdfs[:4])
            self.findings.append(
                Finding(
                    rule_id="PY-CRYPTO-002",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message=f"Fast hash '{alg}' applied to password material (Level 2 brute-forceable hash).",
                    remediation=f"Use a salted, slow password KDF ({kdfs}) and test that hashing the same password twice yields distinct digests.",
                )
            )

    def visit_Compare(self, node: ast.Compare) -> None:
        if not self.is_test_file and len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            right = node.comparators[0]
            if not (isinstance(right, ast.Constant) and right.value in (None, "", b"")):
                lhs_names = {n.id.lower() for n in ast.walk(node.left) if isinstance(n, ast.Name)}
                rhs_names = {n.id.lower() for n in ast.walk(right) if isinstance(n, ast.Name)}
                if _matches_any(lhs_names | rhs_names, self.secret_cmp_keywords):
                    self.findings.append(
                        Finding(
                            rule_id="PY-AUTH-004",
                            severity="MEDIUM",
                            language="python",
                            path=self.rel_path,
                            line=node.lineno,
                            message="Direct '=='/'!=' comparison on secret/digest variable leaks timing side-channels.",
                            remediation="Compare digests, signatures, and tokens with hmac.compare_digest(a, b).",
                        )
                    )
        self.generic_visit(node)


PRECOMMIT_RUFF_RE = re.compile(r"^[ \t]*+-[ \t]*+id:[ \t]*+ruff(?:-check)?\b", re.MULTILINE)


def _has_s_rule(selected: Any) -> bool:
    if not isinstance(selected, list):
        return False
    return any(rule == "ALL" or str(rule).startswith("S") for rule in selected)


def _ruff_s_wired_in_precommit(root: pathlib.Path) -> bool:
    """Return True if .pre-commit-config.yaml runs ruff-check and Ruff config selects 'S'."""
    pre_commit = root / ".pre-commit-config.yaml"
    if not pre_commit.is_file():
        return False
    try:
        pc_text = pre_commit.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    if not PRECOMMIT_RUFF_RE.search(pc_text):
        return False

    ruff_toml = root / "ruff.toml"
    if ruff_toml.is_file():
        try:
            data = tomllib.loads(ruff_toml.read_text(encoding="utf-8"))
            if _has_s_rule(data.get("lint", {}).get("select")) or _has_s_rule(data.get("select")):
                return True
        except (OSError, tomllib.TOMLDecodeError):
            pass

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            ruff_cfg = data.get("tool", {}).get("ruff", {})
            if _has_s_rule(ruff_cfg.get("lint", {}).get("select")) or _has_s_rule(ruff_cfg.get("select")):
                return True
        except (OSError, tomllib.TOMLDecodeError):
            pass

    return False


class PythonAdapter(LanguageAdapter):
    language = "python"

    def detect(self, root: pathlib.Path) -> bool:
        if (root / "pyproject.toml").is_file() or (root / "setup.py").is_file():
            return True
        return any(root.glob("*.py")) or any((root / "src").glob("**/*.py"))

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
        py_files = iter_source_files(root, (".py",), ignore_dirs)
        result = AdapterResult(language=self.language, detected=True, files_scanned=len(py_files))

        for path in py_files:
            rel = path.relative_to(root).as_posix()
            is_test = rel.startswith("tests/") or "/tests/" in rel or path.name.startswith("test_")
            try:
                source = path.read_text(encoding="utf-8", errors="ignore")
                tree = ast.parse(source, filename=rel)
            except (OSError, SyntaxError):
                continue
            visitor = _SecurityASTVisitor(rel, cfg, is_test_file=is_test)
            visitor.visit(tree)
            result.findings.extend(visitor.findings)

        if no_external_sast:
            result.notes.append("External ruff S-scan skipped (--no-external-sast).")
        elif _ruff_s_wired_in_precommit(root):
            result.notes.append("External ruff S-scan skipped (already enforced via ruff-check + 'S' in pre-commit).")
        elif py_files:
            self._run_ruff_bandit(root, py_files, result)

        if with_deps_audit:
            self._run_pip_audit(root, result)
        return result

    def _run_ruff_bandit(
        self,
        root: pathlib.Path,
        py_files: list[pathlib.Path],
        result: AdapterResult,
    ) -> None:
        ruff_bin = shutil.which("ruff")
        if not ruff_bin:
            result.notes.append("ruff not found on PATH; external S-rule scan skipped.")
            return
        rel_targets = [p.relative_to(root).as_posix() for p in py_files]
        try:
            proc = subprocess.run(
                [ruff_bin, "check", "--select", "S", "--ignore", "S101,S603,S607", "--output-format", "json", "--", *rel_targets],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=60,
            )
            items = json.loads(proc.stdout) if proc.stdout.strip() else []
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            result.notes.append("ruff S-rule scan failed to parse output.")
            return

        seen_lines = {(f.path, f.line) for f in result.findings}
        for item in items:
            raw_file = item.get("filename", "")
            try:
                rel = pathlib.Path(raw_file).resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                rel = raw_file
            line = int(item.get("location", {}).get("row", 1))
            if (rel, line) in seen_lines:
                continue
            code = item.get("code") or "RUFF-S"
            result.findings.append(
                Finding(
                    rule_id=f"RUFF-{code}",
                    severity="MEDIUM",
                    language="python",
                    path=rel,
                    line=line,
                    message=item.get("message", "Ruff Bandit security finding"),
                    remediation="Resolve the insecure construct flagged by Ruff flake8-bandit.",
                )
            )

    def _run_pip_audit(self, root: pathlib.Path, result: AdapterResult) -> None:
        uv_bin = shutil.which("uv")
        uvx_bin = shutil.which("uvx")
        venv_py = root / ".venv" / "bin" / "python"
        if not (uv_bin and uvx_bin and venv_py.is_file()):
            result.notes.append("pip-audit skipped (requires uv, uvx, and target .venv).")
            return

        req_path: pathlib.Path | None = None
        try:
            frozen = subprocess.run(
                [uv_bin, "pip", "freeze", "--exclude-editable", "--python", str(venv_py)],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if frozen.returncode != 0:
                err_msg = (frozen.stderr or frozen.stdout).strip()[:200]
                result.findings.append(
                    Finding(
                        rule_id="PY-DEP-AUDIT-ERR",
                        severity="HIGH",
                        language="python",
                        path="pyproject.toml",
                        line=1,
                        message=f"uv pip freeze failed: {err_msg or 'non-zero exit'}.",
                        remediation="Inspect target .venv and `uv pip freeze` output.",
                    )
                )
                return

            pinned_reqs = [
                ln
                for ln in frozen.stdout.splitlines()
                if ln.strip() and not ln.lstrip().startswith(("#", "-e ")) and " @ file://" not in ln
            ]
            if not pinned_reqs:
                result.notes.append("pip-audit: 0 third-party packages installed in .venv.")
                return

            with tempfile.NamedTemporaryFile(
                mode="w",
                prefix="ai-sec-gate-reqs-",
                suffix=".txt",
                encoding="utf-8",
                delete=False,
            ) as tmp_req:
                tmp_req.write("\n".join(pinned_reqs) + "\n")
                req_path = pathlib.Path(tmp_req.name)

            audit = subprocess.run(
                [uvx_bin, "pip-audit", "--no-deps", "--disable-pip", "--format", "json", "-r", str(req_path)],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=120,
            )
            data = json.loads(audit.stdout) if audit.stdout.strip() else {}
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            result.findings.append(
                Finding(
                    rule_id="PY-DEP-AUDIT-ERR",
                    severity="HIGH",
                    language="python",
                    path="pyproject.toml",
                    line=1,
                    message=f"pip-audit failed to execute or returned invalid JSON ({exc}).",
                    remediation="Ensure uvx and network/advisory DB access are available when running --with-deps-audit.",
                )
            )
            return
        finally:
            if req_path is not None and req_path.exists():
                req_path.unlink(missing_ok=True)

        if audit.returncode != 0 and "dependencies" not in data:
            err_tail = (audit.stderr or audit.stdout).strip()[:240]
            result.findings.append(
                Finding(
                    rule_id="PY-DEP-AUDIT-ERR",
                    severity="HIGH",
                    language="python",
                    path="pyproject.toml",
                    line=1,
                    message=f"pip-audit exited {audit.returncode} without results: {err_tail}",
                    remediation="Inspect `uv pip freeze` and `uvx pip-audit` output for environment errors.",
                )
            )
            return

        for dep in data.get("dependencies", []):
            for vuln in dep.get("vulns", []):
                vid = vuln.get("id", "CVE-UNKNOWN")
                fix_vers = ", ".join(vuln.get("fix_versions", [])) or "latest patched release"
                result.findings.append(
                    Finding(
                        rule_id=f"PY-DEP-{vid}",
                        severity="HIGH",
                        language="python",
                        path="pyproject.toml",
                        line=1,
                        message=f"Vulnerable dependency {dep.get('name')}=={dep.get('version')} ({vid}).",
                        remediation=f"Upgrade {dep.get('name')} to {fix_vers}.",
                    )
                )
