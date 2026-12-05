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

from ai_sec_gate.adapters.base import (
    LanguageAdapter,
    has_repo_files,
    is_placeholder_secret,
    iter_source_files,
)
from ai_sec_gate.models import AdapterResult, Finding
from ai_sec_gate.redos import analyze_regex_redos
from ai_sec_gate.safety import (
    MAX_CONFIG_FILE_BYTES,
    MAX_SOURCE_FILE_BYTES,
    safe_read_text,
)

TOY_CIPHER_FN_HINTS = ("caesar", "cipher", "encrypt", "obfuscate", "rot13")
RE_CALL_NAMES = frozenset({"compile", "search", "match", "fullmatch", "sub", "subn", "split", "findall", "finditer"})
RE_ANCHORED_CALL_NAMES = frozenset({"match", "fullmatch"})
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
PATH_GUARD_ATTRS = frozenset({"is_relative_to", "commonpath", "basename"})
SSRF_GUARD_ATTRS = frozenset(
    {
        "urlparse",
        "urlsplit",
        "ipaddress",
        "ip_address",
        "is_private",
        "is_loopback",
        "allowed_hosts",
        "allowlist",
        "validate_url",
        "_validate_download_url",
        "is_safe_url",
    }
)
UNTRUSTED_URL_KEYWORDS = (
    "url",
    "uri",
    "endpoint",
    "webhook",
    "callback",
    "redirect",
    "host",
)
SUBPROCESS_CALL_NAMES = frozenset({"run", "Popen", "call", "check_call", "check_output"})
SHELL_EXECUTABLES = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
)
SHELL_COMMAND_FLAGS = frozenset({"-c", "/c", "-command", "-lc"})
HTTP_CLIENT_METHODS = frozenset({"get", "post", "put", "delete", "patch", "head", "options", "request"})
HTTP_TLS_METHODS = HTTP_CLIENT_METHODS | frozenset({"Client", "AsyncClient"})
SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})
ARCHIVE_RECEIVER_HINTS = ("tar", "tf", "zip", "zf", "archive", "arch", "pkg", "wheel", "whl", "bundle")
SAFE_TAR_FILTERS = frozenset({"data", "tar", "data_filter", "tar_filter"})
PY_SQL_VERB_RE = re.compile(
    r"\b(?:SELECT\s++.{1,120}?\bFROM\b|INSERT\s++INTO\b|UPDATE\s++[A-Za-z0-9_.\"`]+\s++SET\b|DELETE\s++FROM\b|DROP\s++TABLE\b|ALTER\s++TABLE\b)",
    re.IGNORECASE | re.DOTALL,
)
TEST_FIXTURE_RUFF_CODES = frozenset({"S105", "S106", "S107", "S108"})
BENIGN_S105_LITERALS = frozenset({"PASS", "PASSED", "FAIL", "FAILED", "SKIP", "SKIPPED", "OK", "NONE", "UNKNOWN"})
BENIGN_S106_KWARGS = frozenset({"token_type", "token_endpoint_auth_method", "grant_type"})
EXAMPLE_VAR_SUFFIXES = ("_example", "_placeholder", "_default", "_sample", "_template")
MIN_PBKDF2_ITERATIONS = 100_000


def _is_python_test_path(rel: str, name: str) -> bool:
    parts = rel.split("/")
    if any(seg in ("test", "tests") or seg.endswith(("_test", "_tests")) for seg in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith("_test.py")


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
        self.untrusted_path_keywords: list[str] = [k.lower() for k in crypto["untrusted_path_identifiers"]]
        self.secret_env_keywords: list[str] = [k.lower() for k in crypto["secret_env_identifiers"]]
        self.credential_constructors: set[str] = set(crypto["credential_constructors"])
        self.fn_scope_names: list[set[str]] = []
        self.fn_names: list[str] = []
        self.fn_has_path_guard: list[bool] = []
        self.fn_has_ssrf_guard: list[bool] = []
        self.assign_targets: list[set[str]] = []
        self.subprocess_aliases: set[str] = {"subprocess"}
        self.yaml_aliases: set[str] = {"yaml"}
        self.http_client_aliases: set[str] = {"requests", "httpx"}
        self.urlopen_funcs: set[str] = {"urlopen", "urlretrieve"}
        self.re_module_aliases: set[str] = set()
        self.re_direct_funcs: dict[str, str] = {}
        self.jwt_module_aliases: set[str] = {"jwt", "pyjwt"}
        self.jwt_decode_funcs: set[str] = set()
        self.torch_module_aliases: set[str] = {"torch"}
        self.torch_load_funcs: set[str] = set()
        self.unsafe_pickle_modules: set[str] = {"joblib", "cloudpickle", "dill"}
        self.unsafe_pickle_funcs: set[str] = set()
        self.os_module_aliases: set[str] = {"os"}
        self.os_environ_aliases: set[str] = set()
        self.os_path_aliases: set[str] = set()
        self.os_path_join_funcs: set[str] = set()
        self.os_getenv_funcs: set[str] = set()
        self.pathlib_classes: set[str] = {"Path", "PurePath", "PosixPath", "WindowsPath"}
        self.path_vars: set[str] = set()
        self.wildcard_origin_vars: set[str] = set()
        self.safe_const_rel_paths: set[str] = set()
        self.safe_const_urls: set[str] = set()
        self.walk_list_vars: set[str] = set()
        self.hash_module_aliases: set[str] = {"hashlib", "hashes"}
        self.imported_hash_funcs: set[str] = set()
        self.compiled_re_methods: dict[str, set[str]] = {}
        self.current_assign_var: list[str | None] = []
        self.uses_tarfile: bool = False
        self.uses_zipfile: bool = False
        self.findings: list[Finding] = []

    def visit_Module(self, node: ast.Module) -> None:
        # Pre-collect methods called on compiled regex variables so `PAT = re.compile(...)`
        # used exclusively with `.match()` / `.fullmatch()` is treated as start-anchored.
        for child in ast.walk(node):
            if (
                isinstance(child, ast.Call)
                and isinstance(child.func, ast.Attribute)
                and isinstance(child.func.value, ast.Name)
                and child.func.attr in RE_CALL_NAMES
            ):
                self.compiled_re_methods.setdefault(child.func.value.id, set()).add(child.func.attr)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name
            if alias.name == "re":
                self.re_module_aliases.add(bound)
            elif alias.name == "os":
                self.os_module_aliases.add(bound)
            elif alias.name in ("os.path", "posixpath") and alias.asname:
                self.os_path_aliases.add(alias.asname)
            elif alias.name in ("jwt", "pyjwt", "jose.jwt"):
                self.jwt_module_aliases.add(bound)
            elif alias.name == "torch":
                self.torch_module_aliases.add(bound)
            elif alias.name in ("joblib", "cloudpickle", "dill"):
                self.unsafe_pickle_modules.add(bound)
            elif alias.name == "subprocess":
                self.subprocess_aliases.add(bound)
            elif alias.name == "yaml":
                self.yaml_aliases.add(bound)
            elif alias.name == "tarfile":
                self.uses_tarfile = True
            elif alias.name == "zipfile":
                self.uses_zipfile = True
            elif alias.name in ("requests", "httpx"):
                self.http_client_aliases.add(bound)
            elif (
                alias.name in ("hashlib", "Crypto.Hash", "Cryptodome.Hash", "cryptography.hazmat.primitives.hashes")
                or alias.name.endswith((".hashes", ".Hash"))
            ):
                self.hash_module_aliases.add(bound.split(".")[-1])
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        if mod == "re":
            for alias in node.names:
                if alias.name in RE_CALL_NAMES:
                    self.re_direct_funcs[alias.asname or alias.name] = alias.name
        elif mod in ("jwt", "jose.jwt"):
            for alias in node.names:
                if alias.name == "decode":
                    self.jwt_decode_funcs.add(alias.asname or "decode")
        elif mod == "torch":
            for alias in node.names:
                if alias.name == "load":
                    self.torch_load_funcs.add(alias.asname or "load")
        elif mod in ("joblib", "cloudpickle", "dill"):
            for alias in node.names:
                if alias.name in ("load", "loads"):
                    self.unsafe_pickle_funcs.add(alias.asname or alias.name)
        elif mod in ("os.path", "posixpath"):
            for alias in node.names:
                if alias.name == "join":
                    self.os_path_join_funcs.add(alias.asname or "join")
        elif mod == "os":
            for alias in node.names:
                if alias.name == "getenv":
                    self.os_getenv_funcs.add(alias.asname or "getenv")
                elif alias.name == "environ":
                    self.os_environ_aliases.add(alias.asname or "environ")
                elif alias.name == "path":
                    self.os_path_aliases.add(alias.asname or "path")
        elif mod == "pathlib":
            for alias in node.names:
                if alias.name in ("Path", "PurePath", "PosixPath", "WindowsPath"):
                    self.pathlib_classes.add(alias.asname or alias.name)
        elif mod == "tarfile":
            self.uses_tarfile = True
        elif mod == "zipfile":
            self.uses_zipfile = True
        elif (
            mod in ("hashlib", "Crypto.Hash", "Cryptodome.Hash", "cryptography.hazmat.primitives.hashes")
            or mod.endswith((".hashes", ".Hash"))
        ):
            for alias in node.names:
                if alias.name.lower() in self.fast_hashes or alias.name.lower() in self.broken_hashes:
                    self.imported_hash_funcs.add(alias.asname or alias.name)
        elif mod in ("cryptography.hazmat.primitives", "Crypto", "Cryptodome"):
            for alias in node.names:
                if alias.name in ("hashes", "Hash"):
                    self.hash_module_aliases.add(alias.asname or alias.name)
        self.generic_visit(node)

    def _visit_fn(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        arg_names = {a.arg.lower() for a in node.args.args + node.args.kwonlyargs}
        arg_names.add(node.name.lower())
        has_guard = any(
            (isinstance(ch, ast.Attribute) and ch.attr in PATH_GUARD_ATTRS)
            or (isinstance(ch, ast.Name) and ch.id in PATH_GUARD_ATTRS)
            for ch in ast.walk(node)
        )
        has_ssrf_guard = any(
            (isinstance(ch, ast.Attribute) and ch.attr in SSRF_GUARD_ATTRS)
            or (isinstance(ch, ast.Name) and ch.id in SSRF_GUARD_ATTRS)
            for ch in ast.walk(node)
        )
        self.fn_scope_names.append(arg_names)
        self.fn_names.append(node.name.lower())
        self.fn_has_path_guard.append(has_guard)
        self.fn_has_ssrf_guard.append(has_ssrf_guard)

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
        self.fn_has_path_guard.pop()
        self.fn_has_ssrf_guard.pop()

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

    @staticmethod
    def _expr_has_wildcard_origin(expr: ast.expr) -> bool:
        return (isinstance(expr, ast.Constant) and expr.value == "*") or (
            isinstance(expr, (ast.List, ast.Tuple, ast.Set))
            and any(isinstance(el, ast.Constant) and el.value == "*" for el in expr.elts)
        )

    def _is_pathlib_expr(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Call) and _base_class_name(expr.func) in self.pathlib_classes:
            return True
        if isinstance(expr, ast.Name) and expr.id in self.path_vars:
            return True
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
            return self._is_pathlib_expr(expr.left)
        return False

    def visit_Assign(self, node: ast.Assign) -> None:
        if (
            not self.fn_scope_names
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
            and not node.value.value.startswith(("/", "\\"))
            and ".." not in node.value.value
        ):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.safe_const_rel_paths.add(t.id)
        if self._is_fixed_host_url_expr(node.value):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.safe_const_urls.add(t.id)
        if self._is_pathlib_expr(node.value):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.path_vars.add(t.id)
        if self._expr_has_wildcard_origin(node.value):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.wildcard_origin_vars.add(t.id)
        targets: set[str] = set()
        for t in node.targets:
            targets.update(_names_in_node(t))
        assigned_var = node.targets[0].id if (len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)) else None
        self.assign_targets.append(targets)
        self.current_assign_var.append(assigned_var)
        self.generic_visit(node)
        self.current_assign_var.pop()
        self.assign_targets.pop()

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if (
            not self.fn_scope_names
            and isinstance(node.target, ast.Name)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
            and not node.value.value.startswith(("/", "\\"))
            and ".." not in node.value.value
        ):
            self.safe_const_rel_paths.add(node.target.id)
        if node.value is not None and self._is_pathlib_expr(node.value) and isinstance(node.target, ast.Name):
            self.path_vars.add(node.target.id)
        assigned_var = node.target.id if isinstance(node.target, ast.Name) else None
        self.current_assign_var.append(assigned_var)
        self.generic_visit(node)
        self.current_assign_var.pop()

    def visit_For(self, node: ast.For) -> None:
        added_walk_lists: list[str] = []
        added_safe_paths: list[str] = []

        # `for root, dirs, files in os.walk(base):` -> `dirs` and `files` contain local entry names.
        is_os_walk = (
            isinstance(node.iter, ast.Call)
            and (
                (
                    isinstance(node.iter.func, ast.Attribute)
                    and node.iter.func.attr == "walk"
                    and isinstance(node.iter.func.value, ast.Name)
                    and node.iter.func.value.id in self.os_module_aliases
                )
                or (isinstance(node.iter.func, ast.Name) and node.iter.func.id == "walk")
            )
        )
        if is_os_walk and isinstance(node.target, (ast.Tuple, ast.List)) and len(node.target.elts) == 3:
            for elt in node.target.elts[1:]:
                if isinstance(elt, ast.Name) and elt.id != "_" and elt.id not in self.walk_list_vars:
                    self.walk_list_vars.add(elt.id)
                    added_walk_lists.append(elt.id)

        # `for filename in files:` (from os.walk) or `for filename in os.listdir(base):`
        is_os_listdir = (
            isinstance(node.iter, ast.Call)
            and (
                (
                    isinstance(node.iter.func, ast.Attribute)
                    and node.iter.func.attr == "listdir"
                    and isinstance(node.iter.func.value, ast.Name)
                    and node.iter.func.value.id in self.os_module_aliases
                )
                or (isinstance(node.iter.func, ast.Name) and node.iter.func.id == "listdir")
            )
        )
        is_walk_list_iter = isinstance(node.iter, ast.Name) and node.iter.id in self.walk_list_vars
        if (is_os_listdir or is_walk_list_iter) and isinstance(node.target, ast.Name):
            if node.target.id != "_" and node.target.id not in self.safe_const_rel_paths:
                self.safe_const_rel_paths.add(node.target.id)
                added_safe_paths.append(node.target.id)

        try:
            self.generic_visit(node)
        finally:
            for var in added_safe_paths:
                self.safe_const_rel_paths.discard(var)
            for var in added_walk_lists:
                self.walk_list_vars.discard(var)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if not self.is_test_file and isinstance(node.op, ast.Div) and self._is_pathlib_expr(node.left):
            if not (self.fn_has_path_guard and self.fn_has_path_guard[-1]):
                right = node.right
                is_safe_right = (
                    isinstance(right, ast.Constant)
                    or (isinstance(right, ast.Name) and right.id in self.safe_const_rel_paths)
                    or (isinstance(right, ast.Attribute) and right.attr == "name")
                    or (isinstance(right, ast.Call) and isinstance(right.func, ast.Attribute) and right.func.attr == "basename")
                )
                if not is_safe_right:
                    arg_idents = _names_in_node(right)
                    scope_idents = set(arg_idents)
                    if self.fn_scope_names:
                        scope_idents.update(self.fn_scope_names[-1])
                    if arg_idents and _matches_any(scope_idents, self.untrusted_path_keywords):
                        self.findings.append(
                            Finding(
                                rule_id="PY-PATH-001",
                                severity="HIGH",
                                language="python",
                                path=self.rel_path,
                                line=node.lineno,
                                message="`Path(base) / untrusted` discards the base directory if the right operand starts with `/` or `..`.",
                                remediation="Resolve with `(Path(base) / user_path).resolve()` and verify `.is_relative_to(Path(base).resolve())`.",
                            )
                        )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if not self.is_test_file:
            func_name = self._resolve_hash_call(node)
            if func_name:
                self._check_hash_call(node, func_name)
            regex_call = self._resolve_regex_pattern(node)
            if regex_call is not None:
                regex_pat, anchored_start, is_verbose = regex_call
                redos_msg = analyze_regex_redos(
                    regex_pat,
                    anchored_start=anchored_start,
                    verbose=is_verbose,
                )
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
            self._check_jwt_and_cors(node)
            self._check_ai_model_loading(node)
            self._check_os_path_join(node)
            self._check_archive_extraction(node)
            self._check_credential_fallbacks(node)
            self._check_weak_kdf_iterations(node)
            self._check_owasp_injection_tls_deser_ssrf(node)
        self.generic_visit(node)

    @staticmethod
    def _is_fixed_host_url_expr(expr: ast.AST) -> bool:
        """Return True if expr is a constant URL or f-string with a hardcoded scheme://host/ prefix."""
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return True
        if isinstance(expr, ast.JoinedStr) and expr.values:
            first = expr.values[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                s = first.value.strip().lower()
                if s.startswith(("https://", "http://")):
                    rest = s.split("://", 1)[1]
                    if "/" in rest and rest.split("/", 1)[0]:
                        return True
        return False

    @staticmethod
    def _string_fragments(expr: ast.AST) -> str:
        parts: list[str] = []
        for ch in ast.walk(expr):
            if isinstance(ch, ast.Constant) and isinstance(ch.value, str):
                parts.append(ch.value)
        return " ".join(parts)

    def _check_owasp_injection_tls_deser_ssrf(self, node: ast.Call) -> None:
        # 1. PY-EXEC-001: eval()/exec(), os.system()/os.popen(), subprocess.*(..., shell=True) with dynamic input
        if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
            if node.args and not isinstance(node.args[0], ast.Constant):
                self.findings.append(
                    Finding(
                        rule_id="PY-EXEC-001",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message=f"Dynamic code execution via `{node.func.id}()` (CWE-95 / OWASP A03 Injection).",
                        remediation="Use `ast.literal_eval()` for safe literal parsing or explicit dispatch tables instead of `eval()`/`exec()`.",
                    )
                )
                return
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.os_module_aliases
            and node.func.attr in ("system", "popen")
            and node.args
            and not isinstance(node.args[0], ast.Constant)
        ):
            self.findings.append(
                Finding(
                    rule_id="PY-EXEC-001",
                    severity="CRITICAL",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message=f"Dynamic shell command execution via `os.{node.func.attr}()` (CWE-78 command injection).",
                    remediation="Use `subprocess.run([...], shell=False)` with an explicit argument list instead of shell strings.",
                )
            )
            return
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.subprocess_aliases
            and node.func.attr in SUBPROCESS_CALL_NAMES
            and node.args
        ):
            has_shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if has_shell_true and not isinstance(node.args[0], ast.Constant):
                self.findings.append(
                    Finding(
                        rule_id="PY-EXEC-001",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message=f"`subprocess.{node.func.attr}(..., shell=True)` invoked with dynamic command (CWE-78 command injection).",
                        remediation="Pass an explicit argv list with `shell=False` (the default) to prevent shell metacharacter injection.",
                    )
                )
                return
            # Also catch list-form shell wrappers like `subprocess.run(["/bin/sh", "-c", dynamic_cmd])`
            first_arg = node.args[0]
            if isinstance(first_arg, (ast.List, ast.Tuple)) and len(first_arg.elts) >= 3:
                e0, e1, e2 = first_arg.elts[0], first_arg.elts[1], first_arg.elts[2]
                if (
                    isinstance(e0, ast.Constant)
                    and isinstance(e0.value, str)
                    and isinstance(e1, ast.Constant)
                    and isinstance(e1.value, str)
                    and not isinstance(e2, ast.Constant)
                ):
                    shell_base = e0.value.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
                    if shell_base in SHELL_EXECUTABLES and e1.value.lower() in SHELL_COMMAND_FLAGS:
                        self.findings.append(
                            Finding(
                                rule_id="PY-EXEC-001",
                                severity="CRITICAL",
                                language="python",
                                path=self.rel_path,
                                line=node.lineno,
                                message=f"`subprocess.{node.func.attr}([\"{e0.value}\", \"{e1.value}\", ...])` invokes a shell with a dynamic command (CWE-78 command injection).",
                                remediation="Invoke the target executable directly as an argv list without wrapping it in `sh -c`/`bash -c`/`cmd /c`.",
                            )
                        )
                        return

        # 2. PY-SQL-001: dynamic SQL formatting in .execute()/.executemany()/.raw()
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in ("execute", "executemany", "raw")
            and node.args
        ):
            q = node.args[0]
            is_dynamic_str = (
                isinstance(q, ast.JoinedStr)
                or (isinstance(q, ast.BinOp) and isinstance(q.op, (ast.Add, ast.Mod)))
                or (isinstance(q, ast.Call) and isinstance(q.func, ast.Attribute) and q.func.attr == "format")
            )
            if is_dynamic_str and PY_SQL_VERB_RE.search(self._string_fragments(q)):
                self.findings.append(
                    Finding(
                        rule_id="PY-SQL-001",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message=f"Dynamic SQL query passed to `.{node.func.attr}()` via string interpolation/concatenation (CWE-89 SQL injection).",
                        remediation="Use parameterized queries (e.g. `cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))`).",
                    )
                )
                return

        # 3. PY-TLS-001: TLS verification disabled (verify=False or ssl._create_unverified_context)
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "_create_unverified_context"
        ):
            self.findings.append(
                Finding(
                    rule_id="PY-TLS-001",
                    severity="CRITICAL",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message="Unverified SSL context created via `_create_unverified_context()` (CWE-295).",
                    remediation="Use `ssl.create_default_context()` with system or pinned CA certificates.",
                )
            )
            return
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in HTTP_TLS_METHODS
            and any(kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False for kw in node.keywords)
        ):
            self.findings.append(
                Finding(
                    rule_id="PY-TLS-001",
                    severity="CRITICAL",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message=f"TLS certificate verification disabled (`verify=False`) in `.{node.func.attr}()` (CWE-295).",
                    remediation="Remove `verify=False` or pass a trusted CA bundle path to `verify=`.",
                )
            )
            return

        # 4. PY-DESER-001: unsafe yaml.load() / yaml.unsafe_load()
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.yaml_aliases
            and node.func.attr in ("load", "unsafe_load")
        ):
            if node.func.attr == "unsafe_load":
                unsafe_yaml = True
            else:
                loader_expr = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)
                if loader_expr is None and len(node.args) >= 2:
                    loader_expr = node.args[1]
                loader_name = (
                    loader_expr.attr
                    if isinstance(loader_expr, ast.Attribute)
                    else (loader_expr.id if isinstance(loader_expr, ast.Name) else "")
                )
                unsafe_yaml = loader_name not in SAFE_YAML_LOADERS
            if unsafe_yaml:
                self.findings.append(
                    Finding(
                        rule_id="PY-DESER-001",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message=f"Unsafe YAML deserialization via `yaml.{node.func.attr}()` allows arbitrary Python object execution (CWE-502).",
                        remediation="Use `yaml.safe_load()` or `yaml.load(data, Loader=yaml.SafeLoader)`.",
                    )
                )
                return

        # 5. PY-SSRF-001: unvalidated user URL passed to HTTP client without allowlist / urlparse / ipaddress guard
        if not (self.fn_has_ssrf_guard and self.fn_has_ssrf_guard[-1]):
            is_http_req = (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in self.http_client_aliases
                and node.func.attr in HTTP_CLIENT_METHODS
            )
            is_urlopen = (
                (isinstance(node.func, ast.Attribute) and node.func.attr in self.urlopen_funcs)
                or (isinstance(node.func, ast.Name) and node.func.id in self.urlopen_funcs)
            )
            if (is_http_req or is_urlopen) and node.args:
                url_arg = node.args[0]
                is_safe_url = (
                    self._is_fixed_host_url_expr(url_arg)
                    or (isinstance(url_arg, ast.Name) and url_arg.id in self.safe_const_urls)
                    or (
                        is_urlopen
                        and isinstance(url_arg, ast.Call)
                        and _base_class_name(url_arg.func) == "Request"
                        and bool(url_arg.args)
                        and (
                            self._is_fixed_host_url_expr(url_arg.args[0])
                            or (isinstance(url_arg.args[0], ast.Name) and url_arg.args[0].id in self.safe_const_urls)
                        )
                    )
                )
                if not is_safe_url:
                    url_idents = _names_in_node(url_arg)
                    if is_urlopen or (url_idents and _matches_any(url_idents, list(UNTRUSTED_URL_KEYWORDS))):
                        self.findings.append(
                            Finding(
                                rule_id="PY-SSRF-001",
                                severity="HIGH",
                                language="python",
                                path=self.rel_path,
                                line=node.lineno,
                                message="Outbound HTTP request uses unvalidated dynamic URL without host allowlist or private-IP check (CWE-918 SSRF).",
                                remediation="Parse with `urllib.parse.urlparse()`, restrict scheme to `https`, check host against an allowlist, and block private/loopback IPs via `ipaddress`.",
                            )
                        )

    def _is_env_lookup_for_secret(self, node: ast.AST) -> str | None:
        """Return secret env var name if `node` is `os.getenv(KEY)` / `os.environ.get(KEY)`."""
        if not isinstance(node, ast.Call) or not node.args:
            return None
        if not (isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            return None
        is_os_getenv = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "getenv"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.os_module_aliases
        ) or (isinstance(node.func, ast.Name) and node.func.id in self.os_getenv_funcs)
        is_environ_get = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and (
                (
                    isinstance(node.func.value, ast.Attribute)
                    and node.func.value.attr == "environ"
                    and isinstance(node.func.value.value, ast.Name)
                    and node.func.value.value.id in self.os_module_aliases
                )
                or (isinstance(node.func.value, ast.Name) and node.func.value.id in self.os_environ_aliases)
            )
        )
        if not (is_os_getenv or is_environ_get):
            return None
        env_key = node.args[0].value
        if _matches_any({env_key.lower()}, self.secret_env_keywords):
            return env_key
        return None

    def _check_credential_fallbacks(self, node: ast.Call) -> None:
        # 1. os.getenv("SECRET_PASSWORD", "literal") / os.environ.get("API_TOKEN", "literal")
        env_key = self._is_env_lookup_for_secret(node)
        if env_key is not None:
            default_expr: ast.expr | None = node.args[1] if len(node.args) >= 2 else None
            if default_expr is None:
                for kw in node.keywords:
                    if kw.arg == "default":
                        default_expr = kw.value
                        break
            if (
                isinstance(default_expr, ast.Constant)
                and isinstance(default_expr.value, str)
                and not is_placeholder_secret(default_expr.value)
            ):
                self.findings.append(
                    Finding(
                        rule_id="PY-CRED-001",
                        severity="HIGH",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message=f"Hardcoded secret fallback literal in env lookup for '{env_key}'.",
                        remediation="Remove the literal default (use `os.environ[...]` or default to `None` / `''` and fail fast when unset).",
                    )
                )
            return

        # 2. Positional credential constructors: Credentials("admin", "password"), BasicAuth("u", "p")
        ctor_name = _base_class_name(node.func)
        if (
            ctor_name in self.credential_constructors
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
            and not is_placeholder_secret(node.args[1].value)
        ):
            self.findings.append(
                Finding(
                    rule_id="PY-CRED-001",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message=f"Hardcoded positional secret literal passed to `{ctor_name}(...)`.",
                    remediation="Load credentials from environment variables or a secret manager rather than hardcoding literals.",
                )
            )

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        if not self.is_test_file and isinstance(node.op, ast.Or) and len(node.values) >= 2:
            env_key: str | None = None
            for val in node.values:
                if env_key is None:
                    env_key = self._is_env_lookup_for_secret(val)
                elif (
                    isinstance(val, ast.Constant)
                    and isinstance(val.value, str)
                    and not is_placeholder_secret(val.value)
                ):
                    self.findings.append(
                        Finding(
                            rule_id="PY-CRED-001",
                            severity="HIGH",
                            language="python",
                            path=self.rel_path,
                            line=node.lineno,
                            message=f"Hardcoded secret `or` fallback literal for env var '{env_key}'.",
                            remediation="Fail fast when required secret environment variables are unset instead of falling back to a hardcoded string.",
                        )
                    )
                    break
        self.generic_visit(node)

    def _check_jwt_and_cors(self, node: ast.Call) -> None:
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        # 1. PY-AUTH-005: JWT signature verification disabled or alg="none"
        is_jwt_decode = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "decode"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.jwt_module_aliases
        ) or (isinstance(node.func, ast.Name) and node.func.id in self.jwt_decode_funcs)

        if is_jwt_decode:
            verify_off = isinstance(kw_map.get("verify"), ast.Constant) and kw_map["verify"].value is False
            opts = kw_map.get("options")
            if isinstance(opts, ast.Dict):
                for k, v in zip(opts.keys, opts.values, strict=False):
                    if (
                        isinstance(k, ast.Constant)
                        and k.value == "verify_signature"
                        and isinstance(v, ast.Constant)
                        and v.value is False
                    ):
                        verify_off = True
            algs = kw_map.get("algorithms")
            alg_none = False
            if isinstance(algs, (ast.List, ast.Tuple, ast.Set)):
                alg_none = any(
                    isinstance(el, ast.Constant) and isinstance(el.value, str) and el.value.lower() == "none"
                    for el in algs.elts
                )
            if verify_off or alg_none:
                self.findings.append(
                    Finding(
                        rule_id="PY-AUTH-005",
                        severity="HIGH",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message="JWT signature verification disabled (`verify_signature=False` / `algorithms=['none']`).",
                        remediation="Always verify JWT cryptographic signatures against an explicit non-'none' algorithm allowlist.",
                    )
                )

        # 2. PY-NET-001: Credentialed wildcard CORS
        cred_kw = kw_map.get("allow_credentials") or kw_map.get("supports_credentials")
        origins_kw = kw_map.get("allow_origins") or kw_map.get("origins")
        if isinstance(cred_kw, ast.Constant) and cred_kw.value is True and origins_kw is not None:
            has_wildcard = self._expr_has_wildcard_origin(origins_kw) or (
                isinstance(origins_kw, ast.Name) and origins_kw.id in self.wildcard_origin_vars
            )
            if has_wildcard:
                self.findings.append(
                    Finding(
                        rule_id="PY-NET-001",
                        severity="HIGH",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message="Wildcard CORS origin ('*') combined with allow_credentials=True.",
                        remediation="Specify an explicit origin allowlist when enabling CORS credentials.",
                    )
                )

    def _check_ai_model_loading(self, node: ast.Call) -> None:
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        # 1. PY-AI-001: HuggingFace trust_remote_code=True without 40-char commit SHA revision
        trc = kw_map.get("trust_remote_code")
        if isinstance(trc, ast.Constant) and trc.value is True:
            rev = kw_map.get("revision")
            pinned_sha = (
                isinstance(rev, ast.Constant)
                and isinstance(rev.value, str)
                and bool(SHA40_RE.fullmatch(rev.value))
            )
            if not pinned_sha:
                self.findings.append(
                    Finding(
                        rule_id="PY-AI-001",
                        severity="HIGH",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message="`trust_remote_code=True` used without pinning `revision` to an immutable 40-char commit SHA.",
                        remediation="Set `trust_remote_code=False` or pin `revision='<40-char-commit-sha>'` to prevent remote code execution.",
                    )
                )

        # 2. PY-AI-002: torch.load() without weights_only=True, or joblib/cloudpickle/dill load (arbitrary pickle RCE)
        is_torch_load = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "load"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.torch_module_aliases
        ) or (isinstance(node.func, ast.Name) and node.func.id in self.torch_load_funcs)

        if is_torch_load:
            wo = kw_map.get("weights_only")
            if not (isinstance(wo, ast.Constant) and wo.value is True):
                self.findings.append(
                    Finding(
                        rule_id="PY-AI-002",
                        severity="HIGH",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message="`torch.load()` invoked without `weights_only=True` enables arbitrary pickle code execution.",
                        remediation="Use `safetensors` or pass `weights_only=True` to `torch.load()`.",
                    )
                )
            return

        is_unsafe_pickle_load = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in ("load", "loads")
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.unsafe_pickle_modules
        ) or (isinstance(node.func, ast.Name) and node.func.id in self.unsafe_pickle_funcs)
        if is_unsafe_pickle_load:
            loader_label = ast.unparse(node.func) if hasattr(ast, "unparse") else "pickle.load"
            self.findings.append(
                Finding(
                    rule_id="PY-AI-002",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message=f"`{loader_label}()` deserializes arbitrary pickle objects and enables remote code execution.",
                    remediation="Use safe serialization formats (safetensors, ONNX, JSON, skops) instead of pickle-based loaders.",
                )
            )

    def _check_os_path_join(self, node: ast.Call) -> None:
        if len(node.args) < 2:
            return
        is_osp_join = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "join"
            and (
                (
                    isinstance(node.func.value, ast.Attribute)
                    and node.func.value.attr == "path"
                    and isinstance(node.func.value.value, ast.Name)
                    and node.func.value.value.id in self.os_module_aliases
                )
                or (isinstance(node.func.value, ast.Name) and node.func.value.id in self.os_path_aliases)
            )
        ) or (isinstance(node.func, ast.Name) and node.func.id in self.os_path_join_funcs)

        if not is_osp_join:
            return
        if self.fn_has_path_guard and self.fn_has_path_guard[-1]:
            return

        tail_args = node.args[1:]
        if all(isinstance(a, ast.Constant) for a in tail_args):
            return

        arg_idents: set[str] = set()
        for a in tail_args:
            if isinstance(a, ast.Constant):
                continue
            if isinstance(a, ast.Name) and a.id in self.safe_const_rel_paths:
                continue
            if isinstance(a, ast.Call) and isinstance(a.func, ast.Attribute) and a.func.attr == "basename":
                continue
            arg_idents.update(_names_in_node(a))

        if not arg_idents:
            return
        scope_idents = set(arg_idents)
        if self.fn_scope_names:
            scope_idents.update(self.fn_scope_names[-1])

        if _matches_any(scope_idents, self.untrusted_path_keywords):
            self.findings.append(
                Finding(
                    rule_id="PY-PATH-001",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message="`os.path.join()` discards the base directory if an untrusted path argument starts with `/` or `..`.",
                    remediation="Resolve with `pathlib.Path(base, user_path).resolve()` and verify `.is_relative_to(base.resolve())`.",
                )
            )

    def _check_archive_extraction(self, node: ast.Call) -> None:
        """Detect unsafe tarfile/zipfile extractall()/extract() without filter='data' or path confinement (PY-ARCHIVE-001)."""
        if not (self.uses_tarfile or self.uses_zipfile):
            return
        if not (isinstance(node.func, ast.Attribute) and node.func.attr in ("extractall", "extract")):
            return
        if self.fn_has_path_guard and self.fn_has_path_guard[-1]:
            return

        # For `.extract(...)` (more generic name than `.extractall`), require an archive-like receiver name.
        if node.func.attr == "extract":
            recv_names = _names_in_node(node.func.value)
            if not any(any(h in nm for h in ARCHIVE_RECEIVER_HINTS) for nm in recv_names):
                return

        # Check for Python 3.12+ safe `filter="data"` / `filter="tar"` / `tarfile.data_filter`
        filter_expr = next((kw.value for kw in node.keywords if kw.arg == "filter"), None)
        if filter_expr is not None:
            if isinstance(filter_expr, ast.Constant) and isinstance(filter_expr.value, str):
                if filter_expr.value.lower() in SAFE_TAR_FILTERS:
                    return
            elif _base_class_name(filter_expr) in SAFE_TAR_FILTERS:
                return

        self.findings.append(
            Finding(
                rule_id="PY-ARCHIVE-001",
                severity="HIGH",
                language="python",
                path=self.rel_path,
                line=node.lineno,
                message=f"Unsafe archive `.{node.func.attr}()` without `filter='data'` or path confinement enables Zip/Tar Slip (CWE-22).",
                remediation="Pass `filter='data'` to `tarfile.extractall()` or validate every member's `.resolve().is_relative_to(dest.resolve())` and reject symlinks before writing.",
            )
        )

    def _is_compiled_re_anchored_only(self) -> bool:
        if not self.current_assign_var:
            return False
        var = self.current_assign_var[-1]
        if not var:
            return False
        used = self.compiled_re_methods.get(var)
        return bool(used) and used.issubset(RE_ANCHORED_CALL_NAMES)

    @classmethod
    def _expr_has_verbose_flag(cls, expr: ast.expr | None) -> bool:
        if expr is None:
            return False
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            return cls._expr_has_verbose_flag(expr.left) or cls._expr_has_verbose_flag(expr.right)
        if isinstance(expr, ast.Attribute) and expr.attr in ("VERBOSE", "X"):
            return True
        return isinstance(expr, ast.Name) and expr.id in ("VERBOSE", "X")

    @classmethod
    def _call_has_verbose_flag(cls, node: ast.Call, fn_name: str) -> bool:
        for kw in node.keywords:
            if kw.arg == "flags":
                return cls._expr_has_verbose_flag(kw.value)
        pos_map = {
            "compile": 1,
            "search": 2,
            "match": 2,
            "fullmatch": 2,
            "findall": 2,
            "finditer": 2,
            "split": 3,
            "sub": 4,
            "subn": 4,
        }
        idx = pos_map.get(fn_name)
        if idx is not None and len(node.args) > idx:
            return cls._expr_has_verbose_flag(node.args[idx])
        return False

    def _resolve_regex_pattern(self, node: ast.Call) -> tuple[str, bool, bool] | None:
        if not node.args or not (isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            return None
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.re_module_aliases
            and node.func.attr in RE_CALL_NAMES
        ):
            fn_name = node.func.attr
            anchored = fn_name in RE_ANCHORED_CALL_NAMES or (
                fn_name == "compile" and self._is_compiled_re_anchored_only()
            )
            return node.args[0].value, anchored, self._call_has_verbose_flag(node, fn_name)
        if isinstance(node.func, ast.Name) and node.func.id in self.re_direct_funcs:
            orig_name = self.re_direct_funcs[node.func.id]
            anchored = orig_name in RE_ANCHORED_CALL_NAMES or (
                orig_name == "compile" and self._is_compiled_re_anchored_only()
            )
            return node.args[0].value, anchored, self._call_has_verbose_flag(node, orig_name)
        return None

    def _check_weak_kdf_iterations(self, node: ast.Call) -> None:
        fn_name = _base_class_name(node.func)
        if fn_name != "pbkdf2_hmac":
            return
        iters_expr: ast.expr | None = node.args[3] if len(node.args) >= 4 else None
        if iters_expr is None:
            for kw in node.keywords:
                if kw.arg == "iterations":
                    iters_expr = kw.value
                    break
        if isinstance(iters_expr, ast.Constant) and isinstance(iters_expr.value, int) and iters_expr.value < MIN_PBKDF2_ITERATIONS:
            self.findings.append(
                Finding(
                    rule_id="PY-CRYPTO-002",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message=f"`pbkdf2_hmac()` configured with weak iteration count ({iters_expr.value} < {MIN_PBKDF2_ITERATIONS}).",
                    remediation="Use >= 600,000 PBKDF2-HMAC-SHA256 iterations (OWASP) or prefer argon2 / scrypt.",
                )
            )

    def _is_hash_receiver(self, expr: ast.expr) -> bool:
        recv = ""
        if isinstance(expr, ast.Name):
            recv = expr.id
        elif isinstance(expr, ast.Attribute):
            recv = expr.attr
        if not recv:
            return False
        recv_low = recv.lower()
        return recv in self.hash_module_aliases or "hash" in recv_low or "crypto" in recv_low

    def _resolve_hash_call(self, node: ast.Call) -> str | None:
        # Matches hashlib.sha256(...), hashes.MD5(), sha256(...), or hashlib.new("md5", ...)
        # Avoids flagging uppercase AST constructors like `exp.MD5(...)` on non-crypto receivers.
        if isinstance(node.func, ast.Attribute):
            raw_attr = node.func.attr
            attr = raw_attr.lower()
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "hmac":
                return None
            is_hash_recv = self._is_hash_receiver(node.func.value)
            if attr in self.fast_hashes:
                if raw_attr.islower() or is_hash_recv:
                    return attr
                return None
            if attr == "new" and is_hash_recv:
                alg_expr: ast.expr | None = node.args[0] if node.args else None
                if alg_expr is None:
                    for kw in node.keywords:
                        if kw.arg == "name":
                            alg_expr = kw.value
                            break
                if isinstance(alg_expr, ast.Constant) and isinstance(alg_expr.value, str):
                    alg = alg_expr.value.lower().replace("-", "_")
                    if alg in self.fast_hashes or alg in self.broken_hashes:
                        return alg
        elif isinstance(node.func, ast.Name):
            raw_name = node.func.id
            name = raw_name.lower()
            if name in self.fast_hashes:
                if raw_name.islower() or raw_name in self.imported_hash_funcs:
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

    @staticmethod
    def _value_names_excluding_call_funcs(expr: ast.AST) -> set[str]:
        """Collect variable names in `expr` without treating helper function call names (e.g. `digest(...)`) as secret vars."""
        call_func_ids: set[int] = set()
        for child in ast.walk(expr):
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                call_func_ids.add(id(child.func))
        return {
            n.id.lower()
            for n in ast.walk(expr)
            if isinstance(n, ast.Name) and id(n) not in call_func_ids
        }

    def visit_Compare(self, node: ast.Compare) -> None:
        if not self.is_test_file:
            operands: list[ast.expr] = [node.left, *node.comparators]
            for idx, op in enumerate(node.ops):
                if not isinstance(op, (ast.Eq, ast.NotEq)):
                    continue
                lhs_expr = operands[idx]
                rhs_expr = operands[idx + 1]
                if (isinstance(rhs_expr, ast.Constant) and rhs_expr.value in (None, "", b"")) or (
                    isinstance(lhs_expr, ast.Constant) and lhs_expr.value in (None, "", b"")
                ):
                    continue
                lhs_names = self._value_names_excluding_call_funcs(lhs_expr)
                rhs_names = self._value_names_excluding_call_funcs(rhs_expr)
                all_names = lhs_names | rhs_names
                if any(nm.endswith(EXAMPLE_VAR_SUFFIXES) for nm in all_names):
                    continue
                if _matches_any(all_names, self.secret_cmp_keywords):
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
                    break
        self.generic_visit(node)


PRECOMMIT_RUFF_RE = re.compile(r"^[ \t]*+-[ \t]*+id:[ \t]*+ruff(?:-check)?\b", re.MULTILINE)


def _base_class_name(expr: ast.expr) -> str | None:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return None


def _parse_cached_ast(
    file_path: pathlib.Path,
    ast_cache: dict[pathlib.Path, ast.Module | None],
    *,
    root: pathlib.Path | None = None,
) -> ast.Module | None:
    if file_path not in ast_cache:
        src = safe_read_text(file_path, root=root, max_bytes=MAX_SOURCE_FILE_BYTES)
        if src is None:
            ast_cache[file_path] = None
        else:
            try:
                ast_cache[file_path] = ast.parse(src, filename=str(file_path))
            except (SyntaxError, ValueError, RecursionError):
                ast_cache[file_path] = None
    return ast_cache[file_path]


def _is_benign_ruff_password_fp(
    file_path: pathlib.Path,
    line: int,
    code: str,
    ast_cache: dict[pathlib.Path, ast.Module | None],
) -> bool:
    """Filter classic Bandit S105/S106/S107 false positives (status enums like 'PASS', self-named env constants, OAuth metadata args)."""
    tree = _parse_cached_ast(file_path, ast_cache)
    if tree is None:
        return False

    for node in ast.walk(tree):
        end_line = getattr(node, "end_lineno", None) or getattr(node, "lineno", 0)
        start_line = getattr(node, "lineno", 0)
        if not (start_line <= line <= end_line):
            continue
        if code == "S105" and isinstance(node, (ast.Assign, ast.AnnAssign)):
            val = node.value
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                sval = val.value.strip()
                if sval.upper() in BENIGN_S105_LITERALS:
                    return True
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, ast.Name) and t.id == sval:
                        return True
        if code == "S106" and isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg in BENIGN_S106_KWARGS:
                    return True
        if code == "S107" and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            all_args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
            if any(a.arg in BENIGN_S106_KWARGS for a in all_args):
                return True
    return False


def _is_safe_yaml_loader_s506(
    file_path: pathlib.Path,
    line: int,
    ast_cache: dict[pathlib.Path, ast.Module | None],
) -> bool:
    """Return True if a Ruff S506 finding uses BaseLoader/CBaseLoader or a same-file SafeLoader subclass."""
    tree = _parse_cached_ast(file_path, ast_cache)
    if tree is None:
        return False

    safe_loaders = set(SAFE_YAML_LOADERS)
    classes = [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]
    for _ in range(5):
        added = False
        for cls in classes:
            if cls.name not in safe_loaders and any(_base_class_name(b) in safe_loaders for b in cls.bases):
                safe_loaders.add(cls.name)
                added = True
        if not added:
            break

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        end_line = node.end_lineno or node.lineno
        if not (node.lineno <= line <= end_line):
            continue
        fn_name = _base_class_name(node.func)
        if fn_name not in ("load", "load_all"):
            continue
        loader_expr: ast.expr | None = None
        for kw in node.keywords:
            if kw.arg == "Loader":
                loader_expr = kw.value
                break
        if loader_expr is None and len(node.args) >= 2:
            loader_expr = node.args[1]
        if loader_expr is not None and _base_class_name(loader_expr) in safe_loaders:
            return True
    return False


def _has_s_rule(selected: Any) -> bool:
    if not isinstance(selected, list):
        return False
    return any(rule == "ALL" or str(rule).startswith("S") for rule in selected)


def _ruff_s_wired_in_precommit(root: pathlib.Path) -> bool:
    """Return True if .pre-commit-config.yaml runs ruff-check and Ruff config selects 'S'."""
    pc_text = safe_read_text(root / ".pre-commit-config.yaml", root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
    if pc_text is None or not PRECOMMIT_RUFF_RE.search(pc_text):
        return False

    ruff_raw = safe_read_text(root / "ruff.toml", root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
    if ruff_raw is not None:
        try:
            data = tomllib.loads(ruff_raw)
            if _has_s_rule(data.get("lint", {}).get("select")) or _has_s_rule(data.get("select")):
                return True
        except tomllib.TOMLDecodeError:
            pass

    pyp_raw = safe_read_text(root / "pyproject.toml", root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
    if pyp_raw is not None:
        try:
            data = tomllib.loads(pyp_raw)
            ruff_cfg = data.get("tool", {}).get("ruff", {})
            if _has_s_rule(ruff_cfg.get("lint", {}).get("select")) or _has_s_rule(ruff_cfg.get("select")):
                return True
        except tomllib.TOMLDecodeError:
            pass

    return False


class PythonAdapter(LanguageAdapter):
    language = "python"

    def detect(self, root: pathlib.Path) -> bool:
        return has_repo_files(
            root,
            filenames=("pyproject.toml", "setup.py"),
            suffixes=(".py",),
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
        py_files = iter_source_files(root, (".py",), ignore_dirs)
        result = AdapterResult(language=self.language, detected=True, files_scanned=len(py_files))

        for path in py_files:
            rel = path.relative_to(root).as_posix()
            is_test = _is_python_test_path(rel, path.name)
            source = safe_read_text(path, root=root, max_bytes=MAX_SOURCE_FILE_BYTES)
            if source is None:
                continue
            try:
                tree = ast.parse(source, filename=rel)
                visitor = _SecurityASTVisitor(rel, cfg, is_test_file=is_test)
                visitor.visit(tree)
            except (SyntaxError, ValueError, RecursionError):
                continue
            result.findings.extend(visitor.findings)

        if no_external_sast:
            result.notes.append("External ruff S-scan skipped (--no-external-sast).")
        elif not _ruff_s_wired_in_precommit(root) and py_files:
            self._run_ruff_bandit(root, py_files, result)

        if with_deps_audit:
            self._run_pip_audit(root, result)
        return result

    def scan_file(
        self,
        root: pathlib.Path,
        file_path: pathlib.Path,
        cfg: dict[str, Any],
        *,
        no_external_sast: bool = False,
    ) -> AdapterResult | None:
        if file_path.suffix.lower() != ".py":
            return None
        rel = file_path.relative_to(root).as_posix()
        is_test = _is_python_test_path(rel, file_path.name)
        result = AdapterResult(language=self.language, detected=True, files_scanned=1)
        source = safe_read_text(file_path, root=root, max_bytes=MAX_SOURCE_FILE_BYTES)
        if source is None:
            return result
        try:
            tree = ast.parse(source, filename=rel)
            visitor = _SecurityASTVisitor(rel, cfg, is_test_file=is_test)
            visitor.visit(tree)
        except (SyntaxError, ValueError, RecursionError):
            return result
        result.findings.extend(visitor.findings)
        if not no_external_sast and not _ruff_s_wired_in_precommit(root):
            self._run_ruff_bandit(root, [file_path], result)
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
        items: list[dict[str, Any]] = []
        batch_size = 200
        for start in range(0, len(rel_targets), batch_size):
            batch = rel_targets[start : start + batch_size]
            try:
                proc = subprocess.run(
                    [
                        ruff_bin,
                        "check",
                        "--isolated",
                        "--no-cache",
                        "--select",
                        "S",
                        "--ignore",
                        "S101,S603,S607",
                        "--output-format",
                        "json",
                        "--",
                        *batch,
                    ],
                    cwd=root,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                batch_items = json.loads(proc.stdout) if proc.stdout.strip() else []
                if isinstance(batch_items, list):
                    items.extend(batch_items)
            except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
                result.notes.append("ruff S-rule scan failed to parse output.")
                return

        seen_lines = {(f.path, f.line) for f in result.findings}
        ast_cache: dict[pathlib.Path, ast.Module | None] = {}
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
            if code in TEST_FIXTURE_RUFF_CODES and _is_python_test_path(rel, pathlib.Path(rel).name):
                continue
            if code == "S506" and _is_safe_yaml_loader_s506(root / rel, line, ast_cache):
                continue
            if code in ("S105", "S106", "S107") and _is_benign_ruff_password_fp(root / rel, line, code, ast_cache):
                continue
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
        venv_dir = root / ".venv"
        venv_py = venv_dir / "bin" / "python"
        if not (uv_bin and uvx_bin and not venv_dir.is_symlink() and venv_py.is_file()):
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

        merged_vulns: dict[tuple[str, str, str], list[str]] = {}
        for dep in data.get("dependencies", []):
            dep_name = str(dep.get("name", ""))
            dep_ver = str(dep.get("version", ""))
            for vuln in dep.get("vulns", []):
                vid = str(vuln.get("id", "CVE-UNKNOWN"))
                key = (dep_name, dep_ver, vid)
                fixes = merged_vulns.setdefault(key, [])
                for fv in vuln.get("fix_versions", []):
                    fv_str = str(fv)
                    if fv_str and fv_str not in fixes:
                        fixes.append(fv_str)

        for (dep_name, dep_ver, vid), fixes in merged_vulns.items():
            fix_vers = ", ".join(fixes) or "latest patched release"
            result.findings.append(
                Finding(
                    rule_id=f"PY-DEP-{vid}",
                    severity="HIGH",
                    language="python",
                    path="pyproject.toml",
                    line=1,
                    message=f"Vulnerable dependency {dep_name}=={dep_ver} ({vid}).",
                    remediation=f"Upgrade {dep_name} to {fix_vers}.",
                )
            )
