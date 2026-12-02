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
RE_ANCHORED_CALL_NAMES = frozenset({"match", "fullmatch"})
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
PATH_GUARD_ATTRS = frozenset({"is_relative_to", "commonpath", "basename"})
TEST_FIXTURE_RUFF_CODES = frozenset({"S105", "S106", "S107", "S108"})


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
        self.assign_targets: list[set[str]] = []
        self.re_module_aliases: set[str] = set()
        self.re_direct_funcs: dict[str, str] = {}
        self.jwt_decode_funcs: set[str] = set()
        self.torch_load_funcs: set[str] = set()
        self.os_path_join_funcs: set[str] = set()
        self.os_getenv_funcs: set[str] = set()
        self.safe_const_rel_paths: set[str] = set()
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
                    self.re_direct_funcs[alias.asname or alias.name] = alias.name
        elif node.module in ("jwt", "jose.jwt"):
            for alias in node.names:
                if alias.name == "decode":
                    self.jwt_decode_funcs.add(alias.asname or "decode")
        elif node.module == "torch":
            for alias in node.names:
                if alias.name == "load":
                    self.torch_load_funcs.add(alias.asname or "load")
        elif node.module in ("os.path", "posixpath"):
            for alias in node.names:
                if alias.name == "join":
                    self.os_path_join_funcs.add(alias.asname or "join")
        elif node.module == "os":
            for alias in node.names:
                if alias.name == "getenv":
                    self.os_getenv_funcs.add(alias.asname or "getenv")
        self.generic_visit(node)

    def _visit_fn(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        arg_names = {a.arg.lower() for a in node.args.args + node.args.kwonlyargs}
        arg_names.add(node.name.lower())
        has_guard = any(
            (isinstance(ch, ast.Attribute) and ch.attr in PATH_GUARD_ATTRS)
            or (isinstance(ch, ast.Name) and ch.id in PATH_GUARD_ATTRS)
            for ch in ast.walk(node)
        )
        self.fn_scope_names.append(arg_names)
        self.fn_names.append(node.name.lower())
        self.fn_has_path_guard.append(has_guard)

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
        targets: set[str] = set()
        for t in node.targets:
            targets.update(_names_in_node(t))
        self.assign_targets.append(targets)
        self.generic_visit(node)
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
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if not self.is_test_file:
            func_name = self._resolve_hash_call(node)
            if func_name:
                self._check_hash_call(node, func_name)
            regex_call = self._resolve_regex_pattern(node)
            if regex_call is not None:
                regex_pat, anchored_start = regex_call
                redos_msg = analyze_regex_redos(regex_pat, anchored_start=anchored_start)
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
            self._check_credential_fallbacks(node)
        self.generic_visit(node)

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
            and node.func.value.id == "os"
        ) or (isinstance(node.func, ast.Name) and node.func.id in self.os_getenv_funcs)
        is_environ_get = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == "environ"
            and isinstance(node.func.value.value, ast.Name)
            and node.func.value.value.id == "os"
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
            if isinstance(default_expr, ast.Constant) and isinstance(default_expr.value, str) and default_expr.value.strip():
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
            and node.args[1].value.strip()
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
                elif isinstance(val, ast.Constant) and isinstance(val.value, str) and val.value.strip():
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
            and node.func.value.id in ("jwt", "pyjwt")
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
            has_wildcard = (isinstance(origins_kw, ast.Constant) and origins_kw.value == "*") or (
                isinstance(origins_kw, (ast.List, ast.Tuple, ast.Set))
                and any(isinstance(el, ast.Constant) and el.value == "*" for el in origins_kw.elts)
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

        # 2. PY-AI-002: torch.load() without weights_only=True (arbitrary pickle RCE)
        is_torch_load = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "load"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "torch"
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

    def _check_os_path_join(self, node: ast.Call) -> None:
        if len(node.args) < 2:
            return
        is_osp_join = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "join"
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == "path"
            and isinstance(node.func.value.value, ast.Name)
            and node.func.value.value.id == "os"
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

    def _resolve_regex_pattern(self, node: ast.Call) -> tuple[str, bool] | None:
        if not node.args or not (isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            return None
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.re_module_aliases
            and node.func.attr in RE_CALL_NAMES
        ):
            return node.args[0].value, node.func.attr in RE_ANCHORED_CALL_NAMES
        if isinstance(node.func, ast.Name) and node.func.id in self.re_direct_funcs:
            orig_name = self.re_direct_funcs[node.func.id]
            return node.args[0].value, orig_name in RE_ANCHORED_CALL_NAMES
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
SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})


def _base_class_name(expr: ast.expr) -> str | None:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return None


def _is_safe_yaml_loader_s506(
    file_path: pathlib.Path,
    line: int,
    ast_cache: dict[pathlib.Path, ast.Module | None],
) -> bool:
    """Return True if a Ruff S506 finding uses BaseLoader/CBaseLoader or a same-file SafeLoader subclass."""
    if file_path not in ast_cache:
        try:
            ast_cache[file_path] = ast.parse(
                file_path.read_text(encoding="utf-8", errors="ignore"),
                filename=str(file_path),
            )
        except (OSError, SyntaxError):
            ast_cache[file_path] = None
    tree = ast_cache[file_path]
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
            is_test = _is_python_test_path(rel, path.name)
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
