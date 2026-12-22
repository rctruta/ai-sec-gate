"""Python security adapter: semantic crypto/auth AST analyzer + ruff S / pip-audit."""
from __future__ import annotations

import ast
from collections.abc import Iterator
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
# CodeQL `py/path-injection` recognizes `.is_relative_to()`, `basename`, and explicit
# `.startswith(root + os.sep)` checks — NOT `os.path.commonpath()`.
PATH_GUARD_ATTRS = frozenset({"is_relative_to", "basename"})
URL_DOMAIN_LITERAL_RE = re.compile(
    r"^(?:https?://)?(?:[a-z0-9-]++\.)++(?:com|org|net|io|ai|dev|edu|gov|co|app)/?$",
    re.IGNORECASE,
)
UNSAFE_SSH_HOST_POLICIES = frozenset({"AutoAddPolicy", "WarningPolicy"})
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
SETUP_CMDCLASS_BASES = frozenset(
    {"install", "develop", "egg_info", "build_py", "sdist", "bdist_wheel", "bdist_egg"}
)
SETUP_DANGEROUS_CALLS = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "os.system",
        "os.popen",
        "os.execl",
        "os.execle",
        "os.execlp",
        "os.execlpe",
        "os.execv",
        "os.execve",
        "os.execvp",
        "os.execvpe",
        "os.spawnl",
        "os.spawnle",
        "os.spawnlp",
        "os.spawnlpe",
        "os.spawnv",
        "os.spawnve",
        "os.spawnvp",
        "os.spawnvpe",
        "builtins.eval",
        "builtins.exec",
        "builtins.__import__",
        "urllib.request.urlopen",
        "urllib.request.urlretrieve",
        "ctypes.CDLL",
        "ctypes.WinDLL",
        "ctypes.OleDLL",
        "ctypes.PyDLL",
        "ctypes.cdll.LoadLibrary",
        "ctypes.windll.LoadLibrary",
        "socket.create_connection",
        "socket.socket",
    }
)
SETUP_BENIGN_CMDCLASS_CALLS = frozenset({"super", "print", "announce", "info", "debug", "warn"})
CTYPES_LOADERS = frozenset(
    {
        "ctypes.CDLL",
        "ctypes.WinDLL",
        "ctypes.OleDLL",
        "ctypes.PyDLL",
        "ctypes.cdll.LoadLibrary",
        "ctypes.windll.LoadLibrary",
        "ctypes.oledll.LoadLibrary",
        "ctypes.pydll.LoadLibrary",
    }
)
CTYPES_SUBSCRIPT_LOADERS = frozenset({"ctypes.cdll", "ctypes.windll", "ctypes.oledll", "ctypes.pydll"})
UNSAFE_DL_PATH_PREFIXES = ("/" + "tmp/", "/" + "var/tmp/", "./", "../")
CTYPES_EXEC_METHODS = frozenset(
    {
        "system",
        "popen",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "execl",
        "execlp",
        "execle",
        "WinExec",
        "ShellExecuteA",
        "ShellExecuteW",
    }
)
OS_ENV_SUBPROCESS_CALLS = frozenset({"os.execve", "os.execvpe", "os.spawnve", "os.spawnvpe"})
ENV_RISKY_TOOLS = frozenset(
    {
        "git",
        "make",
        "cmake",
        "npm",
        "yarn",
        "pnpm",
        "pip",
        "pip3",
        "uv",
        "uvx",
        "cargo",
        "docker",
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "python",
        "python2",
        "python3",
        "node",
        "npx",
        "bun",
        "bunx",
    }
)
ENV_UNTRUSTED_ARG_HINTS = (
    "repo",
    "url",
    "target",
    "path",
    "dir",
    "cmd",
    "input",
    "user",
    "pr",
    "branch",
    "ref",
    "pkg",
    "workspace",
)
TOCTOU_STAT_METHODS = frozenset({"exists", "is_file", "is_dir"})
TOCTOU_OS_PATH_CHECKS = frozenset(
    {
        "os.path.exists",
        "os.path.isfile",
        "os.path.isdir",
        "posixpath.exists",
        "posixpath.isfile",
        "posixpath.isdir",
    }
)
TOCTOU_USE_METHODS = frozenset({"open", "read_text", "read_bytes", "write_text", "write_bytes"})
TOCTOU_SHUTIL_COPIES = frozenset({"shutil.copy", "shutil.copy2", "shutil.copyfile"})
TOCTOU_SAFE_ATTRS = frozenset({"O_NOFOLLOW", "lstat", "safe_read_text", "safe_read_bytes"})
DNS_RESOLVE_CALLS = frozenset({"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex"})
SSRF_IP_CHECK_ATTRS = frozenset(
    {
        "is_private",
        "is_loopback",
        "is_link_local",
        "is_reserved",
        "is_multicast",
        "ip_address",
        "ip_network",
        "getaddrinfo",
        "gethostbyname",
        "gethostbyname_ex",
    }
)
SSRF_ALLOWLIST_HINTS = ("allowed_hosts", "allowlist", "allowed_domains", "trusted_hosts", "host_allowlist")
HTTP_SESSION_CTORS = {
    "requests.Session": "requests",
    "requests.session": "requests",
    "httpx.Client": "httpx",
    "httpx.AsyncClient": "httpx",
    "aiohttp.ClientSession": "aiohttp",
}
JINJA_ENV_CTORS = frozenset(
    {
        "jinja2.Environment",
        "jinja2.nativetypes.NativeEnvironment",
        "jinja2.sandbox.SandboxedEnvironment",
    }
)


def _is_python_test_path(rel: str, name: str) -> bool:
    parts = rel.split("/")
    if any(seg in ("test", "tests") or seg.endswith(("_test", "_tests")) for seg in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith("_test.py")


def _iter_scope_nodes(root: ast.AST) -> Iterator[ast.AST]:
    """Yield AST nodes within `root`'s lexical scope without descending into nested defs/classes."""
    stack: list[ast.AST] = list(ast.iter_child_nodes(root))
    while stack:
        cur = stack.pop()
        yield cur
        if not isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            stack.extend(ast.iter_child_nodes(cur))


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
        self.uses_jinja2: bool = False
        self.symbol_aliases: dict[str, str] = {
            "eval": "builtins.eval",
            "exec": "builtins.exec",
            "__import__": "builtins.__import__",
            "open": "builtins.open",
            "dict": "builtins.dict",
            "getattr": "builtins.getattr",
            "builtins": "builtins",
        }
        self.var_provenance: dict[str, set[str]] = {}
        self.var_provenance_val: dict[str, set[str]] = {}
        self.env_taint_vars: set[str] = set()
        self.jinja_env_vars: set[str] = set()
        self.jinja_from_string_funcs: set[str] = set()
        self.ctypes_handle_vars: set[str] = set()
        self.http_session_vars: dict[str, str] = {}
        self.toctou_var_aliases: dict[str, str] = {}
        self.toctou_checked_targets: set[str] = set()
        self.fn_has_toctou_safe: list[bool] = []
        self.fn_has_dns_check: list[bool] = []
        self.fn_has_peer_or_pinned_conn: list[bool] = []
        self.fn_has_ssrf_ip_or_scheme_check: list[bool] = []
        self.fn_has_ssrf_allowlist: list[bool] = []
        self._pythonapi_flagged_lines: set[int] = set()
        self._setup_py_flagged_lines: set[int] = set()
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
        if not self.is_test_file and (self.rel_path == "setup.py" or self.rel_path.endswith("/setup.py")):
            self._analyze_setup_py(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self.symbol_aliases[alias.asname] = alias.name
            else:
                top = alias.name.split(".", 1)[0]
                self.symbol_aliases[top] = top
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
            elif alias.name == "jinja2" or alias.name.startswith("jinja2."):
                self.uses_jinja2 = True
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
        if mod and node.level == 0:
            for alias in node.names:
                if alias.name != "*":
                    self.symbol_aliases[alias.asname or alias.name] = f"{mod}.{alias.name}"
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
        elif mod == "jinja2" or mod.startswith("jinja2."):
            self.uses_jinja2 = True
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

    def _resolve_expr_symbol(self, expr: ast.AST, aliases: dict[str, str] | None = None) -> str | None:
        sym_map = self.symbol_aliases if aliases is None else aliases
        if isinstance(expr, ast.Name):
            return sym_map.get(expr.id)
        if isinstance(expr, ast.Attribute):
            base = self._resolve_expr_symbol(expr.value, sym_map)
            if base:
                return f"{base}.{expr.attr}"
            return None
        if isinstance(expr, ast.Call):
            fn_sym = self._resolve_expr_symbol(expr.func, sym_map)
            if (
                fn_sym == "builtins.getattr"
                and len(expr.args) >= 2
                and isinstance(expr.args[1], ast.Constant)
                and isinstance(expr.args[1].value, str)
            ):
                obj_sym = self._resolve_expr_symbol(expr.args[0], sym_map)
                if obj_sym:
                    return f"{obj_sym}.{expr.args[1].value}"
            return None
        if isinstance(expr, ast.Subscript):
            sl = expr.slice
            base = self._resolve_expr_symbol(expr.value, sym_map)
            if base in CTYPES_SUBSCRIPT_LOADERS:
                if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                    return f"{base}.{sl.value}"
                return f"{base}.<dynamic>"
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                if isinstance(expr.value, ast.Name) and expr.value.id == "__builtins__":
                    return f"builtins.{sl.value}"
                if isinstance(expr.value, ast.Attribute) and expr.value.attr == "__dict__":
                    dict_base = self._resolve_expr_symbol(expr.value.value, sym_map)
                    if dict_base:
                        return f"{dict_base}.{sl.value}"
        return None

    def _resolve_call_target(self, node: ast.Call, aliases: dict[str, str] | None = None) -> str | None:
        return self._resolve_expr_symbol(node.func, aliases)

    def _resolve_http_client_pkg(self, node: ast.Call) -> str | None:
        """Resolve an outbound HTTP call to 'requests', 'httpx', 'aiohttp', or 'urllib', including chained sessions."""
        target = self._resolve_call_target(node)
        if target and "." in target:
            mod_head, method_leaf = target.split(".", 1)[0], target.rsplit(".", 1)[1]
            if mod_head in ("requests", "httpx", "aiohttp") and method_leaf in HTTP_CLIENT_METHODS:
                return mod_head
            if target in ("urllib.request.urlopen", "urllib.request.urlretrieve"):
                return "urllib"
        if isinstance(node.func, ast.Attribute):
            if node.func.attr in HTTP_CLIENT_METHODS:
                recv = node.func.value
                if isinstance(recv, ast.Name):
                    if recv.id in self.http_session_vars:
                        return self.http_session_vars[recv.id]
                    if recv.id in self.http_client_aliases:
                        low = recv.id.lower()
                        if "httpx" in low:
                            return "httpx"
                        if "aiohttp" in low:
                            return "aiohttp"
                        return "requests"
                elif isinstance(recv, ast.Call):
                    ctor_sym = self._resolve_call_target(recv)
                    if ctor_sym in HTTP_SESSION_CTORS:
                        return HTTP_SESSION_CTORS[ctor_sym]
            elif node.func.attr in self.urlopen_funcs:
                return "urllib"
        elif isinstance(node.func, ast.Name) and node.func.id in self.urlopen_funcs:
            return "urllib"
        return None

    def _expr_provenance(self, expr: ast.AST, *, exclude_call_funcs: bool = False) -> set[str]:
        if exclude_call_funcs:
            base_names = self._value_names_excluding_call_funcs(expr)
            prov_map = self.var_provenance_val
        else:
            base_names = _names_in_node(expr)
            prov_map = self.var_provenance
        out = set(base_names)
        call_func_ids: set[int] = set()
        if exclude_call_funcs:
            for child in ast.walk(expr):
                if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                    call_func_ids.add(id(child.func))
        for child in ast.walk(expr):
            if isinstance(child, ast.Name) and id(child) not in call_func_ids:
                out.update(prov_map.get(child.id, ()))
        return out

    def _toctou_target_key(self, expr: ast.AST | None) -> str | None:
        if expr is None:
            return None
        if isinstance(expr, ast.Name):
            return self.toctou_var_aliases.get(expr.id, expr.id)
        if isinstance(expr, (ast.Attribute, ast.Subscript)):
            try:
                return ast.unparse(expr)
            except Exception:
                return None
        return None

    def _is_full_os_environ_expr(self, expr: ast.AST) -> bool:
        sym = self._resolve_expr_symbol(expr)
        if sym == "os.environ":
            return True
        if isinstance(expr, ast.Name):
            if expr.id in self.os_environ_aliases or expr.id in self.env_taint_vars:
                return True
        if isinstance(expr, ast.Attribute) and expr.attr == "environ" and isinstance(expr.value, ast.Name):
            if expr.value.id in self.os_module_aliases:
                return True
        if isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Attribute) and expr.func.attr == "copy" and self._is_full_os_environ_expr(expr.func.value):
                return True
            if self._resolve_call_target(expr) == "builtins.dict" and len(expr.args) == 1 and self._is_full_os_environ_expr(expr.args[0]):
                return True
            return False
        if isinstance(expr, ast.Dict):
            return any(k is None and self._is_full_os_environ_expr(v) for k, v in zip(expr.keys, expr.values, strict=False))
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            return self._is_full_os_environ_expr(expr.left) or self._is_full_os_environ_expr(expr.right)
        return False

    def _record_assignment(self, target: ast.expr, value: ast.expr) -> None:
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            if len(target.elts) == len(value.elts):
                for t_elt, v_elt in zip(target.elts, value.elts, strict=False):
                    self._record_assignment(t_elt, v_elt)
            return
        if not isinstance(target, ast.Name):
            return
        name = target.id

        # 1. Canonical symbol alias
        resolved_sym = self._resolve_expr_symbol(value)
        if resolved_sym is not None:
            self.symbol_aliases[name] = resolved_sym
        else:
            self.symbol_aliases.pop(name, None)

        # 2. Safe relative paths & fixed-host URLs & taint provenance
        is_safe_rel_lit = (
            isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and not value.value.startswith(("/", "\\"))
            and ".." not in value.value
        )
        if is_safe_rel_lit:
            self.safe_const_rel_paths.add(name)
        else:
            self.safe_const_rel_paths.discard(name)

        if self._is_fixed_host_url_expr(value):
            self.safe_const_urls.add(name)
            self.var_provenance[name] = set()
            self.var_provenance_val[name] = set()
        elif is_safe_rel_lit:
            self.safe_const_urls.discard(name)
            self.var_provenance[name] = set()
            self.var_provenance_val[name] = set()
        else:
            self.safe_const_urls.discard(name)
            self.var_provenance[name] = self._expr_provenance(value, exclude_call_funcs=False)
            self.var_provenance_val[name] = self._expr_provenance(value, exclude_call_funcs=True)

        # 3. Pathlib / CORS / os.environ / Jinja2 / ctypes / HTTP session / TOCTOU alias tracking
        if self._is_pathlib_expr(value):
            self.path_vars.add(name)
        else:
            self.path_vars.discard(name)
        if self._expr_has_wildcard_origin(value):
            self.wildcard_origin_vars.add(name)
        else:
            self.wildcard_origin_vars.discard(name)
        if resolved_sym == "os.environ" or (isinstance(value, ast.Name) and value.id in self.os_environ_aliases):
            self.os_environ_aliases.add(name)
        else:
            self.os_environ_aliases.discard(name)
        if resolved_sym in ("os.path.join", "posixpath.join") or (
            isinstance(value, ast.Name) and value.id in self.os_path_join_funcs
        ):
            self.os_path_join_funcs.add(name)
        else:
            self.os_path_join_funcs.discard(name)

        if self._is_full_os_environ_expr(value):
            self.env_taint_vars.add(name)
        else:
            self.env_taint_vars.discard(name)

        is_jinja_env = False
        is_jinja_fs = False
        is_ctypes_handle = False
        session_pkg: str | None = None
        if isinstance(value, ast.Call):
            call_sym = self._resolve_call_target(value)
            if call_sym in JINJA_ENV_CTORS:
                is_jinja_env = True
            if call_sym in CTYPES_LOADERS:
                is_ctypes_handle = True
            elif call_sym in HTTP_SESSION_CTORS:
                session_pkg = HTTP_SESSION_CTORS[call_sym]
        elif isinstance(value, ast.Attribute):
            if value.attr == "from_string" and (
                self.uses_jinja2 or (isinstance(value.value, ast.Name) and value.value.id in self.jinja_env_vars)
            ):
                is_jinja_fs = True
            base_sym = self._resolve_expr_symbol(value.value)
            if base_sym in CTYPES_SUBSCRIPT_LOADERS:
                is_ctypes_handle = True
        elif isinstance(value, ast.Subscript):
            base_sym = self._resolve_expr_symbol(value.value)
            if base_sym in CTYPES_SUBSCRIPT_LOADERS:
                is_ctypes_handle = True
        elif isinstance(value, ast.Name):
            if value.id in self.jinja_env_vars:
                is_jinja_env = True
            if value.id in self.jinja_from_string_funcs:
                is_jinja_fs = True
            if value.id in self.ctypes_handle_vars:
                is_ctypes_handle = True
            if value.id in self.http_session_vars:
                session_pkg = self.http_session_vars[value.id]

        if is_jinja_env:
            self.jinja_env_vars.add(name)
        else:
            self.jinja_env_vars.discard(name)
        if is_jinja_fs:
            self.jinja_from_string_funcs.add(name)
        else:
            self.jinja_from_string_funcs.discard(name)
        if is_ctypes_handle:
            self.ctypes_handle_vars.add(name)
        else:
            self.ctypes_handle_vars.discard(name)
        if session_pkg is not None:
            self.http_session_vars[name] = session_pkg
        else:
            self.http_session_vars.pop(name, None)

        # Invalidate stale TOCTOU checked status if `name` itself is reassigned
        self.toctou_checked_targets.discard(name)
        stale_keys = [
            k for k in self.toctou_checked_targets if k.startswith((f"{name}.", f"{name}["))
        ]
        for sk in stale_keys:
            self.toctou_checked_targets.discard(sk)

        key = self._toctou_target_key(value)
        if key and key != name:
            self.toctou_var_aliases[name] = key
        else:
            self.toctou_var_aliases.pop(name, None)

    def _snapshot_scope_state(self) -> dict[str, Any]:
        return {
            "symbol_aliases": self.symbol_aliases.copy(),
            "var_provenance": {k: set(v) for k, v in self.var_provenance.items()},
            "var_provenance_val": {k: set(v) for k, v in self.var_provenance_val.items()},
            "safe_const_urls": set(self.safe_const_urls),
            "safe_const_rel_paths": set(self.safe_const_rel_paths),
            "path_vars": set(self.path_vars),
            "wildcard_origin_vars": set(self.wildcard_origin_vars),
            "env_taint_vars": set(self.env_taint_vars),
            "os_environ_aliases": set(self.os_environ_aliases),
            "os_path_join_funcs": set(self.os_path_join_funcs),
            "jinja_env_vars": set(self.jinja_env_vars),
            "jinja_from_string_funcs": set(self.jinja_from_string_funcs),
            "ctypes_handle_vars": set(self.ctypes_handle_vars),
            "http_session_vars": dict(self.http_session_vars),
            "toctou_var_aliases": dict(self.toctou_var_aliases),
            "toctou_checked_targets": set(self.toctou_checked_targets),
        }

    def _restore_scope_state(self, state: dict[str, Any]) -> None:
        self.symbol_aliases = state["symbol_aliases"]
        self.var_provenance = state["var_provenance"]
        self.var_provenance_val = state["var_provenance_val"]
        self.safe_const_urls = state["safe_const_urls"]
        self.safe_const_rel_paths = state["safe_const_rel_paths"]
        self.path_vars = state["path_vars"]
        self.wildcard_origin_vars = state["wildcard_origin_vars"]
        self.env_taint_vars = state["env_taint_vars"]
        self.os_environ_aliases = state["os_environ_aliases"]
        self.os_path_join_funcs = state["os_path_join_funcs"]
        self.jinja_env_vars = state["jinja_env_vars"]
        self.jinja_from_string_funcs = state["jinja_from_string_funcs"]
        self.ctypes_handle_vars = state["ctypes_handle_vars"]
        self.http_session_vars = state["http_session_vars"]
        self.toctou_var_aliases = state["toctou_var_aliases"]
        self.toctou_checked_targets = state["toctou_checked_targets"]

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        saved = self._snapshot_scope_state()
        try:
            self.generic_visit(node)
        finally:
            self._restore_scope_state(saved)

    def _visit_fn(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        all_params = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        raw_param_names = [a.arg for a in all_params]
        if node.args.vararg:
            raw_param_names.append(node.args.vararg.arg)
        if node.args.kwarg:
            raw_param_names.append(node.args.kwarg.arg)

        arg_names = {a.arg.lower() for a in node.args.args + node.args.kwonlyargs}
        arg_names.add(node.name.lower())
        has_guard = False
        has_ssrf_guard = False
        has_toctou_safe = False
        has_peer_or_pinned = False
        has_ip_check = False
        has_urlparse = False
        has_scheme_or_host = False
        has_allowlist = False

        for ch in _iter_scope_nodes(node):
            if isinstance(ch, ast.Call) and isinstance(ch.func, ast.Attribute) and ch.func.attr == "startswith" and ch.args:
                arg0 = ch.args[0]
                if isinstance(arg0, ast.BinOp) and isinstance(arg0.op, ast.Add):
                    rhs = arg0.right
                    if (
                        (isinstance(rhs, ast.Attribute) and rhs.attr == "sep")
                        or (isinstance(rhs, ast.Name) and rhs.id == "sep")
                        or (isinstance(rhs, ast.Constant) and rhs.value in ("/", "\\"))
                    ):
                        has_guard = True
                elif isinstance(arg0, ast.JoinedStr) and arg0.values:
                    last_v = arg0.values[-1]
                    if (
                        (isinstance(last_v, ast.Constant) and isinstance(last_v.value, str) and last_v.value.endswith(("/", "\\")))
                        or (
                            isinstance(last_v, ast.FormattedValue)
                            and (
                                (isinstance(last_v.value, ast.Attribute) and last_v.value.attr == "sep")
                                or (isinstance(last_v.value, ast.Name) and last_v.value.id == "sep")
                            )
                        )
                    ):
                        has_guard = True
            if isinstance(ch, ast.Attribute):
                attr = ch.attr
                if attr in PATH_GUARD_ATTRS:
                    has_guard = True
                if attr in SSRF_GUARD_ATTRS:
                    has_ssrf_guard = True
                if attr in TOCTOU_SAFE_ATTRS:
                    has_toctou_safe = True
                if attr in ("getpeername", "HTTPSConnection", "HTTPConnection"):
                    has_peer_or_pinned = True
                if attr in SSRF_IP_CHECK_ATTRS:
                    has_ip_check = True
                if attr in ("urlparse", "urlsplit"):
                    has_urlparse = True
                if attr in ("scheme", "hostname", "netloc"):
                    has_scheme_or_host = True
                attr_low = attr.lower()
                if any(h in attr_low for h in SSRF_ALLOWLIST_HINTS) or attr.startswith("ALLOWED_"):
                    has_allowlist = True
            elif isinstance(ch, ast.Name):
                nid = ch.id
                if nid in PATH_GUARD_ATTRS:
                    has_guard = True
                if nid in SSRF_GUARD_ATTRS:
                    has_ssrf_guard = True
                if nid in TOCTOU_SAFE_ATTRS:
                    has_toctou_safe = True
                if nid in ("getpeername", "HTTPSConnection", "HTTPConnection"):
                    has_peer_or_pinned = True
                if nid in SSRF_IP_CHECK_ATTRS:
                    has_ip_check = True
                if nid in ("urlparse", "urlsplit"):
                    has_urlparse = True
                nid_low = nid.lower()
                if any(h in nid_low for h in SSRF_ALLOWLIST_HINTS) or nid.startswith("ALLOWED_"):
                    has_allowlist = True
            elif isinstance(ch, ast.keyword) and ch.arg in ("server_hostname",):
                has_peer_or_pinned = True
            elif isinstance(ch, ast.keyword) and ch.arg == "follow_symlinks" and isinstance(ch.value, ast.Constant) and ch.value.value is False:
                has_toctou_safe = True

        saved = self._snapshot_scope_state()

        for pname in raw_param_names:
            self.symbol_aliases.pop(pname, None)
            self.var_provenance.pop(pname, None)
            self.var_provenance_val.pop(pname, None)
            self.safe_const_urls.discard(pname)
            self.safe_const_rel_paths.discard(pname)
            self.path_vars.discard(pname)
            self.wildcard_origin_vars.discard(pname)
            self.env_taint_vars.discard(pname)
            self.os_environ_aliases.discard(pname)
            self.os_path_join_funcs.discard(pname)
            self.jinja_env_vars.discard(pname)
            self.jinja_from_string_funcs.discard(pname)
            self.ctypes_handle_vars.discard(pname)
            self.http_session_vars.pop(pname, None)
        self.toctou_var_aliases = {}
        self.toctou_checked_targets = set()

        self.fn_scope_names.append(arg_names)
        self.fn_names.append(node.name.lower())
        self.fn_has_path_guard.append(has_guard)
        self.fn_has_ssrf_guard.append(has_ssrf_guard)
        self.fn_has_toctou_safe.append(has_toctou_safe)
        self.fn_has_dns_check.append(False)
        self.fn_has_peer_or_pinned_conn.append(has_peer_or_pinned)
        self.fn_has_ssrf_ip_or_scheme_check.append(has_ip_check or (has_urlparse and has_scheme_or_host))
        self.fn_has_ssrf_allowlist.append(has_allowlist)

        try:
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
        finally:
            self.fn_scope_names.pop()
            self.fn_names.pop()
            self.fn_has_path_guard.pop()
            self.fn_has_ssrf_guard.pop()
            self.fn_has_toctou_safe.pop()
            self.fn_has_dns_check.pop()
            self.fn_has_peer_or_pinned_conn.pop()
            self.fn_has_ssrf_ip_or_scheme_check.pop()
            self.fn_has_ssrf_allowlist.pop()
            self._restore_scope_state(saved)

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
        for child in _iter_scope_nodes(node):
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
        targets: set[str] = set()
        for t in node.targets:
            targets.update(_names_in_node(t))
        assigned_var = node.targets[0].id if (len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)) else None
        self.assign_targets.append(targets)
        self.current_assign_var.append(assigned_var)
        self.generic_visit(node)
        self.current_assign_var.pop()
        self.assign_targets.pop()
        for t in node.targets:
            self._record_assignment(t, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        assigned_var = node.target.id if isinstance(node.target, ast.Name) else None
        self.current_assign_var.append(assigned_var)
        self.generic_visit(node)
        self.current_assign_var.pop()
        if node.value is not None:
            self._record_assignment(node.target, node.value)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.generic_visit(node)
        self._record_assignment(node.target, node.value)

    def _visit_with(self, node: ast.With | ast.AsyncWith) -> None:
        for item in node.items:
            if item.optional_vars is not None:
                self._record_assignment(item.optional_vars, item.context_expr)
        self.generic_visit(node)

    visit_With = _visit_with
    visit_AsyncWith = _visit_with

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if not self.is_test_file:
            base_sym = self._resolve_expr_symbol(node.value)
            if base_sym in CTYPES_SUBSCRIPT_LOADERS:
                lib_arg = node.slice
                is_safe_const = isinstance(lib_arg, ast.Constant) and (
                    isinstance(lib_arg.value, str)
                    and not lib_arg.value.startswith(UNSAFE_DL_PATH_PREFIXES)
                )
                if not is_safe_const:
                    self.findings.append(
                        Finding(
                            rule_id="PY-EXEC-002",
                            severity="CRITICAL",
                            language="python",
                            path=self.rel_path,
                            line=node.lineno,
                            message=f"Dynamic or untrusted shared library loaded via `{base_sym}[...]` (CWE-94 / CWE-470).",
                            remediation="Load only verified system libraries using immutable constant names or `ctypes.util.find_library('const')`.",
                        )
                    )
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if not self.is_test_file and self._resolve_expr_symbol(node) == "ctypes.pythonapi":
            if node.lineno not in self._pythonapi_flagged_lines:
                self._pythonapi_flagged_lines.add(node.lineno)
                self.findings.append(
                    Finding(
                        rule_id="PY-EXEC-002",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message="Direct `ctypes.pythonapi` access bypasses Python safety boundaries and enables arbitrary code execution (CWE-94).",
                        remediation="Remove `ctypes.pythonapi` usage and use safe Python stdlib APIs.",
                    )
                )
        self.generic_visit(node)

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
        if not self.is_test_file:
            self._check_redirect_loop(node)

    def visit_While(self, node: ast.While) -> None:
        self.generic_visit(node)
        if not self.is_test_file:
            self._check_redirect_loop(node)

    def _check_redirect_loop(self, loop_node: ast.For | ast.While) -> None:
        reads_location = False
        follows_redirect = False
        revalidates_inside = False
        for ch in _iter_scope_nodes(loop_node):
            if isinstance(ch, ast.Call):
                if isinstance(ch.func, ast.Attribute):
                    attr = ch.func.attr
                    if attr == "getheader" and ch.args and isinstance(ch.args[0], ast.Constant) and str(ch.args[0].value).lower() == "location":
                        reads_location = True
                    elif attr == "get" and ch.args and isinstance(ch.args[0], ast.Constant) and str(ch.args[0].value).lower() == "location":
                        if isinstance(ch.func.value, ast.Attribute) and ch.func.value.attr == "headers":
                            reads_location = True
                        elif isinstance(ch.func.value, ast.Name) and "header" in ch.func.value.id.lower():
                            reads_location = True
                    if attr in ("HTTPSConnection", "HTTPConnection", "urlopen", "urlretrieve", "urljoin"):
                        follows_redirect = True
                elif isinstance(ch.func, ast.Name) and ch.func.id in ("HTTPSConnection", "HTTPConnection", "urlopen", "urlretrieve", "urljoin"):
                    follows_redirect = True
                call_sym = self._resolve_call_target(ch)
                if call_sym and (
                    call_sym.startswith(("requests.", "httpx.", "aiohttp."))
                    or call_sym in ("urllib.request.urlopen", "urllib.request.urlretrieve", "urllib.parse.urljoin")
                ):
                    follows_redirect = True
                fn_nm = _base_class_name(ch.func) or ""
                fn_low = fn_nm.lower()
                if any(tok in fn_low for tok in ("validate", "is_safe", "check_host", "check_url", "getaddrinfo", "gethostbyname", "ip_address")):
                    revalidates_inside = True
            elif isinstance(ch, ast.Subscript):
                if isinstance(ch.slice, ast.Constant) and str(ch.slice.value).lower() == "location":
                    if (isinstance(ch.value, ast.Attribute) and ch.value.attr == "headers") or (
                        isinstance(ch.value, ast.Name) and "header" in ch.value.id.lower()
                    ):
                        reads_location = True
            elif isinstance(ch, (ast.Name, ast.Attribute)):
                ident = ch.id if isinstance(ch, ast.Name) else ch.attr
                ident_low = ident.lower()
                if ident in ("is_private", "is_loopback", "is_link_local", "ipaddress") or any(
                    h in ident_low for h in SSRF_ALLOWLIST_HINTS
                ) or ident.startswith("ALLOWED_"):
                    revalidates_inside = True

        if reads_location and follows_redirect and not revalidates_inside:
            self.findings.append(
                Finding(
                    rule_id="PY-SSRF-003",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=loop_node.lineno,
                    message="Manual HTTP redirect loop reads `Location` header without re-validating scheme, host allowlist, and resolved IP on each hop (CWE-918 SSRF).",
                    remediation="Re-validate scheme, host allowlist, and resolved IP (plus `getpeername()`) inside the redirect loop before following `Location`.",
                )
            )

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
                    arg_idents = self._expr_provenance(right)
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
            self._check_bypass_exec_temp_ssti(node)
            self._check_env_inheritance(node)
            self._check_toctou_and_ssrf_indirection(node)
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
        target = self._resolve_call_target(node)
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        # 1. PY-EXEC-001: eval()/exec(), os.system()/os.popen(), subprocess.*(..., shell=True) with dynamic input
        if target in ("builtins.eval", "builtins.exec") or (
            isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec")
        ):
            fn_label = target.split(".", 1)[1] if target else node.func.id  # type: ignore[union-attr]
            if node.args and not isinstance(node.args[0], ast.Constant):
                self.findings.append(
                    Finding(
                        rule_id="PY-EXEC-001",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message=f"Dynamic code execution via `{fn_label}()` (CWE-95 / OWASP A03 Injection).",
                        remediation="Use `ast.literal_eval()` for safe literal parsing or explicit dispatch tables instead of `eval()`/`exec()`.",
                    )
                )
                return
        if (
            target in ("os.system", "os.popen")
            or (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in self.os_module_aliases
                and node.func.attr in ("system", "popen")
            )
        ) and node.args and not isinstance(node.args[0], ast.Constant):
            attr_name = target.split(".", 1)[1] if target in ("os.system", "os.popen") else node.func.attr  # type: ignore[union-attr]
            self.findings.append(
                Finding(
                    rule_id="PY-EXEC-001",
                    severity="CRITICAL",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message=f"Dynamic shell command execution via `os.{attr_name}()` (CWE-78 command injection).",
                    remediation="Use `subprocess.run([...], shell=False)` with an explicit argument list instead of shell strings.",
                )
            )
            return
        subproc_method: str | None = None
        if target and target.startswith("subprocess.") and target.split(".", 1)[1] in SUBPROCESS_CALL_NAMES:
            subproc_method = target.split(".", 1)[1]
        elif (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.subprocess_aliases
            and node.func.attr in SUBPROCESS_CALL_NAMES
        ):
            subproc_method = node.func.attr
        if subproc_method and node.args:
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
                        message=f"`subprocess.{subproc_method}(..., shell=True)` invoked with dynamic command (CWE-78 command injection).",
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
                                message=f"`subprocess.{subproc_method}([\"{e0.value}\", \"{e1.value}\", ...])` invokes a shell with a dynamic command (CWE-78 command injection).",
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

        # 3b. PY-TLS-001: Paramiko AutoAddPolicy / WarningPolicy disables SSH host key validation (CWE-295)
        ssh_policy_name = (
            target.rsplit(".", 1)[-1]
            if target
            else (
                node.func.attr
                if isinstance(node.func, ast.Attribute)
                else (node.func.id if isinstance(node.func, ast.Name) else "")
            )
        )
        if ssh_policy_name in UNSAFE_SSH_HOST_POLICIES:
            self.findings.append(
                Finding(
                    rule_id="PY-TLS-001",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message=f"SSH host key validation disabled via `{ssh_policy_name}()` (CWE-295 / MITM risk).",
                    remediation="Load trusted host keys (`load_system_host_keys()`) and use `paramiko.RejectPolicy()`.",
                )
            )
            return

        # 4. PY-DESER-001: unsafe yaml.load() / yaml.unsafe_load()
        yaml_method: str | None = None
        if target in ("yaml.load", "yaml.unsafe_load"):
            yaml_method = target.split(".", 1)[1]
        elif (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.yaml_aliases
            and node.func.attr in ("load", "unsafe_load")
        ):
            yaml_method = node.func.attr
        if yaml_method:
            if yaml_method == "unsafe_load":
                unsafe_yaml = True
            else:
                loader_expr = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)
                if loader_expr is None and len(node.args) >= 2:
                    loader_expr = node.args[1]
                loader_sym = self._resolve_expr_symbol(loader_expr) if loader_expr is not None else None
                loader_name = (
                    loader_sym.rsplit(".", 1)[-1]
                    if loader_sym
                    else (
                        loader_expr.attr
                        if isinstance(loader_expr, ast.Attribute)
                        else (loader_expr.id if isinstance(loader_expr, ast.Name) else "")
                    )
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
                        message=f"Unsafe YAML deserialization via `yaml.{yaml_method}()` allows arbitrary Python object execution (CWE-502).",
                        remediation="Use `yaml.safe_load()` or `yaml.load(data, Loader=yaml.SafeLoader)`.",
                    )
                )
                return

        # 5. PY-SSRF-001: unvalidated user URL passed to HTTP client without allowlist / urlparse / ipaddress guard
        if not (self.fn_has_ssrf_guard and self.fn_has_ssrf_guard[-1]):
            client_pkg = self._resolve_http_client_pkg(node)
            is_http_req = client_pkg in ("requests", "httpx", "aiohttp")
            is_urlopen = client_pkg == "urllib"
            url_arg = node.args[0] if node.args else kw_map.get("url")
            if (is_http_req or is_urlopen) and url_arg is not None:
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
                    url_idents = self._expr_provenance(url_arg)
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
        target = self._resolve_call_target(node)
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        # 1. PY-AUTH-005: JWT signature verification disabled or alg="none"
        is_jwt_decode = (
            target in ("jwt.decode", "pyjwt.decode", "jose.jwt.decode")
            or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "decode"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in self.jwt_module_aliases
            )
            or (isinstance(node.func, ast.Name) and node.func.id in self.jwt_decode_funcs)
        )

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
        target = self._resolve_call_target(node)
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
            target == "torch.load"
            or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "load"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in self.torch_module_aliases
            )
            or (isinstance(node.func, ast.Name) and node.func.id in self.torch_load_funcs)
        )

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
            target in ("joblib.load", "joblib.loads", "cloudpickle.load", "cloudpickle.loads", "dill.load", "dill.loads")
            or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in ("load", "loads")
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in self.unsafe_pickle_modules
            )
            or (isinstance(node.func, ast.Name) and node.func.id in self.unsafe_pickle_funcs)
        )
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
        target = self._resolve_call_target(node)
        is_osp_join = (
            target in ("os.path.join", "posixpath.join")
            or (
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
            )
            or (isinstance(node.func, ast.Name) and node.func.id in self.os_path_join_funcs)
        )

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
            arg_idents.update(self._expr_provenance(a))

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
        """Detect unsafe tarfile/zipfile extractall()/extract() and shutil.unpack_archive() without filter='data' or path confinement (PY-ARCHIVE-001)."""
        if self.fn_has_path_guard and self.fn_has_path_guard[-1]:
            return

        filter_expr = next((kw.value for kw in node.keywords if kw.arg == "filter"), None)
        has_safe_filter = False
        if filter_expr is not None:
            filter_sym = self._resolve_expr_symbol(filter_expr)
            if isinstance(filter_expr, ast.Constant) and isinstance(filter_expr.value, str):
                has_safe_filter = filter_expr.value.lower() in SAFE_TAR_FILTERS
            elif _base_class_name(filter_expr) in SAFE_TAR_FILTERS or (
                filter_sym is not None and filter_sym.rsplit(".", 1)[-1] in SAFE_TAR_FILTERS
            ):
                has_safe_filter = True
        if has_safe_filter:
            return

        target = self._resolve_call_target(node)
        if target == "shutil.unpack_archive":
            self.findings.append(
                Finding(
                    rule_id="PY-ARCHIVE-001",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message="Unsafe archive `shutil.unpack_archive()` without `filter='data'` or path confinement enables Zip/Tar Slip (CWE-22).",
                    remediation="Pass `filter='data'` to `shutil.unpack_archive()` (Python 3.12+) or validate archive members with `.resolve().is_relative_to(dest.resolve())` before extracting.",
                )
            )
            return

        if not (self.uses_tarfile or self.uses_zipfile):
            return
        if not (isinstance(node.func, ast.Attribute) and node.func.attr in ("extractall", "extract")):
            return

        # For `.extract(...)` (more generic name than `.extractall`), require an archive-like receiver name.
        if node.func.attr == "extract":
            recv_names = _names_in_node(node.func.value)
            if not any(any(h in nm for h in ARCHIVE_RECEIVER_HINTS) for nm in recv_names):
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
        target = self._resolve_call_target(node)
        fn_name = _base_class_name(node.func)
        if target != "hashlib.pbkdf2_hmac" and fn_name != "pbkdf2_hmac":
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
        target = self._resolve_call_target(node)
        if target:
            if target == "hashlib.new" or target.endswith((".Hash.new", ".hashes.new")):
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
            elif target.startswith(
                ("hashlib.", "Crypto.Hash.", "Cryptodome.Hash.", "cryptography.hazmat.primitives.hashes.")
            ):
                parts = target.split(".")
                leaf = parts[-1].lower()
                if leaf == "new" and len(parts) >= 2:
                    leaf = parts[-2].lower()
                if leaf in self.fast_hashes or leaf in self.broken_hashes:
                    return leaf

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
                alg_expr = node.args[0] if node.args else None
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

        call_names: set[str] = set()
        for arg in node.args:
            call_names.update(self._expr_provenance(arg))
        for kw in node.keywords:
            call_names.update(self._expr_provenance(kw.value))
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
        operands: list[ast.expr] = [node.left, *node.comparators]
        for idx, op in enumerate(node.ops):
            lhs_expr = operands[idx]
            rhs_expr = operands[idx + 1]
            # PY-URL-001: incomplete URL substring sanitization (applies to src/ and tests/, matching CodeQL)
            if (
                isinstance(op, (ast.In, ast.NotIn))
                and isinstance(lhs_expr, ast.Constant)
                and isinstance(lhs_expr.value, str)
                and URL_DOMAIN_LITERAL_RE.fullmatch(lhs_expr.value.strip())
                and not isinstance(rhs_expr, (ast.Tuple, ast.List, ast.Set, ast.Dict))
            ):
                self.findings.append(
                    Finding(
                        rule_id="PY-URL-001",
                        severity="HIGH",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message=(
                            f"Incomplete URL substring check (`{lhs_expr.value!r} in ...`) can be bypassed "
                            "by attacker-controlled paths/subdomains (CWE-20)."
                        ),
                        remediation="Parse with `urllib.parse.urlparse()` and validate `scheme` and `hostname` explicitly (or assert exact prefixes/paths in tests).",
                    )
                )
                continue
            if self.is_test_file or not isinstance(op, (ast.Eq, ast.NotEq)):
                continue
            if (isinstance(rhs_expr, ast.Constant) and rhs_expr.value in (None, "", b"")) or (
                isinstance(lhs_expr, ast.Constant) and lhs_expr.value in (None, "", b"")
            ):
                continue
            lhs_names = self._expr_provenance(lhs_expr, exclude_call_funcs=True)
            rhs_names = self._expr_provenance(rhs_expr, exclude_call_funcs=True)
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

    def _check_bypass_exec_temp_ssti(self, node: ast.Call) -> None:
        target = self._resolve_call_target(node)
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        # 1. PY-EXEC-002: importlib / __import__ / ctypes dynamic code execution
        if target == "importlib.import_module":
            mod_arg = node.args[0] if node.args else kw_map.get("name")
            if mod_arg is not None and not (isinstance(mod_arg, ast.Constant) and isinstance(mod_arg.value, str)):
                self.findings.append(
                    Finding(
                        rule_id="PY-EXEC-002",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message="Dynamic module import via `importlib.import_module()` enables arbitrary code execution (CWE-94 / CWE-470).",
                        remediation="Use static imports or validate the module name against a strict constant allowlist before importing.",
                    )
                )
                return
        elif target == "importlib.util.spec_from_file_location":
            loc_arg = node.args[1] if len(node.args) >= 2 else kw_map.get("location")
            if loc_arg is not None:
                is_unsafe_loc = not (isinstance(loc_arg, ast.Constant) and isinstance(loc_arg.value, str)) or loc_arg.value.startswith(
                    UNSAFE_DL_PATH_PREFIXES
                )
                if is_unsafe_loc:
                    self.findings.append(
                        Finding(
                            rule_id="PY-EXEC-002",
                            severity="CRITICAL",
                            language="python",
                            path=self.rel_path,
                            line=node.lineno,
                            message="Dynamic/untrusted file path passed to `importlib.util.spec_from_file_location()` (CWE-94).",
                            remediation="Load modules only from packaged, verified paths rather than dynamic or temporary locations.",
                        )
                    )
                    return
        elif target in (
            "importlib.machinery.SourceFileLoader",
            "importlib.machinery.ExtensionFileLoader",
            "importlib.machinery.SourcelessFileLoader",
        ):
            path_arg = node.args[1] if len(node.args) >= 2 else kw_map.get("path")
            if path_arg is not None and not (isinstance(path_arg, ast.Constant) and isinstance(path_arg.value, str)):
                self.findings.append(
                    Finding(
                        rule_id="PY-EXEC-002",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message=f"Dynamic path passed to `{target}()` enables arbitrary code execution (CWE-94).",
                        remediation="Use static imports or validate paths against a trusted package directory.",
                    )
                )
                return
        elif target == "builtins.__import__":
            mod_arg = node.args[0] if node.args else kw_map.get("name")
            if mod_arg is not None and not (isinstance(mod_arg, ast.Constant) and isinstance(mod_arg.value, str)):
                self.findings.append(
                    Finding(
                        rule_id="PY-EXEC-002",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message="Dynamic module import via `__import__()` enables arbitrary code execution (CWE-94).",
                        remediation="Use static `import` statements or validate against an explicit constant module allowlist.",
                    )
                )
                return
        elif target in CTYPES_LOADERS:
            lib_arg = node.args[0] if node.args else kw_map.get("name")
            if lib_arg is not None:
                is_safe_find_lib = (
                    isinstance(lib_arg, ast.Call)
                    and self._resolve_call_target(lib_arg) == "ctypes.util.find_library"
                    and bool(lib_arg.args)
                    and isinstance(lib_arg.args[0], ast.Constant)
                    and isinstance(lib_arg.args[0].value, str)
                )
                is_safe_const = isinstance(lib_arg, ast.Constant) and (
                    lib_arg.value is None
                    or (
                        isinstance(lib_arg.value, str)
                        and not lib_arg.value.startswith(UNSAFE_DL_PATH_PREFIXES)
                    )
                )
                if not is_safe_find_lib and not is_safe_const:
                    self.findings.append(
                        Finding(
                            rule_id="PY-EXEC-002",
                            severity="CRITICAL",
                            language="python",
                            path=self.rel_path,
                            line=node.lineno,
                            message=f"Dynamic or untrusted shared library loaded via `{target}()` (CWE-94 / CWE-470).",
                            remediation="Load only verified system libraries using immutable constant names or `ctypes.util.find_library('const')`.",
                        )
                    )
                    return
        elif target and target.startswith("ctypes.pythonapi."):
            if node.lineno not in self._pythonapi_flagged_lines:
                self._pythonapi_flagged_lines.add(node.lineno)
                self.findings.append(
                    Finding(
                        rule_id="PY-EXEC-002",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message="Direct `ctypes.pythonapi` call bypasses Python safety boundaries (CWE-94).",
                        remediation="Remove `ctypes.pythonapi` usage and use safe Python stdlib APIs.",
                    )
                )
                return
        elif isinstance(node.func, ast.Attribute) and node.func.attr in CTYPES_EXEC_METHODS:
            recv = node.func.value
            recv_sym = self._resolve_expr_symbol(recv)
            is_ctypes_recv = (
                (isinstance(recv, ast.Name) and recv.id in self.ctypes_handle_vars)
                or (isinstance(recv, ast.Call) and self._resolve_call_target(recv) in CTYPES_LOADERS)
                or (
                    recv_sym is not None
                    and recv_sym.startswith(("ctypes.cdll.", "ctypes.windll.", "ctypes.oledll.", "ctypes.pydll."))
                )
            )
            if is_ctypes_recv:
                self.findings.append(
                    Finding(
                        rule_id="PY-EXEC-002",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message=f"FFI command execution via `ctypes` handle `.{node.func.attr}()` (CWE-94 / CWE-78).",
                        remediation="Use `subprocess.run([...], shell=False)` with an explicit argv list instead of `ctypes` libc execution.",
                    )
                )
                return

        # 2. PY-TEMP-001: tempfile.mktemp() TOCTOU
        if target == "tempfile.mktemp":
            self.findings.append(
                Finding(
                    rule_id="PY-TEMP-001",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message="Insecure temporary path generation via `tempfile.mktemp()` is vulnerable to symlink/race TOCTOU (CWE-377).",
                    remediation="Use `tempfile.NamedTemporaryFile()`, `tempfile.mkstemp()`, or `tempfile.TemporaryDirectory()` instead.",
                )
            )
            return

        # 3. PY-SSTI-001: Jinja2 SSTI (Template / from_string) & unescaped Environment
        if target == "jinja2.Template":
            src_arg = node.args[0] if node.args else kw_map.get("source")
            if src_arg is not None and not (isinstance(src_arg, ast.Constant) and isinstance(src_arg.value, str)):
                self.findings.append(
                    Finding(
                        rule_id="PY-SSTI-001",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message="Dynamic template string passed to `jinja2.Template()` enables Server-Side Template Injection RCE (CWE-94).",
                        remediation="Render static templates from disk via `FileSystemLoader` with `autoescape=select_autoescape()`, passing user data only as context variables.",
                    )
                )
                return
        elif target in JINJA_ENV_CTORS:
            ae = kw_map.get("autoescape")
            if ae is None or (isinstance(ae, ast.Constant) and ae.value is False):
                self.findings.append(
                    Finding(
                        rule_id="PY-SSTI-001",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message=f"`{target}()` configured without `autoescape=True` / `select_autoescape()` (CWE-94 / CWE-1336).",
                        remediation="Pass `autoescape=jinja2.select_autoescape()` or `autoescape=True` (and prefer `SandboxedEnvironment` when rendering untrusted templates).",
                    )
                )
                return
        elif (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "from_string"
            and (
                self.uses_jinja2
                or (isinstance(node.func.value, ast.Name) and node.func.value.id in self.jinja_env_vars)
                or (isinstance(node.func.value, ast.Call) and self._resolve_call_target(node.func.value) in JINJA_ENV_CTORS)
            )
        ) or (isinstance(node.func, ast.Name) and node.func.id in self.jinja_from_string_funcs):
            src_arg = node.args[0] if node.args else kw_map.get("source")
            if src_arg is not None and not (isinstance(src_arg, ast.Constant) and isinstance(src_arg.value, str)):
                self.findings.append(
                    Finding(
                        rule_id="PY-SSTI-001",
                        severity="CRITICAL",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message="Dynamic template string passed to Jinja2 `.from_string()` enables Server-Side Template Injection RCE (CWE-94).",
                        remediation="Load templates from static files via `FileSystemLoader` with autoescaping enabled instead of `.from_string()`.",
                    )
                )

    def _check_env_inheritance(self, node: ast.Call) -> None:
        target = self._resolve_call_target(node)
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        is_subproc = (
            target is not None and target.startswith("subprocess.") and target.split(".", 1)[1] in SUBPROCESS_CALL_NAMES
        ) or (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.subprocess_aliases
            and node.func.attr in SUBPROCESS_CALL_NAMES
        )
        is_os_env_exec = target in OS_ENV_SUBPROCESS_CALLS
        if not (is_subproc or is_os_env_exec):
            return

        env_expr: ast.expr | None = None
        cmd_arg: ast.expr | None = None
        if is_subproc:
            env_expr = kw_map.get("env")
            cmd_arg = node.args[0] if node.args else kw_map.get("args")
        elif target in ("os.execve", "os.execvpe"):
            env_expr = node.args[2] if len(node.args) >= 3 else kw_map.get("env")
            cmd_arg = node.args[1] if len(node.args) >= 2 else (node.args[0] if node.args else None)
        elif target in ("os.spawnve", "os.spawnvpe"):
            env_expr = node.args[3] if len(node.args) >= 4 else kw_map.get("env")
            cmd_arg = node.args[2] if len(node.args) >= 3 else (node.args[1] if len(node.args) >= 2 else None)

        if env_expr is None or not self._is_full_os_environ_expr(env_expr):
            return

        # Scope / FP guard: check if command invokes an external/untrusted-surface tool OR has dynamic/untrusted args
        risky_surface = False
        if cmd_arg is not None:
            if isinstance(cmd_arg, (ast.List, ast.Tuple)) and cmd_arg.elts:
                head = cmd_arg.elts[0]
                if isinstance(head, ast.Constant) and isinstance(head.value, str):
                    head_base = head.value.strip().rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
                    if head_base in ENV_RISKY_TOOLS:
                        risky_surface = True
                else:
                    risky_surface = True
                if any(not isinstance(el, ast.Constant) for el in cmd_arg.elts):
                    risky_surface = True
            elif isinstance(cmd_arg, ast.Constant) and isinstance(cmd_arg.value, str):
                toks = cmd_arg.value.strip().split()
                if toks:
                    head_base = toks[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
                    if head_base in ENV_RISKY_TOOLS:
                        risky_surface = True
            else:
                risky_surface = True

            if not risky_surface:
                cmd_idents = self._expr_provenance(cmd_arg)
                if any(hint in ident for ident in cmd_idents for hint in ENV_UNTRUSTED_ARG_HINTS):
                    risky_surface = True

        cwd_expr = kw_map.get("cwd")
        if not risky_surface and cwd_expr is not None:
            if not isinstance(cwd_expr, ast.Constant):
                risky_surface = True

        if risky_surface:
            self.findings.append(
                Finding(
                    rule_id="PY-ENV-001",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message="Subprocess inherits full `os.environ` when invoking external tools or dynamic inputs, exposing parent secrets (CWE-200).",
                    remediation="Construct a minimal allowlisted `env` dict containing only required non-secret keys (e.g., `PATH`, `LANG`).",
                )
            )

    def _check_toctou_and_ssrf_indirection(self, node: ast.Call) -> None:
        target = self._resolve_call_target(node)
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        # 1. PY-TOCTOU-001: check-before-use tracking within function scope
        if self.fn_scope_names:
            if isinstance(node.func, ast.Attribute) and node.func.attr in TOCTOU_STAT_METHODS and not node.args:
                fs_kw = kw_map.get("follow_symlinks")
                if not (isinstance(fs_kw, ast.Constant) and fs_kw.value is False):
                    k = self._toctou_target_key(node.func.value)
                    if k:
                        self.toctou_checked_targets.add(k)
            elif target in TOCTOU_OS_PATH_CHECKS and node.args:
                k = self._toctou_target_key(node.args[0])
                if k:
                    self.toctou_checked_targets.add(k)
            elif not (self.fn_has_toctou_safe and self.fn_has_toctou_safe[-1]):
                use_key: str | None = None
                if target in ("builtins.open", "io.open"):
                    p_arg = node.args[0] if node.args else kw_map.get("file")
                    use_key = self._toctou_target_key(p_arg)
                elif target in TOCTOU_SHUTIL_COPIES:
                    fs_kw = kw_map.get("follow_symlinks")
                    if not (isinstance(fs_kw, ast.Constant) and fs_kw.value is False):
                        p_arg = node.args[0] if node.args else kw_map.get("src")
                        use_key = self._toctou_target_key(p_arg)
                elif isinstance(node.func, ast.Attribute) and node.func.attr in TOCTOU_USE_METHODS:
                    if target not in ("tarfile.open", "os.open", "io.open"):
                        use_key = self._toctou_target_key(node.func.value)
                if use_key is not None and use_key in self.toctou_checked_targets:
                    self.findings.append(
                        Finding(
                            rule_id="PY-TOCTOU-001",
                            severity="HIGH",
                            language="python",
                            path=self.rel_path,
                            line=node.lineno,
                            message=f"File check-before-use TOCTOU on `{use_key}` allows symlink-swap race between stat check and open/read/write (CWE-367).",
                            remediation="Use EAFP (`try: open(...) except FileNotFoundError`) or open atomically with `os.open(..., os.O_NOFOLLOW)` and `os.fstat()` / `lstat()`.",
                        )
                    )

        # 2. Track pre-resolution DNS checks in function scope for PY-SSRF-002
        if target in DNS_RESOLVE_CALLS and self.fn_has_dns_check:
            self.fn_has_dns_check[-1] = True

        # 3. PY-SSRF-002 (DNS-rebinding TOCTOU) & PY-SSRF-003 (redirect bypass)
        client_pkg = self._resolve_http_client_pkg(node)

        if client_pkg is None:
            return
        url_arg = node.args[0] if node.args else kw_map.get("url")
        if url_arg is None:
            return
        is_const_url = (
            self._is_fixed_host_url_expr(url_arg)
            or (isinstance(url_arg, ast.Name) and url_arg.id in self.safe_const_urls)
            or (
                client_pkg == "urllib"
                and isinstance(url_arg, ast.Call)
                and _base_class_name(url_arg.func) == "Request"
                and bool(url_arg.args)
                and (
                    self._is_fixed_host_url_expr(url_arg.args[0])
                    or (isinstance(url_arg.args[0], ast.Name) and url_arg.args[0].id in self.safe_const_urls)
                )
            )
        )
        if is_const_url:
            return

        if (
            self.fn_has_dns_check
            and self.fn_has_dns_check[-1]
            and not (self.fn_has_peer_or_pinned_conn and self.fn_has_peer_or_pinned_conn[-1])
        ):
            self.findings.append(
                Finding(
                    rule_id="PY-SSRF-002",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message="Pre-resolution DNS check followed by re-resolving HTTP client is vulnerable to DNS-rebinding TOCTOU (CWE-367 / CWE-918).",
                    remediation="Connect directly to the validated IP (preserving `Host` / SNI `server_hostname`) or verify `sock.getpeername()` before sending the request.",
                )
            )

        ar = kw_map.get("allow_redirects")
        fr = kw_map.get("follow_redirects")
        explicit_redirect_on = (isinstance(ar, ast.Constant) and ar.value is True) or (
            isinstance(fr, ast.Constant) and fr.value is True
        )
        if explicit_redirect_on:
            self.findings.append(
                Finding(
                    rule_id="PY-SSRF-003",
                    severity="HIGH",
                    language="python",
                    path=self.rel_path,
                    line=node.lineno,
                    message="HTTP client explicitly enables automatic redirects (`allow_redirects=True` / `follow_redirects=True`) on a dynamic URL (CWE-918 SSRF).",
                    remediation="Disable automatic redirects (`allow_redirects=False` / `follow_redirects=False`) or validate every redirect target host/scheme/IP.",
                )
            )
        elif (
            self.fn_has_ssrf_ip_or_scheme_check
            and self.fn_has_ssrf_ip_or_scheme_check[-1]
            and not (self.fn_has_ssrf_allowlist and self.fn_has_ssrf_allowlist[-1])
        ):
            if client_pkg == "urllib" or (
                client_pkg == "requests" and not (isinstance(ar, ast.Constant) and ar.value is False)
            ):
                self.findings.append(
                    Finding(
                        rule_id="PY-SSRF-003",
                        severity="HIGH",
                        language="python",
                        path=self.rel_path,
                        line=node.lineno,
                        message="SSRF IP/scheme check without static host allowlist is bypassed by automatic HTTP redirects (CWE-918).",
                        remediation="Pass `allow_redirects=False` (or avoid `urlopen()` default redirect following) and re-validate every redirect hop.",
                    )
                )

    @staticmethod
    def _is_main_guard(stmt: ast.stmt) -> bool:
        if not isinstance(stmt, ast.If) or not isinstance(stmt.test, ast.Compare):
            return False
        cmp = stmt.test
        if len(cmp.ops) != 1 or not isinstance(cmp.ops[0], ast.Eq) or len(cmp.comparators) != 1:
            return False
        left, right = cmp.left, cmp.comparators[0]
        return (
            isinstance(left, ast.Name)
            and left.id == "__name__"
            and isinstance(right, ast.Constant)
            and right.value == "__main__"
        ) or (
            isinstance(right, ast.Name)
            and right.id == "__name__"
            and isinstance(left, ast.Constant)
            and left.value == "__main__"
        )

    def _is_dangerous_setup_call(self, call: ast.Call, aliases: dict[str, str]) -> str | None:
        sym = self._resolve_call_target(call, aliases)
        if not sym:
            return None
        if sym in SETUP_DANGEROUS_CALLS or sym in CTYPES_LOADERS:
            return sym
        if sym.startswith(("requests.", "httpx.")) and sym.rsplit(".", 1)[1] in (HTTP_TLS_METHODS | {"Session", "AsyncClient"}):
            return sym
        return None

    def _emit_setup_finding(self, lineno: int, message: str) -> None:
        if lineno in self._setup_py_flagged_lines:
            return
        self._setup_py_flagged_lines.add(lineno)
        self.findings.append(
            Finding(
                rule_id="PY-SETUP-001",
                severity="CRITICAL",
                language="python",
                path=self.rel_path,
                line=lineno,
                message=message,
                remediation="Move package metadata to declarative `pyproject.toml`, keep `setup.py` purely declarative, and remove subprocess/network/eval calls and side-effectful `cmdclass` hooks.",
            )
        )

    def _analyze_setup_py(self, tree: ast.Module) -> None:
        fn_defs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        cls_defs: dict[str, ast.ClassDef] = {}
        module_cmdclass_assigns: dict[str, ast.expr] = {}
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_defs[stmt.name] = stmt
            elif isinstance(stmt, ast.ClassDef):
                cls_defs[stmt.name] = stmt
            elif isinstance(stmt, ast.Assign) and (
                isinstance(stmt.value, ast.Dict)
                or (isinstance(stmt.value, ast.Call) and self._resolve_call_target(stmt.value) == "builtins.dict")
            ):
                for t in stmt.targets:
                    if isinstance(t, ast.Name):
                        module_cmdclass_assigns[t.id] = stmt.value

        cmdclass_targets: set[str] = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            call_sym = self._resolve_call_target(node)
            is_setup_call = (
                call_sym in ("setuptools.setup", "distutils.core.setup")
                or (isinstance(node.func, ast.Name) and node.func.id == "setup")
            )
            if not is_setup_call:
                continue
            for kw in node.keywords:
                if kw.arg != "cmdclass":
                    continue
                val = kw.value
                if isinstance(val, ast.Name) and val.id in module_cmdclass_assigns:
                    val = module_cmdclass_assigns[val.id]
                if isinstance(val, ast.Dict):
                    for dv in val.values:
                        if isinstance(dv, ast.Name):
                            cmdclass_targets.add(dv.id)
                elif isinstance(val, ast.Call) and self._resolve_call_target(val) == "builtins.dict":
                    for dkw in val.keywords:
                        if isinstance(dkw.value, ast.Name):
                            cmdclass_targets.add(dkw.value.id)
                    if val.args and isinstance(val.args[0], ast.Dict):
                        for dv in val.args[0].values:
                            if isinstance(dv, ast.Name):
                                cmdclass_targets.add(dv.id)

        for cls_name, cls_node in cls_defs.items():
            for base in cls_node.bases:
                base_sym = self._resolve_expr_symbol(base)
                base_leaf = base_sym.rsplit(".", 1)[-1] if base_sym else _base_class_name(base)
                if base_leaf in SETUP_CMDCLASS_BASES:
                    cmdclass_targets.add(cls_name)

        active_helpers: list[str] = []
        visited_helpers: set[str] = set()

        def _collect_local_aliases(stmts: list[ast.stmt], base_aliases: dict[str, str]) -> dict[str, str]:
            local = dict(base_aliases)
            for s in stmts:
                for ch in ast.walk(s):
                    if isinstance(ch, ast.Import):
                        for alias in ch.names:
                            if alias.asname:
                                local[alias.asname] = alias.name
                            else:
                                top = alias.name.split(".", 1)[0]
                                local[top] = top
                    elif isinstance(ch, ast.ImportFrom):
                        mod = ch.module or ""
                        if mod and ch.level == 0:
                            for alias in ch.names:
                                if alias.name != "*":
                                    local[alias.asname or alias.name] = f"{mod}.{alias.name}"
                    elif isinstance(ch, ast.Assign):
                        sym = self._resolve_expr_symbol(ch.value, local)
                        if sym:
                            for t in ch.targets:
                                if isinstance(t, ast.Name):
                                    local[t.id] = sym
                    elif isinstance(ch, ast.AnnAssign) and ch.value is not None and isinstance(ch.target, ast.Name):
                        sym = self._resolve_expr_symbol(ch.value, local)
                        if sym:
                            local[ch.target.id] = sym
            return local

        # 1. Inspect module-level statements outside `if __name__ == "__main__":`
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)):
                continue
            if self._is_main_guard(stmt):
                continue
            for ch in ast.walk(stmt):
                if isinstance(ch, ast.Call):
                    bad_sym = self._is_dangerous_setup_call(ch, self.symbol_aliases)
                    if bad_sym:
                        self._emit_setup_finding(
                            ch.lineno,
                            f"Top-level `{bad_sym}()` execution in `setup.py` runs arbitrary code during package install/metadata evaluation (CWE-94).",
                        )
                    elif isinstance(ch.func, ast.Name) and ch.func.id in fn_defs and ch.func.id not in visited_helpers:
                        active_helpers.append(ch.func.id)

        # 2. Inspect `cmdclass` handlers (classes or functions)
        for target_name in cmdclass_targets:
            if target_name in cls_defs:
                cls_node = cls_defs[target_name]
                for item in cls_node.body:
                    if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    local_aliases = _collect_local_aliases(item.body, self.symbol_aliases)
                    for ch in ast.walk(item):
                        if not isinstance(ch, ast.Call):
                            continue
                        bad_sym = self._is_dangerous_setup_call(ch, local_aliases)
                        if bad_sym:
                            self._emit_setup_finding(
                                ch.lineno,
                                f"`setup.py` `cmdclass` handler `{target_name}.{item.name}()` invokes dangerous `{bad_sym}()` during installation (CWE-94).",
                            )
                            continue
                        if isinstance(ch.func, ast.Name) and ch.func.id in fn_defs:
                            if ch.func.id not in visited_helpers:
                                active_helpers.append(ch.func.id)
                            self._emit_setup_finding(
                                ch.lineno,
                                f"`setup.py` `cmdclass` handler `{target_name}.{item.name}()` executes side-effectful helper `{ch.func.id}()` during installation (CWE-94).",
                            )
                            continue
                        # Exempt trivial super().run() / Base.run(self) / logging calls
                        if isinstance(ch.func, ast.Name) and ch.func.id in SETUP_BENIGN_CMDCLASS_CALLS | {
                            "str",
                            "int",
                            "len",
                            "list",
                            "dict",
                            "set",
                            "tuple",
                            "isinstance",
                            "issubclass",
                            "hasattr",
                        }:
                            continue
                        if (
                            isinstance(ch.func, ast.Attribute)
                            and isinstance(ch.func.value, ast.Call)
                            and isinstance(ch.func.value.func, ast.Name)
                            and ch.func.value.func.id == "super"
                        ):
                            continue
                        if isinstance(ch.func, ast.Attribute) and ch.func.attr in ("run", "initialize_options", "finalize_options", "announce", "info", "debug", "warn"):
                            recv_sym = self._resolve_expr_symbol(ch.func.value, local_aliases)
                            recv_leaf = recv_sym.rsplit(".", 1)[-1] if recv_sym else _base_class_name(ch.func.value)
                            if recv_leaf in SETUP_CMDCLASS_BASES or recv_leaf in ("self", "log", "logger"):
                                continue
                        self._emit_setup_finding(
                            ch.lineno,
                            f"`setup.py` `cmdclass` handler `{target_name}.{item.name}()` executes side-effectful code during installation (CWE-94).",
                        )
            elif target_name in fn_defs and target_name not in visited_helpers:
                active_helpers.append(target_name)

        # 3. Transitively inspect helper functions called from top-level setup.py or cmdclass
        while active_helpers:
            hname = active_helpers.pop()
            if hname in visited_helpers:
                continue
            visited_helpers.add(hname)
            fn_node = fn_defs.get(hname)
            if fn_node is None:
                continue
            local_aliases = _collect_local_aliases(fn_node.body, self.symbol_aliases)
            for ch in ast.walk(fn_node):
                if not isinstance(ch, ast.Call):
                    continue
                bad_sym = self._is_dangerous_setup_call(ch, local_aliases)
                if bad_sym:
                    self._emit_setup_finding(
                        ch.lineno,
                        f"`setup.py` helper `{hname}()` executes `{bad_sym}()` during package setup (CWE-94).",
                    )
                elif isinstance(ch.func, ast.Name) and ch.func.id in fn_defs and ch.func.id not in visited_helpers:
                    active_helpers.append(ch.func.id)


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
