"""AI-agent surface security adapter: Trojan Source / Rules-File Unicode backdoors + MCP supply-chain checks."""
from __future__ import annotations

import io
import json
import os
import pathlib
import re
import tokenize
import tomllib
from typing import Any
import urllib.parse

from ai_sec_gate.adapters.base import (
    LanguageAdapter,
    is_placeholder_secret,
    iter_repo_files,
    strip_c_comments,
    strip_yaml_comments,
)
from ai_sec_gate.models import AdapterResult, Finding
from ai_sec_gate.safety import (
    MAX_CONFIG_FILE_BYTES,
    MAX_SOURCE_FILE_BYTES,
    is_confined_path,
    is_confined_regular_file,
    safe_read_bytes,
    safe_read_text,
)

# Bidirectional control codepoints (Trojan Source CVE-2021-42574).
BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x061C,  # ARABIC LETTER MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
    }
)

# Zero-width smuggling codepoints (excluding U+200D ZWJ and U+FE0F VS16 used in standard emoji).
ZERO_WIDTH_SMUGGLE_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x200B,  # ZERO WIDTH SPACE
        0x200C,  # ZERO WIDTH NON-JOINER
        0x2060,  # WORD JOINER
        0x2061,  # FUNCTION APPLICATION
        0x2062,  # INVISIBLE TIMES
        0x2063,  # INVISIBLE SEPARATOR
        0x2064,  # INVISIBLE PLUS
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE (suspicious when mid-file; allowed at index 0 as BOM)
    }
)

UNICODE_SCAN_SUFFIXES = (
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".rs",
    ".go",
    ".c",
    ".h",
    ".sh",
    ".bash",
    ".mk",
    ".in",
    ".yml",
    ".yaml",
    ".toml",
    ".json",
    ".mdc",
    ".md",
)
UNICODE_SCAN_NAMES = frozenset({"Makefile", "GNUmakefile", "makefile"})

PINNED_NPM_SPEC_RE = re.compile(r"^(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+@[0-9]+\.[0-9]+\.[0-9]+")
PINNED_PY_SPEC_RE = re.compile(r"^[A-Za-z0-9._-]+==[0-9]+\.[0-9]+")
PINNED_GIT_SHA_RE = re.compile(r"@[0-9a-f]{40}$")
PINNED_DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
PINNED_DOCKER_TAG_RE = re.compile(r":[0-9]+\.[0-9]+")
MCP_CONFIG_REL_PATHS = frozenset(
    {
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        ".windsurf/mcp.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
        "claude_desktop_config.json",
    }
)
GHA_RUN_KEY_RE = re.compile(r"^([ \t]*+)(?:-[ \t]++)?run:[ \t]*+(.*)$")
GHA_WRITE_ALL_RE = re.compile(r"^[ \t]*+permissions:[ \t]*+write-all\b", re.IGNORECASE)
GHA_DANGEROUS_PERMS = frozenset(
    {
        "contents",
        "packages",
        "id-token",
        "actions",
        "deployments",
        "pull-requests",
        "issues",
        "checks",
        "statuses",
        "attestations",
    }
)
GHA_DANGEROUS_PERM_RE = re.compile(
    r"^[ \t]*+(contents|packages|id-token|actions|security-events|deployments|pull-requests|issues|checks|statuses|attestations):[ \t]*+write\b",
    re.IGNORECASE,
)
GHA_INLINE_PERM_RE = re.compile(r"^[ \t]*+permissions:[ \t]*+\{([^}\n]{0,400}+)\}", re.IGNORECASE)
GHA_PR_TRIGGER_RE = re.compile(r"\bpull_request(?:_target)?\b")
GHA_PR_TARGET_RE = re.compile(r"\bpull_request_target\b")
GHA_JOB_KEY_RE = re.compile(r"^  ([A-Za-z0-9_-]{1,80}+):[ \t]*+$")
UNTRUSTED_GHA_EXPR_RE = re.compile(
    r"\$\{\{[ \t]*+"
    r"("
    r"github\.head_ref"
    r"|github\.event\.(?:"
    r"issue\.(?:title|body)"
    r"|pull_request\.(?:title|body|head\.(?:ref|label|repo\.default_branch))"
    r"|comment\.body"
    r"|review(?:_comment)?\.body"
    r"|discussion\.(?:title|body)"
    r"|head_commit\.(?:message|author\.(?:name|email))"
    r"|commits\[[^\]]{1,20}+\]\.(?:message|author\.(?:name|email))"
    r"|workflow_run\.(?:head_branch|head_commit\.message)"
    r"|pages\[[^\]]{1,20}+\]\.page_name"
    r")"
    r"|inputs\.[A-Za-z0-9_-]{1,80}+"
    r")"
    r"[ \t]*+\}\}"
)

_OPT_BIN_PATH = r"(?:/(?:[A-Za-z0-9._+-]++/)++)?(?:env[ \t]++(?:-S[ \t]++)?)?"

GIT_SECTION_RE = re.compile(r'^\[([A-Za-z0-9_-]{1,64}+)(?:[ \t]++"([^"\n]{0,200}+)")?\]')
GIT_KV_RE = re.compile(r"^([A-Za-z0-9_.-]{1,80}+)[ \t]*+=[ \t]*+(.*)$")
GIT_HOOK_SUSPICIOUS_RE = re.compile(
    r"(?:\b(?:curl|wget|fetch)\b[^\n|]{0,240}?\|\s*+"
    + _OPT_BIN_PATH
    + r"(?:sh|bash|zsh|python[23]?|perl|ruby)\b"
    r"|\b(?:python[23]?|perl|ruby)\s++-[ce]\b"
    r"|\bnode\s++-e\b"
    r"|\bbase64\s++-[dD]\b"
    r"|\beval\s++"
    r"|/dev/tcp/"
    r"|(?:^|[\s;&|])(?:/tmp/|/var/tmp/|\.\./\.\./))",
    re.IGNORECASE,
)

YARN_OFFICIAL_RELEASE_RE = re.compile(
    r"^\.?/?\.yarn/releases/yarn-[0-9]++\.[0-9]++\.[0-9]++(?:-[A-Za-z0-9-]++)?\.cjs$"
)
PKG_LIFECYCLE_KEYS = frozenset({"preinstall", "install", "postinstall", "prepublish", "prepare"})
PKG_LIFECYCLE_EXEC_RE = re.compile(
    r"(?:\b(?:curl|wget|fetch)\b[^\n|]{0,300}?\|\s*+"
    + _OPT_BIN_PATH
    + r"(?:sh|bash|zsh|dash|ksh|python[23]?|node|perl|ruby)\b"
    r"|\bbase64\s++-[dD]\b[^\n|]{0,200}?\|\s*+"
    + _OPT_BIN_PATH
    + r"(?:sh|bash|zsh)\b"
    r"|\b(?:node\s++-e|python[23]?\s++-c|ruby\s++-e|perl\s++-e|php\s++-r)\b"
    r"|\b"
    + _OPT_BIN_PATH
    + r"(?:sh|bash|zsh)\s++-c\b"
    r"|\bcmd(?:\.exe)?\s++/c\b"
    r"|\bpowershell(?:\.exe)?\s++-(?:c|command|enc|encodedcommand)\b"
    r"|\beval(?:\s++[\"'$`(]|\s++[A-Za-z_]))",
    re.IGNORECASE,
)

MAKEFILE_EXACT_NAMES = frozenset({"Makefile", "GNUmakefile", "makefile", "Makefile.in"})
MAKE_PIPE_EXEC_RE = re.compile(
    r"\b(?:curl|wget|fetch|lynx)\b[^\n|]{0,300}?\|\s*+"
    + _OPT_BIN_PATH
    + r"(?:sh|bash|zsh|dash|ksh|python[23]?|perl|ruby)\b",
    re.IGNORECASE,
)
MAKE_SHELL_DANGER_RE = re.compile(
    r"(?:\b(?:curl|wget|fetch)\b|\bpython[23]?\s++-c\b|\bnode\s++-e\b|\bbase64\s++-[dD]\b|\beval\b)",
    re.IGNORECASE,
)
MAKE_VAR_REF_RE = re.compile(r"\$[({]([A-Za-z0-9_]{1,80}+)[)}]")
MAKE_SH_C_RE = re.compile(
    r"""\b""" + _OPT_BIN_PATH + r"""(?:sh|bash)\s++-c\s++(['"])([^\n'"]{1,300}+)\1"""
)
SAFE_MAKE_SHELL_VARS = frozenset(
    {"CURDIR", "PWD", "MAKE", "TOPDIR", "SRCDIR", "BUILDDIR", "abs_top_srcdir", "abs_top_builddir"}
)
SAFE_MAKE_RECIPE_VARS = frozenset(
    {
        "MAKE",
        "CC",
        "CXX",
        "CFLAGS",
        "CXXFLAGS",
        "LDFLAGS",
        "CPPFLAGS",
        "AR",
        "RANLIB",
        "INSTALL",
        "DESTDIR",
        "PREFIX",
        "MKDIR_P",
    }
)

IAM_K8S_KIND_RE = re.compile(
    r"^[ \t]*+kind:[ \t]*+[\"']?(?:ClusterRole|Role)[\"']?[ \t]*+$",
    re.MULTILINE,
)

SUPPRESS_NON_PROD_DIRS = frozenset(
    {
        "test",
        "tests",
        "__tests__",
        "__mocks__",
        "mock",
        "mocks",
        "bench",
        "benches",
        "benchmarks",
        "example",
        "examples",
        "fuzz",
        "testdata",
    }
)
PY_NOQA_RE = re.compile(r"^#\s*+(?:(?:ruff|flake8)\s*+:\s*+)?noqa(?:\s*+:\s*+([^\r\n]{1,200}+))?", re.IGNORECASE)
PY_SEC_CODE_RE = re.compile(r"\bS(?:[0-9]{3})?(?=\s|,|$)")
PY_NOSEC_RE = re.compile(r"^#\s*+nosec\b", re.IGNORECASE)
JS_ESLINT_DISABLE_RE = re.compile(r"\beslint-disable(?:-next-line|-line)?\b([^\r\n*]{0,200}+)?", re.IGNORECASE)
JS_SEC_ESLINT_RULE_RE = re.compile(r"(?:security/|no-eval|detect-)", re.IGNORECASE)
RS_ALLOW_UNDOC_UNSAFE_RE = re.compile(
    r"#!?\s*+\[\s*+allow\s*+\([^)\n]{0,200}?\bclippy::undocumented_unsafe_blocks\b"
)
GO_NOSEC_RE = re.compile(r"(?:^|\s)#?nosec\b", re.IGNORECASE)

CORE_SOURCE_DIRS = frozenset({"src", "app", "lib", "pkg", "crates", "cmd", "internal", "server", "api"})
BROAD_EXCLUDE_PATTERNS = frozenset(
    {
        "",
        "*",
        "**",
        "*/*",
        "**/*",
        "**/*.py",
        "**/*.js",
        "**/*.ts",
        "**/*.tsx",
        "**/*.jsx",
        "**/*.rs",
        "**/*.go",
        "*.py",
        "*.js",
        "*.ts",
        "*.rs",
        "*.go",
        "src",
        "src/*",
        "src/**",
        "app",
        "app/*",
        "app/**",
        "lib",
        "lib/*",
        "lib/**",
        "pkg",
        "pkg/*",
        "pkg/**",
        "crates",
        "crates/*",
        "crates/**",
        "cmd",
        "cmd/*",
        "cmd/**",
        "internal",
        "internal/*",
        "internal/**",
        "server",
        "server/*",
        "server/**",
        "api",
        "api/*",
        "api/**",
    }
)


def _is_gha_workflow_or_action(rel_lower: str) -> bool:
    if rel_lower in ("action.yml", "action.yaml"):
        return True
    if rel_lower.startswith(".github/workflows/") and rel_lower.endswith((".yml", ".yaml")):
        return True
    if rel_lower.startswith(".github/actions/") and rel_lower.endswith(("/action.yml", "/action.yaml")):
        return True
    return False


def _classify_dangerous_codepoint(cp: int, *, char_index: int, is_instruction_file: bool) -> str | None:
    if cp in BIDI_CODEPOINTS:
        return f"bidirectional control character U+{cp:04X} (Trojan Source CVE-2021-42574)"
    if 0xE0000 <= cp <= 0xE007F or 0xE0100 <= cp <= 0xE01EF:
        return f"invisible Unicode tag/variation smuggler U+{cp:05X} (AI prompt-injection vector)"
    if cp == 0xFEFF and char_index == 0:
        return None
    if is_instruction_file and cp in ZERO_WIDTH_SMUGGLE_CODEPOINTS:
        return f"zero-width invisible character U+{cp:04X} inside AI instruction file"
    return None


def _is_pinned_package_spec(spec: str) -> bool:
    if not spec or spec.endswith(("@latest", ":latest")):
        return False
    if (
        PINNED_NPM_SPEC_RE.match(spec)
        or PINNED_PY_SPEC_RE.match(spec)
        or PINNED_GIT_SHA_RE.search(spec)
        or PINNED_DOCKER_DIGEST_RE.search(spec)
        or PINNED_DOCKER_TAG_RE.search(spec)
    ):
        return True
    return False


def _extract_runner_pkg_spec(command: str, args: list[str]) -> str | None:
    """Return the target package/image specifier passed to npx / bunx / uvx / pipx / uv tool run / docker run."""
    cmd_base = os.path.basename(command).lower()
    i = 0
    n = len(args)
    if cmd_base in ("pnpm", "yarn") and n >= 1 and args[0] == "dlx":
        i = 1
    elif cmd_base == "uv" and n >= 2 and args[0] == "tool" and args[1] == "run":
        i = 2
    elif cmd_base in ("docker", "podman") and n >= 1 and args[0] == "run":
        i = 1
        while i < n:
            tok = str(args[i])
            if tok in ("-e", "--env", "-v", "--volume", "-p", "--publish", "-u", "--user", "-w", "--workdir", "--name", "--network", "--entrypoint") and i + 1 < n:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return tok
        return None
    elif cmd_base not in ("npx", "bunx", "uvx", "pipx"):
        return None

    while i < n:
        tok = str(args[i])
        if tok in ("-y", "--yes", "-q", "--quiet", "--no-install"):
            i += 1
            continue
        if tok in ("--from", "-p", "--package") and i + 1 < n:
            return str(args[i + 1])
        if tok.startswith("--from=") or tok.startswith("--package="):
            return tok.split("=", 1)[1]
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def _looks_like_literal_secret(val: str) -> bool:
    stripped = val.strip()
    if len(stripped) < 8:
        return False
    return not is_placeholder_secret(stripped)


def _is_non_prod_source_path(rel_lower: str, fname_lower: str) -> bool:
    parts = rel_lower.split("/")
    for seg in parts[:-1]:
        if seg in SUPPRESS_NON_PROD_DIRS or seg.endswith(("_test", "_tests")):
            return True
    if fname_lower.endswith(("_test.py", "_test.go", ".min.js")):
        return True
    if fname_lower.startswith("test_") and fname_lower.endswith(".py"):
        return True
    if ".test." in fname_lower or ".spec." in fname_lower:
        return True
    return False


def _extract_c_comments(
    source: str,
    *,
    single_quote_strings: bool = True,
    backtick_escapes: bool = True,
) -> list[tuple[int, str]]:
    """Extract (1-based start line, comment text) for // and /* */ comments while ignoring string literals."""
    comments: list[tuple[int, str]] = []
    n = len(source)
    i = 0
    lineno = 1
    quotes = ('"', "`", "'") if single_quote_strings else ('"', "`")

    while i < n:
        ch = source[i]
        if ch == "\n":
            lineno += 1
            i += 1
            continue
        nxt = source[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            start_line = lineno
            i += 2
            start = i
            while i < n and source[i] != "\n":
                i += 1
            comments.append((start_line, source[start:i]))
            continue

        if ch == "/" and nxt == "*":
            start_line = lineno
            i += 2
            start = i
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    comments.append((start_line, source[start:i]))
                    i += 2
                    break
                if source[i] == "\n":
                    lineno += 1
                i += 1
            else:
                comments.append((start_line, source[start:i]))
            continue

        if ch in quotes:
            quote = ch
            allow_esc = backtick_escapes or quote != "`"
            i += 1
            while i < n:
                c = source[i]
                if allow_esc and c == "\\" and i + 1 < n:
                    if source[i + 1] == "\n":
                        lineno += 1
                    i += 2
                    continue
                if c == "\n":
                    lineno += 1
                if c == quote:
                    i += 1
                    break
                i += 1
            continue

        i += 1
    return comments


def _extract_make_func_calls(line: str, func_name: str) -> list[str]:
    """Extract balanced inner payloads of `$(<func_name> ...)` and `${<func_name> ...}` in O(N) time."""
    results: list[str] = []
    prefixes = ((f"$({func_name}", "(", ")"), (f"${{{func_name}", "{", "}"))
    n = len(line)
    idx = 0
    while idx < n:
        best_pos = -1
        best_spec: tuple[str, str, str] | None = None
        for spec in prefixes:
            pos = line.find(spec[0], idx)
            if pos >= 0 and (best_pos < 0 or pos < best_pos):
                best_pos = pos
                best_spec = spec
        if best_spec is None or best_pos < 0:
            break
        prefix, open_ch, close_ch = best_spec
        after = best_pos + len(prefix)
        if after >= n or not line[after].isspace():
            idx = after
            continue
        depth = 1
        j = after
        while j < n and depth > 0:
            if line[j] == "$" and j + 1 < n and line[j + 1] == open_ch:
                depth += 1
                j += 2
                continue
            if line[j] == open_ch:
                depth += 1
            elif line[j] == close_ch:
                depth -= 1
                if depth == 0:
                    results.append(line[after:j].strip())
                    j += 1
                    break
            j += 1
        idx = j
    return results


def _strip_git_ini_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "\\" and in_double and idx + 1 < len(line):
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch in ("#", ";") and not in_single and not in_double:
            return line[:idx]
    return line


def _unquote_value(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1].strip()
    return s


def _as_str_list(raw: Any) -> list[str]:
    if isinstance(raw, str):
        s = raw.strip()
        return [s] if s else []
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if isinstance(x, (str, int, float)) and str(x).strip()]
    return []


def _parse_yaml_list_tokens(raw_val: str) -> list[str]:
    s = raw_val.strip()
    if not s:
        return []
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_unquote_value(tok) for tok in inner.split(",") if _unquote_value(tok)]
    return [_unquote_value(s)]


def _extract_inline_permissions(line: str) -> list[tuple[str, str]]:
    m = GHA_INLINE_PERM_RE.match(line)
    if not m:
        return []
    pairs: list[tuple[str, str]] = []
    for item in m.group(1).split(","):
        part = item.strip()
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        pairs.append((k.strip().lower(), _unquote_value(v).lower()))
    return pairs


class AgentSurfaceAdapter(LanguageAdapter):
    """Scans AI instruction files, source files for Trojan/tag Unicode, MCP, CI, and build/config surfaces."""

    language = "agent-surface"

    def detect(self, root: pathlib.Path) -> bool:
        return root.is_dir()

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
        agent_cfg = cfg["agent_surface"]
        instr_names = {name.lower() for name in agent_cfg["instruction_files"]}
        mcp_names = set(agent_cfg["mcp_config_names"])

        unicode_candidates: list[tuple[pathlib.Path, bool]] = []
        mcp_files: list[pathlib.Path] = []
        gha_files: list[pathlib.Path] = []
        git_cfg_files: list[pathlib.Path] = []
        yarn_pkg_files: list[pathlib.Path] = []
        makefile_files: list[pathlib.Path] = []
        iam_files: list[pathlib.Path] = []
        suppress_files: list[pathlib.Path] = []

        for entry in iter_repo_files(root, ignore_dirs):
            fname = entry.name
            fname_lower = fname.lower()
            rel = entry.relative_to(root).as_posix()
            rel_lower = rel.lower()

            is_instr = (
                fname_lower in instr_names
                or rel_lower in instr_names
                or rel_lower.startswith((".cursor/rules/", ".windsurf/rules/", ".github/instructions/"))
            )
            if is_instr or fname in UNICODE_SCAN_NAMES or fname_lower.endswith(UNICODE_SCAN_SUFFIXES):
                unicode_candidates.append((entry, is_instr))

            if fname in mcp_names or rel in MCP_CONFIG_REL_PATHS:
                mcp_files.append(entry)

            if _is_gha_workflow_or_action(rel_lower):
                gha_files.append(entry)

            if fname_lower in (".gitconfig", "gitconfig", ".gitmodules"):
                git_cfg_files.append(entry)

            if fname_lower in (".yarnrc.yml", ".yarnrc", "package.json"):
                yarn_pkg_files.append(entry)

            if fname in MAKEFILE_EXACT_NAMES or fname_lower.endswith(".mk"):
                makefile_files.append(entry)

            if fname_lower.endswith((".json", ".yml", ".yaml", ".tf", ".tfvars")) and not _is_gha_workflow_or_action(rel_lower):
                iam_files.append(entry)

            if fname_lower.endswith((".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rs", ".go")) and not _is_non_prod_source_path(rel_lower, fname_lower):
                suppress_files.append(entry)

        # Explicitly inspect confined .git/config and .git/hooks/* (since .git is always skipped by iter_repo_files)
        git_internal_cfgs: list[pathlib.Path] = []
        git_config_path = root / ".git" / "config"
        if is_confined_regular_file(root, git_config_path, allow_symlinks=False):
            git_internal_cfgs.append(git_config_path)

        git_hooks_files: list[pathlib.Path] = []
        hooks_dir = root / ".git" / "hooks"
        if hooks_dir.is_dir() and not hooks_dir.is_symlink() and is_confined_path(root, hooks_dir):
            try:
                for hook_entry in sorted(hooks_dir.iterdir(), key=lambda p: p.name):
                    if hook_entry.name.endswith(".sample"):
                        continue
                    if is_confined_regular_file(root, hook_entry, allow_symlinks=False):
                        git_hooks_files.append(hook_entry)
            except OSError:
                pass

        extra_scanned = {
            *git_cfg_files,
            *yarn_pkg_files,
            *makefile_files,
            *iam_files,
            *suppress_files,
            *git_internal_cfgs,
            *git_hooks_files,
        }
        scanned_count = len({p for p, _ in unicode_candidates} | extra_scanned | set(mcp_files) | set(gha_files))

        result = AdapterResult(
            language=self.language,
            detected=True,
            files_scanned=scanned_count,
        )

        for path, is_instr in unicode_candidates:
            result.findings.extend(self._scan_unicode_file(root, path, is_instruction_file=is_instr))

        for mcp_path in mcp_files:
            result.findings.extend(self._scan_mcp_config(root, mcp_path, agent_cfg))

        for gha_path in gha_files:
            result.findings.extend(self._scan_gha_script_injection(root, gha_path))
            result.findings.extend(self._scan_gha_permissions(root, gha_path))

        for gcfg_path in [*git_internal_cfgs, *git_cfg_files]:
            result.findings.extend(self._scan_git_config(root, gcfg_path))

        for hook_path in git_hooks_files:
            result.findings.extend(self._scan_git_hook(root, hook_path))

        for ypkg_path in yarn_pkg_files:
            result.findings.extend(self._scan_yarn_and_pkg_config(root, ypkg_path))

        for mk_path in makefile_files:
            result.findings.extend(self._scan_makefile(root, mk_path))

        for iam_path in iam_files:
            result.findings.extend(self._scan_iam_and_rbac(root, iam_path))

        for sup_path in suppress_files:
            result.findings.extend(self._scan_suppressions(root, sup_path))

        if cfg.get("_trust_repo_config", True):
            result.findings.extend(self._scan_scope_tampering(root))

        return result

    def scan_file(
        self,
        root: pathlib.Path,
        file_path: pathlib.Path,
        cfg: dict[str, Any],
        *,
        no_external_sast: bool = False,
    ) -> AdapterResult | None:
        agent_cfg = cfg["agent_surface"]
        instr_names = {name.lower() for name in agent_cfg["instruction_files"]}
        mcp_names = set(agent_cfg["mcp_config_names"])
        fname = file_path.name
        fname_lower = fname.lower()
        rel = file_path.relative_to(root).as_posix()
        rel_lower = rel.lower()

        is_instr = (
            fname_lower in instr_names
            or rel_lower in instr_names
            or rel_lower.startswith((".cursor/rules/", ".windsurf/rules/", ".github/instructions/"))
        )
        is_unicode = is_instr or fname in UNICODE_SCAN_NAMES or fname_lower.endswith(UNICODE_SCAN_SUFFIXES)
        is_mcp = fname in mcp_names or rel in MCP_CONFIG_REL_PATHS
        is_gha = _is_gha_workflow_or_action(rel_lower)
        is_git_cfg = rel_lower == ".git/config" or fname_lower in (".gitconfig", "gitconfig", ".gitmodules")
        is_git_hook = rel_lower.startswith(".git/hooks/") and not fname_lower.endswith(".sample")
        is_yarn_pkg = fname_lower in (".yarnrc.yml", ".yarnrc", "package.json")
        is_make = fname in MAKEFILE_EXACT_NAMES or fname_lower.endswith(".mk")
        is_iam = fname_lower.endswith((".json", ".yml", ".yaml", ".tf", ".tfvars")) and not is_gha
        is_suppress = fname_lower.endswith((".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rs", ".go")) and not _is_non_prod_source_path(rel_lower, fname_lower)
        is_scope_cfg = rel_lower in (".ai-sec-gate.toml", "pyproject.toml") and bool(cfg.get("_trust_repo_config", True))

        if not (is_unicode or is_mcp or is_gha or is_git_cfg or is_git_hook or is_yarn_pkg or is_make or is_iam or is_suppress or is_scope_cfg):
            return None
        result = AdapterResult(language=self.language, detected=True, files_scanned=1)
        if is_unicode:
            result.findings.extend(self._scan_unicode_file(root, file_path, is_instruction_file=is_instr))
        if is_mcp:
            result.findings.extend(self._scan_mcp_config(root, file_path, agent_cfg))
        if is_gha:
            result.findings.extend(self._scan_gha_script_injection(root, file_path))
            result.findings.extend(self._scan_gha_permissions(root, file_path))
        if is_git_cfg:
            result.findings.extend(self._scan_git_config(root, file_path))
        if is_git_hook:
            result.findings.extend(self._scan_git_hook(root, file_path))
        if is_yarn_pkg:
            result.findings.extend(self._scan_yarn_and_pkg_config(root, file_path))
        if is_make:
            result.findings.extend(self._scan_makefile(root, file_path))
        if is_iam:
            result.findings.extend(self._scan_iam_and_rbac(root, file_path))
        if is_suppress:
            result.findings.extend(self._scan_suppressions(root, file_path))
        if is_scope_cfg:
            result.findings.extend(self._scan_scope_tampering(root, only_rel=rel))
        return result

    def _scan_gha_script_injection(
        self,
        root: pathlib.Path,
        wf_path: pathlib.Path,
    ) -> list[Finding]:
        """Detect untrusted `${{ github.event.* / inputs.* }}` directly interpolated inside `run:` shell commands."""
        text = safe_read_text(wf_path, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
        if text is None or "${{" not in text:
            return []

        rel = wf_path.relative_to(root).as_posix()
        findings: list[Finding] = []
        in_run_block = False
        block_base_indent = 0

        for idx, raw_line in enumerate(text.splitlines()):
            lineno = idx + 1
            stripped = raw_line.strip()
            line_indent = len(raw_line) - len(raw_line.lstrip(" \t"))

            if in_run_block:
                if stripped and line_indent <= block_base_indent:
                    in_run_block = False
                else:
                    m_expr = UNTRUSTED_GHA_EXPR_RE.search(raw_line)
                    if m_expr:
                        findings.append(
                            Finding(
                                rule_id="CI-INJECT-001",
                                severity="CRITICAL",
                                language=self.language,
                                path=rel,
                                line=lineno,
                                message=f"Untrusted GitHub Actions expression `${{{{ {m_expr.group(1)} }}}}` interpolated directly inside `run:` shell block (CWE-78).",
                                remediation="Bind the expression to an intermediate `env:` variable and reference it as a double-quoted shell variable (`\"$VAR\"`) in `run:`.",
                            )
                        )
                    continue

            if not stripped or stripped.startswith("#"):
                continue

            m_run = GHA_RUN_KEY_RE.match(raw_line)
            if not m_run:
                continue

            rest = m_run.group(2).strip()
            if rest.startswith(("|", ">")):
                in_run_block = True
                block_base_indent = len(m_run.group(1))
                continue

            m_expr = UNTRUSTED_GHA_EXPR_RE.search(rest)
            if m_expr:
                findings.append(
                    Finding(
                        rule_id="CI-INJECT-001",
                        severity="CRITICAL",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message=f"Untrusted GitHub Actions expression `${{{{ {m_expr.group(1)} }}}}` interpolated directly inside `run:` command (CWE-78).",
                        remediation="Bind the expression to an intermediate `env:` variable and reference it as a double-quoted shell variable (`\"$VAR\"`) in `run:`.",
                    )
                )

        return findings

    def _scan_gha_permissions(
        self,
        root: pathlib.Path,
        wf_path: pathlib.Path,
    ) -> list[Finding]:
        """Flag `permissions: write-all`, unguarded `pull_request_target`, and write-scoped PR jobs/workflows (CI-PERM-001)."""
        rel = wf_path.relative_to(root).as_posix()
        if not rel.lower().startswith(".github/workflows/"):
            return []
        text = safe_read_text(wf_path, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
        if text is None:
            return []
        if "permissions" not in text and "pull_request_target" not in text:
            return []

        clean_lines = strip_yaml_comments(text).splitlines()
        findings: list[Finding] = []

        # 1. Always flag `permissions: write-all` anywhere in a workflow
        for idx, line in enumerate(clean_lines):
            if GHA_WRITE_ALL_RE.match(line):
                findings.append(
                    Finding(
                        rule_id="CI-PERM-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=idx + 1,
                        message="GitHub Actions workflow declares `permissions: write-all` (violates least privilege, CWE-250).",
                        remediation="Set top-level `permissions: { contents: read }` and grant write scopes only to isolated release/publish jobs.",
                    )
                )

        # Locate `jobs:` split
        jobs_idx = next((i for i, ln in enumerate(clean_lines) if ln.startswith("jobs:")), len(clean_lines))
        header_lines = clean_lines[:jobs_idx]
        triggers_on_pr = any(GHA_PR_TRIGGER_RE.search(ln) for ln in header_lines)
        pr_target_line = next(
            (i + 1 for i, ln in enumerate(header_lines) if GHA_PR_TARGET_RE.search(ln)),
            None,
        )
        has_wf_permissions = any(ln.startswith("permissions:") for ln in header_lines)

        if pr_target_line is not None and not has_wf_permissions:
            findings.append(
                Finding(
                    rule_id="CI-PERM-001",
                    severity="HIGH",
                    language=self.language,
                    path=rel,
                    line=pr_target_line,
                    message="Workflow triggers on `pull_request_target` without an explicit top-level `permissions:` restriction (CWE-250).",
                    remediation="Add top-level `permissions: { contents: read }` (or `permissions: {}`) and grant write permissions only to isolated non-PR jobs.",
                )
            )

        if not triggers_on_pr:
            return findings

        # 2. Workflow-level write permissions (inline flow mapping or block) on a PR-triggered workflow
        in_wf_perms = False
        for idx, line in enumerate(header_lines):
            if line.startswith("permissions:"):
                inline_pairs = _extract_inline_permissions(line)
                for scope, level in inline_pairs:
                    if level == "write" and (scope in GHA_DANGEROUS_PERMS or (scope == "security-events" and pr_target_line is not None)):
                        findings.append(
                            Finding(
                                rule_id="CI-PERM-001",
                                severity="HIGH",
                                language=self.language,
                                path=rel,
                                line=idx + 1,
                                message=f"Workflow triggers on `pull_request` with workflow-level `{scope}: write` permission (CWE-250).",
                                remediation="Restrict top-level `permissions` to `contents: read` and move write operations into a separate `main`-only job.",
                            )
                        )
                in_wf_perms = not bool(inline_pairs) and "{" not in line
                continue
            if in_wf_perms:
                if line and not line[0].isspace():
                    in_wf_perms = False
                    continue
                m = GHA_DANGEROUS_PERM_RE.match(line)
                if m:
                    scope = m.group(1).lower()
                    if scope in GHA_DANGEROUS_PERMS or (scope == "security-events" and pr_target_line is not None):
                        findings.append(
                            Finding(
                                rule_id="CI-PERM-001",
                                severity="HIGH",
                                language=self.language,
                                path=rel,
                                line=idx + 1,
                                message=f"Workflow triggers on `pull_request` with workflow-level `{m.group(1)}: write` permission (CWE-250).",
                                remediation="Restrict top-level `permissions` to `contents: read` and move write operations into a separate `main`-only job.",
                            )
                        )

        # 3. Per-job write permissions on PR-triggered jobs lacking a non-PR `if:` guard
        job_starts: list[tuple[int, str]] = []
        for idx in range(jobs_idx + 1, len(clean_lines)):
            jm = GHA_JOB_KEY_RE.match(clean_lines[idx])
            if jm:
                job_starts.append((idx, jm.group(1)))

        for pos, (start_i, job_name) in enumerate(job_starts):
            end_i = job_starts[pos + 1][0] if pos + 1 < len(job_starts) else len(clean_lines)
            job_lines = clean_lines[start_i + 1 : end_i]
            job_if = ""
            for jl in job_lines:
                if jl.startswith("    steps:"):
                    break
                if jl.startswith("    if:"):
                    job_if = jl[len("    if:") :].strip()
                    break
            if pr_target_line is not None:
                excludes_pr = (
                    "!= 'pull_request_target'" in job_if
                    or '!= "pull_request_target"' in job_if
                    or ("event_name == 'push'" in job_if and "pull_request" not in job_if)
                    or ('event_name == "push"' in job_if and "pull_request" not in job_if)
                    or ("refs/heads/main" in job_if and "pull_request" not in job_if)
                )
            else:
                excludes_pr = (
                    "!= 'pull_request'" in job_if
                    or '!= "pull_request"' in job_if
                    or ("event_name == 'push'" in job_if and "pull_request" not in job_if)
                    or ('event_name == "push"' in job_if and "pull_request" not in job_if)
                    or ("refs/heads/main" in job_if and "pull_request" not in job_if)
                )
            if excludes_pr:
                continue

            is_codeql_job = any(
                (
                    "github/codeql-action/analyze" in jl
                    or "github/codeql-action/upload-sarif" in jl
                    or bool(re.match(r"^\s+uses:\s+\S+/\.github/workflows/\S+@[0-9a-f]{40}\b", jl))
                )
                for jl in job_lines
            )

            in_job_perms = False
            for off, jl in enumerate(job_lines):
                if jl.startswith("    steps:"):
                    break
                if jl.startswith("    permissions:"):
                    inline_pairs = _extract_inline_permissions(jl)
                    for scope, level in inline_pairs:
                        if level != "write":
                            continue
                        if scope == "security-events" and is_codeql_job and pr_target_line is None:
                            continue
                        if scope in GHA_DANGEROUS_PERMS or scope == "security-events":
                            findings.append(
                                Finding(
                                    rule_id="CI-PERM-001",
                                    severity="HIGH",
                                    language=self.language,
                                    path=rel,
                                    line=start_i + 1 + off + 1,
                                    message=f"PR-triggered job `{job_name}` grants `{scope}: write` without isolating write steps into a `main`-only job (CWE-250).",
                                    remediation="Keep PR jobs at `contents: read` and move write operations (e.g. badge pushes or releases) into a separate job guarded by `if: github.ref == 'refs/heads/main' && github.event_name != 'pull_request'`.",
                                )
                            )
                    in_job_perms = not bool(inline_pairs) and "{" not in jl
                    continue
                if in_job_perms:
                    if jl.strip() and not jl.startswith("      "):
                        in_job_perms = False
                        continue
                    m = GHA_DANGEROUS_PERM_RE.match(jl)
                    if m:
                        scope = m.group(1).lower()
                        if scope == "security-events" and is_codeql_job and pr_target_line is None:
                            continue
                        findings.append(
                            Finding(
                                rule_id="CI-PERM-001",
                                severity="HIGH",
                                language=self.language,
                                path=rel,
                                line=start_i + 1 + off + 1,
                                message=f"PR-triggered job `{job_name}` grants `{m.group(1)}: write` without isolating write steps into a `main`-only job (CWE-250).",
                                remediation="Keep PR jobs at `contents: read` and move write operations (e.g. badge pushes or releases) into a separate job guarded by `if: github.ref == 'refs/heads/main' && github.event_name != 'pull_request'`.",
                            )
                        )

        return findings

    def _scan_git_config(self, root: pathlib.Path, cfg_path: pathlib.Path) -> list[Finding]:
        """Detect arbitrary command execution directives in `.git/config`, `.gitconfig`, or `.gitmodules` (CFG-GIT-001)."""
        text = safe_read_text(cfg_path, root=root, max_bytes=MAX_CONFIG_FILE_BYTES, allow_symlinks=False)
        if text is None:
            return []
        rel = cfg_path.relative_to(root).as_posix()
        is_gitmodules = cfg_path.name.lower() == ".gitmodules"
        findings: list[Finding] = []
        section = ""

        for idx, raw_line in enumerate(text.splitlines()):
            lineno = idx + 1
            clean = _strip_git_ini_comment(raw_line).strip()
            if not clean:
                continue
            sm = GIT_SECTION_RE.match(clean)
            if sm:
                section = sm.group(1).lower()
                continue
            km = GIT_KV_RE.match(clean)
            if not km:
                continue
            key = km.group(1).lower()
            val = _unquote_value(km.group(2))
            val_low = val.lower()

            flagged_reason: str | None = None
            if section == "core":
                if key == "fsmonitor" and val and val_low not in ("false", "true"):
                    flagged_reason = f"`core.fsmonitor` executes helper `{val}`"
                elif key == "sshcommand" and val and val_low != "false":
                    flagged_reason = f"`core.sshCommand` executes `{val}`"
                elif key == "hookspath" and val and val_low not in ("/dev/null", "nul"):
                    norm_parts = val.replace("\\", "/").split("/")
                    if val.startswith(("/", "~", "\\")) or ".." in norm_parts or not is_confined_path(root, root / val):
                        flagged_reason = f"`core.hooksPath` points outside the repository (`{val}`)"
            elif section == "filter" and key in ("clean", "smudge", "process"):
                if val and val_low != "false" and not val_low.startswith(("git-lfs ", "git lfs ")):
                    flagged_reason = f"`filter.*.{key}` executes arbitrary filter `{val}`"
            elif section == "alias" and val.startswith("!"):
                flagged_reason = f"`alias.{km.group(1)}` executes shell command via `!`"
            elif section == "remote" and key in ("uploadpack", "receivepack") and val:
                flagged_reason = f"`remote.*.{key}` overrides remote executable (`{val}`)"

            if flagged_reason is None and (is_gitmodules or section == "submodule"):
                if key == "url" and val_low.startswith("ext::"):
                    flagged_reason = "`.gitmodules` declares `ext::` remote helper command"
                elif key == "update" and val.startswith("!"):
                    flagged_reason = "`.gitmodules` declares `!` shell update command"

            if flagged_reason:
                findings.append(
                    Finding(
                        rule_id="CFG-GIT-001",
                        severity="CRITICAL",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message=f"Git config {flagged_reason} (CWE-78 data-to-code escalation).",
                        remediation="Remove executable git config directives (`fsmonitor`, `sshCommand`, external `hooksPath`, custom `filter.*`, `!` aliases/submodules) from repository configs.",
                    )
                )

        return findings

    def _scan_git_hook(self, root: pathlib.Path, hook_path: pathlib.Path) -> list[Finding]:
        """Flag suspicious non-sample `.git/hooks/*` scripts executing remote fetches or inline payloads (CFG-GIT-001)."""
        text = safe_read_text(hook_path, root=root, max_bytes=MAX_CONFIG_FILE_BYTES, allow_symlinks=False)
        if text is None:
            return []
        if "# File generated by pre-commit" in text or ("pre-commit" in text and "hook-impl" in text):
            return []
        rel = hook_path.relative_to(root).as_posix()
        findings: list[Finding] = []
        for idx, raw_line in enumerate(text.splitlines()):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if GIT_HOOK_SUSPICIOUS_RE.search(raw_line):
                findings.append(
                    Finding(
                        rule_id="CFG-GIT-001",
                        severity="CRITICAL",
                        language=self.language,
                        path=rel,
                        line=idx + 1,
                        message="Active `.git/hooks/` script contains suspicious remote fetch or inline code execution (CWE-78).",
                        remediation="Inspect and remove untrusted `.git/hooks/` scripts; prefer reviewed repo-local `.githooks/` with `pre-commit`.",
                    )
                )
                break
        return findings

    def _scan_yarn_and_pkg_config(self, root: pathlib.Path, cfg_path: pathlib.Path) -> list[Finding]:
        """Detect unsafe Yarn config plugins/yarnPath/enableScripts and npm/yarn lifecycle hook RCE (CFG-YARN-001)."""
        rel = cfg_path.relative_to(root).as_posix()
        fname_lower = cfg_path.name.lower()
        findings: list[Finding] = []

        if fname_lower == "package.json":
            raw_text = safe_read_text(cfg_path, root=root, max_bytes=MAX_CONFIG_FILE_BYTES, errors="strict")
            if raw_text is None:
                return []
            try:
                data = json.loads(raw_text)
            except json.JSONDecodeError:
                return []
            if not isinstance(data, dict):
                return []
            scripts = data.get("scripts")
            if not isinstance(scripts, dict):
                return []
            raw_lines = raw_text.splitlines()
            for hook_name, cmd in scripts.items():
                if str(hook_name) not in PKG_LIFECYCLE_KEYS or not isinstance(cmd, str):
                    continue
                if PKG_LIFECYCLE_EXEC_RE.search(cmd):
                    marker = f'"{hook_name}"'
                    lineno = next((i + 1 for i, ln in enumerate(raw_lines) if marker in ln), 1)
                    findings.append(
                        Finding(
                            rule_id="CFG-YARN-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=lineno,
                            message=f"`package.json` lifecycle script `{hook_name}` executes shell/inline code on install (CWE-829).",
                            remediation="Remove download-and-execute, `sh -c`, `eval`, and inline interpreter calls from package install hooks, and run installs with `--ignore-scripts`.",
                        )
                    )
            return findings

        text = safe_read_text(cfg_path, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
        if text is None:
            return []

        if fname_lower == ".yarnrc":
            for idx, raw_line in enumerate(text.splitlines()):
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                low = stripped.lower()
                if low.startswith("yarn-path"):
                    parts = stripped.split(None, 1)
                    if len(parts) == 2:
                        ypath = _unquote_value(parts[1])
                        if ypath.startswith(("http://", "https://")) or not YARN_OFFICIAL_RELEASE_RE.match(ypath):
                            findings.append(
                                Finding(
                                    rule_id="CFG-YARN-001",
                                    severity="HIGH",
                                    language=self.language,
                                    path=rel,
                                    line=idx + 1,
                                    message=f"`.yarnrc` redirects Yarn execution via untrusted `yarn-path` `{ypath}` (CWE-829).",
                                    remediation="Remove custom `yarn-path` or pin an audited `.yarn/releases/yarn-<version>.cjs` bundle.",
                                )
                            )
                elif "ignore-scripts" in low and low.endswith("false"):
                    findings.append(
                        Finding(
                            rule_id="CFG-YARN-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=idx + 1,
                            message="`.yarnrc` explicitly sets `ignore-scripts false`, enabling automatic lifecycle script execution (CWE-829).",
                            remediation="Enable `ignore-scripts true` or remove the override so untrusted dependencies cannot execute install hooks.",
                        )
                    )
            return findings

        # .yarnrc.yml
        clean_lines = strip_yaml_comments(text).splitlines()
        in_plugins = False
        in_whitelist = False
        plugin_spec = ""
        plugin_path = ""
        plugin_line = 0

        def _flush_plugin() -> None:
            nonlocal plugin_spec, plugin_path, plugin_line
            if not plugin_spec and not plugin_path:
                return
            is_official_spec = (
                plugin_spec.startswith("@yarnpkg/plugin-")
                and "://" not in plugin_spec
                and ".." not in plugin_spec
                and "\\" not in plugin_spec
                and "/" not in plugin_spec[len("@yarnpkg/plugin-") :]
            )
            is_official_path = (not plugin_path) or (
                plugin_path.startswith(".yarn/plugins/@yarnpkg/")
                and plugin_path.endswith(".cjs")
                and ".." not in plugin_path
            )
            if not (is_official_spec and is_official_path):
                target_desc = plugin_spec or plugin_path
                findings.append(
                    Finding(
                        rule_id="CFG-YARN-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=plugin_line or 1,
                        message=f"`.yarnrc.yml` loads untrusted Yarn plugin `{target_desc}` (CWE-829).",
                        remediation="Remove third-party/remote Yarn `plugins:` entries or restrict to official `@yarnpkg/plugin-*` bundles.",
                    )
                )
            plugin_spec = ""
            plugin_path = ""
            plugin_line = 0

        def _assign_plugin_kv(k_raw: str, v_raw: str) -> None:
            nonlocal plugin_spec, plugin_path
            kl = k_raw.strip().lower()
            vv = _unquote_value(v_raw)
            if kl == "spec":
                plugin_spec = vv
            elif kl == "path":
                plugin_path = vv

        def _apply_plugin_entry(entry_text: str) -> None:
            nonlocal plugin_path
            s = entry_text.strip()
            if not s:
                return
            if s.startswith("{") and s.endswith("}"):
                inner = s[1:-1].strip()
                # Split flow mapping entries on commas outside quotes
                parts: list[str] = []
                cur: list[str] = []
                in_sq = False
                in_dq = False
                for ch in inner:
                    if ch == "'" and not in_dq:
                        in_sq = not in_sq
                    elif ch == '"' and not in_sq:
                        in_dq = not in_dq
                    elif ch == "," and not in_sq and not in_dq:
                        parts.append("".join(cur))
                        cur = []
                        continue
                    cur.append(ch)
                if cur:
                    parts.append("".join(cur))
                matched_kv = False
                for part in parts:
                    if ":" in part:
                        k, v = part.split(":", 1)
                        if k.strip().lower() in ("spec", "path") or ": " in part:
                            _assign_plugin_kv(k, v)
                            matched_kv = True
                if not matched_kv and inner:
                    plugin_path = _unquote_value(inner)
                return

            unquoted = _unquote_value(s)
            if unquoted.lower().startswith(("http://", "https://")):
                plugin_path = unquoted
                return
            if ":" in s:
                k, v = s.split(":", 1)
                if k.strip().lower() in ("spec", "path") or ": " in s:
                    _assign_plugin_kv(k, v)
                    return
            plugin_path = unquoted

        for idx, line in enumerate(clean_lines):
            lineno = idx + 1
            stripped = line.strip()
            if not stripped:
                continue
            indent = len(line) - len(line.lstrip(" \t"))
            if indent == 0:
                _flush_plugin()
                in_plugins = False
                in_whitelist = False

            if in_plugins:
                if stripped.startswith("-"):
                    _flush_plugin()
                    plugin_line = lineno
                    _apply_plugin_entry(stripped[1:].strip())
                else:
                    if not plugin_line:
                        plugin_line = lineno
                    _apply_plugin_entry(stripped)
                continue

            if in_whitelist:
                if stripped.startswith("-"):
                    findings.append(
                        Finding(
                            rule_id="CFG-YARN-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=lineno,
                            message="`.yarnrc.yml` declares `unsafeHttpWhitelist` allowing plaintext HTTP package fetches (CWE-829).",
                            remediation="Remove `unsafeHttpWhitelist` and enforce HTTPS registries.",
                        )
                    )
                    in_whitelist = False
                continue

            if indent == 0 and ":" in stripped:
                key, raw_val = stripped.split(":", 1)
                kl = key.strip().lower()
                val = _unquote_value(raw_val)
                if kl == "plugins":
                    in_plugins = True
                    if val and val != "[]":
                        plugin_line = lineno
                        plugin_path = val
                        _flush_plugin()
                        in_plugins = False
                elif kl == "yarnpath" and val:
                    if val.startswith(("http://", "https://")) or not YARN_OFFICIAL_RELEASE_RE.match(val):
                        findings.append(
                            Finding(
                                rule_id="CFG-YARN-001",
                                severity="HIGH",
                                language=self.language,
                                path=rel,
                                line=lineno,
                                message=f"`.yarnrc.yml` executes untrusted `yarnPath` `{val}` (CWE-829).",
                                remediation="Remove `yarnPath` or point strictly to an audited `.yarn/releases/yarn-<version>.cjs` bundle.",
                            )
                        )
                elif kl == "enablescripts" and val.lower() == "true":
                    findings.append(
                        Finding(
                            rule_id="CFG-YARN-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=lineno,
                            message="`.yarnrc.yml` sets `enableScripts: true`, allowing dependency lifecycle scripts to run during install (CWE-829).",
                            remediation="Set `enableScripts: false` in `.yarnrc.yml`.",
                        )
                    )
                elif kl == "unsafehttpwhitelist":
                    if val and val != "[]":
                        findings.append(
                            Finding(
                                rule_id="CFG-YARN-001",
                                severity="HIGH",
                                language=self.language,
                                path=rel,
                                line=lineno,
                                message="`.yarnrc.yml` declares `unsafeHttpWhitelist` allowing plaintext HTTP package fetches (CWE-829).",
                                remediation="Remove `unsafeHttpWhitelist` and enforce HTTPS registries.",
                            )
                        )
                    elif not val:
                        in_whitelist = True

        _flush_plugin()
        return findings

    def _scan_makefile(self, root: pathlib.Path, mk_path: pathlib.Path) -> list[Finding]:
        """Detect download-and-execute recipes, dynamic $(shell)/$(eval), and untrusted sh -c vars in Makefiles (CFG-MAKE-001)."""
        text = safe_read_text(mk_path, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
        if text is None:
            return []
        rel = mk_path.relative_to(root).as_posix()
        findings: list[Finding] = []

        # Join backslash-continued lines while preserving starting 1-based line numbers
        logical_lines: list[tuple[int, str]] = []
        buf = ""
        start_ln = 1
        for idx, raw_line in enumerate(text.splitlines()):
            ln = idx + 1
            if not buf:
                start_ln = ln
            stripped_right = raw_line.rstrip("\r")
            bs_count = 0
            pos = len(stripped_right) - 1
            while pos >= 0 and stripped_right[pos] == "\\":
                bs_count += 1
                pos -= 1
            if bs_count % 2 == 1:
                buf += stripped_right[:-1] + " "
            else:
                buf += stripped_right
                logical_lines.append((start_ln, buf))
                buf = ""
        if buf:
            logical_lines.append((start_ln, buf))

        for lineno, line in logical_lines:
            if line.lstrip(" \t").startswith("#"):
                continue

            if MAKE_PIPE_EXEC_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="CFG-MAKE-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message="Makefile downloads and pipes remote content directly into a shell/interpreter (CWE-78).",
                        remediation="Fetch pinned artifacts with SHA-256 checksum verification instead of piping remote URLs into a shell.",
                    )
                )
                continue

            if any(("$(shell" in eval_inner or "${shell" in eval_inner) for eval_inner in _extract_make_func_calls(line, "eval")):
                findings.append(
                    Finding(
                        rule_id="CFG-MAKE-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message="Makefile evaluates dynamic shell output via `$(eval $(shell ...))` (CWE-78).",
                        remediation="Avoid `$(eval $(shell ...))`; use static Make rules or explicit variable assignments.",
                    )
                )
                continue

            shell_flagged = False
            for shell_inner in _extract_make_func_calls(line, "shell"):
                if MAKE_SHELL_DANGER_RE.search(shell_inner):
                    shell_flagged = True
                    break
                if shell_inner.startswith(("$(", "${")):
                    m_var = MAKE_VAR_REF_RE.match(shell_inner)
                    if m_var and m_var.group(1) not in SAFE_MAKE_SHELL_VARS:
                        shell_flagged = True
                        break
            if shell_flagged:
                findings.append(
                    Finding(
                        rule_id="CFG-MAKE-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message="Makefile executes network or dynamic variable expansion inside `$(shell ...)` (CWE-78).",
                        remediation="Restrict `$(shell ...)` to fixed, non-network build metadata commands.",
                    )
                )
                continue

            for m_sh in MAKE_SH_C_RE.finditer(line):
                untrusted_vars = [v for v in MAKE_VAR_REF_RE.findall(m_sh.group(2)) if v not in SAFE_MAKE_RECIPE_VARS]
                if untrusted_vars:
                    findings.append(
                        Finding(
                            rule_id="CFG-MAKE-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=lineno,
                            message=f"Makefile interpolates Make variable `$({untrusted_vars[0]})` inside `sh -c` recipe (CWE-78).",
                            remediation="Invoke the target command directly without `sh -c` or pass validated variables via environment.",
                        )
                    )
                    break

        return findings

    def _scan_iam_and_rbac(self, root: pathlib.Path, cfg_path: pathlib.Path) -> list[Finding]:
        """Detect wildcard Allow IAM policies (JSON/YAML/Terraform) and wildcard K8s RBAC roles (CFG-IAM-001)."""
        rel = cfg_path.relative_to(root).as_posix()
        fname_lower = cfg_path.name.lower()

        if fname_lower.endswith(".json"):
            raw = safe_read_text(cfg_path, root=root, max_bytes=MAX_CONFIG_FILE_BYTES, errors="strict")
            if raw is None or ("Statement" not in raw and "Effect" not in raw):
                return []
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                return []
            return self._check_iam_json_obj(rel, raw, data)

        text = safe_read_text(cfg_path, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
        if text is None:
            return []

        if fname_lower.endswith((".yml", ".yaml")):
            return self._scan_iam_yaml(rel, text)

        if fname_lower.endswith((".tf", ".tfvars")):
            return self._scan_iam_terraform(rel, text)

        return []

    def _is_wildcard_iam_allow(self, effect: str, actions: list[str], resources: list[str]) -> bool:
        if effect.strip().lower() != "allow":
            return False
        has_global_action = any(a in ("*", "*:*") for a in actions)
        has_wildcard_resource = any(r == "*" for r in resources)
        has_service_wildcard = any(a.endswith(":*") for a in actions)
        return has_global_action or (has_wildcard_resource and has_service_wildcard)

    def _check_iam_json_obj(self, rel: str, raw: str, data: Any) -> list[Finding]:
        findings: list[Finding] = []
        raw_lines = raw.splitlines()
        checked_stmt_ids: set[int] = set()

        def _find_line(needle: str) -> int:
            return next((i + 1 for i, ln in enumerate(raw_lines) if needle in ln), 1)

        def _check_stmt(stmt: Any) -> None:
            if not isinstance(stmt, dict) or id(stmt) in checked_stmt_ids:
                return
            checked_stmt_ids.add(id(stmt))
            effect = str(stmt.get("Effect", ""))
            actions = _as_str_list(stmt.get("Action"))
            resources = _as_str_list(stmt.get("Resource"))
            if self._is_wildcard_iam_allow(effect, actions, resources):
                findings.append(
                    Finding(
                        rule_id="CFG-IAM-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=_find_line('"Effect"'),
                        message="IAM policy grants `Effect: Allow` with wildcard `Action` / `Resource` privileges (CWE-250).",
                        remediation="Apply least privilege by scoping `Action` and `Resource` to the exact required operations and ARNs.",
                    )
                )

        stack: list[tuple[Any, int]] = [(data, 0)]
        while stack:
            node, depth = stack.pop()
            if depth > 20:
                continue
            if isinstance(node, dict):
                if "Statement" in node:
                    stmts = node["Statement"]
                    if isinstance(stmts, dict):
                        _check_stmt(stmts)
                    elif isinstance(stmts, list):
                        for st in stmts:
                            _check_stmt(st)
                elif "Effect" in node and ("Action" in node or "Resource" in node):
                    _check_stmt(node)
                for v in node.values():
                    if isinstance(v, (dict, list)):
                        stack.append((v, depth + 1))
            elif isinstance(node, list):
                for item in node:
                    if isinstance(item, (dict, list)):
                        stack.append((item, depth + 1))
        return findings

    def _scan_iam_yaml(self, rel: str, text: str) -> list[Finding]:
        clean = strip_yaml_comments(text)
        lines = clean.splitlines()
        findings: list[Finding] = []

        # 1. IAM / CloudFormation / Serverless YAML
        if "Effect:" in clean and ("Action:" in clean or "Resource:" in clean):
            cur_effect = ""
            cur_actions: list[str] = []
            cur_resources: list[str] = []
            cur_line = 0
            active_list = ""
            stmt_indent = -1
            active_list_indent = -1

            def _flush_yaml_stmt() -> None:
                nonlocal cur_effect, cur_actions, cur_resources, cur_line, active_list, active_list_indent
                if cur_effect and self._is_wildcard_iam_allow(cur_effect, cur_actions, cur_resources):
                    findings.append(
                        Finding(
                            rule_id="CFG-IAM-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=cur_line or 1,
                            message="YAML IAM policy grants `Effect: Allow` with wildcard `Action` / `Resource` privileges (CWE-250).",
                            remediation="Replace wildcard `Action`/`Resource` entries with explicit scoped permissions.",
                        )
                    )
                cur_effect = ""
                cur_actions = []
                cur_resources = []
                cur_line = 0
                active_list = ""
                active_list_indent = -1

            for idx, line in enumerate(lines):
                lineno = idx + 1
                stripped = line.strip()
                if not stripped:
                    continue
                indent = len(line) - len(line.lstrip(" \t"))
                if active_list and stripped.startswith("- ") and (stmt_indent < 0 or indent > stmt_indent) and indent >= active_list_indent:
                    val = _unquote_value(stripped[2:].strip())
                    if active_list == "action":
                        cur_actions.append(val)
                    elif active_list == "resource":
                        cur_resources.append(val)
                    continue

                if stripped.startswith("- ") and (stmt_indent < 0 or indent <= stmt_indent):
                    _flush_yaml_stmt()
                    stmt_indent = indent
                    stripped = stripped[2:].strip()
                    if not stripped:
                        continue
                elif stmt_indent >= 0 and indent < stmt_indent:
                    _flush_yaml_stmt()
                    stmt_indent = -1

                if ":" in stripped:
                    active_list = ""
                    active_list_indent = -1
                    k, v = stripped.split(":", 1)
                    kl = k.strip().lower()
                    vr = v.strip()
                    if kl == "effect":
                        cur_effect = _unquote_value(vr)
                        if not cur_line:
                            cur_line = lineno
                    elif kl == "action":
                        if vr:
                            cur_actions.extend(_parse_yaml_list_tokens(vr))
                        else:
                            active_list = "action"
                            active_list_indent = indent
                        if not cur_line:
                            cur_line = lineno
                    elif kl == "resource":
                        if vr:
                            cur_resources.extend(_parse_yaml_list_tokens(vr))
                        else:
                            active_list = "resource"
                            active_list_indent = indent
            _flush_yaml_stmt()

        # 2. Kubernetes RBAC Role / ClusterRole
        if IAM_K8S_KIND_RE.search(clean) and "rules:" in clean:
            in_rules = False
            rules_indent = -1
            item_indent = -1
            verbs: list[str] = []
            resources: list[str] = []
            api_groups: list[str] = []
            rule_line = 0
            active_k8s_list = ""

            def _flush_k8s_rule() -> None:
                nonlocal verbs, resources, api_groups, rule_line, active_k8s_list
                if "*" in verbs and ("*" in resources or "*" in api_groups):
                    findings.append(
                        Finding(
                            rule_id="CFG-IAM-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=rule_line or 1,
                            message="Kubernetes RBAC role grants wildcard `verbs: [\"*\"]` over wildcard `resources` or `apiGroups` (CWE-250).",
                            remediation="Restrict RBAC `verbs`, `resources`, and `apiGroups` to the minimal required API objects.",
                        )
                    )
                verbs = []
                resources = []
                api_groups = []
                rule_line = 0
                active_k8s_list = ""

            for idx, line in enumerate(lines):
                lineno = idx + 1
                stripped = line.strip()
                if not stripped:
                    continue
                indent = len(line) - len(line.lstrip(" \t"))
                if stripped.startswith("rules:"):
                    in_rules = True
                    rules_indent = indent
                    item_indent = -1
                    continue
                if not in_rules:
                    continue
                if indent <= rules_indent and not stripped.startswith("-"):
                    _flush_k8s_rule()
                    in_rules = False
                    continue
                if stripped.startswith("- ") and (item_indent < 0 or indent <= item_indent):
                    _flush_k8s_rule()
                    item_indent = indent
                    rule_line = lineno
                    stripped = stripped[2:].strip()
                    if not stripped:
                        continue
                if active_k8s_list and stripped.startswith("- "):
                    val = _unquote_value(stripped[2:].strip())
                    if active_k8s_list == "verbs":
                        verbs.append(val)
                    elif active_k8s_list == "resources":
                        resources.append(val)
                    elif active_k8s_list == "apigroups":
                        api_groups.append(val)
                    continue
                if ":" in stripped:
                    active_k8s_list = ""
                    k, v = stripped.split(":", 1)
                    kl = k.strip().lower()
                    vr = v.strip()
                    if kl == "verbs":
                        if vr:
                            verbs.extend(_parse_yaml_list_tokens(vr))
                        else:
                            active_k8s_list = "verbs"
                    elif kl == "resources":
                        if vr:
                            resources.extend(_parse_yaml_list_tokens(vr))
                        else:
                            active_k8s_list = "resources"
                    elif kl == "apigroups":
                        if vr:
                            api_groups.extend(_parse_yaml_list_tokens(vr))
                        else:
                            active_k8s_list = "apigroups"
            _flush_k8s_rule()

        return findings

    def _scan_iam_terraform(self, rel: str, text: str) -> list[Finding]:
        """Detect wildcard Allow statements in Terraform `statement { ... }`, `jsonencode`, or heredoc IAM policies."""
        no_c = strip_c_comments(text, blank_strings=False, single_quote_strings=False)
        clean_lines = strip_yaml_comments(no_c).splitlines()
        findings: list[Finding] = []
        block_stack: list[dict[str, Any]] = []

        def _count_braces_outside_quotes(line_str: str) -> tuple[int, int]:
            opens = 0
            closes = 0
            in_sq = False
            in_dq = False
            esc = False
            for ch in line_str:
                if esc:
                    esc = False
                    continue
                if ch == "\\" and in_dq:
                    esc = True
                    continue
                if ch == "'" and not in_dq:
                    in_sq = not in_sq
                elif ch == '"' and not in_sq:
                    in_dq = not in_dq
                elif not in_sq and not in_dq:
                    if ch == "{":
                        opens += 1
                    elif ch == "}":
                        closes += 1
            return opens, closes

        def _flush_block(blk: dict[str, Any]) -> None:
            if (blk["actions"] or blk["resources"]) and self._is_wildcard_iam_allow(
                blk["effect"], blk["actions"], blk["resources"]
            ):
                findings.append(
                    Finding(
                        rule_id="CFG-IAM-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=blk["line"] or 1,
                        message="Terraform IAM statement grants wildcard `Allow` permissions (`*`) (CWE-250).",
                        remediation="Scope Terraform IAM `actions` and `resources` to the exact required services and ARNs.",
                    )
                )

        for idx, line in enumerate(clean_lines):
            lineno = idx + 1
            stripped = line.strip()
            if not stripped:
                continue

            opens, closes = _count_braces_outside_quotes(line)
            for _ in range(opens):
                block_stack.append(
                    {
                        "effect": "Allow",
                        "actions": [],
                        "resources": [],
                        "line": lineno,
                        "collecting_key": "",
                    }
                )

            if block_stack:
                top = block_stack[-1]
                collecting_key = str(top["collecting_key"])
                if collecting_key:
                    inner_toks = [
                        _unquote_value(t.strip().rstrip(","))
                        for t in stripped.rstrip("]").split(",")
                        if t.strip().rstrip(",")
                    ]
                    if collecting_key == "actions":
                        top["actions"].extend(t for t in inner_toks if t)
                    elif collecting_key == "resources":
                        top["resources"].extend(t for t in inner_toks if t)
                    if "]" in stripped:
                        top["collecting_key"] = ""
                else:
                    body = stripped
                    if "{" in body and ("}" in body or "=" in body or ":" in body):
                        # Strip leading `{` / trailing `}` for single-line brace statements
                        inner_part = body[body.find("{") + 1 :]
                        if "}" in inner_part:
                            inner_part = inner_part[: inner_part.rfind("}")]
                        if inner_part.strip():
                            body = inner_part.strip()
                    sep = "=" if "=" in body and (":" not in body or body.find("=") < body.find(":")) else ":"
                    if sep in body:
                        k, v = body.split(sep, 1)
                        kl = _unquote_value(k.strip()).lower()
                        vr = v.strip().rstrip(",")
                        if kl == "effect":
                            top["effect"] = _unquote_value(vr)
                        elif kl in ("actions", "action"):
                            if vr.startswith("[") and "]" not in vr:
                                top["collecting_key"] = "actions"
                                rest = vr[1:].strip()
                                if rest:
                                    top["actions"].extend(
                                        _unquote_value(t) for t in rest.split(",") if _unquote_value(t)
                                    )
                            else:
                                top["actions"].extend(_parse_yaml_list_tokens(vr))
                        elif kl in ("resources", "resource"):
                            if vr.startswith("[") and "]" not in vr:
                                top["collecting_key"] = "resources"
                                rest = vr[1:].strip()
                                if rest:
                                    top["resources"].extend(
                                        _unquote_value(t) for t in rest.split(",") if _unquote_value(t)
                                    )
                            else:
                                top["resources"].extend(_parse_yaml_list_tokens(vr))

            for _ in range(closes):
                if block_stack:
                    _flush_block(block_stack.pop())

        while block_stack:
            _flush_block(block_stack.pop())
        return findings

    def _scan_suppressions(self, root: pathlib.Path, src_path: pathlib.Path) -> list[Finding]:
        """Detect security-lint suppressions (`# noqa: S...`, `# nosec`, `eslint-disable security/`, etc.) in comment tokens only (SEC-SUPPRESS-001)."""
        text = safe_read_text(src_path, root=root, max_bytes=MAX_SOURCE_FILE_BYTES)
        if text is None:
            return []
        rel = src_path.relative_to(root).as_posix()
        fname_lower = src_path.name.lower()
        findings: list[Finding] = []

        if fname_lower.endswith(".py"):
            try:
                for tok in tokenize.generate_tokens(io.StringIO(text).readline):
                    if tok.type != tokenize.COMMENT:
                        continue
                    comment = tok.string
                    lineno = tok.start[0]
                    if PY_NOSEC_RE.match(comment):
                        findings.append(
                            Finding(
                                rule_id="SEC-SUPPRESS-001",
                                severity="HIGH",
                                language=self.language,
                                path=rel,
                                line=lineno,
                                message="Python production code uses `# nosec` to suppress security SAST checks (CWE-693).",
                                remediation="Fix the underlying security flaw instead of silencing Bandit/Ruff security checks with `# nosec`.",
                            )
                        )
                        continue
                    m_noqa = PY_NOQA_RE.match(comment)
                    if m_noqa:
                        codes = m_noqa.group(1)
                        if codes is None or PY_SEC_CODE_RE.search(codes):
                            findings.append(
                                Finding(
                                    rule_id="SEC-SUPPRESS-001",
                                    severity="HIGH",
                                    language=self.language,
                                    path=rel,
                                    line=lineno,
                                    message="Python production code suppresses security lints via blanket `# noqa` or `# noqa: S...` (CWE-693).",
                                    remediation="Resolve the security rule directly or narrow `# noqa` strictly to non-security lint codes (e.g. `# noqa: E501`).",
                                )
                            )
            except (tokenize.TokenError, IndentationError, SyntaxError):
                return findings
            return findings

        if fname_lower.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")):
            for lineno, comment_body in _extract_c_comments(text, single_quote_strings=True):
                m_es = JS_ESLINT_DISABLE_RE.search(comment_body)
                if not m_es:
                    continue
                rule_part = (m_es.group(1) or "").split("--", 1)[0].strip()
                if not rule_part or JS_SEC_ESLINT_RULE_RE.search(rule_part):
                    findings.append(
                        Finding(
                            rule_id="SEC-SUPPRESS-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=lineno,
                            message="JS/TS production code disables ESLint security checks via blanket or security `eslint-disable` (CWE-693).",
                            remediation="Fix the flagged code instead of disabling ESLint security rules.",
                        )
                    )
            return findings

        if fname_lower.endswith(".rs"):
            cleaned = strip_c_comments(text, blank_strings=True, single_quote_strings=False)
            for m in RS_ALLOW_UNDOC_UNSAFE_RE.finditer(cleaned):
                lineno = cleaned[: m.start()].count("\n") + 1
                findings.append(
                    Finding(
                        rule_id="SEC-SUPPRESS-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message="Rust production code suppresses `clippy::undocumented_unsafe_blocks` (CWE-693).",
                        remediation="Remove `#[allow(clippy::undocumented_unsafe_blocks)]` and document each `unsafe` block with a `// SAFETY:` invariant.",
                    )
                )
            return findings

        if fname_lower.endswith(".go"):
            for lineno, comment_body in _extract_c_comments(text, single_quote_strings=True, backtick_escapes=False):
                if GO_NOSEC_RE.search(comment_body):
                    findings.append(
                        Finding(
                            rule_id="SEC-SUPPRESS-001",
                            severity="HIGH",
                            language=self.language,
                            path=rel,
                            line=lineno,
                            message="Go production code uses `#nosec` to suppress gosec security checks (CWE-693).",
                            remediation="Resolve the underlying gosec security finding instead of silencing it with `// #nosec`.",
                        )
                    )
            return findings

        return findings

    def _scan_scope_tampering(
        self,
        root: pathlib.Path,
        *,
        only_rel: str | None = None,
    ) -> list[Finding]:
        """Detect overly broad `scan.exclude` or `posture.ignore_dirs` in trusted local config (SEC-SCOPE-001)."""
        findings: list[Finding] = []
        dedicated = root / ".ai-sec-gate.toml"
        pyproject = root / "pyproject.toml"

        target_rel: str | None = None
        raw_override: Any = None
        raw_text = ""

        if only_rel is None or only_rel == ".ai-sec-gate.toml":
            dedicated_bytes = safe_read_bytes(dedicated, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
            if dedicated_bytes is not None:
                try:
                    raw_text = dedicated_bytes.decode("utf-8")
                    data = tomllib.loads(raw_text)
                    if isinstance(data, dict):
                        tool_tbl = data.get("tool")
                        if isinstance(tool_tbl, dict) and isinstance(tool_tbl.get("ai_sec_gate"), dict):
                            raw_override = tool_tbl["ai_sec_gate"]
                        else:
                            raw_override = data
                        target_rel = ".ai-sec-gate.toml"
                except (UnicodeDecodeError, tomllib.TOMLDecodeError):
                    raw_override = None

        if raw_override is None and (only_rel is None or only_rel == "pyproject.toml"):
            pyproject_bytes = safe_read_bytes(pyproject, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
            if pyproject_bytes is not None:
                try:
                    raw_text = pyproject_bytes.decode("utf-8")
                    data = tomllib.loads(raw_text)
                    if isinstance(data, dict):
                        tool_tbl = data.get("tool")
                        if isinstance(tool_tbl, dict) and isinstance(tool_tbl.get("ai_sec_gate"), dict):
                            raw_override = tool_tbl["ai_sec_gate"]
                            target_rel = "pyproject.toml"
                except (UnicodeDecodeError, tomllib.TOMLDecodeError):
                    raw_override = None

        if not isinstance(raw_override, dict) or not target_rel:
            return findings

        raw_lines = raw_text.splitlines()

        def _line_for(key: str) -> int:
            return next((i + 1 for i, ln in enumerate(raw_lines) if key in ln), 1)

        raw_scan = raw_override.get("scan")
        if isinstance(raw_scan, dict):
            raw_exclude = raw_scan.get("exclude")
            if isinstance(raw_exclude, list):
                for pat in raw_exclude:
                    if not isinstance(pat, str):
                        continue
                    norm = pat.strip().replace("\\", "/").lstrip("./").rstrip("/")
                    if norm in BROAD_EXCLUDE_PATTERNS:
                        findings.append(
                            Finding(
                                rule_id="SEC-SCOPE-001",
                                severity="HIGH",
                                language=self.language,
                                path=target_rel,
                                line=_line_for("exclude"),
                                message=f"Overly broad `scan.exclude` pattern `{pat}` hides source directories or entire ecosystems from scanning (CWE-693).",
                                remediation="Restrict `scan.exclude` to narrow, explicitly audited legacy paths instead of wildcards or core source trees.",
                            )
                        )
                        break

        raw_posture = raw_override.get("posture")
        if isinstance(raw_posture, dict):
            raw_ignore = raw_posture.get("ignore_dirs")
            if isinstance(raw_ignore, list):
                for d in raw_ignore:
                    if not isinstance(d, str):
                        continue
                    if d.strip().lower() in CORE_SOURCE_DIRS:
                        findings.append(
                            Finding(
                                rule_id="SEC-SCOPE-001",
                                severity="HIGH",
                                language=self.language,
                                path=target_rel,
                                line=_line_for("ignore_dirs"),
                                message=f"`posture.ignore_dirs` suppresses core source directory `{d}` from security scanning (CWE-693).",
                                remediation="Remove core source directories (`src`, `app`, `lib`, etc.) from `posture.ignore_dirs`.",
                            )
                        )
                        break

        return findings

    def _scan_unicode_file(
        self,
        root: pathlib.Path,
        path: pathlib.Path,
        *,
        is_instruction_file: bool,
    ) -> list[Finding]:
        text = safe_read_text(path, root=root, max_bytes=2_097_152)
        if text is None:
            return []

        if not text or ord(max(text)) < 0x061C:
            return []

        rel = path.relative_to(root).as_posix()
        findings: list[Finding] = []
        lineno = 1
        for idx, ch in enumerate(text):
            if ch == "\n":
                lineno += 1
                continue
            cp = ord(ch)
            if cp < 0x061C:
                continue
            reason = _classify_dangerous_codepoint(
                cp,
                char_index=idx,
                is_instruction_file=is_instruction_file,
            )
            if reason:
                findings.append(
                    Finding(
                        rule_id="SEC-UNICODE-001",
                        severity="CRITICAL",
                        language=self.language,
                        path=rel,
                        line=lineno,
                        message=f"Hidden {reason} detected.",
                        remediation="Strip invisible bidirectional/tag/zero-width Unicode characters to prevent Trojan Source and prompt-injection smuggling.",
                    )
                )
                break
        return findings

    def _scan_mcp_config(
        self,
        root: pathlib.Path,
        mcp_path: pathlib.Path,
        agent_cfg: dict[str, Any],
    ) -> list[Finding]:
        rel = mcp_path.relative_to(root).as_posix()
        findings: list[Finding] = []
        raw_mcp = safe_read_text(mcp_path, root=root, max_bytes=MAX_CONFIG_FILE_BYTES, errors="strict")
        if raw_mcp is None:
            return findings
        try:
            data = json.loads(raw_mcp)
        except json.JSONDecodeError:
            return findings
        if not isinstance(data, dict):
            return findings

        servers = data.get("mcpServers") or data.get("servers")
        if not isinstance(servers, dict):
            return findings

        secret_kws = [k.lower() for k in agent_cfg["mcp_secret_env_keywords"]]
        safe_keys = {k.upper() for k in agent_cfg["mcp_non_secret_env_keys"]}

        for srv_name, spec in servers.items():
            if not isinstance(spec, dict):
                continue

            command = str(spec.get("command", "")).strip()
            raw_args = spec.get("args", [])
            args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
            pkg_spec = _extract_runner_pkg_spec(command, args)
            if pkg_spec is not None and not _is_pinned_package_spec(pkg_spec):
                findings.append(
                    Finding(
                        rule_id="MCP-SUPPLY-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=1,
                        message=f"MCP server '{srv_name}' executes unpinned package '{pkg_spec}' via '{command}' (slopsquatting / supply-chain risk).",
                        remediation="Pin an exact package version (e.g. `pkg@1.2.3` or `pkg==1.2.3`) in MCP server arguments.",
                    )
                )

            raw_url = str(spec.get("url", "")).strip()
            parsed_url = urllib.parse.urlsplit(raw_url) if raw_url else None
            if (
                parsed_url is not None
                and parsed_url.scheme.lower() == "http"
                and (parsed_url.hostname or "").lower() not in ("localhost", "127.0.0.1", "::1")
            ):
                findings.append(
                    Finding(
                        rule_id="MCP-SUPPLY-001",
                        severity="HIGH",
                        language=self.language,
                        path=rel,
                        line=1,
                        message=f"MCP server '{srv_name}' connects to a remote endpoint over unencrypted HTTP.",
                        remediation="Use HTTPS for non-loopback remote MCP servers.",
                    )
                )

            for map_field in ("env", "headers"):
                mapping = spec.get(map_field)
                if not isinstance(mapping, dict):
                    continue
                for k, v in mapping.items():
                    if not isinstance(v, str) or str(k).upper() in safe_keys:
                        continue
                    k_low = str(k).lower()
                    if any(kw in k_low for kw in secret_kws) and _looks_like_literal_secret(v):
                        findings.append(
                            Finding(
                                rule_id="MCP-SECRET-001",
                                severity="CRITICAL",
                                language=self.language,
                                path=rel,
                                line=1,
                                message=f"Hardcoded literal credential in MCP server '{srv_name}' `{map_field}.{k}`.",
                                remediation="Reference environment variables (`${ENV_VAR}` or `${input:...}`) instead of committing literal credentials in MCP configs.",
                            )
                        )

        return findings
