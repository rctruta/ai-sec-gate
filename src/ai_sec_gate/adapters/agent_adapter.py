"""AI-agent surface security adapter: Trojan Source / Rules-File Unicode backdoors + MCP supply-chain checks."""
from __future__ import annotations

import json
import os
import pathlib
import re
from typing import Any
import urllib.parse

from ai_sec_gate.adapters.base import LanguageAdapter, is_placeholder_secret, iter_repo_files, strip_yaml_comments
from ai_sec_gate.models import AdapterResult, Finding
from ai_sec_gate.safety import MAX_CONFIG_FILE_BYTES, safe_read_text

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
    ".yml",
    ".yaml",
    ".toml",
    ".json",
    ".mdc",
    ".md",
)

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
GHA_DANGEROUS_PERM_RE = re.compile(r"^[ \t]*+(contents|packages|id-token|actions):[ \t]*+write\b", re.IGNORECASE)
GHA_PR_TRIGGER_RE = re.compile(r"\bpull_request(?:_target)?\b")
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


class AgentSurfaceAdapter(LanguageAdapter):
    """Scans AI instruction files, source files for Trojan/tag Unicode, and MCP server configs."""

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

        for entry in iter_repo_files(root, ignore_dirs):
            fname = entry.name
            rel = entry.relative_to(root).as_posix()
            rel_lower = rel.lower()

            is_instr = (
                fname.lower() in instr_names
                or rel_lower in instr_names
                or rel_lower.startswith((".cursor/rules/", ".windsurf/rules/", ".github/instructions/"))
            )
            if is_instr or fname.endswith(UNICODE_SCAN_SUFFIXES):
                unicode_candidates.append((entry, is_instr))

            if fname in mcp_names or rel in MCP_CONFIG_REL_PATHS:
                mcp_files.append(entry)

            if _is_gha_workflow_or_action(rel_lower):
                gha_files.append(entry)

        result = AdapterResult(
            language=self.language,
            detected=True,
            files_scanned=len(unicode_candidates),
        )

        for path, is_instr in unicode_candidates:
            result.findings.extend(self._scan_unicode_file(root, path, is_instruction_file=is_instr))

        for mcp_path in mcp_files:
            result.findings.extend(self._scan_mcp_config(root, mcp_path, agent_cfg))

        for gha_path in gha_files:
            result.findings.extend(self._scan_gha_script_injection(root, gha_path))
            result.findings.extend(self._scan_gha_permissions(root, gha_path))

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
        rel = file_path.relative_to(root).as_posix()
        rel_lower = rel.lower()

        is_instr = (
            fname.lower() in instr_names
            or rel_lower in instr_names
            or rel_lower.startswith((".cursor/rules/", ".windsurf/rules/", ".github/instructions/"))
        )
        is_unicode = is_instr or fname.endswith(UNICODE_SCAN_SUFFIXES)
        is_mcp = fname in mcp_names or rel in MCP_CONFIG_REL_PATHS
        is_gha = _is_gha_workflow_or_action(rel_lower)
        if not (is_unicode or is_mcp or is_gha):
            return None
        result = AdapterResult(language=self.language, detected=True, files_scanned=1)
        if is_unicode:
            result.findings.extend(self._scan_unicode_file(root, file_path, is_instruction_file=is_instr))
        if is_mcp:
            result.findings.extend(self._scan_mcp_config(root, file_path, agent_cfg))
        if is_gha:
            result.findings.extend(self._scan_gha_script_injection(root, file_path))
            result.findings.extend(self._scan_gha_permissions(root, file_path))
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
        """Flag `permissions: write-all` and write-scoped `pull_request` jobs/workflows (CI-PERM-001)."""
        rel = wf_path.relative_to(root).as_posix()
        if not rel.lower().startswith(".github/workflows/"):
            return []
        text = safe_read_text(wf_path, root=root, max_bytes=MAX_CONFIG_FILE_BYTES)
        if text is None or "permissions" not in text:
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
        if not triggers_on_pr:
            return findings

        # 2. Workflow-level write permissions on a PR-triggered workflow
        in_wf_perms = False
        for idx, line in enumerate(header_lines):
            if line.startswith("permissions:"):
                in_wf_perms = True
                continue
            if in_wf_perms:
                if line and not line[0].isspace():
                    in_wf_perms = False
                    continue
                m = GHA_DANGEROUS_PERM_RE.match(line)
                if m:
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
            # Check job-level `if:` condition (4 spaces indent)
            job_if = ""
            for jl in job_lines:
                if jl.startswith("    steps:"):
                    break
                if jl.startswith("    if:"):
                    job_if = jl[len("    if:") :].strip()
                    break
            excludes_pr = (
                "!= 'pull_request'" in job_if
                or '!= "pull_request"' in job_if
                or ("event_name == 'push'" in job_if and "pull_request" not in job_if)
                or ('event_name == "push"' in job_if and "pull_request" not in job_if)
                or ("refs/heads/main" in job_if and "pull_request" not in job_if)
            )
            if excludes_pr:
                continue

            in_job_perms = False
            for off, jl in enumerate(job_lines):
                if jl.startswith("    steps:"):
                    break
                if jl.startswith("    permissions:"):
                    in_job_perms = True
                    continue
                if in_job_perms:
                    if jl.strip() and not jl.startswith("      "):
                        in_job_perms = False
                        continue
                    m = GHA_DANGEROUS_PERM_RE.match(jl)
                    if m:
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
