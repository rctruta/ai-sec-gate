"""Orchestrates adapters, posture checks, active probes, and maturity scoring."""
from __future__ import annotations

from dataclasses import replace
import pathlib
import re
from typing import Any

from ai_sec_gate.adapters import get_adapters
from ai_sec_gate.adapters.base import (
    git_ignored_relpaths,
    is_normally_ignored_relpath,
    scoped_scan_options,
)
from ai_sec_gate.baseline import apply_filters_and_suppressions, matches_exclude, write_baseline_file
from ai_sec_gate.config import load_config
from ai_sec_gate.models import (
    AdapterResult,
    Finding,
    MaturityLevel,
    PostureCheck,
    ProbeResult,
    SecurityReport,
)
from ai_sec_gate.posture import evaluate_posture
from ai_sec_gate.prover import run_active_probes
from ai_sec_gate.safety import MAX_SOURCE_FILE_BYTES, safe_read_text, strip_ansi_and_controls

SECRET_SNIPPET_RULES = frozenset({"MCP-SECRET-001", "PY-CRED-001", "JS-CRED-001", "GO-CRED-001"})
_QUOTED_LIT_RE = re.compile(r"""(['"])([^'"\n]{6,})\1""")


def _build_snippet(
    root: pathlib.Path,
    finding: Finding,
    file_cache: dict[str, list[str] | None],
    *,
    context: int = 2,
    redact_whole_file: bool = False,
    secret_lines: set[int] | None = None,
) -> str:
    """Extract an annotated ±context code snippet for a finding, redacting literals on secret rules."""
    if finding.line <= 0 or not finding.path:
        return ""
    if finding.path not in file_cache:
        text = safe_read_text(root / finding.path, root=root, max_bytes=MAX_SOURCE_FILE_BYTES)
        file_cache[finding.path] = text.splitlines() if text is not None else None

    lines = file_cache[finding.path]
    if not lines or finding.line > len(lines):
        return ""

    start = max(1, finding.line - context)
    end = min(len(lines), finding.line + context)
    width = len(str(end))
    redact_all = redact_whole_file or (finding.rule_id in SECRET_SNIPPET_RULES)
    out: list[str] = []
    for ln in range(start, end + 1):
        text = strip_ansi_and_controls(lines[ln - 1], allow_newlines=False)
        near_secret = bool(secret_lines) and any(abs(ln - sl) <= context for sl in secret_lines)
        if redact_all or near_secret:
            text = _QUOTED_LIT_RE.sub(r'\1[REDACTED]\1', text)
        if len(text) > 140:
            text = text[:137] + "..."
        marker = ">" if ln == finding.line else " "
        out.append(f"{marker} {ln:>{width}} | {text}")
    return "\n".join(out)


def _is_tooling_path(root: pathlib.Path, rel_path: str, tooling_dirs: set[str]) -> bool:
    if not tooling_dirs:
        return False
    parts = [seg.lower() for seg in rel_path.replace("\\", "/").lstrip("./").split("/") if seg]
    if any(seg in tooling_dirs for seg in parts[:-1]):
        return True
    return root.name.lower() in tooling_dirs


def _apply_path_context(
    root: pathlib.Path,
    adapter_results: list[AdapterResult],
    cfg: dict[str, Any],
) -> None:
    """Tag findings with trust-boundary surface (`runtime` vs `docs/tooling`) and downgrade DoS/SSRF on non-runtime surfaces."""
    ctx_cfg = cfg.get("context", {})
    tooling_dirs = {str(d).strip().lower() for d in ctx_cfg.get("tooling_dirs", []) if str(d).strip()}
    downgrade_rules = {str(r).strip().upper() for r in ctx_cfg.get("downgrade_rules", []) if str(r).strip()}
    if not tooling_dirs:
        return

    for res in adapter_results:
        if not res.findings:
            continue
        updated: list[Finding] = []
        for f in res.findings:
            if _is_tooling_path(root, f.path, tooling_dirs):
                new_sev = f.severity
                new_msg = f.message
                if f.rule_id.upper() in downgrade_rules and str(f.severity).upper() in ("HIGH", "MEDIUM"):
                    new_sev = "LOW"
                    suffix = "[docs/tooling surface — low exploitability unless exposed to untrusted input]"
                    if suffix not in new_msg:
                        new_msg = f"{new_msg} {suffix}"
                updated.append(replace(f, severity=new_sev, message=new_msg, context="docs/tooling"))
            else:
                updated.append(f)
        res.findings = updated


def _enrich_snippets(root: pathlib.Path, adapter_results: list[AdapterResult]) -> None:
    file_cache: dict[str, list[str] | None] = {}
    secret_lines_by_path: dict[str, set[int]] = {}
    redact_whole_files: set[str] = set()
    for res in adapter_results:
        for f in res.findings:
            if f.rule_id in SECRET_SNIPPET_RULES:
                secret_lines_by_path.setdefault(f.path, set()).add(f.line)
                if f.rule_id == "MCP-SECRET-001":
                    redact_whole_files.add(f.path)

    for res in adapter_results:
        if not res.findings:
            continue
        enriched: list[Finding] = []
        for f in res.findings:
            if f.snippet:
                enriched.append(f)
            else:
                enriched.append(
                    replace(
                        f,
                        snippet=_build_snippet(
                            root,
                            f,
                            file_cache,
                            redact_whole_file=f.path in redact_whole_files,
                            secret_lines=secret_lines_by_path.get(f.path),
                        ),
                    )
                )
        res.findings = enriched


def compute_maturity(
    findings: list[Finding],
    posture: list[PostureCheck],
    probes: list[ProbeResult],
    *,
    level_1_rules: set[str] | None = None,
) -> MaturityLevel:
    l1_rules = level_1_rules if level_1_rules is not None else {"PY-CRYPTO-001", "PY-CRYPTO-003"}
    env_check = next((p for p in posture if p.check_id == "POSTURE-ENV"), None)

    if env_check is not None and not env_check.passed and env_check.required_for_level == 1:
        return MaturityLevel.LEVEL_1_BROKEN
    if any(f.rule_id in l1_rules or f.severity == "CRITICAL" for f in findings):
        return MaturityLevel.LEVEL_1_BROKEN

    if findings:
        return MaturityLevel.LEVEL_2_NAIVE

    level3_reqs = [p for p in posture if p.required_for_level <= 3]
    if not all(p.passed for p in level3_reqs):
        return MaturityLevel.LEVEL_2_NAIVE

    level4_reqs = [p for p in posture if p.required_for_level <= 4]
    if all(p.passed for p in level4_reqs) and probes and all(pr.blocked for pr in probes):
        return MaturityLevel.LEVEL_4_VERIFIED

    return MaturityLevel.LEVEL_3_HARDENED


def _find_enclosing_git_root(directory: pathlib.Path) -> pathlib.Path | None:
    resolved = directory.resolve()
    if (resolved / ".git").exists():
        return resolved
    for parent in resolved.parents:
        if (parent / ".git").exists():
            return parent
    return None


def normalize_rule_filters(raw_items: list[str] | None) -> list[str]:
    """Normalize `--rule` values (supports comma-separated lists and repeated flags)."""
    if not raw_items:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for raw in raw_items:
        for tok in raw.split(","):
            key = tok.strip().upper()
            if key and key not in seen:
                out.append(key)
                seen.add(key)
    return out


def _adapters_for_rule_filters(rule_filters: list[str]) -> set[str] | None:
    """Map rule filters to the minimal set of language adapters needed, or None for all."""
    if not rule_filters or "ALL" in rule_filters:
        return None
    needed: set[str] = set()
    for rf in rule_filters:
        if rf.startswith(("PY-", "RUFF-")) or rf in ("PY", "PYTHON", "RUFF"):
            needed.add("python")
        elif rf.startswith("JS-") or rf in ("JS", "JAVASCRIPT"):
            needed.add("javascript")
        elif rf.startswith("RS-") or rf in ("RS", "RUST"):
            needed.add("rust")
        elif rf.startswith("GO-") or rf == "GO":
            needed.add("go")
        elif rf.startswith(("SEC-", "MCP-", "CI-", "CFG-")) or rf in ("SEC", "MCP", "AGENT", "CI", "CFG"):
            needed.add("agent-surface")
        else:
            return None
    return needed


def _rule_matches_filters(rule_id: str, rule_filters: list[str]) -> bool:
    if not rule_filters or "ALL" in rule_filters:
        return True
    rid = rule_id.upper()
    return any(rid == f or rid.startswith(f + "-") for f in rule_filters)


def _apply_ignored_dir_context(
    root: pathlib.Path,
    adapter_results: list[AdapterResult],
    cfg: dict[str, Any],
    rule_filters: list[str],
) -> None:
    """Tag findings inside normally-ignored or excluded paths as `context='ignored-dir'` and emit SEC-SCOPE-001 summary."""
    ignore_dirs = set(cfg["posture"]["ignore_dirs"])
    exclude_patterns = [str(p) for p in cfg.get("scan", {}).get("exclude", [])]
    git_ignored = git_ignored_relpaths(root) if (root / ".git").exists() else set()

    hidden_hits: list[Finding] = []
    for res in adapter_results:
        if not res.findings:
            continue
        updated: list[Finding] = []
        for f in res.findings:
            if (
                f.rule_id != "SEC-SCOPE-001"
                and f.path != ".git"
                and not f.path.startswith(".git/")
                and (
                    is_normally_ignored_relpath(f.path, ignore_dirs)
                    or f.path in git_ignored
                    or (exclude_patterns and matches_exclude(f.path, exclude_patterns))
                )
            ):
                tagged = replace(f, context="ignored-dir")
                updated.append(tagged)
                hidden_hits.append(tagged)
            else:
                updated.append(f)
        res.findings = updated

    if hidden_hits and (not rule_filters or _rule_matches_filters("SEC-SCOPE-001", rule_filters)):
        first = hidden_hits[0]
        sample_paths = sorted({h.path for h in hidden_hits})[:3]
        summary_finding = Finding(
            rule_id="SEC-SCOPE-001",
            severity="HIGH",
            language="agent-surface",
            path=first.path,
            line=first.line,
            message=(
                f"Detected {len(hidden_hits)} hidden finding(s) inside normally-ignored or excluded directories "
                f"(e.g. {', '.join(sample_paths)}) (CWE-693)."
            ),
            remediation="Audit ignored/excluded directories and remove active code or security defects from ignored paths.",
            context="ignored-dir",
        )
        agent_res = next((r for r in adapter_results if r.language == "agent-surface"), None)
        if agent_res is None:
            agent_res = AdapterResult(language="agent-surface", detected=True, files_scanned=0)
            adapter_results.append(agent_res)
        agent_res.findings.append(summary_finding)


def evaluate_repository(
    target: pathlib.Path,
    *,
    with_deps_audit: bool = False,
    with_clippy: bool = False,
    no_external_sast: bool = False,
    run_probes: bool = False,
    baseline_path: pathlib.Path | None = None,
    write_baseline_path: pathlib.Path | None = None,
    only_rules: list[str] | None = None,
    only_posture: list[str] | None = None,
    trust_repo_config: bool = True,
    strict_suppressions: bool = False,
    include_ignored: bool = False,
) -> SecurityReport:
    resolved_target = target.resolve()
    is_single_file = resolved_target.is_file()
    rule_filters = normalize_rule_filters(only_rules)
    posture_filters = set(only_posture) if only_posture else None

    if is_single_file:
        root = _find_enclosing_git_root(resolved_target.parent) or resolved_target.parent
    else:
        root = resolved_target

    cfg = load_config(root, trust_repo_config=trust_repo_config)
    cfg["_trust_repo_config"] = bool(trust_repo_config)
    l1_rules = set(cfg["posture"].get("level_1_rules", []))

    # Determine which phases run in full vs targeted mode
    run_posture = (
        posture_filters is not None
        or (not is_single_file and not rule_filters)
    )
    run_code = (
        bool(rule_filters)
        or posture_filters is None
    )

    posture = evaluate_posture(root, cfg, only=posture_filters) if run_posture else []

    adapter_results: list[AdapterResult] = []
    skip_counters: dict[str, Any] = {"dirs": 0, "files": 0}
    if run_code:
        allowed_langs = _adapters_for_rule_filters(rule_filters)
        with scoped_scan_options(include_ignored=include_ignored, skip_counters=skip_counters):
            for adapter in get_adapters():
                if allowed_langs is not None and adapter.language not in allowed_langs:
                    continue
                if is_single_file:
                    res = adapter.scan_file(
                        root,
                        resolved_target,
                        cfg,
                        no_external_sast=no_external_sast,
                    )
                    if res is not None:
                        adapter_results.append(res)
                elif adapter.detect(root):
                    adapter_results.append(
                        adapter.scan(
                            root,
                            cfg,
                            with_deps_audit=with_deps_audit,
                            with_clippy=with_clippy,
                            no_external_sast=no_external_sast,
                        )
                    )

    if rule_filters:
        for res in adapter_results:
            res.findings = [f for f in res.findings if _rule_matches_filters(f.rule_id, rule_filters)]

    _apply_path_context(root, adapter_results, cfg)
    if include_ignored and not is_single_file:
        _apply_ignored_dir_context(root, adapter_results, cfg, rule_filters)

    suppressed_rules: dict[str, int] = {}
    suppressed_count, pre_baseline_findings = apply_filters_and_suppressions(
        root,
        adapter_results,
        cfg,
        baseline_path=baseline_path,
        strict_suppressions=strict_suppressions,
        include_ignored=include_ignored,
        suppressed_rules_out=suppressed_rules,
    )
    if write_baseline_path is not None:
        write_baseline_file(write_baseline_path, root, pre_baseline_findings)

    _enrich_snippets(root, adapter_results)
    probes = run_active_probes(root, cfg) if (run_probes and not is_single_file) else []

    all_findings: list[Finding] = []
    for res in adapter_results:
        all_findings.extend(res.findings)

    level = compute_maturity(all_findings, posture, probes, level_1_rules=l1_rules)
    return SecurityReport(
        target=str(resolved_target),
        level=level,
        posture=posture,
        adapters=adapter_results,
        probes=probes,
        suppressed_count=suppressed_count,
        ignored_files_skipped=int(skip_counters.get("files", 0)),
        suppressed_rules=suppressed_rules,
    )
