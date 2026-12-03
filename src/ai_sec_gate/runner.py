"""Orchestrates adapters, posture checks, active probes, and maturity scoring."""
from __future__ import annotations

from dataclasses import replace
import pathlib
import re

from ai_sec_gate.adapters import get_adapters
from ai_sec_gate.baseline import apply_filters_and_suppressions, write_baseline_file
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

SECRET_SNIPPET_RULES = frozenset({"MCP-SECRET-001", "PY-CRED-001", "JS-CRED-001", "GO-CRED-001"})
_QUOTED_LIT_RE = re.compile(r"""(['"])([^'"\n]{6,})\1""")


def _build_snippet(
    root: pathlib.Path,
    finding: Finding,
    file_cache: dict[str, list[str] | None],
    *,
    context: int = 2,
) -> str:
    """Extract an annotated ±context code snippet for a finding, redacting literals on secret rules."""
    if finding.line <= 0 or not finding.path:
        return ""
    if finding.path not in file_cache:
        full = (root / finding.path).resolve()
        try:
            if not full.is_relative_to(root) or not full.is_file():
                file_cache[finding.path] = None
            else:
                file_cache[finding.path] = full.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            file_cache[finding.path] = None

    lines = file_cache[finding.path]
    if not lines or finding.line > len(lines):
        return ""

    start = max(1, finding.line - context)
    end = min(len(lines), finding.line + context)
    width = len(str(end))
    redact = finding.rule_id in SECRET_SNIPPET_RULES
    out: list[str] = []
    for ln in range(start, end + 1):
        text = lines[ln - 1]
        if redact and ln == finding.line:
            text = _QUOTED_LIT_RE.sub(r'\1[REDACTED]\1', text)
        if len(text) > 140:
            text = text[:137] + "..."
        marker = ">" if ln == finding.line else " "
        out.append(f"{marker} {ln:>{width}} | {text}")
    return "\n".join(out)


def _enrich_snippets(root: pathlib.Path, adapter_results: list[AdapterResult]) -> None:
    file_cache: dict[str, list[str] | None] = {}
    for res in adapter_results:
        if not res.findings:
            continue
        enriched: list[Finding] = []
        for f in res.findings:
            if f.snippet:
                enriched.append(f)
            else:
                enriched.append(replace(f, snippet=_build_snippet(root, f, file_cache)))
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


def evaluate_repository(
    target: pathlib.Path,
    *,
    with_deps_audit: bool = False,
    with_clippy: bool = False,
    no_external_sast: bool = False,
    run_probes: bool = False,
    baseline_path: pathlib.Path | None = None,
    write_baseline_path: pathlib.Path | None = None,
) -> SecurityReport:
    root = target.resolve()
    cfg = load_config(root)
    posture = evaluate_posture(root, cfg)
    l1_rules = set(cfg["posture"].get("level_1_rules", []))

    adapter_results: list[AdapterResult] = []
    for adapter in get_adapters():
        if adapter.detect(root):
            adapter_results.append(
                adapter.scan(
                    root,
                    cfg,
                    with_deps_audit=with_deps_audit,
                    with_clippy=with_clippy,
                    no_external_sast=no_external_sast,
                )
            )

    suppressed_count, pre_baseline_findings = apply_filters_and_suppressions(
        root,
        adapter_results,
        cfg,
        baseline_path=baseline_path,
    )
    if write_baseline_path is not None:
        write_baseline_file(write_baseline_path, root, pre_baseline_findings)

    _enrich_snippets(root, adapter_results)
    probes = run_active_probes(root, cfg) if run_probes else []

    all_findings: list[Finding] = []
    for res in adapter_results:
        all_findings.extend(res.findings)

    level = compute_maturity(all_findings, posture, probes, level_1_rules=l1_rules)
    return SecurityReport(
        target=str(root),
        level=level,
        posture=posture,
        adapters=adapter_results,
        probes=probes,
        suppressed_count=suppressed_count,
    )
