"""Orchestrates adapters, posture checks, active probes, and maturity scoring."""
from __future__ import annotations

import pathlib

from ai_sec_gate.adapters import get_adapters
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
    )
