"""Inline rule suppressions, content-addressed baselines, and path/rule filtering."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import pathlib
import re
from typing import Any

from ai_sec_gate.models import AdapterResult, Finding

INLINE_IGNORE_RE = re.compile(
    r"(?:#|//)\s*+ai-sec-gate\s*+:\s*+ignore\s*+\[\s*+([A-Za-z0-9_,\-\s]{3,160}+)\s*+\]",
    re.IGNORECASE,
)


def _read_lines(root: pathlib.Path, rel_path: str, cache: dict[str, list[str] | None]) -> list[str] | None:
    if rel_path not in cache:
        full = (root / rel_path).resolve()
        try:
            if not full.is_relative_to(root) or not full.is_file():
                cache[rel_path] = None
            else:
                cache[rel_path] = full.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            cache[rel_path] = None
    return cache[rel_path]


def is_inline_suppressed(
    root: pathlib.Path,
    finding: Finding,
    file_cache: dict[str, list[str] | None],
) -> bool:
    """Return True if finding line or immediately preceding line has `# ai-sec-gate: ignore[RULE-ID]`."""
    if finding.line <= 0 or not finding.path:
        return False
    lines = _read_lines(root, finding.path, file_cache)
    if not lines:
        return False
    target_rule = finding.rule_id.upper()
    # 1. Trailing/inline comment on the finding's own line
    if 1 <= finding.line <= len(lines):
        m = INLINE_IGNORE_RE.search(lines[finding.line - 1])
        if m:
            rules = {tok.strip().upper() for tok in m.group(1).split(",") if tok.strip()}
            if target_rule in rules:
                return True
    # 2. Dedicated standalone comment line immediately preceding the finding line
    prev_ln = finding.line - 1
    if 1 <= prev_ln <= len(lines):
        prev_stripped = lines[prev_ln - 1].lstrip()
        if prev_stripped.startswith(("#", "//")):
            m = INLINE_IGNORE_RE.search(prev_stripped)
            if m:
                rules = {tok.strip().upper() for tok in m.group(1).split(",") if tok.strip()}
                if target_rule in rules:
                    return True
    return False


def finding_fingerprint(
    root: pathlib.Path,
    finding: Finding,
    file_cache: dict[str, list[str] | None],
) -> str:
    """Compute a line-shift-resilient content fingerprint for baseline matching."""
    lines = _read_lines(root, finding.path, file_cache)
    if lines and 1 <= finding.line <= len(lines):
        anchor = lines[finding.line - 1].strip()
    else:
        anchor = f"line:{finding.line}"
    norm_path = finding.path.replace("\\", "/")
    payload = f"{finding.rule_id}|{norm_path}|{anchor}".encode("utf-8", errors="ignore")
    return hashlib.sha256(payload).hexdigest()[:16]


def load_baseline_fingerprints(baseline_path: pathlib.Path) -> set[str]:
    """Load baseline fingerprints from a JSON baseline file."""
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    entries = data.get("entries", [])
    return {str(e["fingerprint"]) for e in entries if isinstance(e, dict) and e.get("fingerprint")}


def write_baseline_file(
    baseline_path: pathlib.Path,
    root: pathlib.Path,
    findings: list[Finding],
) -> int:
    """Write a deterministic baseline JSON file for the given findings. Returns entry count."""
    file_cache: dict[str, list[str] | None] = {}
    seen: set[str] = set()
    entries: list[dict[str, Any]] = []
    for f in sorted(findings, key=lambda x: (x.path, x.line, x.rule_id)):
        fp = finding_fingerprint(root, f, file_cache)
        if fp in seen:
            continue
        seen.add(fp)
        entries.append(
            {
                "fingerprint": fp,
                "rule_id": f.rule_id,
                "path": f.path.replace("\\", "/"),
                "line": f.line,
            }
        )
    payload = {
        "schema_version": 1,
        "entries": entries,
    }
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return len(entries)


def _matches_exclude(rel_path: str, patterns: list[str]) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    for pat in patterns:
        clean = pat.strip().replace("\\", "/").lstrip("./")
        if not clean:
            continue
        if clean.endswith("/") and norm.startswith(clean):
            return True
        if norm == clean or norm.startswith(clean + "/"):
            return True
        if fnmatch.fnmatch(norm, clean):
            return True
    return False


def apply_filters_and_suppressions(
    root: pathlib.Path,
    adapter_results: list[AdapterResult],
    cfg: dict[str, Any],
    *,
    baseline_path: pathlib.Path | None = None,
) -> tuple[int, list[Finding]]:
    """Filter findings by config excludes, disabled rules, inline ignores, and baseline.

    Returns (suppressed_count, raw_unsuppressed_before_baseline_findings).
    """
    scan_cfg = cfg.get("scan", {})
    exclude_patterns = [str(p) for p in scan_cfg.get("exclude", [])]
    disabled_rules = {str(r).strip().upper() for r in scan_cfg.get("disable_rules", [])}

    effective_baseline = baseline_path
    if effective_baseline is None and scan_cfg.get("baseline"):
        cand = (root / str(scan_cfg["baseline"])).resolve()
        if cand.is_file():
            effective_baseline = cand

    baseline_fps: set[str] = set()
    if effective_baseline is not None and effective_baseline.is_file():
        baseline_fps = load_baseline_fingerprints(effective_baseline)

    file_cache: dict[str, list[str] | None] = {}
    suppressed = 0
    post_config_findings: list[Finding] = []

    for res in adapter_results:
        if not res.findings:
            continue
        kept: list[Finding] = []
        for f in res.findings:
            if f.rule_id.upper() in disabled_rules:
                suppressed += 1
                continue
            if exclude_patterns and _matches_exclude(f.path, exclude_patterns):
                suppressed += 1
                continue
            if is_inline_suppressed(root, f, file_cache):
                suppressed += 1
                continue
            post_config_findings.append(f)
            if baseline_fps and finding_fingerprint(root, f, file_cache) in baseline_fps:
                suppressed += 1
                continue
            kept.append(f)
        res.findings = kept

    return suppressed, post_config_findings
