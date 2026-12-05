"""Inline rule suppressions, content-addressed baselines, and path/rule filtering."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import pathlib
import re
from typing import Any

from ai_sec_gate.models import AdapterResult, Finding
from ai_sec_gate.safety import (
    MAX_CONFIG_FILE_BYTES,
    MAX_SOURCE_FILE_BYTES,
    is_confined_regular_file,
    safe_read_text,
)

INLINE_IGNORE_RE = re.compile(
    r"(?:#|//)\s*+ai-sec-gate\s*+:\s*+ignore\s*+\[\s*+([A-Za-z0-9_,\-\s]{3,160}+)\s*+\]",
    re.IGNORECASE,
)
_COLLAPSE_STARS_RE = re.compile(r"\*++")
_MAX_EXCLUDE_PATTERN_LEN = 256
_MAX_EXCLUDE_WILDCARDS = 6

NON_SUPPRESSIBLE_INLINE_RULES: frozenset[str] = frozenset(
    {
        "SEC-UNICODE-001",
        "CI-INJECT-001",
        "CFG-GIT-001",
        "CFG-YARN-001",
        "CFG-MAKE-001",
        "MCP-SECRET-001",
        "PY-EXEC-001",
        "PY-EXEC-002",
        "PY-SQL-001",
        "PY-TLS-001",
        "PY-DESER-001",
        "PY-CRYPTO-001",
        "PY-CRYPTO-003",
        "PY-AUTH-005",
        "PY-AI-001",
        "PY-AI-002",
        "PY-SETUP-001",
        "PY-SSTI-001",
        "RS-BUILD-001",
        "RS-CRYPTO-001",
        "RS-TLS-001",
        "JS-CRYPTO-001",
        "JS-RAND-001",
        "JS-EXEC-001",
        "JS-TLS-001",
        "JS-AUTH-005",
        "GO-CRYPTO-001",
        "GO-TLS-001",
        "GO-EXEC-001",
        "GO-SQL-001",
    }
)

NON_SUPPRESSIBLE_CONFIG_RULES: frozenset[str] = frozenset(
    {
        "SEC-SCOPE-001",
        "SEC-SUPPRESS-001",
    }
)


def _read_lines(root: pathlib.Path, rel_path: str, cache: dict[str, list[str] | None]) -> list[str] | None:
    if rel_path not in cache:
        text = safe_read_text(root / rel_path, root=root, max_bytes=MAX_SOURCE_FILE_BYTES)
        cache[rel_path] = text.splitlines() if text is not None else None
    return cache[rel_path]


def is_inline_suppressed(
    root: pathlib.Path,
    finding: Finding,
    file_cache: dict[str, list[str] | None],
    *,
    strict_suppressions: bool = False,
) -> bool:
    """Return True if finding line or immediately preceding line has `# ai-sec-gate: ignore[RULE-ID]`."""
    if strict_suppressions:
        return False
    target_rule = finding.rule_id.upper()
    if target_rule in NON_SUPPRESSIBLE_INLINE_RULES or target_rule in NON_SUPPRESSIBLE_CONFIG_RULES:
        return False
    if finding.line <= 0 or not finding.path:
        return False
    lines = _read_lines(root, finding.path, file_cache)
    if not lines:
        return False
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


def load_baseline_fingerprints(
    baseline_path: pathlib.Path,
    *,
    root: pathlib.Path | None = None,
    allow_symlinks: bool = False,
) -> set[str]:
    """Load baseline fingerprints from a bounded JSON baseline file."""
    raw = safe_read_text(
        baseline_path,
        root=root,
        max_bytes=MAX_CONFIG_FILE_BYTES,
        errors="strict",
        allow_symlinks=allow_symlinks,
    )
    if raw is None:
        return set()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return set()
    if not isinstance(data, dict):
        return set()
    entries = data.get("entries", [])
    if not isinstance(entries, list):
        return set()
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
        if not clean or len(clean) > _MAX_EXCLUDE_PATTERN_LEN:
            continue
        if clean.endswith("/") and norm.startswith(clean):
            return True
        if norm == clean or norm.startswith(clean + "/"):
            return True
        # Collapse consecutive stars and bound wildcard count to prevent fnmatch backtracking DoS.
        collapsed = _COLLAPSE_STARS_RE.sub("*", clean)
        if collapsed.count("*") > _MAX_EXCLUDE_WILDCARDS:
            continue
        if fnmatch.fnmatch(norm, collapsed):
            return True
    return False


def matches_exclude(rel_path: str, patterns: list[str]) -> bool:
    return _matches_exclude(rel_path, patterns)


def apply_filters_and_suppressions(
    root: pathlib.Path,
    adapter_results: list[AdapterResult],
    cfg: dict[str, Any],
    *,
    baseline_path: pathlib.Path | None = None,
    strict_suppressions: bool = False,
    include_ignored: bool = False,
    suppressed_rules_out: dict[str, int] | None = None,
) -> tuple[int, list[Finding]]:
    """Filter findings by config excludes, disabled rules, inline ignores, and baseline.

    Returns (suppressed_count, raw_unsuppressed_before_baseline_findings).
    """
    if strict_suppressions:
        all_findings: list[Finding] = []
        for res in adapter_results:
            all_findings.extend(res.findings)
        return 0, all_findings

    scan_cfg = cfg.get("scan", {})
    exclude_patterns = [str(p) for p in scan_cfg.get("exclude", [])]
    disabled_rules = {str(r).strip().upper() for r in scan_cfg.get("disable_rules", [])}

    baseline_fps: set[str] = set()
    if baseline_path is not None:
        if baseline_path.is_file():
            baseline_fps = load_baseline_fingerprints(baseline_path, root=None, allow_symlinks=True)
    elif scan_cfg.get("baseline"):
        cand = root / str(scan_cfg["baseline"])
        if is_confined_regular_file(root, cand, allow_symlinks=False):
            baseline_fps = load_baseline_fingerprints(cand, root=root, allow_symlinks=False)

    file_cache: dict[str, list[str] | None] = {}
    suppressed = 0
    post_config_findings: list[Finding] = []

    def _record_suppression(rule_id: str) -> None:
        nonlocal suppressed
        suppressed += 1
        if suppressed_rules_out is not None:
            suppressed_rules_out[rule_id] = suppressed_rules_out.get(rule_id, 0) + 1

    for res in adapter_results:
        if not res.findings:
            continue
        kept: list[Finding] = []
        for f in res.findings:
            rid_upper = f.rule_id.upper()
            can_config_suppress = rid_upper not in NON_SUPPRESSIBLE_CONFIG_RULES
            if can_config_suppress and rid_upper in disabled_rules:
                _record_suppression(f.rule_id)
                continue
            if can_config_suppress and not include_ignored and exclude_patterns and _matches_exclude(f.path, exclude_patterns):
                _record_suppression(f.rule_id)
                continue
            if is_inline_suppressed(root, f, file_cache, strict_suppressions=False):
                _record_suppression(f.rule_id)
                continue
            post_config_findings.append(f)
            if can_config_suppress and baseline_fps and finding_fingerprint(root, f, file_cache) in baseline_fps:
                _record_suppression(f.rule_id)
                continue
            kept.append(f)
        res.findings = kept

    return suppressed, post_config_findings
