"""Maintainer-ready Markdown security reports and rule explainer (`ai-sec-gate explain`)."""
from __future__ import annotations

from collections import Counter, defaultdict
import pathlib
import tomllib

from ai_sec_gate.models import Finding, MaturityLevel, SecurityReport
from ai_sec_gate.remote import is_remote_target
from ai_sec_gate.safety import (
    md_code_span,
    md_fence_for,
    md_inline_text,
    md_table_cell,
    md_table_code,
    strip_ansi_and_controls,
)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
LANG_FENCE = {
    "python": "python",
    "javascript": "javascript",
    "rust": "rust",
    "agent-surface": "text",
}


def _load_docs() -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
    rules_path = pathlib.Path(__file__).resolve().parent / "rules.toml"
    data = tomllib.loads(rules_path.read_text(encoding="utf-8"))
    rule_docs: dict[str, dict[str, str]] = {}
    for k, v in (data.get("rule_docs") or {}).items():
        if isinstance(v, dict):
            rule_docs[str(k)] = {str(dk): str(dv) for dk, dv in v.items()}
    posture_docs: dict[str, dict[str, str]] = {}
    for k, v in (data.get("posture_docs") or {}).items():
        if isinstance(v, dict):
            posture_docs[str(k)] = {str(dk): str(dv) for dk, dv in v.items()}
    return rule_docs, posture_docs


def get_rule_doc(rule_id: str, fallback_finding: Finding | None = None) -> dict[str, str]:
    """Return metadata (title, cwe, owasp, why, action) for a static or dynamic rule ID."""
    rule_docs, _ = _load_docs()
    if rule_id in rule_docs:
        return rule_docs[rule_id]
    if rule_id.startswith("RUFF-"):
        code = rule_id.removeprefix("RUFF-")
        return {
            "title": f"Ruff Bandit Security Finding ({code})",
            "cwe": "SAST / Bandit",
            "owasp": "OWASP Top 10",
            "why": f"Ruff security rule `{code}` flagged an unsafe Python pattern that can introduce injection, deserialization, or credential exposure.",
            "action": fallback_finding.remediation if fallback_finding else f"Resolve Ruff rule `{code}` cleanly without suppressing it.",
        }
    if rule_id.startswith(("PY-DEP-", "RS-DEP-", "JS-DEP-")):
        return {
            "title": f"Known Dependency Vulnerability ({rule_id})",
            "cwe": "CWE-1395",
            "owasp": "OWASP A06:2021 Vulnerable & Outdated Components",
            "why": "A locked third-party dependency matches a published security advisory (CVE / GHSA / RUSTSEC).",
            "action": fallback_finding.remediation if fallback_finding else "Upgrade the vulnerable dependency to a patched version and re-lock.",
        }
    if rule_id.startswith("RS-CLIPPY-"):
        return {
            "title": f"Rust Clippy Security / Soundness Lint ({rule_id})",
            "cwe": "Rust Soundness",
            "owasp": "Memory Safety & Security",
            "why": "Clippy flagged an unsafe or error-prone Rust construct in workspace code.",
            "action": fallback_finding.remediation if fallback_finding else "Address the Clippy diagnostic directly.",
        }
    return {
        "title": rule_id,
        "cwe": "Security",
        "owasp": "Security Best Practice",
        "why": fallback_finding.message if fallback_finding else "Security finding detected by ai-sec-gate.",
        "action": fallback_finding.remediation if fallback_finding else "Review and remediate the flagged location.",
    }


def _module_bucket(rel_path: str) -> str:
    """Group file paths by top-level crate/package prefix (2 segments for monorepos, else 1)."""
    parts = [p for p in rel_path.replace("\\", "/").split("/") if p]
    if len(parts) >= 3:
        return f"{parts[0]}/{parts[1]}"
    if len(parts) == 2:
        return parts[0]
    return "(root)"


def _owner_verdict(report: SecurityReport) -> str:
    n_find = len(report.findings)
    failing_l3 = [p.check_id for p in report.posture if p.required_for_level <= 3 and not p.passed]
    failing_l4 = [p.check_id for p in report.posture if p.required_for_level == 4 and not p.passed]

    if report.level == MaturityLevel.LEVEL_4_VERIFIED:
        return (
            "All static semantic checks, repository posture controls, dependency audit configuration, "
            "and isolated red-team hook probes passed."
        )
    if report.level == MaturityLevel.LEVEL_3_HARDENED:
        if failing_l4:
            return (
                "Code and Level-3 posture checks are clean. Add CI dependency auditing and run `--prove` "
                "locally or in CI to reach **Level 4 (Verified)**."
            )
        return "Code and posture checks are clean. Run with `--prove` to verify active git hooks and reach **Level 4 (Verified)**."
    if report.level == MaturityLevel.LEVEL_1_BROKEN:
        return (
            f"Critical / Level-1 security defects detected ({n_find} total finding(s)). "
            "Prioritize resolving CRITICAL and Level-1 findings immediately before merging or releasing."
        )
    parts: list[str] = []
    if n_find:
        parts.append(f"address {n_find} code finding(s)")
    if failing_l3:
        parts.append(f"enable missing posture controls ({', '.join(failing_l3)})")
    action_str = " and ".join(parts) if parts else "complete remaining posture checks"
    return f"Baseline repository posture (**Level 2**). To harden to **Level 3+**, {action_str}."


def _fence_lang(finding: Finding) -> str:
    ext = pathlib.Path(finding.path).suffix.lower()
    if ext == ".rs":
        return "rust"
    if ext == ".py":
        return "python"
    if ext == ".go":
        return "go"
    if ext in (".ts", ".tsx"):
        return "typescript"
    if ext in (".js", ".jsx", ".mjs", ".cjs"):
        return "javascript"
    if ext in (".yml", ".yaml"):
        return "yaml"
    if ext == ".json":
        return "json"
    if ext == ".toml":
        return "toml"
    return LANG_FENCE.get(finding.language, "text")


def _display_target_label(target: str) -> str:
    """Keep remote URLs verbatim; strip local home-directory prefixes for shareable reports."""
    if is_remote_target(target):
        return target
    p = pathlib.Path(target)
    return p.name or target


def _select_representative_findings(items: list[Finding], limit: int) -> list[Finding]:
    """Select diverse representative findings across top hotspot crates/modules and files."""
    if limit <= 0 or len(items) <= limit:
        return list(items)
    file_counts = Counter(f.path for f in items)
    mod_counts = Counter(_module_bucket(f.path) for f in items)
    ranked = sorted(
        items,
        key=lambda f: (-mod_counts[_module_bucket(f.path)], -file_counts[f.path], f.path, f.line),
    )

    selected: list[Finding] = []
    seen_mods: set[str] = set()
    seen_files: set[str] = set()
    seen_ids: set[int] = set()

    # Pass 1: 1 finding per distinct top crate/module
    for f in ranked:
        if len(selected) >= limit:
            break
        mod = _module_bucket(f.path)
        if mod not in seen_mods:
            selected.append(f)
            seen_mods.add(mod)
            seen_files.add(f.path)
            seen_ids.add(id(f))

    # Pass 2: 1 finding per distinct top hotspot file
    for f in ranked:
        if len(selected) >= limit:
            break
        if f.path not in seen_files and id(f) not in seen_ids:
            selected.append(f)
            seen_files.add(f.path)
            seen_ids.add(id(f))

    # Pass 3: fill remaining slots if fewer unique files than limit
    for f in ranked:
        if len(selected) >= limit:
            break
        if id(f) not in seen_ids:
            selected.append(f)
            seen_ids.add(id(f))

    return selected


def format_markdown_report(
    report: SecurityReport,
    *,
    tool_version: str = "0.0.0",
    max_snippets_per_rule: int = 5,
    max_details_rows: int = 80,
) -> str:
    """Render a maintainer-ready Markdown security audit report suitable for Issues, PRs, and GitHub Step Summaries."""
    _, posture_docs = _load_docs()
    sev_counts = Counter(str(f.severity).upper() for f in report.findings)
    detected_adapters = [a for a in report.adapters if a.detected]
    total_files = sum(a.files_scanned for a in detected_adapters)
    posture_passed = sum(1 for p in report.posture if p.passed)
    target_label = _display_target_label(report.target)

    lines: list[str] = [
        f"# Security Audit Report — {md_code_span(target_label)}",
        "",
        f"> Generated by **ai-sec-gate v{tool_version}** · Maturity: **Level {int(report.level)} (`{report.level.name}`)**",
        "",
        "## Executive Summary",
        "",
        _owner_verdict(report),
        "",
        "| Metric | Result |",
        "| --- | --- |",
        f"| **Maturity Level** | **Level {int(report.level)} (`{report.level.name}`)** |",
        f"| **Findings** | **{len(report.findings)}** (`CRITICAL`: {sev_counts['CRITICAL']} · `HIGH`: {sev_counts['HIGH']} · `MEDIUM`: {sev_counts['MEDIUM']} · `LOW`: {sev_counts['LOW']}) |",
        f"| **Posture Checks** | **{posture_passed} / {len(report.posture)}** passed |",
        f"| **Scope Scanned** | **{total_files:,}** files across {', '.join(f'`{a.language}` ({a.files_scanned:,})' for a in detected_adapters) or 'none'} |",
    ]
    if report.suppressed_count:
        lines.append(
            f"| **Suppressed Findings** | **{report.suppressed_count}** (via inline ignore, baseline, or `.ai-sec-gate.toml`) |"
        )
    suppressed_rules = getattr(report, "suppressed_rules", None) or {}
    if isinstance(suppressed_rules, dict):
        rule_parts = [
            f"{md_table_code(str(rid))}: {int(cnt)}"
            for rid, cnt in sorted(suppressed_rules.items(), key=lambda kv: (-int(kv[1]), str(kv[0])))
            if int(cnt) > 0
        ]
        if rule_parts:
            lines.append(f"| **Suppressed Rules** | {', '.join(rule_parts)} |")
    ignored_skipped = int(getattr(report, "ignored_files_skipped", 0) or 0)
    if ignored_skipped > 0:
        lines.append(
            f"| **Ignored Files Skipped** | **{ignored_skipped:,}** (excluded/ignored directories; pass `--include-ignored` to audit) |"
        )
    if report.probes:
        blocked = sum(1 for p in report.probes if p.blocked)
        lines.append(f"| **Active Hook Probes (`--prove`)** | **{blocked} / {len(report.probes)}** blocked |")

    # --- Findings Section ---
    lines.append("")
    lines.append("## Findings by Priority")
    lines.append("")

    if not report.findings:
        lines.append("No static security findings detected across scanned files.")
    else:
        grouped: dict[str, list[Finding]] = defaultdict(list)
        for f in report.findings:
            grouped[f.rule_id].append(f)

        def _group_sort_key(item: tuple[str, list[Finding]]) -> tuple[int, int, str]:
            rid, items = item
            best_sev = min(SEVERITY_ORDER.get(str(f.severity).upper(), 9) for f in items)
            return (best_sev, -len(items), rid)

        ordered_groups = sorted(grouped.items(), key=_group_sort_key)

        lines.extend(
            [
                "| Priority | Rule | CWE / Category | Count | Files | Primary Hotspot |",
                "| --- | --- | --- | ---: | ---: | --- |",
            ]
        )
        for rid, items in ordered_groups:
            doc = get_rule_doc(rid, items[0])
            top_sev = min(items, key=lambda x: SEVERITY_ORDER.get(str(x.severity).upper(), 9)).severity
            file_counts = Counter(f.path for f in items)
            hotspot_file, hotspot_n = file_counts.most_common(1)[0]
            hotspot_str = (
                f"{md_table_code(hotspot_file)} ({hotspot_n})"
                if len(items) > 1
                else md_table_code(f"{hotspot_file}:{items[0].line}")
            )
            lines.append(
                f"| **{md_table_cell(str(top_sev))}** | {md_table_code(rid)} | {md_table_cell(doc['cwe'])} | {len(items)} | {len(file_counts)} | {hotspot_str} |"
            )

        for rid, items in ordered_groups:
            doc = get_rule_doc(rid, items[0])
            top_sev = min(items, key=lambda x: SEVERITY_ORDER.get(str(x.severity).upper(), 9)).severity
            file_counts = Counter(f.path for f in items)
            lines.extend(
                [
                    "",
                    f"### {md_code_span(rid)} — {md_inline_text(doc['title'])} (`{md_inline_text(str(top_sev))}` · {len(items)} occurrence(s) across {len(file_counts)} file(s))",
                    "",
                    f"- **Standards:** {md_inline_text(doc['cwe'])} · {md_inline_text(doc['owasp'])}",
                    f"- **What this means:** {md_inline_text(doc['why'])}",
                    f"- **Recommended fix:** {md_inline_text(doc['action'])}",
                ]
            )

            # For high-volume rules (like DataFusion's RS-UNSAFE-001), provide crate/module concentration + top hotspot files
            if len(items) >= 4 and len(file_counts) >= 2:
                mod_counts = Counter(_module_bucket(f.path) for f in items)
                lines.extend(
                    [
                        "",
                        "#### Where to Start (Top Hotspots by Module & File)",
                        "",
                        "| Module / Crate | Occurrences | Share |",
                        "| --- | ---: | ---: |",
                    ]
                )
                for mod, cnt in mod_counts.most_common(8):
                    pct = (cnt * 100.0) / len(items)
                    lines.append(f"| {md_table_code(mod)} | {cnt} | {pct:.1f}% |")

                by_file_lines: dict[str, list[int]] = defaultdict(list)
                for f in items:
                    by_file_lines[f.path].append(f.line)
                lines.extend(
                    [
                        "",
                        "| Top Hotspot File | Hits | Lines |",
                        "| --- | ---: | --- |",
                    ]
                )
                for fpath, cnt in file_counts.most_common(10):
                    ln_list = sorted(set(by_file_lines[fpath]))
                    ln_preview = ", ".join(str(x) for x in ln_list[:8])
                    if len(ln_list) > 8:
                        ln_preview += f" (+{len(ln_list) - 8} more)"
                    lines.append(f"| {md_table_code(fpath)} | {cnt} | {ln_preview} |")

            # Representative annotated code snippets (diverse across top hotspot crates & files)
            shown = _select_representative_findings(items, max_snippets_per_rule)
            shown_set = {id(f) for f in shown}
            lines.append("")
            label = "Affected Code" if len(shown) == len(items) else f"Representative Examples ({len(shown)} of {len(items)}, across top hotspots)"
            lines.append(f"#### {label}")
            for f in shown:
                lines.append("")
                lines.append(f"- **{md_code_span(f'{f.path}:{f.line}')}** — {md_inline_text(f.message)}")
                if f.snippet:
                    safe_snippet = strip_ansi_and_controls(f.snippet, allow_newlines=True)
                    fence_lang = _fence_lang(f)
                    fence_delim = md_fence_for(safe_snippet)
                    lines.append(f"  {fence_delim}{fence_lang}")
                    for sl in safe_snippet.splitlines():
                        lines.append(f"  {sl}")
                    lines.append(f"  {fence_delim}")

            if len(items) > len(shown):
                remaining = [f for f in items if id(f) not in shown_set]
                safe_rid_html = md_table_cell(rid)
                lines.extend(
                    [
                        "",
                        f"<details><summary>View remaining {len(remaining)} location(s) for <code>{safe_rid_html}</code></summary>",
                        "",
                        "| File | Line | Note |",
                        "| --- | ---: | --- |",
                    ]
                )
                for f in remaining[:max_details_rows]:
                    lines.append(f"| {md_table_code(f.path)} | {f.line} | {md_table_cell(f.message)} |")
                if len(remaining) > max_details_rows:
                    lines.append(
                        f"| … | — | *+{len(remaining) - max_details_rows} additional occurrence(s); run with `--format json` or `--sarif` for the complete list* |"
                    )
                lines.append("")
                lines.append("</details>")

    # --- Posture & Hardening Roadmap ---
    if report.posture:
        lines.extend(
            [
                "",
                "## Repository Posture & CI/CD Controls",
                "",
                "| Status | Check | Target Level | Detail |",
                "| --- | --- | --- | --- |",
            ]
        )
        for p in report.posture:
            if p.passed and p.detail.startswith("N/A"):
                badge = "N/A"
            else:
                badge = "PASS" if p.passed else "FAIL"
            lines.append(f"| **{badge}** | `{p.check_id}` | L{p.required_for_level} | {md_table_cell(p.detail)} |")

        detected_langs = {a.language for a in detected_adapters}
        failing_posture = [p for p in report.posture if not p.passed]
        if failing_posture:
            lines.extend(["", "### Action Plan to Level Up Posture"])
            for p in failing_posture:
                pdoc = posture_docs.get(p.check_id)
                if pdoc:
                    fix_text = pdoc["fix"]
                    if p.check_id == "POSTURE-DEP-AUDIT":
                        native_cmds: list[str] = []
                        if "python" in detected_langs:
                            native_cmds.append("`uvx pip-audit` (Python)")
                        if "rust" in detected_langs:
                            native_cmds.append("`cargo audit` (Rust)")
                        if "javascript" in detected_langs:
                            native_cmds.append("`npm audit --audit-level=high` (JS/TS)")
                        if "go" in detected_langs:
                            native_cmds.append("`govulncheck ./...` (Go)")
                        if native_cmds:
                            fix_text = (
                                f"Native CLI alternative for this repo: {', '.join(native_cmds)}.\n\n"
                                + fix_text
                            )
                    lines.extend(
                        [
                            "",
                            f"#### `{p.check_id}` — {pdoc['title']} (Required for Level {p.required_for_level})",
                            f"- **Why it matters:** {pdoc['why']}",
                            f"- **How to fix:** {fix_text}",
                        ]
                    )

    if report.probes:
        lines.extend(
            [
                "",
                "## Active Hook Verification (`--prove`)",
                "",
                "| Status | Probe | Description | Detail |",
                "| --- | --- | --- | --- |",
            ]
        )
        for pr in report.probes:
            st = "BLOCKED" if pr.blocked else "MISSED"
            lines.append(
                f"| **{st}** | {md_table_code(pr.probe_id)} | {md_table_cell(pr.description)} | {md_table_cell(pr.detail)} |"
            )

    lines.append("")
    return "\n".join(lines)


def format_rule_explanation(rule_id: str) -> str | None:
    """Format a human-readable CLI explanation for a single rule ID, or None if unknown."""
    rule_docs, posture_docs = _load_docs()
    key = rule_id.strip().upper()
    if key in rule_docs:
        d = rule_docs[key]
        return "\n".join(
            [
                f"{key} — {d['title']}",
                f"  Standards: {d['cwe']} | {d['owasp']}",
                f"  Why:       {d['why']}",
                f"  Fix:       {d['action']}",
            ]
        )
    if key in posture_docs:
        d = posture_docs[key]
        return "\n".join(
            [
                f"{key} — {d['title']}",
                f"  Why: {d['why']}",
                f"  Fix:\n{d['fix']}",
            ]
        )
    return None


def format_all_rules() -> str:
    """Format a compact catalog of all documented rules and posture checks."""
    rule_docs, posture_docs = _load_docs()
    lines = ["ai-sec-gate Rule Catalog", "========================", ""]
    lines.append("Code & AI-Surface Rules:")
    for rid in sorted(rule_docs):
        d = rule_docs[rid]
        lines.append(f"  {rid:<18} [{d['cwe']}] {d['title']}")
    lines.append("")
    lines.append("Repository Posture Checks:")
    for pid in sorted(posture_docs):
        d = posture_docs[pid]
        lines.append(f"  {pid:<18} {d['title']}")
    lines.append("")
    lines.append("Run `ai-sec-gate explain <RULE_ID>` for detailed impact and remediation guidance.")
    return "\n".join(lines)
