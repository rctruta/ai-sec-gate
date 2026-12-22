"""Deterministic OWASP / CWE / NIST AI RMF 1.0 compliance crosswalk & rules.toml field-order checks."""
from __future__ import annotations

import pathlib
import tomllib
from typing import Any

from ai_sec_gate.config import RULES_PATH

CANONICAL_RULE_DOC_KEYS: tuple[str, ...] = ("title", "cwe", "owasp", "why", "action")
CANONICAL_POSTURE_DOC_KEYS: tuple[str, ...] = ("title", "why", "fix")

NIST_AI_RMF_BY_OWASP: dict[str, tuple[str, ...]] = {
    "OWASP LLM01:2025 Prompt Injection": ("MEASURE 2.7", "MANAGE 2.2"),
    "OWASP LLM03:2025 Supply Chain": ("GOVERN 6.1", "MAP 1.5", "MANAGE 2.2"),
    "OWASP A01:2021 Broken Access Control": ("MEASURE 2.7", "MANAGE 2.2"),
    "OWASP A02:2021 Cryptographic Failures": ("MEASURE 2.7", "MANAGE 2.2"),
    "OWASP A03:2021 Injection": ("MEASURE 2.7", "MANAGE 2.2"),
    "OWASP A04:2021 Insecure Design": ("MAP 1.5", "MEASURE 2.5"),
    "OWASP A05:2021 Security Misconfiguration": ("GOVERN 1.7", "MEASURE 2.7"),
    "OWASP A06:2021 Vulnerable & Outdated Components": ("GOVERN 6.1", "MEASURE 2.5"),
    "OWASP A07:2021 Identification & Authentication Failures": ("MEASURE 2.7", "MANAGE 2.2"),
    "OWASP A08:2021 Software & Data Integrity Failures": ("GOVERN 6.1", "MEASURE 2.7"),
    "OWASP A10:2021 Server-Side Request Forgery (SSRF)": ("MEASURE 2.7", "MANAGE 2.2"),
    "Rust Soundness & Memory Safety": ("MEASURE 2.5", "MANAGE 4.1"),
}

NIST_AI_RMF_BY_POSTURE: dict[str, tuple[str, ...]] = {
    "POSTURE-ENV": ("GOVERN 1.7", "MANAGE 2.2"),
    "POSTURE-SECRETS": ("GOVERN 1.7", "MEASURE 2.7"),
    "POSTURE-SAST": ("MEASURE 2.5", "MEASURE 2.7"),
    "POSTURE-CI-SHA": ("GOVERN 6.1", "MANAGE 2.2"),
    "POSTURE-DEP-AUDIT": ("GOVERN 6.1", "MANAGE 4.1"),
}


def _load_rules_toml(rules_path: pathlib.Path = RULES_PATH) -> dict[str, Any]:
    with rules_path.open("rb") as fh:
        return tomllib.load(fh)


def validate_rules_toml_field_order(rules_path: pathlib.Path = RULES_PATH) -> list[str]:
    """Validate canonical key order and non-empty fields across all rule_docs and posture_docs."""
    data = _load_rules_toml(rules_path)
    violations: list[str] = []

    rule_docs = data.get("rule_docs", {})
    if not isinstance(rule_docs, dict) or not rule_docs:
        violations.append("rules.toml missing non-empty [rule_docs] table.")
    else:
        for rule_id, entry in rule_docs.items():
            if not isinstance(entry, dict):
                violations.append(f"[rule_docs.{rule_id}] is not a TOML table.")
                continue
            keys = tuple(entry.keys())
            if keys != CANONICAL_RULE_DOC_KEYS:
                violations.append(
                    f"[rule_docs.{rule_id}] key order {keys} != canonical {CANONICAL_RULE_DOC_KEYS}"
                )
            for req_key in CANONICAL_RULE_DOC_KEYS:
                val = entry.get(req_key)
                if not isinstance(val, str) or not val.strip():
                    violations.append(f"[rule_docs.{rule_id}].{req_key} must be a non-empty string.")
            owasp = str(entry.get("owasp", "")).strip()
            if owasp and owasp not in NIST_AI_RMF_BY_OWASP:
                violations.append(
                    f"[rule_docs.{rule_id}] OWASP category {owasp!r} missing from NIST_AI_RMF_BY_OWASP."
                )

    posture_docs = data.get("posture_docs", {})
    if not isinstance(posture_docs, dict) or not posture_docs:
        violations.append("rules.toml missing non-empty [posture_docs] table.")
    else:
        for check_id, entry in posture_docs.items():
            if not isinstance(entry, dict):
                violations.append(f"[posture_docs.{check_id}] is not a TOML table.")
                continue
            keys = tuple(entry.keys())
            if keys != CANONICAL_POSTURE_DOC_KEYS:
                violations.append(
                    f"[posture_docs.{check_id}] key order {keys} != canonical {CANONICAL_POSTURE_DOC_KEYS}"
                )
            for req_key in CANONICAL_POSTURE_DOC_KEYS:
                val = entry.get(req_key)
                if not isinstance(val, str) or not val.strip():
                    violations.append(f"[posture_docs.{check_id}].{req_key} must be a non-empty string.")
            if check_id not in NIST_AI_RMF_BY_POSTURE:
                violations.append(
                    f"[posture_docs.{check_id}] missing from NIST_AI_RMF_BY_POSTURE."
                )

    return violations


def _md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def render_compliance_markdown(rules_path: pathlib.Path = RULES_PATH) -> str:
    """Render deterministic OWASP Top 10 / OWASP LLM / CWE / NIST AI RMF 1.0 crosswalk from rules.toml."""
    data = _load_rules_toml(rules_path)
    rule_docs: dict[str, dict[str, str]] = data.get("rule_docs", {})
    posture_docs: dict[str, dict[str, str]] = data.get("posture_docs", {})

    by_owasp: dict[str, list[str]] = {}
    nist_buckets: dict[str, list[str]] = {}
    for rule_id, entry in rule_docs.items():
        owasp = str(entry.get("owasp", "")).strip()
        by_owasp.setdefault(owasp, []).append(rule_id)
        for nist_id in NIST_AI_RMF_BY_OWASP.get(owasp, ()):
            nist_buckets.setdefault(nist_id, []).append(rule_id)
    for check_id in posture_docs:
        for nist_id in NIST_AI_RMF_BY_POSTURE.get(check_id, ()):
            nist_buckets.setdefault(nist_id, []).append(check_id)

    lines: list[str] = [
        "# Compliance & Framework Crosswalk",
        "",
        "> Auto-generated deterministically from `src/ai_sec_gate/rules.toml` via `ai-sec-gate compliance --write COMPLIANCE.md`. Do not hand-edit.",
        "",
        f"- **Semantic Rules:** {len(rule_docs)}",
        f"- **Repository Posture Gates:** {len(posture_docs)}",
        f"- **OWASP / Language Categories Mapped:** {len(by_owasp)}",
        f"- **NIST AI RMF 1.0 Subcategories Covered:** {len(nist_buckets)} ({', '.join(sorted(nist_buckets))})",
        "",
        "## 1. Framework Coverage Summary",
        "",
        "| OWASP / Security Category | NIST AI RMF 1.0 | Rules | Rule IDs |",
        "| :--- | :--- | :---: | :--- |",
    ]

    for owasp in sorted(by_owasp):
        rids = sorted(by_owasp[owasp])
        nist_str = ", ".join(f"`{n}`" for n in NIST_AI_RMF_BY_OWASP.get(owasp, ()))
        rid_str = ", ".join(f"`{r}`" for r in rids)
        lines.append(f"| {_md_cell(owasp)} | {nist_str} | {len(rids)} | {rid_str} |")

    lines.extend(
        [
            "",
            "## 2. Repository Posture & Supply-Chain Gates",
            "",
            "| Posture Check | NIST AI RMF 1.0 | Control |",
            "| :--- | :--- | :--- |",
        ]
    )
    for check_id, entry in posture_docs.items():
        nist_str = ", ".join(f"`{n}`" for n in NIST_AI_RMF_BY_POSTURE.get(check_id, ()))
        lines.append(f"| `{check_id}` | {nist_str} | {_md_cell(str(entry.get('title', '')))} |")

    lines.extend(
        [
            "",
            "## 3. Complete Rule Crosswalk",
            "",
            "| Rule ID | CWE | OWASP Category | NIST AI RMF 1.0 | Title |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for rule_id in sorted(rule_docs):
        entry = rule_docs[rule_id]
        cwe = _md_cell(str(entry.get("cwe", "")))
        owasp = _md_cell(str(entry.get("owasp", "")))
        nist_str = ", ".join(f"`{n}`" for n in NIST_AI_RMF_BY_OWASP.get(str(entry.get("owasp", "")).strip(), ()))
        title = _md_cell(str(entry.get("title", "")))
        lines.append(f"| `{rule_id}` | `{cwe}` | {owasp} | {nist_str} | {title} |")

    lines.append("")
    return "\n".join(lines)
