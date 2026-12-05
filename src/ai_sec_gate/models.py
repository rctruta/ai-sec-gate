"""Core data structures for security findings, posture checks, and maturity reports."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
import pathlib
import tomllib


def _load_sarif_metadata() -> dict[str, str]:
    rules_path = pathlib.Path(__file__).resolve().parent / "rules.toml"
    data = tomllib.loads(rules_path.read_text(encoding="utf-8"))
    sarif_cfg = data.get("sarif", {})
    return {
        "schema_uri": str(sarif_cfg.get("schema_uri", "")),
        "information_uri": str(sarif_cfg.get("information_uri", "")),
    }


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class MaturityLevel(IntEnum):
    """Security maturity levels modeled on the 4-level AI-code safety scale."""

    LEVEL_1_BROKEN = 1       # Broken/reversible crypto, leaked .env, or unpinned/unguarded tree
    LEVEL_2_NAIVE = 2        # Fast-hash password traps or missing SAST / secret scanning
    LEVEL_3_HARDENED = 3     # Strong primitives + active SAST + secret scanning + SHA-pinned CI
    LEVEL_4_VERIFIED = 4     # Level 3 + CI dependency auditing + proven active hook enforcement


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    language: str
    path: str
    line: int
    message: str
    remediation: str
    snippet: str = ""
    context: str = "runtime"


@dataclass
class AdapterResult:
    language: str
    detected: bool
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class PostureCheck:
    check_id: str
    passed: bool
    required_for_level: int
    detail: str


@dataclass(frozen=True)
class ProbeResult:
    probe_id: str
    description: str
    blocked: bool
    detail: str


@dataclass
class SecurityReport:
    target: str
    level: MaturityLevel
    posture: list[PostureCheck]
    adapters: list[AdapterResult]
    probes: list[ProbeResult] = field(default_factory=list)
    suppressed_count: int = 0
    ignored_files_skipped: int = 0
    suppressed_rules: dict[str, int] = field(default_factory=dict)

    @property
    def findings(self) -> list[Finding]:
        out: list[Finding] = []
        for a in self.adapters:
            out.extend(a.findings)
        return out

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "maturity_level": int(self.level),
            "maturity_label": self.level.name,
            "summary": {
                "total_findings": len(self.findings),
                "suppressed_findings": self.suppressed_count,
                "suppressed_rules": dict(self.suppressed_rules),
                "ignored_files_skipped": self.ignored_files_skipped,
                "posture_passed": sum(1 for p in self.posture if p.passed),
                "posture_total": len(self.posture),
                "probes_blocked": sum(1 for p in self.probes if p.blocked),
                "probes_total": len(self.probes),
            },
            "posture": [asdict(p) for p in self.posture],
            "adapters": [asdict(a) for a in self.adapters if a.detected],
            "probes": [asdict(p) for p in self.probes],
        }

    def to_shields_badge(
        self,
        label: str = "ai-sec-gate",
        tool_version: str | None = None,
    ) -> dict[str, object]:
        """Build a Shields.io Endpoint v1 JSON payload reflecting actual maturity and scanner version."""
        palette = {
            MaturityLevel.LEVEL_1_BROKEN: ("Level 1 · broken", "e05d44"),
            MaturityLevel.LEVEL_2_NAIVE: ("Level 2 · naive", "dfb317"),
            MaturityLevel.LEVEL_3_HARDENED: ("Level 3 · hardened", "007ec6"),
            MaturityLevel.LEVEL_4_VERIFIED: ("Level 4 · verified", "4c1"),
        }
        message, color = palette[self.level]
        if tool_version and tool_version != "0.0.0-dev":
            message = f"{message} (v{tool_version.lstrip('v')})"
        return {
            "schemaVersion": 1,
            "label": label,
            "message": message,
            "color": color,
            "isError": int(self.level) <= 2,
        }

    def to_sarif(self, tool_version: str = "0.0.0") -> dict[str, object]:
        """Build a SARIF v2.1.0 document compatible with GitHub Code Scanning."""
        level_map = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
        }
        score_map = {
            "CRITICAL": "9.5",
            "HIGH": "8.0",
            "MEDIUM": "5.5",
            "LOW": "3.0",
        }

        rules_by_id: dict[str, dict[str, object]] = {}
        results: list[dict[str, object]] = []

        for f in self.findings:
            sev = str(f.severity).upper()
            sarif_level = level_map.get(sev, "warning")
            sec_score = score_map.get(sev, "5.5")

            if f.rule_id not in rules_by_id:
                rules_by_id[f.rule_id] = {
                    "id": f.rule_id,
                    "shortDescription": {"text": f"{f.rule_id} ({f.language})"},
                    "help": {"text": f.remediation},
                    "defaultConfiguration": {"level": sarif_level},
                    "properties": {
                        "tags": ["security", f.language],
                        "security-severity": sec_score,
                    },
                }

            norm_uri = f.path.replace("\\", "/").lstrip("./") or "."
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": sarif_level,
                    "message": {"text": f"{f.message} Fix: {f.remediation}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": norm_uri},
                                "region": {"startLine": max(1, int(f.line))},
                            }
                        }
                    ],
                    "properties": {
                        "language": f.language,
                        "severity": sev,
                        "remediation": f.remediation,
                    },
                }
            )

        sarif_meta = _load_sarif_metadata()
        return {
            "$schema": sarif_meta["schema_uri"],
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "ai-sec-gate",
                            "informationUri": sarif_meta["information_uri"],
                            "version": tool_version,
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "results": results,
                    "properties": {
                        "maturity_level": int(self.level),
                        "maturity_label": self.level.name,
                        "posture_passed": sum(1 for p in self.posture if p.passed),
                        "posture_total": len(self.posture),
                        "probes_blocked": sum(1 for p in self.probes if p.blocked),
                        "probes_total": len(self.probes),
                    },
                }
            ],
        }
