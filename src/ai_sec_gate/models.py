"""Core data structures for security findings, posture checks, and maturity reports."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum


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
                "posture_passed": sum(1 for p in self.posture if p.passed),
                "posture_total": len(self.posture),
                "probes_blocked": sum(1 for p in self.probes if p.blocked),
                "probes_total": len(self.probes),
            },
            "posture": [asdict(p) for p in self.posture],
            "adapters": [asdict(a) for a in self.adapters if a.detected],
            "probes": [asdict(p) for p in self.probes],
        }

    def to_shields_badge(self, label: str = "ai-sec-gate") -> dict[str, object]:
        """Build a Shields.io Endpoint v1 JSON payload reflecting actual maturity."""
        palette = {
            MaturityLevel.LEVEL_1_BROKEN: ("Level 1 · broken", "e05d44"),
            MaturityLevel.LEVEL_2_NAIVE: ("Level 2 · naive", "dfb317"),
            MaturityLevel.LEVEL_3_HARDENED: ("Level 3 · hardened", "007ec6"),
            MaturityLevel.LEVEL_4_VERIFIED: ("Level 4 · verified", "4c1"),
        }
        message, color = palette[self.level]
        return {
            "schemaVersion": 1,
            "label": label,
            "message": message,
            "color": color,
            "isError": int(self.level) <= 2,
        }
