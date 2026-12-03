"""Command-line entrypoint for ai-sec-gate."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

from ai_sec_gate import __version__
from ai_sec_gate.config import load_config
from ai_sec_gate.models import MaturityLevel, SecurityReport
from ai_sec_gate.remote import RemoteTargetError, acquire_remote_target, is_remote_target
from ai_sec_gate.reporter import format_all_rules, format_markdown_report, format_rule_explanation
from ai_sec_gate.runner import evaluate_repository


def _find_ancestor_git_root(target: pathlib.Path) -> pathlib.Path | None:
    resolved = target.resolve()
    if (resolved / ".git").exists():
        return None
    for parent in resolved.parents:
        if (parent / ".git").exists():
            return parent
    return None


def _format_text(report: SecurityReport) -> str:
    lines: list[str] = [
        f"ai-sec-gate report: {report.target}",
        f"Maturity: Level {int(report.level)} ({report.level.name})",
    ]
    ancestor_git = None if is_remote_target(report.target) else _find_ancestor_git_root(pathlib.Path(report.target))
    if ancestor_git is not None:
        lines.append(
            f"  note: target is a subdirectory of git repo {ancestor_git}; "
            f"run 'ai-sec-gate check {ancestor_git}' for repository posture checks and --prove."
        )
    elif report.level == MaturityLevel.LEVEL_3_HARDENED and not report.probes and not report.findings:
        if all(p.passed for p in report.posture):
            lines.append("  tip: pass --prove to verify active git hooks and reach Level 4 (LEVEL_4_VERIFIED).")
        else:
            lines.append("  tip: add CI dependency auditing and pass --prove to reach Level 4 (LEVEL_4_VERIFIED).")
    elif report.level == MaturityLevel.LEVEL_2_NAIVE:
        l3_failing = [p.check_id for p in report.posture if p.required_for_level <= 3 and not p.passed]
        if report.findings and not l3_failing:
            all_posture_ok = all(p.passed for p in report.posture)
            probes_ok = bool(report.probes) and all(pr.blocked for pr in report.probes)
            next_lvl = "Level 4 (LEVEL_4_VERIFIED)" if (all_posture_ok and probes_ok) else "Level 3 (LEVEL_3_HARDENED)"
            lines.append(f"  tip: fix the {len(report.findings)} finding(s) above to reach {next_lvl}.")
        elif not report.findings and l3_failing:
            ids = ", ".join(l3_failing)
            lines.append(f"  tip: resolve failing posture check(s) ({ids}) to reach Level 3 (LEVEL_3_HARDENED).")

    lines.append("")
    lines.append("Posture checks:")
    for p in report.posture:
        mark = "PASS" if p.passed else "FAIL"
        lines.append(f"  [{mark}] {p.check_id} (L{p.required_for_level}): {p.detail}")

    detected = [a for a in report.adapters if a.detected]
    if detected:
        lines.append("")
        lines.append("Language adapters:")
        for a in detected:
            lines.append(f"  - {a.language}: {a.files_scanned} file(s) scanned, {len(a.findings)} finding(s)")
            for note in a.notes:
                lines.append(f"      note: {note}")

    if report.findings:
        lines.append("")
        lines.append(f"Findings ({len(report.findings)}):")
        for f in report.findings:
            lines.append(f"  [{f.severity}] {f.rule_id} {f.path}:{f.line} — {f.message}")
            lines.append(f"      fix: {f.remediation}")

    if report.suppressed_count:
        lines.append("")
        lines.append(
            f"Suppressed: {report.suppressed_count} finding(s) via inline ignore, baseline, or .ai-sec-gate.toml."
        )

    if report.probes:
        lines.append("")
        lines.append("Active hook probes:")
        for pr in report.probes:
            mark = "BLOCKED" if pr.blocked else "MISSED"
            lines.append(f"  [{mark}] {pr.probe_id}: {pr.description} ({pr.detail})")

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-sec-gate",
        description="Verify repository security posture, crypto/auth AST invariants, and active hook enforcement.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command")

    check_p = sub.add_parser("check", help="Scan code, evaluate security posture, and compute Level 1-4 score.")
    check_p.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target local directory, HTTPS Git URL, 'github:owner/repo[@ref]', or 'pypi:<package>[==ver]'.",
    )
    check_p.add_argument(
        "--format",
        choices=("text", "json", "shields", "sarif", "markdown"),
        default="text",
        help="Output format ('shields' emits Shields.io JSON; 'sarif' emits SARIF v2.1.0; 'markdown' emits an owner-ready audit report).",
    )
    check_p.add_argument(
        "--badge",
        metavar="FILE",
        help="Write a Shields.io Endpoint v1 JSON badge file reflecting actual Level 1-4 posture.",
    )
    check_p.add_argument(
        "--sarif",
        metavar="FILE",
        help="Write a SARIF v2.1.0 report file for GitHub Code Scanning / Security tab ingestion.",
    )
    check_p.add_argument(
        "--report",
        metavar="FILE",
        help="Write an owner-ready Markdown audit report (with code snippets, hotspots, and remediation steps) to FILE.",
    )
    check_p.add_argument(
        "--max-snippets",
        type=int,
        default=None,
        metavar="N",
        help="Maximum code snippets per rule in Markdown reports (default: 5 or scan.max_snippets in .ai-sec-gate.toml; 0 = unlimited).",
    )
    check_p.add_argument(
        "--min-level",
        type=int,
        choices=(1, 2, 3, 4),
        default=None,
        help="Minimum required maturity level (default: 3 or scan.min_level in .ai-sec-gate.toml).",
    )
    check_p.add_argument(
        "--baseline",
        metavar="FILE",
        help="JSON baseline file of accepted legacy findings; only new regressions are reported.",
    )
    check_p.add_argument(
        "--write-baseline",
        metavar="FILE",
        help="Write current findings as a content-fingerprinted JSON baseline file to FILE.",
    )
    check_p.add_argument(
        "--with-deps-audit",
        action="store_true",
        help="Run ecosystem dependency vulnerability audits (pip-audit / npm|pnpm|yarn audit / cargo audit).",
    )
    check_p.add_argument(
        "--with-clippy",
        action="store_true",
        help="Run cargo clippy security/unsafe lint pass on Rust workspaces.",
    )
    check_p.add_argument(
        "--no-external-sast",
        action="store_true",
        help="Run only in-process semantic checks without spawning external SAST subprocesses (e.g. ruff).",
    )
    check_p.add_argument(
        "--prove",
        action="store_true",
        help="Also run isolated red-team hook probes (required to reach Level 4).",
    )

    prove_p = sub.add_parser("prove", help="Clone target into a temp workspace and prove its hooks block planted flaws.")
    prove_p.add_argument("path", nargs="?", default=".", help="Target git repository path.")
    prove_p.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")

    explain_p = sub.add_parser("explain", help="Explain a security rule or posture check (impact, CWE/OWASP, and fix).")
    explain_p.add_argument("rule_id", nargs="?", help="Rule or posture check ID (e.g. PY-CRYPTO-002, RS-UNSAFE-001, POSTURE-CI-SHA).")
    explain_p.add_argument("--all", action="store_true", dest="show_all", help="List all documented rules and posture checks.")

    return parser


def _write_sidecar_outputs(report: SecurityReport, args: argparse.Namespace) -> None:
    if getattr(args, "badge", None):
        badge_path = pathlib.Path(args.badge)
        badge_path.parent.mkdir(parents=True, exist_ok=True)
        badge_path.write_text(json.dumps(report.to_shields_badge(), indent=2) + "\n", encoding="utf-8")
    if getattr(args, "sarif", None):
        sarif_path = pathlib.Path(args.sarif)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(report.to_sarif(__version__), indent=2) + "\n", encoding="utf-8")
    if getattr(args, "report", None):
        report_path = pathlib.Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        md = format_markdown_report(
            report,
            tool_version=__version__,
            max_snippets_per_rule=getattr(args, "max_snippets", 5),
        )
        report_path.write_text(md, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list or (args_list[0] not in ("check", "prove", "explain", "-h", "--help", "--version")):
        args_list = ["check", *args_list]

    parser = build_parser()
    args = parser.parse_args(args_list)

    if args.command == "explain":
        if args.show_all or not args.rule_id:
            print(format_all_rules())
            return 0
        explained = format_rule_explanation(args.rule_id)
        if explained is None:
            print(f"Error: unknown rule ID '{args.rule_id}'. Run 'ai-sec-gate explain --all' to list known rules.", file=sys.stderr)
            return 2
        print(explained)
        return 0

    baseline_arg = pathlib.Path(args.baseline) if getattr(args, "baseline", None) else None
    write_baseline_arg = pathlib.Path(args.write_baseline) if getattr(args, "write_baseline", None) else None
    effective_min_level = args.min_level if getattr(args, "min_level", None) is not None else 3
    effective_max_snippets = args.max_snippets if getattr(args, "max_snippets", None) is not None else 5

    raw_target = args.path
    if is_remote_target(raw_target):
        if args.command == "prove" or getattr(args, "prove", False):
            print(
                "Error: refusing to run --prove against a remote target; clone and inspect "
                "untrusted git hooks manually before executing them.",
                file=sys.stderr,
            )
            return 2
        try:
            with acquire_remote_target(raw_target) as (scan_root, display_target):
                scan_cfg = load_config(scan_root).get("scan", {})
                if getattr(args, "min_level", None) is None and "min_level" in scan_cfg:
                    effective_min_level = int(scan_cfg["min_level"])
                if getattr(args, "max_snippets", None) is None and "max_snippets" in scan_cfg:
                    effective_max_snippets = int(scan_cfg["max_snippets"])
                report = evaluate_repository(
                    scan_root,
                    with_deps_audit=args.with_deps_audit,
                    with_clippy=args.with_clippy,
                    no_external_sast=args.no_external_sast,
                    run_probes=False,
                    baseline_path=baseline_arg,
                    write_baseline_path=write_baseline_arg,
                )
                report.target = display_target
        except RemoteTargetError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        min_ok = int(report.level) >= effective_min_level and len(report.findings) == 0
        args.max_snippets = effective_max_snippets
        _write_sidecar_outputs(report, args)
    else:
        target = pathlib.Path(raw_target)
        if not target.exists():
            print(f"Error: target path '{raw_target}' does not exist.", file=sys.stderr)
            return 2
        if not target.is_dir():
            print(f"Error: target path '{raw_target}' is not a directory.", file=sys.stderr)
            return 2

        if args.command == "prove":
            report = evaluate_repository(target, run_probes=True)
            min_ok = bool(report.probes) and all(p.blocked for p in report.probes) and len(report.findings) == 0
        else:
            scan_cfg = load_config(target.resolve()).get("scan", {})
            if getattr(args, "min_level", None) is None and "min_level" in scan_cfg:
                effective_min_level = int(scan_cfg["min_level"])
            if getattr(args, "max_snippets", None) is None and "max_snippets" in scan_cfg:
                effective_max_snippets = int(scan_cfg["max_snippets"])
            report = evaluate_repository(
                target,
                with_deps_audit=args.with_deps_audit,
                with_clippy=args.with_clippy,
                no_external_sast=args.no_external_sast,
                run_probes=args.prove,
                baseline_path=baseline_arg,
                write_baseline_path=write_baseline_arg,
            )
            probes_ok = (bool(report.probes) and all(p.blocked for p in report.probes)) if args.prove else True
            min_ok = int(report.level) >= effective_min_level and len(report.findings) == 0 and probes_ok
            args.max_snippets = effective_max_snippets
            _write_sidecar_outputs(report, args)

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    elif args.format == "shields":
        print(json.dumps(report.to_shields_badge(), indent=2))
    elif args.format == "sarif":
        print(json.dumps(report.to_sarif(__version__), indent=2))
    elif args.format == "markdown":
        print(
            format_markdown_report(
                report,
                tool_version=__version__,
                max_snippets_per_rule=effective_max_snippets,
            )
        )
    else:
        print(_format_text(report))

    return 0 if min_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
