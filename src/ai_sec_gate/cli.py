"""Command-line entrypoint for ai-sec-gate."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

from ai_sec_gate import __version__
from ai_sec_gate.compliance import render_compliance_markdown, validate_rules_toml_field_order
from ai_sec_gate.config import load_config
from ai_sec_gate.models import MaturityLevel, SecurityReport
from ai_sec_gate.posture import POSTURE_CHECK_IDS, normalize_posture_filters
from ai_sec_gate.remote import RemoteTargetError, acquire_remote_target, is_remote_target
from ai_sec_gate.reporter import format_all_rules, format_markdown_report, format_rule_explanation
from ai_sec_gate.runner import evaluate_repository, normalize_rule_filters
from ai_sec_gate.safety import sanitize_terminal
from ai_sec_gate.wheel import format_wheel_report_text, verify_wheel


_BROAD_HOME_SUBDIRS = frozenset(
    {"Library", "AppData", "Applications", "Desktop", "Downloads", "Documents"}
)


def _find_ancestor_git_root(target: pathlib.Path) -> pathlib.Path | None:
    resolved = target.resolve()
    if (resolved / ".git").exists():
        return None
    for parent in resolved.parents:
        if (parent / ".git").exists():
            return parent
    return None


def _broad_non_git_target_reason(target: pathlib.Path) -> str | None:
    """Return a human-readable reason if `target` is a broad non-git OS/home directory, else None."""
    try:
        resolved = target.resolve()
    except OSError:
        return None
    if not resolved.is_dir() or (resolved / ".git").exists():
        return None
    if resolved == resolved.parent:
        return "filesystem root directory"
    try:
        home = pathlib.Path.home().resolve()
    except (OSError, RuntimeError):
        return None
    if resolved == home:
        return "home directory"
    if resolved.parent == home and resolved.name in _BROAD_HOME_SUBDIRS:
        return f"broad user directory '{resolved.name}'"
    return None


def _format_text(
    report: SecurityReport,
    *,
    targeted_label: str | None = None,
) -> str:
    lines: list[str] = [f"ai-sec-gate report: {sanitize_terminal(report.target)}"]
    if targeted_label:
        passed = len(report.findings) == 0 and all(p.passed for p in report.posture)
        status = "PASS" if passed else "FAIL"
        lines.append(f"Targeted check ({sanitize_terminal(targeted_label)}): {status}")
    else:
        lines.append(f"Maturity: Level {int(report.level)} ({report.level.name})")
        ancestor_git = None if is_remote_target(report.target) else _find_ancestor_git_root(pathlib.Path(report.target))
        if ancestor_git is not None:
            safe_git_root = sanitize_terminal(str(ancestor_git))
            lines.append(
                f"  note: target is a subdirectory of git repo {safe_git_root}; "
                f"run 'ai-sec-gate check {safe_git_root}' for repository posture checks and --prove."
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
        if (
            ancestor_git is None
            and not is_remote_target(report.target)
            and pathlib.Path(report.target).is_dir()
            and not (pathlib.Path(report.target) / ".git").exists()
        ):
            lines.append(
                "  note: target is not a git repository (browser/IDE cache dirs auto-skipped); "
                "git-backed posture checks may not apply."
            )

    if report.posture:
        lines.append("")
        lines.append("Posture checks:")
        for p in report.posture:
            mark = "PASS" if p.passed else "FAIL"
            lines.append(f"  [{mark}] {p.check_id} (L{p.required_for_level}): {sanitize_terminal(p.detail)}")

    detected = [a for a in report.adapters if a.detected]
    if detected:
        lines.append("")
        lines.append("Language adapters:")
        for a in detected:
            lines.append(f"  - {a.language}: {a.files_scanned} file(s) scanned, {len(a.findings)} finding(s)")
            for note in a.notes:
                lines.append(f"      note: {sanitize_terminal(note)}")

    if report.findings:
        lines.append("")
        lines.append(f"Findings ({len(report.findings)}):")
        for f in report.findings:
            lines.append(
                f"  [{sanitize_terminal(str(f.severity))}] {sanitize_terminal(f.rule_id)} "
                f"{sanitize_terminal(f.path)}:{f.line} — {sanitize_terminal(f.message)}"
            )
            lines.append(f"      fix: {sanitize_terminal(f.remediation)}")

    if report.suppressed_count:
        lines.append("")
        lines.append(
            f"Suppressed: {report.suppressed_count} finding(s) via inline ignore, baseline, or .ai-sec-gate.toml."
        )
    if report.ignored_files_skipped:
        lines.append(
            f"Ignored files skipped: {report.ignored_files_skipped} (pass --include-ignored to audit)."
        )

    if report.probes:
        lines.append("")
        lines.append("Active hook probes:")
        for pr in report.probes:
            mark = "BLOCKED" if pr.blocked else "MISSED"
            lines.append(
                f"  [{mark}] {sanitize_terminal(pr.probe_id)}: {sanitize_terminal(pr.description)} ({sanitize_terminal(pr.detail)})"
            )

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
        help="Target local directory, single file, HTTPS Git URL, 'github:owner/repo[@ref]', or 'pypi:<package>[==ver]'.",
    )
    check_p.add_argument(
        "--rule",
        action="append",
        metavar="RULE_ID",
        help="Run only the specified rule ID(s) or prefix(es) (comma-separated or repeatable, e.g. --rule RS-UNSAFE-001 or --rule PY-DOS-001,PY-EXEC-001). Skips unrelated adapters and posture checks.",
    )
    check_p.add_argument(
        "--posture",
        action="append",
        metavar="CHECK_ID",
        help="Run only the specified posture check(s) (e.g. POSTURE-CI-SHA, CI-SHA, ENV, SECRETS, SAST, DEP-AUDIT, or all). Skips code scan unless --rule is also passed.",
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
    check_p.add_argument(
        "--strict-suppressions",
        action="store_true",
        help="Bypass inline ignores, disable_rules, excludes, and baseline files to audit all hidden findings.",
    )
    check_p.add_argument(
        "--include-ignored",
        action="store_true",
        help="Scan normally-ignored directories (build, dist, vendor, scratch, .gitignore, scan.exclude) across all adapters.",
    )

    prove_p = sub.add_parser("prove", help="Clone target into a temp workspace and prove its hooks block planted flaws.")
    prove_p.add_argument("path", nargs="?", default=".", help="Target git repository path.")
    prove_p.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")

    explain_p = sub.add_parser("explain", help="Explain a security rule or posture check (impact, CWE/OWASP, and fix).")
    explain_p.add_argument("rule_id", nargs="?", help="Rule or posture check ID (e.g. PY-CRYPTO-002, RS-UNSAFE-001, POSTURE-CI-SHA).")
    explain_p.add_argument("--all", action="store_true", dest="show_all", help="List all documented rules and posture checks.")

    wheel_p = sub.add_parser("check-wheel", help="Verify built Python .whl files contain no stray files, secrets/.env, or home paths.")
    wheel_p.add_argument("wheels", nargs="*", help="Path(s) to .whl files (defaults to dist/*.whl).")
    wheel_p.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")

    comp_p = sub.add_parser(
        "compliance",
        help="Render or verify the deterministic OWASP / CWE / NIST AI RMF 1.0 compliance crosswalk from rules.toml.",
    )
    comp_p.add_argument("--write", metavar="FILE", help="Write rendered Markdown crosswalk to FILE.")
    comp_p.add_argument("--check", metavar="FILE", help="Verify rules.toml canonical field order and zero drift against FILE.")

    return parser


def _write_sidecar_outputs(report: SecurityReport, args: argparse.Namespace) -> None:
    if getattr(args, "badge", None):
        badge_path = pathlib.Path(args.badge)
        badge_path.parent.mkdir(parents=True, exist_ok=True)
        badge_path.write_text(
            json.dumps(report.to_shields_badge(tool_version=__version__), indent=2) + "\n",
            encoding="utf-8",
        )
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
    if not args_list or (
        args_list[0] not in ("check", "prove", "explain", "check-wheel", "compliance", "-h", "--help", "--version")
    ):
        args_list = ["check", *args_list]

    parser = build_parser()
    args = parser.parse_args(args_list)

    if args.command == "check-wheel":
        wheel_paths = [pathlib.Path(p) for p in args.wheels]
        if not wheel_paths:
            dist_dir = pathlib.Path("dist")
            wheel_paths = sorted(dist_dir.glob("*.whl")) if dist_dir.is_dir() else []
        if not wheel_paths:
            print("Error: no .whl files specified or found in dist/.", file=sys.stderr)
            return 2
        reports = [verify_wheel(wp) for wp in wheel_paths]
        if args.format == "json":
            print(json.dumps([r.to_dict() for r in reports], indent=2))
        else:
            print(format_wheel_report_text(reports))
        return 0 if all(r.passed for r in reports) else 1

    if args.command == "compliance":
        violations = validate_rules_toml_field_order()
        if violations:
            for v in violations:
                print(f"Error: {sanitize_terminal(v)}", file=sys.stderr)
            return 1
        rendered = render_compliance_markdown()
        if getattr(args, "write", None):
            out_path = pathlib.Path(args.write)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            print(f"Compliance crosswalk written to {sanitize_terminal(str(out_path))}")
            return 0
        if getattr(args, "check", None):
            check_path = pathlib.Path(args.check)
            try:
                existing = check_path.read_text(encoding="utf-8")
            except OSError:
                print(f"Error: compliance crosswalk not found at '{sanitize_terminal(str(check_path))}'.", file=sys.stderr)
                return 1
            if existing != rendered:
                print(
                    f"Error: '{sanitize_terminal(str(check_path))}' is out of sync with rules.toml. "
                    f"Run 'ai-sec-gate compliance --write {sanitize_terminal(str(check_path))}'.",
                    file=sys.stderr,
                )
                return 1
            print(f"Compliance crosswalk '{sanitize_terminal(str(check_path))}' is up to date.")
            return 0
        print(rendered, end="")
        return 0

    if args.command == "explain":
        if args.show_all or not args.rule_id:
            print(format_all_rules())
            return 0
        explained = format_rule_explanation(args.rule_id)
        if explained is None:
            print(
                f"Error: unknown rule ID '{sanitize_terminal(args.rule_id)}'. Run 'ai-sec-gate explain --all' to list known rules.",
                file=sys.stderr,
            )
            return 2
        print(explained)
        return 0

    baseline_arg = pathlib.Path(args.baseline) if getattr(args, "baseline", None) else None
    write_baseline_arg = pathlib.Path(args.write_baseline) if getattr(args, "write_baseline", None) else None
    effective_min_level = args.min_level if getattr(args, "min_level", None) is not None else 3
    effective_max_snippets = args.max_snippets if getattr(args, "max_snippets", None) is not None else 5

    rule_filters = normalize_rule_filters(getattr(args, "rule", None))
    posture_filters: list[str] | None = None
    if getattr(args, "posture", None):
        valid_p, unknown_p = normalize_posture_filters(args.posture)
        if unknown_p:
            allowed = ", ".join(POSTURE_CHECK_IDS)
            print(
                f"Error: unknown posture check(s): {', '.join(unknown_p)}. Valid values: {allowed}, or 'all'.",
                file=sys.stderr,
            )
            return 2
        posture_filters = valid_p

    targeted_parts: list[str] = []
    if rule_filters:
        targeted_parts.append(f"--rule {','.join(rule_filters)}")
    if posture_filters:
        targeted_parts.append(f"--posture {','.join(posture_filters)}")

    raw_target = args.path
    if is_remote_target(raw_target):
        if args.command == "prove" or getattr(args, "prove", False):
            print(
                "Error: refusing to run --prove against a remote target; clone and inspect "
                "untrusted git hooks manually before executing them.",
                file=sys.stderr,
            )
            return 2
        if getattr(args, "with_clippy", False):
            print(
                "Error: refusing to run --with-clippy against a remote target; Cargo executes "
                "build.rs scripts and proc-macros during clippy.",
                file=sys.stderr,
            )
            return 2
        if getattr(args, "with_deps_audit", False):
            print(
                "Error: refusing to run --with-deps-audit against a remote target; ecosystem "
                "auditors can invoke repository-supplied toolchains or config plugins. "
                "Clone and inspect the repository locally before running --with-deps-audit.",
                file=sys.stderr,
            )
            return 2
        try:
            with acquire_remote_target(raw_target) as (scan_root, display_target):
                report = evaluate_repository(
                    scan_root,
                    with_deps_audit=False,
                    with_clippy=False,
                    no_external_sast=args.no_external_sast,
                    run_probes=False,
                    baseline_path=baseline_arg,
                    write_baseline_path=write_baseline_arg,
                    only_rules=rule_filters or None,
                    only_posture=posture_filters,
                    trust_repo_config=False,
                    strict_suppressions=getattr(args, "strict_suppressions", False),
                    include_ignored=getattr(args, "include_ignored", False),
                )
                report.target = display_target
        except RemoteTargetError as exc:
            print(f"Error: {sanitize_terminal(str(exc))}", file=sys.stderr)
            return 2
        if targeted_parts:
            min_ok = len(report.findings) == 0 and all(p.passed for p in report.posture)
        else:
            min_ok = int(report.level) >= effective_min_level and len(report.findings) == 0
        args.max_snippets = effective_max_snippets
        _write_sidecar_outputs(report, args)
    else:
        target = pathlib.Path(raw_target)
        if not target.exists():
            print(f"Error: target path '{sanitize_terminal(raw_target)}' does not exist.", file=sys.stderr)
            return 2

        broad_reason = _broad_non_git_target_reason(target)
        if broad_reason is not None:
            print(
                f"Error: refusing to scan {broad_reason} ('{sanitize_terminal(raw_target)}') directly; "
                "pass a specific project repository or source file.",
                file=sys.stderr,
            )
            return 2

        if args.command == "prove":
            if not target.is_dir():
                print(f"Error: target path '{raw_target}' is not a directory.", file=sys.stderr)
                return 2
            report = evaluate_repository(target, run_probes=True)
            min_ok = bool(report.probes) and all(p.blocked for p in report.probes) and len(report.findings) == 0
        else:
            is_single_file = target.is_file()
            if is_single_file:
                if getattr(args, "prove", False):
                    print("Error: --prove requires a git repository directory, not a single file.", file=sys.stderr)
                    return 2
                targeted_parts.insert(0, "single file")
            cfg_root = target.resolve().parent if is_single_file else target.resolve()
            scan_cfg = load_config(cfg_root).get("scan", {})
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
                only_rules=rule_filters or None,
                only_posture=posture_filters,
                strict_suppressions=getattr(args, "strict_suppressions", False),
                include_ignored=getattr(args, "include_ignored", False),
            )
            probes_ok = (bool(report.probes) and all(p.blocked for p in report.probes)) if args.prove else True
            if targeted_parts:
                min_ok = len(report.findings) == 0 and all(p.passed for p in report.posture) and probes_ok
            else:
                min_ok = int(report.level) >= effective_min_level and len(report.findings) == 0 and probes_ok
            args.max_snippets = effective_max_snippets
            _write_sidecar_outputs(report, args)

    targeted_label = " · ".join(targeted_parts) if targeted_parts else None
    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    elif args.format == "shields":
        print(json.dumps(report.to_shields_badge(tool_version=__version__), indent=2))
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
    elif getattr(args, "report", None):
        print(
            f"ai-sec-gate: {sanitize_terminal(report.target)} — "
            f"Level {int(report.level)} ({report.level.name}), "
            f"{len(report.findings)} finding(s). Report written to {sanitize_terminal(str(args.report))}"
        )
    else:
        print(_format_text(report, targeted_label=targeted_label))

    return 0 if min_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
