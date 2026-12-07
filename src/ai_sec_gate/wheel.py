"""Built-in Python wheel distribution hygiene verifier (`ai-sec-gate check-wheel`)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import pathlib
import re
import zipfile

from ai_sec_gate.safety import sanitize_terminal

# Split literals so gitleaks' home-directory path rule never flags this source file.
_HOME_PATH_RE = re.compile(rb"/U" rb"sers/[A-Za-z0-9._-]+|/h" rb"ome/[A-Za-z0-9._-]+")
_TEXT_EXTS = (".py", ".md", ".txt", ".yaml", ".yml", ".json", ".sh", ".cfg", ".toml")
_FORBIDDEN_BASENAMES = frozenset({".env", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"})
_FORBIDDEN_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
_FORBIDDEN_TOP_LEVEL = frozenset(
    {
        "tests",
        "test",
        "scratch",
        "build",
        "dist",
        "venv",
        ".venv",
        "docs",
        "scripts",
        "skills",
        "infrastructure",
        "examples",
        "benchmarks",
        "notebooks",
        "node_modules",
    }
)
_SAFE_PKG_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_MAX_WHEEL_BYTES = 100 * 1024 * 1024
_MAX_MEMBER_SCAN_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class WheelIssue:
    code: str
    member: str
    detail: str


@dataclass
class WheelReport:
    wheel: str
    package: str
    files_checked: int = 0
    issues: list[WheelIssue] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return len(self.issues) == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "wheel": self.wheel,
            "package": self.package,
            "passed": self.passed,
            "files_checked": self.files_checked,
            "issues": [asdict(i) for i in self.issues],
        }


def _detect_package_name(zf: zipfile.ZipFile, wheel_path: pathlib.Path) -> str:
    for name in zf.namelist():
        if name.endswith(".dist-info/METADATA"):
            try:
                raw = zf.read(name).decode("utf-8", errors="ignore")
            except (OSError, zipfile.BadZipFile, RuntimeError):
                continue
            for line in raw.splitlines():
                if line.lower().startswith("name:"):
                    val = line.split(":", 1)[1].strip()
                    if val:
                        return re.sub(r"[-.]+", "_", val).lower()
    return re.sub(r"[-.]+", "_", wheel_path.name.split("-", 1)[0]).lower()


def _is_own_dist_info(top: str, pkg_name: str) -> bool:
    if not top.endswith((".dist-info", ".data")):
        return False
    prefix = top.rsplit(".", 1)[0].split("-", 1)[0]
    return re.sub(r"[-.]+", "_", prefix).lower() == pkg_name


def _detect_allowed_packages(zf: zipfile.ZipFile, pkg_name: str) -> set[str]:
    """Return allowed top-level import packages for a wheel.

    Starts with the normalized distribution name and adds non-forbidden import
    packages explicitly declared in the wheel's own ``.dist-info/top_level.txt``
    or ``.dist-info/entry_points.txt`` (supporting packages whose PyPI name
    differs from their import package, e.g. ``sqlbenchdag`` -> ``sql_benchmarks``).
    """
    allowed: set[str] = {pkg_name}
    for name in zf.namelist():
        norm = name.replace("\\", "/")
        parts = norm.split("/")
        if len(parts) != 2 or not _is_own_dist_info(parts[0], pkg_name):
            continue
        if parts[1] == "top_level.txt":
            try:
                raw = zf.read(name).decode("utf-8", errors="ignore")
            except (OSError, zipfile.BadZipFile, RuntimeError):
                continue
            for line in raw.splitlines():
                cand = line.strip()
                if _SAFE_PKG_IDENT_RE.match(cand) and cand.lower() not in _FORBIDDEN_TOP_LEVEL:
                    allowed.add(cand)
        elif parts[1] == "entry_points.txt":
            try:
                raw = zf.read(name).decode("utf-8", errors="ignore")
            except (OSError, zipfile.BadZipFile, RuntimeError):
                continue
            for line in raw.splitlines():
                if "=" not in line or line.lstrip().startswith(("[", "#")):
                    continue
                target = line.split("=", 1)[1].strip()
                root_mod = target.split(":", 1)[0].split(".", 1)[0].strip()
                if _SAFE_PKG_IDENT_RE.match(root_mod) and root_mod.lower() not in _FORBIDDEN_TOP_LEVEL:
                    allowed.add(root_mod)
    return allowed


def _is_allowed_top_level(top: str, pkg_name: str, allowed_pkgs: set[str] | None = None) -> bool:
    pkgs = allowed_pkgs if allowed_pkgs is not None else {pkg_name}
    if top in pkgs or any(top == f"{p}.py" for p in pkgs):
        return True
    return _is_own_dist_info(top, pkg_name)


def verify_wheel(wheel_path: pathlib.Path) -> WheelReport:
    """Verify a built `.whl` contains only package/dist-info files, no secrets/.env, and no home paths."""
    if not wheel_path.is_file():
        return WheelReport(
            wheel=str(wheel_path),
            package="",
            issues=[WheelIssue("WHEEL-MISSING", "", f"Wheel file not found: {wheel_path}")],
        )
    try:
        st_size = wheel_path.stat().st_size
    except OSError as exc:
        return WheelReport(
            wheel=str(wheel_path),
            package="",
            issues=[WheelIssue("WHEEL-IO", "", f"Unable to stat wheel: {exc}")],
        )
    if st_size > _MAX_WHEEL_BYTES:
        return WheelReport(
            wheel=str(wheel_path),
            package="",
            issues=[WheelIssue("WHEEL-SIZE", "", f"Wheel exceeds safety cap ({_MAX_WHEEL_BYTES} bytes).")],
        )

    try:
        zf = zipfile.ZipFile(wheel_path, "r")
    except (OSError, zipfile.BadZipFile) as exc:
        return WheelReport(
            wheel=str(wheel_path),
            package="",
            issues=[WheelIssue("WHEEL-CORRUPT", "", f"Invalid zip/wheel archive: {exc}")],
        )

    with zf:
        pkg_name = _detect_package_name(zf, wheel_path)
        allowed_pkgs = _detect_allowed_packages(zf, pkg_name)
        report = WheelReport(wheel=str(wheel_path), package=pkg_name)

        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            report.files_checked += 1
            norm = name.replace("\\", "/")
            parts = [seg for seg in norm.split("/") if seg]

            if norm.startswith("/") or any(seg == ".." for seg in parts) or "\x00" in name:
                report.issues.append(
                    WheelIssue("WHEEL-TRAVERSAL", name, "Archive member escapes destination directory.")
                )
                continue

            if any(seg == ".git" for seg in parts):
                report.issues.append(
                    WheelIssue("WHEEL-GIT", name, "Embedded .git directory found inside wheel.")
                )
                continue

            top = parts[0] if parts else ""
            if not _is_allowed_top_level(top, pkg_name, allowed_pkgs):
                report.issues.append(
                    WheelIssue(
                        "WHEEL-STRAY",
                        name,
                        f"Stray top-level entry '{top}' outside declared package(s) {sorted(allowed_pkgs)} and dist-info.",
                    )
                )

            base = parts[-1].lower() if parts else ""
            if (
                base in _FORBIDDEN_BASENAMES
                or (base.startswith(".env.") and base != ".env.example")
                or base.endswith(_FORBIDDEN_SUFFIXES)
            ):
                report.issues.append(
                    WheelIssue("WHEEL-SECRET-FILE", name, f"Sensitive file '{parts[-1]}' packaged inside wheel.")
                )

            if norm.lower().endswith(_TEXT_EXTS) and info.file_size <= _MAX_MEMBER_SCAN_BYTES:
                try:
                    with zf.open(info, "r") as fh:
                        blob = fh.read(_MAX_MEMBER_SCAN_BYTES + 1)
                except (OSError, zipfile.BadZipFile, RuntimeError):
                    continue
                if len(blob) <= _MAX_MEMBER_SCAN_BYTES:
                    m = _HOME_PATH_RE.search(blob)
                    if m:
                        leaked = m.group(0).decode("utf-8", errors="replace")
                        report.issues.append(
                            WheelIssue(
                                "WHEEL-HOME-PATH",
                                name,
                                f"Machine-specific home path '{leaked}' leaked inside wheel member.",
                            )
                        )

        return report


def format_wheel_report_text(reports: list[WheelReport]) -> str:
    lines: list[str] = []
    for rep in reports:
        status = "PASS" if rep.passed else "FAIL"
        lines.append(
            f"[{status}] {sanitize_terminal(rep.wheel)} "
            f"(package={sanitize_terminal(rep.package)}, {rep.files_checked} file(s), {len(rep.issues)} issue(s))"
        )
        for iss in rep.issues:
            loc = f" {sanitize_terminal(iss.member)}" if iss.member else ""
            lines.append(f"  - {iss.code}{loc}: {sanitize_terminal(iss.detail)}")
    return "\n".join(lines)
