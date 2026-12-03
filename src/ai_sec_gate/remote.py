"""Safe remote target acquisition for Git HTTPS URLs, `github:owner/repo`, and `pypi:<package>`."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import http.client
import io
import json
import os
import pathlib
import re
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import tomllib
from urllib.parse import urlparse, urlunparse
import zipfile

GITHUB_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/@-]{1,128}$")
PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
PYPI_VER_RE = re.compile(r"^[A-Za-z0-9.+!_-]{1,64}$")
MAX_REDIRECTS = 5


class RemoteTargetError(RuntimeError):
    """Raised when a remote target specification is invalid or cannot be fetched safely."""


def _load_remote_cfg() -> dict[str, object]:
    rules_path = pathlib.Path(__file__).resolve().parent / "rules.toml"
    data = tomllib.loads(rules_path.read_text(encoding="utf-8"))
    return dict(data.get("remote", {}))


def is_remote_target(spec: str) -> bool:
    """Return True if `spec` refers to a remote Git URL, `github:...`, or `pypi:...` target."""
    s = spec.strip()
    low = s.lower()
    if low.startswith(("github:", "pypi:", "http://", "https://", "git://", "ssh://", "file://", "ext::")):
        return True
    return False


def _https_url(netloc: str, path: str, query: str = "") -> str:
    return urlunparse(("https", netloc, path, "", query, ""))


def _parse_git_spec(spec: str, github_host: str) -> tuple[str, str | None, str]:
    """Parse a remote Git URL or `github:owner/repo[@ref]` into (clone_url, ref, display_label)."""
    s = spec.strip()
    low = s.lower()
    if low.startswith(("http://", "git://", "ssh://", "file://", "ext::")):
        raise RemoteTargetError(
            f"Unsupported remote URL scheme in '{s}'. Only HTTPS Git URLs, 'github:owner/repo', and 'pypi:<package>' are allowed."
        )

    ref: str | None = None
    if low.startswith("github:"):
        rest = s[len("github:") :].strip().strip("/")
        if "@" in rest:
            slug, ref = rest.split("@", 1)
        else:
            slug = rest
        if slug.endswith(".git"):
            slug = slug[:-4]
        if not GITHUB_SLUG_RE.match(slug) or ".." in slug:
            raise RemoteTargetError(f"Invalid GitHub repository slug: '{slug}'. Expected 'github:owner/repo[@ref]'.")
        if ref is not None and (not GIT_REF_RE.match(ref) or ref.startswith("-") or ".." in ref):
            raise RemoteTargetError(f"Invalid git ref: '{ref}'.")
        clone_url = _https_url(github_host, f"/{slug}.git")
        display = _https_url(github_host, f"/{slug}") + (f"@{ref}" if ref else "")
        return clone_url, ref, display

    parsed = urlparse(s)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise RemoteTargetError(f"Invalid HTTPS repository URL: '{s}'.")
    if s.startswith("-"):
        raise RemoteTargetError(f"Refusing option-like repository URL: '{s}'.")

    path = parsed.path.rstrip("/")
    # Handle browser URLs like https://github.com/owner/repo/tree/main
    if parsed.netloc.lower() == github_host.lower():
        parts = [p for p in path.split("/") if p]
        if len(parts) < 2:
            raise RemoteTargetError(f"Incomplete GitHub repository URL: '{s}'. Expected '/<owner>/<repo>'.")
        owner, repo = parts[0], parts[1]
        if len(parts) >= 4 and parts[2] == "tree":
            ref = "/".join(parts[3:])
            if not GIT_REF_RE.match(ref) or ref.startswith("-") or ".." in ref:
                raise RemoteTargetError(f"Invalid git ref in URL: '{ref}'.")
        repo_clean = repo[:-4] if repo.endswith(".git") else repo
        slug = f"{owner}/{repo_clean}"
        if not GITHUB_SLUG_RE.match(slug) or ".." in slug:
            raise RemoteTargetError(f"Invalid GitHub repository path in URL: '{s}'.")
        clone_url = _https_url(parsed.netloc, f"/{slug}.git")
        display = _https_url(parsed.netloc, f"/{slug}") + (f"@{ref}" if ref else "")
        return clone_url, ref, display

    clone_url = _https_url(parsed.netloc, path)
    return clone_url, None, clone_url


def _https_get(url: str, *, timeout: int, max_bytes: int, allowed_hosts: set[str] | None = None) -> bytes:
    """Fetch an HTTPS URL using stdlib http.client with strict TLS, host checks, and size caps."""
    current = url
    ctx = ssl.create_default_context()
    for _ in range(MAX_REDIRECTS + 1):
        parsed = urlparse(current)
        if parsed.scheme != "https" or not parsed.hostname:
            raise RemoteTargetError(f"Refusing non-HTTPS URL: '{current}'.")
        host = parsed.hostname.lower()
        if allowed_hosts is not None and host not in allowed_hosts:
            raise RemoteTargetError(f"Refusing download from unexpected host '{host}'.")

        port = parsed.port or 443
        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"

        conn = http.client.HTTPSConnection(parsed.hostname, port, timeout=timeout, context=ctx)
        try:
            conn.request("GET", target, headers={"User-Agent": "ai-sec-gate-remote-scanner"})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location")
                resp.read()
                if not loc:
                    raise RemoteTargetError(f"Redirect without Location header from '{current}'.")
                if loc.startswith("/"):
                    current = _https_url(parsed.netloc, loc)
                else:
                    current = loc
                continue
            if resp.status != 200:
                raise RemoteTargetError(f"HTTP {resp.status} fetching '{current}'.")
            chunks: list[bytes] = []
            total = 0
            while True:
                buf = resp.read(65536)
                if not buf:
                    break
                total += len(buf)
                if total > max_bytes:
                    raise RemoteTargetError(f"Remote payload exceeds safety limit ({max_bytes} bytes).")
                chunks.append(buf)
            return b"".join(chunks)
        except OSError as exc:
            raise RemoteTargetError(f"Network error fetching '{current}': {exc}") from exc
        finally:
            conn.close()
    raise RemoteTargetError(f"Too many redirects fetching '{url}'.")


def _safe_extract_zip(payload: bytes, dest: pathlib.Path) -> None:
    dest_resolved = dest.resolve()
    with zipfile.ZipFile(io.BytesIO(payload)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            # Skip Unix symlinks stored in zip external_attr
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                continue
            out_path = (dest_resolved / info.filename).resolve()
            if not out_path.is_relative_to(dest_resolved):
                raise RemoteTargetError(f"Archive member escapes target directory: '{info.filename}'.")
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, out_path.open("wb") as dst:
                shutil.copyfileobj(src, dst)


def _safe_extract_tar(payload: bytes, dest: pathlib.Path) -> None:
    dest_resolved = dest.resolve()
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            out_path = (dest_resolved / member.name).resolve()
            if not out_path.is_relative_to(dest_resolved):
                raise RemoteTargetError(f"Archive member escapes target directory: '{member.name}'.")
            out_path.parent.mkdir(parents=True, exist_ok=True)
            extracted = tf.extractfile(member)
            if extracted is not None:
                with extracted, out_path.open("wb") as dst:
                    shutil.copyfileobj(extracted, dst)


def _fetch_pypi_package(spec: str, dest: pathlib.Path, cfg: dict[str, object]) -> str:
    raw = spec.strip()[len("pypi:") :].strip()
    version: str | None = None
    if "==" in raw:
        pkg_name, version = raw.split("==", 1)
    else:
        pkg_name = raw
    if not PYPI_NAME_RE.match(pkg_name):
        raise RemoteTargetError(f"Invalid PyPI package name: '{pkg_name}'.")
    if version is not None and not PYPI_VER_RE.match(version):
        raise RemoteTargetError(f"Invalid PyPI package version: '{version}'.")

    pypi_host = str(cfg.get("pypi_host", "pypi.org"))
    timeout = int(cfg.get("http_timeout_seconds", 30))
    max_bytes = int(cfg.get("max_download_bytes", 104_857_600))
    allowed_hosts = {str(h).lower() for h in cfg.get("allowed_pypi_download_hosts", ["files.pythonhosted.org", pypi_host])}
    allowed_hosts.add(pypi_host.lower())

    meta_path = f"/pypi/{pkg_name}/{version}/json" if version else f"/pypi/{pkg_name}/json"
    meta_url = _https_url(pypi_host, meta_path)
    meta_bytes = _https_get(meta_url, timeout=timeout, max_bytes=10_485_760, allowed_hosts={pypi_host.lower()})
    try:
        meta = json.loads(meta_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RemoteTargetError(f"Invalid JSON metadata from PyPI for '{pkg_name}': {exc}") from exc

    resolved_ver = str(meta.get("info", {}).get("version") or version or "")
    urls = meta.get("urls") or []
    # Prefer sdist (contains tests/workflows/full source) then universal/pure wheel
    chosen = next((u for u in urls if u.get("packagetype") == "sdist" and str(u.get("url", "")).endswith((".tar.gz", ".tgz", ".zip"))), None)
    if chosen is None:
        chosen = next((u for u in urls if u.get("packagetype") == "bdist_wheel" and str(u.get("url", "")).endswith(".whl")), None)
    if chosen is None:
        raise RemoteTargetError(f"No downloadable sdist or wheel found on PyPI for '{pkg_name}'.")

    dl_url = str(chosen["url"])
    archive = _https_get(dl_url, timeout=timeout, max_bytes=max_bytes, allowed_hosts=allowed_hosts)
    dest.mkdir(parents=True, exist_ok=True)
    if dl_url.endswith((".whl", ".zip")):
        _safe_extract_zip(archive, dest)
    else:
        _safe_extract_tar(archive, dest)

    # If sdist unpacked into a single top-level directory, scan that directory directly
    entries = list(dest.iterdir())
    if len(entries) == 1 and entries[0].is_dir():
        return f"pypi:{pkg_name}=={resolved_ver}" if resolved_ver else f"pypi:{pkg_name}"
    return f"pypi:{pkg_name}=={resolved_ver}" if resolved_ver else f"pypi:{pkg_name}"


def _clone_git_repo(spec: str, dest: pathlib.Path, cfg: dict[str, object]) -> str:
    github_host = str(cfg.get("github_host", "github.com"))
    timeout = int(cfg.get("clone_timeout_seconds", 90))
    clone_url, ref, display = _parse_git_spec(spec, github_host)

    git_bin = shutil.which("git")
    if not git_bin:
        raise RemoteTargetError("git is required to scan remote repositories, but 'git' was not found on PATH.")

    cmd = [
        git_bin,
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--config",
        "core.hooksPath=/dev/null",
        "--config",
        "core.symlinks=false",
    ]
    if ref:
        cmd.extend(["--branch", ref])
    cmd.extend(["--", clone_url, str(dest)])

    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RemoteTargetError(f"Failed to clone '{display}': {exc}") from exc

    if proc.returncode != 0:
        err_line = next((ln.strip() for ln in (proc.stderr or "").splitlines() if ln.strip()), "git clone failed")
        raise RemoteTargetError(f"Failed to clone '{display}': {err_line}")
    return display


@contextmanager
def acquire_remote_target(spec: str) -> Iterator[tuple[pathlib.Path, str]]:
    """Download or shallow-clone a remote target into an isolated temp workspace for static scanning."""
    cfg = _load_remote_cfg()
    with tempfile.TemporaryDirectory(prefix="ai-sec-gate-remote-") as tmp:
        dest = pathlib.Path(tmp) / "target"
        if spec.strip().lower().startswith("pypi:"):
            display = _fetch_pypi_package(spec, dest, cfg)
            entries = list(dest.iterdir())
            scan_root = entries[0] if len(entries) == 1 and entries[0].is_dir() else dest
            yield scan_root, display
        else:
            display = _clone_git_repo(spec, dest, cfg)
            yield dest, display
