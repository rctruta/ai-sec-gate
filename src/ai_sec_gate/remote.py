"""Safe remote target acquisition for Git HTTPS URLs, `github:owner/repo`, and `pypi:<package>`."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import lzma
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import tarfile
import tempfile
import tomllib
from typing import BinaryIO
from urllib.parse import urljoin, urlparse, urlunparse
import zipfile
import zlib

from ai_sec_gate.safety import safe_git_env, sanitize_terminal

GITHUB_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/@-]{1,128}$")
PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
PYPI_VER_RE = re.compile(r"^[A-Za-z0-9.+!_-]{1,64}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
MAX_REDIRECTS = 5
MAX_EXTRACTED_BYTES = 256 * 1024 * 1024       # 256 MiB total extracted cap (zip/tar bomb defense)
MAX_EXTRACTED_FILE_BYTES = 16 * 1024 * 1024   # 16 MiB per extracted file
MAX_ARCHIVE_FILES = 20_000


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


def _has_control_or_ws(text: str) -> bool:
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in text)


def _is_blocked_ip_obj(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        if _is_blocked_ip_obj(ip.ipv4_mapped):
            return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _is_blocked_ip_str(addr: str) -> bool:
    cleaned = addr.strip().strip("[]")
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return True
    return _is_blocked_ip_obj(ip)


def _validate_remote_host(hostname: str, port: int = 443, *, resolve_dns: bool = True) -> None:
    """Enforce SSRF protections: block localhost, private RFC1918, loopback, link-local/metadata, and reserved IPs."""
    host = hostname.strip().rstrip(".").lower()
    if not host or _has_control_or_ws(host) or host.startswith("-"):
        raise RemoteTargetError(f"Invalid remote hostname: '{sanitize_terminal(hostname)}'.")
    if host == "localhost" or host.endswith(".localhost"):
        raise RemoteTargetError(f"Refusing connection to loopback host '{sanitize_terminal(hostname)}'.")

    # Direct IP literal check (works offline before any DNS or subprocess call)
    ip_cand = host.strip("[]")
    if "%" in ip_cand:
        ip_cand = ip_cand.split("%", 1)[0]
    try:
        literal_ip = ipaddress.ip_address(ip_cand)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_blocked_ip_obj(literal_ip):
            raise RemoteTargetError(
                f"Refusing connection to non-public IP address '{sanitize_terminal(hostname)}' (SSRF protection)."
            )
        return

    if not resolve_dns:
        return

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise RemoteTargetError(f"Failed to resolve remote host '{sanitize_terminal(hostname)}': {exc}") from exc

    if not infos:
        raise RemoteTargetError(f"Remote host '{sanitize_terminal(hostname)}' resolved to no IP addresses.")

    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        if _is_blocked_ip_str(ip_str):
            raise RemoteTargetError(
                f"Refusing connection to host '{sanitize_terminal(hostname)}' resolving to non-public IP '{ip_str}' (SSRF protection)."
            )


def _https_url(netloc: str, path: str, query: str = "") -> str:
    return urlunparse(("https", netloc, path, "", query, ""))


def _parse_git_spec(spec: str, github_host: str) -> tuple[str, str | None, str]:
    """Parse a remote Git URL or `github:owner/repo[@ref]` into (clone_url, ref, display_label)."""
    s = spec.strip()
    if _has_control_or_ws(s):
        raise RemoteTargetError("Refusing remote target containing whitespace or control characters.")
    low = s.lower()
    if low.startswith(("http://", "git://", "ssh://", "file://", "ext::")):
        raise RemoteTargetError(
            f"Unsupported remote URL scheme in '{sanitize_terminal(s)}'. Only HTTPS Git URLs, 'github:owner/repo', and 'pypi:<package>' are allowed."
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
            raise RemoteTargetError(f"Invalid GitHub repository slug: '{sanitize_terminal(slug)}'. Expected 'github:owner/repo[@ref]'.")
        if ref is not None and (not GIT_REF_RE.match(ref) or ref.startswith("-") or ".." in ref):
            raise RemoteTargetError(f"Invalid git ref: '{sanitize_terminal(ref)}'.")
        clone_url = _https_url(github_host, f"/{slug}.git")
        display = _https_url(github_host, f"/{slug}") + (f"@{ref}" if ref else "")
        return clone_url, ref, display

    parsed = urlparse(s)
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        raise RemoteTargetError(f"Invalid HTTPS repository URL: '{sanitize_terminal(s)}'.")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise RemoteTargetError(f"Invalid port in repository URL: '{sanitize_terminal(s)}'.") from exc
    if not (1 <= port <= 65535):
        raise RemoteTargetError(f"Invalid port in repository URL: '{sanitize_terminal(s)}'.")
    # Reject loopback/private/link-local IP literals and localhost immediately at parse time.
    _validate_remote_host(parsed.hostname, port, resolve_dns=False)

    path = parsed.path.rstrip("/")
    # Handle browser URLs like https://github.com/owner/repo/tree/main
    if parsed.netloc.lower() == github_host.lower():
        parts = [p for p in path.split("/") if p]
        if len(parts) < 2:
            raise RemoteTargetError(f"Incomplete GitHub repository URL: '{sanitize_terminal(s)}'. Expected '/<owner>/<repo>'.")
        owner, repo = parts[0], parts[1]
        if len(parts) >= 4 and parts[2] == "tree":
            ref = "/".join(parts[3:])
            if not GIT_REF_RE.match(ref) or ref.startswith("-") or ".." in ref:
                raise RemoteTargetError(f"Invalid git ref in URL: '{sanitize_terminal(ref)}'.")
        repo_clean = repo[:-4] if repo.endswith(".git") else repo
        slug = f"{owner}/{repo_clean}"
        if not GITHUB_SLUG_RE.match(slug) or ".." in slug:
            raise RemoteTargetError(f"Invalid GitHub repository path in URL: '{sanitize_terminal(s)}'.")
        clone_url = _https_url(parsed.netloc, f"/{slug}.git")
        display = _https_url(parsed.netloc, f"/{slug}") + (f"@{ref}" if ref else "")
        return clone_url, ref, display

    clone_url = _https_url(parsed.netloc, path)
    return clone_url, None, clone_url


def _https_get(url: str, *, timeout: int, max_bytes: int, allowed_hosts: set[str] | None = None) -> bytes:
    """Fetch an HTTPS URL using stdlib http.client with strict TLS, SSRF/DNS-rebinding checks, and size caps."""
    current = url
    ctx = ssl.create_default_context()
    for _ in range(MAX_REDIRECTS + 1):
        if _has_control_or_ws(current):
            raise RemoteTargetError("Refusing URL containing whitespace or control characters.")
        parsed = urlparse(current)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise RemoteTargetError(f"Refusing non-HTTPS or credentialed URL: '{sanitize_terminal(current)}'.")
        host = parsed.hostname.lower()
        if allowed_hosts is not None and host not in allowed_hosts:
            raise RemoteTargetError(f"Refusing download from unexpected host '{sanitize_terminal(host)}'.")
        try:
            port = parsed.port or 443
        except ValueError as exc:
            raise RemoteTargetError(f"Invalid port in URL: '{sanitize_terminal(current)}'.") from exc

        _validate_remote_host(parsed.hostname, port, resolve_dns=True)

        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"

        conn = http.client.HTTPSConnection(parsed.hostname, port, timeout=timeout, context=ctx)
        try:
            conn.connect()
            sock = getattr(conn, "sock", None)
            if sock is not None:
                try:
                    peer = sock.getpeername()
                    if peer and _is_blocked_ip_str(str(peer[0])):
                        raise RemoteTargetError(
                            f"Refusing connection to non-public peer IP '{peer[0]}' (DNS rebinding protection)."
                        )
                except OSError:
                    pass
            conn.request("GET", target, headers={"User-Agent": "ai-sec-gate-remote-scanner"})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location")
                if not loc:
                    raise RemoteTargetError(f"Redirect without Location header from '{sanitize_terminal(current)}'.")
                loc = loc.strip()
                if _has_control_or_ws(loc):
                    raise RemoteTargetError("Refusing redirect with invalid control characters.")
                current = urljoin(current, loc)
                continue
            if resp.status != 200:
                raise RemoteTargetError(f"HTTP {resp.status} fetching '{sanitize_terminal(current)}'.")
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
        except RemoteTargetError:
            raise
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
            raise RemoteTargetError(f"Network error fetching '{sanitize_terminal(current)}': {exc}") from exc
        finally:
            conn.close()
    raise RemoteTargetError(f"Too many redirects fetching '{sanitize_terminal(url)}'.")


def _safe_archive_out_path(raw_name: str, dest_resolved: pathlib.Path) -> pathlib.Path | None:
    """Validate and resolve an archive member path inside `dest_resolved`, skipping `.git` and rejecting traversal."""
    if "\x00" in raw_name:
        raise RemoteTargetError("Archive member contains NUL byte.")
    norm = raw_name.replace("\\", "/")
    if norm.startswith("/"):
        raise RemoteTargetError(f"Archive member escapes target directory: '{sanitize_terminal(raw_name)}'.")
    parts = [seg for seg in norm.split("/") if seg and seg != "."]
    if not parts:
        return None
    if any(seg == ".." for seg in parts):
        raise RemoteTargetError(f"Archive member escapes target directory: '{sanitize_terminal(raw_name)}'.")
    # Never extract embedded .git directories from archives (prevents .git/config fsmonitor RCE).
    if any(seg == ".git" for seg in parts):
        return None
    out_path = (dest_resolved.joinpath(*parts)).resolve()
    if out_path == dest_resolved or not out_path.is_relative_to(dest_resolved):
        raise RemoteTargetError(f"Archive member escapes target directory: '{sanitize_terminal(raw_name)}'.")
    return out_path


def _copy_bounded(
    src: BinaryIO,
    dst: BinaryIO,
    *,
    max_file_bytes: int,
    remaining_total_bytes: int,
    member_name: str,
) -> int:
    written = 0
    while True:
        chunk = src.read(65536)
        if not chunk:
            break
        written += len(chunk)
        if written > max_file_bytes:
            raise RemoteTargetError(
                f"Archive member '{sanitize_terminal(member_name)}' exceeds per-file extraction limit ({max_file_bytes} bytes)."
            )
        if written > remaining_total_bytes:
            raise RemoteTargetError(
                f"Archive exceeds total extracted size safety limit ({MAX_EXTRACTED_BYTES} bytes)."
            )
        dst.write(chunk)
    return written


def _safe_extract_zip(
    payload: bytes,
    dest: pathlib.Path,
    *,
    max_total_bytes: int = MAX_EXTRACTED_BYTES,
    max_file_bytes: int = MAX_EXTRACTED_FILE_BYTES,
    max_files: int = MAX_ARCHIVE_FILES,
) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest.resolve()
    total_extracted = 0
    file_count = 0
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                # Skip Unix symlinks stored in zip external_attr
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    continue
                out_path = _safe_archive_out_path(info.filename, dest_resolved)
                if out_path is None:
                    continue
                file_count += 1
                if file_count > max_files:
                    raise RemoteTargetError(f"Archive exceeds maximum file count safety limit ({max_files} files).")
                if info.file_size > max_file_bytes:
                    raise RemoteTargetError(
                        f"Archive member '{sanitize_terminal(info.filename)}' exceeds per-file extraction limit ({max_file_bytes} bytes)."
                    )
                if total_extracted + info.file_size > max_total_bytes:
                    raise RemoteTargetError(
                        f"Archive exceeds total extracted size safety limit ({max_total_bytes} bytes)."
                    )
                out_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, out_path.open("wb") as dst:
                    total_extracted += _copy_bounded(
                        src,
                        dst,
                        max_file_bytes=max_file_bytes,
                        remaining_total_bytes=max_total_bytes - total_extracted,
                        member_name=info.filename,
                    )
    except RemoteTargetError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, zlib.error, lzma.LZMAError, OSError, RuntimeError) as exc:
        raise RemoteTargetError(f"Invalid or corrupt zip archive: {exc}") from exc


def _safe_extract_tar(
    payload: bytes,
    dest: pathlib.Path,
    *,
    max_total_bytes: int = MAX_EXTRACTED_BYTES,
    max_file_bytes: int = MAX_EXTRACTED_FILE_BYTES,
    max_files: int = MAX_ARCHIVE_FILES,
) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest.resolve()
    total_extracted = 0
    file_count = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                out_path = _safe_archive_out_path(member.name, dest_resolved)
                if out_path is None:
                    continue
                file_count += 1
                if file_count > max_files:
                    raise RemoteTargetError(f"Archive exceeds maximum file count safety limit ({max_files} files).")
                if member.size > max_file_bytes:
                    raise RemoteTargetError(
                        f"Archive member '{sanitize_terminal(member.name)}' exceeds per-file extraction limit ({max_file_bytes} bytes)."
                    )
                if total_extracted + member.size > max_total_bytes:
                    raise RemoteTargetError(
                        f"Archive exceeds total extracted size safety limit ({max_total_bytes} bytes)."
                    )
                out_path.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is not None:
                    with extracted, out_path.open("wb") as dst:
                        total_extracted += _copy_bounded(
                            extracted,
                            dst,
                            max_file_bytes=max_file_bytes,
                            remaining_total_bytes=max_total_bytes - total_extracted,
                            member_name=member.name,
                        )
    except RemoteTargetError:
        raise
    except (tarfile.TarError, EOFError, zlib.error, lzma.LZMAError, OSError) as exc:
        raise RemoteTargetError(f"Invalid or corrupt tar archive: {exc}") from exc


def _fetch_pypi_package(spec: str, dest: pathlib.Path, cfg: dict[str, object]) -> str:
    raw = spec.strip()[len("pypi:") :].strip()
    version: str | None = None
    if "==" in raw:
        pkg_name, version = raw.split("==", 1)
    else:
        pkg_name = raw
    if not PYPI_NAME_RE.match(pkg_name):
        raise RemoteTargetError(f"Invalid PyPI package name: '{sanitize_terminal(pkg_name)}'.")
    if version is not None and not PYPI_VER_RE.match(version):
        raise RemoteTargetError(f"Invalid PyPI package version: '{sanitize_terminal(version)}'.")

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
    if not isinstance(meta, dict):
        raise RemoteTargetError(f"Unexpected PyPI metadata payload for '{pkg_name}'.")

    info_obj = meta.get("info")
    resolved_ver = str((info_obj.get("version") if isinstance(info_obj, dict) else None) or version or "")
    urls = meta.get("urls") or []
    if not isinstance(urls, list):
        urls = []
    # Prefer sdist (contains tests/workflows/full source) then universal/pure wheel
    chosen = next(
        (u for u in urls if isinstance(u, dict) and u.get("packagetype") == "sdist" and str(u.get("url", "")).endswith((".tar.gz", ".tgz", ".zip"))),
        None,
    )
    if chosen is None:
        chosen = next(
            (u for u in urls if isinstance(u, dict) and u.get("packagetype") == "bdist_wheel" and str(u.get("url", "")).endswith(".whl")),
            None,
        )
    if chosen is None:
        raise RemoteTargetError(f"No downloadable sdist or wheel found on PyPI for '{pkg_name}'.")

    dl_url = str(chosen["url"])
    archive = _https_get(dl_url, timeout=timeout, max_bytes=max_bytes, allowed_hosts=allowed_hosts)

    # Verify SHA-256 digest published by PyPI before unpacking.
    digests = chosen.get("digests")
    expected_sha256 = str(digests.get("sha256", "")).strip() if isinstance(digests, dict) else ""
    if expected_sha256:
        if not SHA256_HEX_RE.fullmatch(expected_sha256):
            raise RemoteTargetError(f"Invalid SHA-256 digest in PyPI metadata for '{pkg_name}'.")
        actual_sha256 = hashlib.sha256(archive).hexdigest()
        if not hmac.compare_digest(actual_sha256, expected_sha256.lower()):
            raise RemoteTargetError(f"SHA-256 integrity verification failed for downloaded package '{pkg_name}'.")

    dest.mkdir(parents=True, exist_ok=True)
    if dl_url.endswith((".whl", ".zip")):
        _safe_extract_zip(archive, dest)
    else:
        _safe_extract_tar(archive, dest)

    return f"pypi:{pkg_name}=={resolved_ver}" if resolved_ver else f"pypi:{pkg_name}"


def _clone_git_repo(spec: str, dest: pathlib.Path, cfg: dict[str, object]) -> str:
    github_host = str(cfg.get("github_host", "github.com"))
    timeout = int(cfg.get("clone_timeout_seconds", 90))
    clone_url, ref, display = _parse_git_spec(spec, github_host)

    parsed_clone = urlparse(clone_url)
    if not parsed_clone.hostname:
        raise RemoteTargetError(f"Invalid clone URL: '{sanitize_terminal(clone_url)}'.")
    _validate_remote_host(parsed_clone.hostname, parsed_clone.port or 443, resolve_dns=True)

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
        "--config",
        "core.fsmonitor=false",
        "--config",
        "core.sshCommand=false",
        "--config",
        "protocol.allow=never",
        "--config",
        "protocol.https.allow=always",
        "--config",
        "submodule.recurse=false",
    ]
    if ref:
        cmd.extend(["--branch", ref])
    cmd.extend(["--", clone_url, str(dest)])

    env = safe_git_env()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RemoteTargetError(f"Failed to clone '{sanitize_terminal(display)}': {exc}") from exc

    if proc.returncode != 0:
        err_line = next((ln.strip() for ln in (proc.stderr or "").splitlines() if ln.strip()), "git clone failed")
        raise RemoteTargetError(f"Failed to clone '{sanitize_terminal(display)}': {sanitize_terminal(err_line)}")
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
