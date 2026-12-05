"""Centralized file containment, bounded reads, safe git invocation, and output sanitization."""
from __future__ import annotations

import os
import pathlib
import stat

MAX_SOURCE_FILE_BYTES = 4 * 1024 * 1024   # 4 MiB per source file
MAX_CONFIG_FILE_BYTES = 1 * 1024 * 1024   # 1 MiB per config/manifest/baseline file

SAFE_GIT_READ_FLAGS: tuple[str, ...] = (
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.sshCommand=false",
)

# Bidirectional & invisible tag smuggling ranges stripped from terminal/Markdown output.
_DANGEROUS_OUTPUT_BIDI: frozenset[int] = frozenset(
    {
        0x061C,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    }
)


def is_confined_path(root: pathlib.Path, candidate: pathlib.Path) -> bool:
    """Return True if `candidate` resolves strictly within (or equal to) `root`."""
    try:
        root_resolved = root.resolve()
        cand_resolved = candidate.resolve()
    except OSError:
        return False
    return cand_resolved.is_relative_to(root_resolved)


def is_confined_regular_file(
    root: pathlib.Path,
    candidate: pathlib.Path,
    *,
    allow_symlinks: bool = False,
) -> bool:
    """Return True if `candidate` is a regular file confined to `root` (and not a symlink unless allowed)."""
    try:
        st = candidate.stat() if allow_symlinks else candidate.lstat()
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    return is_confined_path(root, candidate)


def safe_read_bytes(
    path: pathlib.Path,
    *,
    root: pathlib.Path | None = None,
    max_bytes: int = MAX_SOURCE_FILE_BYTES,
    allow_symlinks: bool = False,
) -> bytes | None:
    """Read a regular file up to `max_bytes`, rejecting symlinks/FIFOs/devices and escapes outside `root`."""
    if root is not None and not is_confined_path(root, path):
        return None

    flags = os.O_RDONLY
    if not allow_symlinks and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK

    fd: int | None = None
    try:
        if not allow_symlinks:
            lst = path.lstat()
            if not stat.S_ISREG(lst.st_mode):
                return None
        fd = os.open(os.fspath(path), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def safe_read_text(
    path: pathlib.Path,
    *,
    root: pathlib.Path | None = None,
    max_bytes: int = MAX_SOURCE_FILE_BYTES,
    encoding: str = "utf-8",
    errors: str = "ignore",
    allow_symlinks: bool = False,
) -> str | None:
    """Safely read a regular UTF-8 text file with optional root confinement and size cap."""
    raw = safe_read_bytes(
        path,
        root=root,
        max_bytes=max_bytes,
        allow_symlinks=allow_symlinks,
    )
    if raw is None:
        return None
    try:
        return raw.decode(encoding, errors=errors)
    except UnicodeDecodeError:
        return None


def safe_git_read_cmd(git_bin: str, repo_dir: pathlib.Path, *git_args: str) -> list[str]:
    """Build a read-only `git -C <repo>` argv that disables untrusted repo fsmonitor/hooks/ssh."""
    return [git_bin, *SAFE_GIT_READ_FLAGS, "-C", str(repo_dir), *git_args]


_GIT_HOOK_ENV_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)


def safe_git_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a subprocess environment hardened for non-interactive, smudge-free git execution."""
    env = dict(os.environ if base_env is None else base_env)
    for var in _GIT_HOOK_ENV_VARS:
        env.pop(var, None)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    env["GCM_INTERACTIVE"] = "never"
    return env


def strip_ansi_and_controls(text: str, *, allow_newlines: bool = False) -> str:
    """Strip ANSI CSI/OSC/ESC sequences, C0/C1 controls, and invisible bidi/tag chars in O(N) time."""
    if not text:
        return ""
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        cp = ord(ch)

        # Escape sequence handling (CSI, OSC, DCS/PM/APC, 2-byte ESC)
        if cp == 0x1B:
            if i + 1 < n:
                nxt = text[i + 1]
                if nxt == "[":
                    i += 2
                    while i < n and not (0x40 <= ord(text[i]) <= 0x7E):
                        i += 1
                    if i < n:
                        i += 1
                    continue
                if nxt in ("]", "P", "^", "_"):
                    i += 2
                    while i < n:
                        c = text[i]
                        if c == "\x07":
                            i += 1
                            break
                        if c == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                            i += 2
                            break
                        i += 1
                    continue
                i += 2
                continue
            i += 1
            continue

        # Bidi overrides and Unicode tag/variation-selector smugglers
        if cp in _DANGEROUS_OUTPUT_BIDI or (0xE0000 <= cp <= 0xE007F) or (0xE0100 <= cp <= 0xE01EF):
            i += 1
            continue

        # ASCII C0 controls, DEL, and C1 controls
        if cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
            if allow_newlines and ch == "\n":
                out.append("\n")
            elif ch == "\t":
                out.append(" ")
            elif not allow_newlines and ch in ("\r", "\n"):
                out.append(" ")
            i += 1
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def sanitize_terminal(text: str) -> str:
    """Sanitize untrusted text for single-line terminal output (no ANSI, newlines, or bidi)."""
    return strip_ansi_and_controls(text, allow_newlines=False)


def md_code_span(text: str) -> str:
    """Wrap untrusted text in a CommonMark-safe inline code span that cannot break out."""
    clean = strip_ansi_and_controls(text, allow_newlines=False)
    longest = 0
    cur = 0
    for ch in clean:
        if ch == "`":
            cur += 1
            if cur > longest:
                longest = cur
        else:
            cur = 0
    delim = "`" * (longest + 1)
    if clean.startswith(("`", " ")) or clean.endswith(("`", " ")):
        return f"{delim} {clean} {delim}"
    return f"{delim}{clean}{delim}"


def md_table_cell(text: str) -> str:
    """Sanitize untrusted text for a Markdown table cell (no newlines, pipes, ANSI, or raw HTML)."""
    clean = strip_ansi_and_controls(text, allow_newlines=False)
    return clean.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def md_table_code(text: str) -> str:
    """Sanitize untrusted text as an inline code span inside a Markdown table cell."""
    return md_code_span(text).replace("|", "\\|")


def md_inline_text(text: str) -> str:
    """Sanitize untrusted prose for Markdown headings/bullets (single line, no raw HTML/ANSI)."""
    clean = strip_ansi_and_controls(text, allow_newlines=False)
    return clean.replace("<", "&lt;").replace(">", "&gt;")


def md_fence_for(snippet: str) -> str:
    """Return a backtick fence strictly longer than any backtick run in `snippet`."""
    longest = 0
    cur = 0
    for ch in snippet:
        if ch == "`":
            cur += 1
            if cur > longest:
                longest = cur
        else:
            cur = 0
    return "`" * max(3, longest + 1)
