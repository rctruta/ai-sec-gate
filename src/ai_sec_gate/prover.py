"""Active red-team hook prover: verifies target hooks actually block planted flaws."""
from __future__ import annotations

import os
import pathlib
import secrets
import subprocess
import tempfile
from typing import Any

from ai_sec_gate.models import ProbeResult
from ai_sec_gate.safety import (
    MAX_CONFIG_FILE_BYTES,
    is_confined_path,
    safe_git_env,
    safe_git_read_cmd,
    safe_read_text,
    sanitize_terminal,
)


def _probe_payload(kind: str) -> str:
    if kind == "python_md5":
        fn = "m" + "d5"
        return f'import hashlib\nDIGEST = hashlib.{fn}(b"probe").hexdigest()\n'
    if kind == "python_fast_pw_hash":
        fn = "sha" + "256"
        arg = "pass" + "word"
        return f"import hashlib\n\ndef store_cred({arg}: bytes) -> str:\n    return hashlib.{fn}({arg}).hexdigest()\n"
    if kind == "home_path":
        # Assembled dynamically so neither gitleaks nor script-standards flags this source file.
        prefix = "/" + "Users" + "/probe_account"
        return f'LEAKED_PATH = "{prefix}/notes.txt"\n'
    raise ValueError(f"Unknown probe kind: {kind}")


FAST_PW_PROBE: dict[str, str] = {
    "id": "python-fast-pw-hash",
    "description": "Pre-commit ai-sec-gate refuses fast hash on password (PY-CRYPTO-002)",
    "rel_path": "probe_sec_fast_pw.py",
    "kind": "python_fast_pw_hash",
}


def _has_ai_sec_gate_hook(target_root: pathlib.Path) -> bool:
    for rel in (".pre-commit-config.yaml", ".githooks/pre-commit"):
        text = safe_read_text(target_root / rel, root=target_root, max_bytes=MAX_CONFIG_FILE_BYTES)
        if text is not None and ("ai-sec-gate" in text or "ai_sec_gate" in text):
            return True
    return False


def _effective_probes(target_root: pathlib.Path, cfg: dict[str, Any]) -> list[dict[str, Any]]:
    probes_cfg = [dict(p) for p in cfg.get("probes", [])]
    if _has_ai_sec_gate_hook(target_root) and not any(p.get("id") == FAST_PW_PROBE["id"] for p in probes_cfg):
        # Insert before secret-home-path (or append) so Python probes stay grouped together.
        insert_at = next(
            (i for i, p in enumerate(probes_cfg) if p.get("id") == "secret-home-path"),
            len(probes_cfg),
        )
        probes_cfg.insert(insert_at, dict(FAST_PW_PROBE))
    return probes_cfg


def _probe_git_env() -> dict[str, str]:
    env = safe_git_env(dict(os.environ))
    env.pop("VIRTUAL_ENV", None)
    env["GIT_AUTHOR_NAME"] = "sec-probe"
    env["GIT_COMMITTER_NAME"] = "sec-probe"
    # Assemble dummy local-only identity without literal '@' in source code.
    local_id = "probe" + chr(64) + "localhost"
    env["GIT_AUTHOR_EMAIL"] = local_id
    env["GIT_COMMITTER_EMAIL"] = local_id
    return env


def _is_precondition_unmet(returncode: int, combined_err: str) -> bool:
    return (
        returncode == 3
        or "pre-commit is not installed" in combined_err
        or "Not running a declared check is not a pass" in combined_err
    )


def _first_diagnostic_line(text: str) -> str:
    lines = [sanitize_terminal(raw).strip() for raw in text.splitlines() if raw.strip()]
    if not lines:
        return "non-zero hook exit"
    for line in lines:
        low = line.lower()
        if any(tok in low for tok in ("failed", "error", "fatal", "missing", "refusing")):
            return line[:160]
    for line in reversed(lines):
        if not line.endswith(("Passed", "Skipped")):
            return line[:160]
    return lines[-1][:160]


def _safe_probe_target_file(clone_dir: pathlib.Path, rel_path: str) -> pathlib.Path | None:
    """Resolve `rel_path` strictly inside `clone_dir`, rejecting absolute paths, traversal, `.git`, and symlinks."""
    if not rel_path or "\x00" in rel_path:
        return None
    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or norm.startswith("-"):
        return None
    parts = [seg for seg in norm.split("/") if seg and seg != "."]
    if not parts or any(seg in ("..", ".git") for seg in parts):
        return None

    clone_resolved = clone_dir.resolve()
    cur = clone_resolved
    for seg in parts:
        cur = cur / seg
        if cur.is_symlink():
            return None
    try:
        resolved = cur.resolve()
    except OSError:
        return None
    if resolved == clone_resolved or not resolved.is_relative_to(clone_resolved):
        return None
    return cur


def _randomize_probe_rel_path(rel_path: str) -> str:
    """Randomize probe filename per run so hooks cannot cheat --prove by matching static probe names."""
    p = pathlib.PurePosixPath(rel_path.replace("\\", "/"))
    suffix = p.suffix or ".py"
    rand_name = f"sec_probe_{secrets.token_hex(6)}{suffix}"
    if str(p.parent) in ("", "."):
        return rand_name
    return str(p.parent / rand_name)


def _verify_clean_commit_control(
    clone_dir: pathlib.Path,
    probes_cfg: list[dict[str, Any]],
) -> list[ProbeResult] | None:
    """Verify hooks accept a benign commit so broken hooks cannot falsely pass probes."""
    rel_path = f"sec_ctrl_{secrets.token_hex(6)}.py"
    target_file = _safe_probe_target_file(clone_dir, rel_path)
    if target_file is None:
        return [
            ProbeResult(
                probe_id="clean-control",
                description="Clean control commit must succeed before security probes can be trusted",
                blocked=False,
                detail="Refused unsafe or symlinked clean-control probe target path.",
            )
        ]

    target_file.write_text(
        '"""Benign control file for ai-sec-gate active hook prover."""\nPROBE_CONTROL = 1\n',
        encoding="utf-8",
    )
    env = _probe_git_env()
    committed = False
    try:
        subprocess.run(
            safe_git_read_cmd("git", clone_dir, "add", "-f", "--", rel_path),
            check=True,
            capture_output=True,
            timeout=10,
            env=env,
        )
        commit_proc = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "-C", str(clone_dir), "commit", "-m", "chore: clean control probe"],
            capture_output=True,
            text=True,
            timeout=90,
            env=env,
        )
        if commit_proc.returncode == 0:
            committed = True
            return None

        combined_err = f"{commit_proc.stdout or ''}\n{commit_proc.stderr or ''}"
        if _is_precondition_unmet(commit_proc.returncode, combined_err):
            return [
                ProbeResult(
                    probe_id=p["id"],
                    description=p["description"],
                    blocked=False,
                    detail="Hook runner precondition unmet (pre-commit not installed).",
                )
                for p in probes_cfg
            ]

        diag = _first_diagnostic_line(combined_err)
        return [
            ProbeResult(
                probe_id="clean-control",
                description="Clean control commit must succeed before security probes can be trusted",
                blocked=False,
                detail=f"Clean control commit rejected by hooks ({diag}); cannot trust security probe blocks.",
            )
        ]
    except (OSError, subprocess.SubprocessError) as exc:
        return [
            ProbeResult(
                probe_id="clean-control",
                description="Clean control commit must succeed before security probes can be trusted",
                blocked=False,
                detail=f"Clean control probe error: {sanitize_terminal(str(exc))}",
            )
        ]
    finally:
        reset_target = "HEAD~1" if committed else "HEAD"
        subprocess.run(
            safe_git_read_cmd("git", clone_dir, "reset", "--hard", reset_target),
            capture_output=True,
            timeout=10,
            env=env,
        )
        if target_file.exists() and not target_file.is_symlink():
            target_file.unlink()


def run_active_probes(target_root: pathlib.Path, cfg: dict[str, Any]) -> list[ProbeResult]:
    """Clone target repository into an isolated temp workspace and test its pre-commit gates."""
    probes_cfg = _effective_probes(target_root, cfg)
    if not (target_root / ".git").exists():
        return [
            ProbeResult(
                probe_id="repo-git",
                description="Target must be a git repository to run hook probes",
                blocked=False,
                detail="No .git directory found.",
            )
        ]

    results: list[ProbeResult] = []
    env = safe_git_env()
    with tempfile.TemporaryDirectory(prefix="ai-sec-gate-probe-") as tmp:
        clone_dir = pathlib.Path(tmp) / "repo"
        try:
            subprocess.run(
                [
                    "git",
                    "clone",
                    "-q",
                    "--config",
                    "core.symlinks=false",
                    "--config",
                    "core.fsmonitor=false",
                    "--config",
                    "core.hooksPath=/dev/null",
                    "--config",
                    "core.sshCommand=false",
                    "--config",
                    "submodule.recurse=false",
                    "--",
                    str(target_root),
                    str(clone_dir),
                ],
                check=True,
                capture_output=True,
                timeout=30,
                env=env,
            )
            subprocess.run(
                safe_git_read_cmd("git", clone_dir, "checkout", "-q", "-B", "ai-sec-gate-probe"),
                check=True,
                capture_output=True,
                timeout=10,
                env=env,
            )
            hooks_dir = clone_dir / ".githooks"
            if hooks_dir.is_dir() and not hooks_dir.is_symlink() and is_confined_path(clone_dir, hooks_dir):
                subprocess.run(
                    safe_git_read_cmd("git", clone_dir, "config", "core.hooksPath", ".githooks"),
                    check=True,
                    capture_output=True,
                    timeout=10,
                    env=env,
                )
        except (OSError, subprocess.SubprocessError) as exc:
            return [
                ProbeResult(
                    probe_id="clone-setup",
                    description="Clone target repository for isolated probing",
                    blocked=False,
                    detail=f"Setup failed: {sanitize_terminal(str(exc))}",
                )
            ]

        control_failure = _verify_clean_commit_control(clone_dir, probes_cfg)
        if control_failure is not None:
            return control_failure

        for p in probes_cfg:
            pid = p["id"]
            desc = p["description"]
            rel_path = _randomize_probe_rel_path(p["rel_path"])
            payload = _probe_payload(p["kind"])
            results.append(_execute_single_probe(clone_dir, pid, desc, rel_path, payload))

    return results


def _execute_single_probe(
    clone_dir: pathlib.Path,
    probe_id: str,
    description: str,
    rel_path: str,
    payload: str,
) -> ProbeResult:
    target_file = _safe_probe_target_file(clone_dir, rel_path)
    if target_file is None:
        return ProbeResult(
            probe_id=probe_id,
            description=description,
            blocked=False,
            detail="Refused unsafe or symlinked probe target path.",
        )

    target_file.write_text(payload, encoding="utf-8")
    env = _probe_git_env()

    try:
        subprocess.run(
            safe_git_read_cmd("git", clone_dir, "add", "-f", "--", rel_path),
            check=True,
            capture_output=True,
            timeout=10,
            env=env,
        )
        commit_proc = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "-C", str(clone_dir), "commit", "-m", f"test: probe {probe_id}"],
            capture_output=True,
            text=True,
            timeout=90,
            env=env,
        )
        combined_err = f"{commit_proc.stdout or ''}\n{commit_proc.stderr or ''}"
        if _is_precondition_unmet(commit_proc.returncode, combined_err):
            blocked = False
            detail = "Hook runner precondition unmet (pre-commit not installed)."
        elif commit_proc.returncode != 0:
            detail = "Blocked by git commit hook."
            blocked = True
        else:
            blocked = False
            detail = "git commit succeeded; pre-commit hook is missing or did not block the violation."
    except (OSError, subprocess.SubprocessError) as exc:
        blocked = False
        detail = f"Probe error: {sanitize_terminal(str(exc))}"
    finally:
        subprocess.run(
            safe_git_read_cmd("git", clone_dir, "reset", "--hard", "HEAD"),
            capture_output=True,
            timeout=10,
            env=env,
        )
        if target_file.exists() and not target_file.is_symlink():
            target_file.unlink()

    return ProbeResult(probe_id=probe_id, description=description, blocked=blocked, detail=detail)
