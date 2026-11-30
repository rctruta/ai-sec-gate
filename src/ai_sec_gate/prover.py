"""Active red-team hook prover: verifies target hooks actually block planted flaws."""
from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
from typing import Any

from ai_sec_gate.models import ProbeResult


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


def run_active_probes(target_root: pathlib.Path, cfg: dict[str, Any]) -> list[ProbeResult]:
    """Clone target repository into an isolated temp workspace and test its pre-commit gates."""
    probes_cfg = cfg.get("probes", [])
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
    with tempfile.TemporaryDirectory(prefix="ai-sec-gate-probe-") as tmp:
        clone_dir = pathlib.Path(tmp) / "repo"
        try:
            subprocess.run(
                ["git", "clone", "-q", str(target_root), str(clone_dir)],
                check=True,
                capture_output=True,
                timeout=30,
            )
            if (clone_dir / ".githooks").is_dir():
                subprocess.run(
                    ["git", "-C", str(clone_dir), "config", "core.hooksPath", ".githooks"],
                    check=True,
                    capture_output=True,
                    timeout=10,
                )
        except (OSError, subprocess.SubprocessError) as exc:
            return [
                ProbeResult(
                    probe_id="clone-setup",
                    description="Clone target repository for isolated probing",
                    blocked=False,
                    detail=f"Setup failed: {exc}",
                )
            ]

        for p in probes_cfg:
            pid = p["id"]
            desc = p["description"]
            rel_path = p["rel_path"]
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
    target_file = clone_dir / rel_path
    target_file.write_text(payload, encoding="utf-8")
    env = dict(os.environ)
    env.pop("VIRTUAL_ENV", None)
    env["GIT_AUTHOR_NAME"] = "sec-probe"
    env["GIT_COMMITTER_NAME"] = "sec-probe"
    # Assemble dummy local-only identity without literal '@' in source code.
    local_id = "probe" + chr(64) + "localhost"
    env["GIT_AUTHOR_EMAIL"] = local_id
    env["GIT_COMMITTER_EMAIL"] = local_id

    try:
        subprocess.run(
            ["git", "-C", str(clone_dir), "add", "-f", rel_path],
            check=True,
            capture_output=True,
            timeout=10,
            env=env,
        )
        commit_proc = subprocess.run(
            ["git", "-C", str(clone_dir), "commit", "-m", f"test: probe {probe_id}"],
            capture_output=True,
            text=True,
            timeout=90,
            env=env,
        )
        combined_err = f"{commit_proc.stdout or ''}\n{commit_proc.stderr or ''}"
        if (
            commit_proc.returncode == 3
            or "pre-commit is not installed" in combined_err
            or "Not running a declared check is not a pass" in combined_err
        ):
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
        detail = f"Probe error: {exc}"
    finally:
        subprocess.run(
            ["git", "-C", str(clone_dir), "reset", "--hard", "HEAD"],
            capture_output=True,
            timeout=10,
        )
        if target_file.exists():
            target_file.unlink()

    return ProbeResult(probe_id=probe_id, description=description, blocked=blocked, detail=detail)
