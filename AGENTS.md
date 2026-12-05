# AGENTS.md — Agent Contract & Workspace Policy

You are a delegate; the human owns this repository. This file documents what
the repo ENFORCES. It does not enforce anything itself — the hooks and CI do.

## Enforced Boundaries
- **Push a clean tree.** `.githooks/pre-push` refuses a dirty working tree and a red test suite. `git status` must be clean at end of turn.
- **Stage files by name.** Never `git add -A` or `git add .`. Review `git status` and `git diff --staged` before committing to confirm each path is meant to be public.
- **Agents do not publish.** No `git push` unless the owner explicitly requests it in the current session, and never directly to `main`. Work on feature branches.
- **Private material stays outside the repository.** Personal notes and unpublished work must never enter tracked files.
- **Commit messages are public writing.** Use standard Conventional Commits (`feat: ...`, `fix: ...`, `chore: ...`). Keep subjects concise and technical.
- **Branch protection & CODEOWNERS.** Remote branch protection (required `test` and `gates` CI checks + `CodeQL`) is the multi-agent boundary. Security-critical files are guarded by `.github/CODEOWNERS`.
- **One-use branches (Squash-and-Merge).** Treat branches as one-use: after a PR merges, always start the next change with `git fetch origin && git checkout -b <new-branch> origin/main`.

## Security Invariants (enforced by `ai-sec-gate` + `ruff S` + `gitleaks` + `CodeQL`)
- **Passwords:** Use salted slow KDFs (`scrypt`, `bcrypt`, or `argon2`); never `md5`, `sha1`, or plain `sha256`.
- **Tokens & comparisons:** Use `secrets` (never `random`) and `hmac.compare_digest`.
- **Execution & parsing:** No `eval`/`exec`, no `subprocess(..., shell=True)` or `["/bin/sh", "-c", dynamic]`, no unsafe `yaml.load`/`pickle`, no `verify=False` TLS bypass, no SQL string formatting, no unguarded `tarfile`/`zipfile` `extractall()`.
- **Dependencies & wheels:** CI runs `--with-deps-audit` and `ai-sec-gate check-wheel dist/*.whl`; fix vulnerable dependencies rather than suppressing alerts.

## On Your Honor (No Bypass)
- **No bypass.** Never `git push --no-verify`, `git commit --no-verify`, or `gh pr merge --admin` to route around a gate.
- **No agent attribution.** The human owns the commit history.

## Documentation Triggers (When to Update README)
Do NOT update the README for internal bug fixes, refactorings, or minor code edits.
Review and update README ONLY when a change crosses an external boundary:
1. CLI / Entrypoints: A command, CLI flag, or runner script is added, renamed, or removed.
2. Dependencies & Toolchain: A dependency, interpreter version, or external tool requirement is changed in `pyproject.toml`.
3. Environment & Configuration: A new environment variable, configuration table, or setup prerequisite is introduced.
4. Repository Layout: A top-level directory or primary data pipeline is added, moved, or removed.
