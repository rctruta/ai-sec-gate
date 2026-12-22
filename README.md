# ai-sec-gate

[![CI](https://github.com/rctruta/ai-sec-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/rctruta/ai-sec-gate/actions/workflows/ci.yml)
[![Security Posture](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/rctruta/ai-sec-gate/badges/sec-posture.json&cacheSeconds=300)](https://github.com/rctruta/ai-sec-gate/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/rctruta/ai-sec-gate/badges/pypi.json&cacheSeconds=300)](https://pypi.org/project/ai-sec-gate/)
[![GitHub Marketplace](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/rctruta/ai-sec-gate/badges/marketplace.json&cacheSeconds=300)](https://github.com/marketplace/actions/ai-sec-gate)
[![Release](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/rctruta/ai-sec-gate/badges/release.json&cacheSeconds=300)](https://github.com/rctruta/ai-sec-gate/releases/latest)
[![Pinned SHA](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/rctruta/ai-sec-gate/badges/sha.json&cacheSeconds=300)](https://raw.githubusercontent.com/rctruta/ai-sec-gate/badges/latest.json)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-green.svg)](https://github.com/rctruta/ai-sec-gate/blob/main/LICENSE)
[![Docs: CC BY 4.0](https://img.shields.io/badge/Docs-CC_BY_4.0-8b5cf6.svg)](https://creativecommons.org/licenses/by/4.0/)

**Deterministic security posture gate for repositories built with AI coding agents.**
Not an LLM runtime guardrail — `ai-sec-gate` is a zero-dependency CLI that verifies the code, CI workflows, and git hooks your coding agents ship (Python, JS/TS, Rust, and Go).

General-purpose linters (`ruff --select S`, Bandit, ESLint, Clippy) catch broken primitives like `md5` or `eval`, yet miss AI-era failure modes: invisible Unicode prompt-injection tags in `AGENTS.md` / `.cursorrules`, unpinned MCP server runners (`npx -y`), plain `sha256` on user passwords, catastrophic ReDoS regexes (`CWE-1333`), JWT/CORS verification bypasses, unpinned `trust_remote_code=True` model loads, `os.path.join` traversal traps, and undocumented Rust `unsafe` blocks. `ai-sec-gate` combines semantic source and AI-surface checks (OWASP Top 10 2021 + OWASP LLM Top 10 2025), repository posture verification, isolated red-team hook probes (`--prove`), and behavioral KDF test helpers under one Level 1–4 maturity gate.

## Quickstart (Run Anywhere with `uvx` — No Install Required)

```bash
# Scan the current repository or any local directory
uvx ai-sec-gate check .
uvx ai-sec-gate check /path/to/any-repo

# Scan any public Git repository directly (safe shallow clone, hooks disabled)
uvx ai-sec-gate check https://github.com/owner/repo
uvx ai-sec-gate check github:owner/repo@main

# Scan any PyPI package directly (safe sdist/wheel extraction, no code execution)
uvx ai-sec-gate check pypi:some-package
uvx ai-sec-gate check pypi:some-package==1.2.3

# Scan a single file or verify a specific rule / posture check in milliseconds (ideal for targeted fixes)
uvx ai-sec-gate check path/to/file.rs --rule RS-UNSAFE-001
uvx ai-sec-gate check crates/my-crate --rule RS-UNSAFE-001
uvx ai-sec-gate check . --posture POSTURE-CI-SHA,POSTURE-DEP-AUDIT

# Generate an owner-ready Markdown audit report (code snippets, crate/file hotspots, & copy-paste fixes)
uvx ai-sec-gate check https://github.com/owner/repo --report audit-report.md

# Explain any rule or posture check (CWE, OWASP mapping, real-world impact, & remediation)
uvx ai-sec-gate explain PY-CRYPTO-002
uvx ai-sec-gate explain --all

# Verify built Python wheels contain no stray files, secrets/.env, or local home paths before publishing
uvx ai-sec-gate check-wheel dist/*.whl

# Render or drift-check the deterministic OWASP / CWE / NIST AI RMF 1.0 crosswalk (see COMPLIANCE.md)
uvx ai-sec-gate compliance --check COMPLIANCE.md
```

> Remote targets (`https://...`, `github:...`, `pypi:...`) are scanned statically in an isolated temporary directory with git hooks and symlinks disabled; `--prove` is refused on remote targets so untrusted repository hooks are never executed.

> **Trust-boundary aware severity:** An $O(N^2)$ regex or unguarded outbound request is `LOW` in an offline `docs/` or `benchmarks/` helper (not exposed to untrusted input), yet `HIGH` in a production API or RAG ingestion pipeline. `ai-sec-gate` automatically contextualizes `docs/` / `dev/` / `scripts/` / `benchmarks/` DoS, SSRF, and subprocess `os.environ` findings (`PY-ENV-001`) to `LOW` while keeping runtime APIs and supply-chain, secret, and RCE risks at full severity.

## The 4-Level Maturity Scale

| Level | Label | Meaning |
| --- | --- | --- |
| **1** | `LEVEL_1_BROKEN` | Invisible Unicode / Trojan Source backdoor, hardcoded MCP secret, broken crypto/JWT bypass, unpinned `trust_remote_code=True` / `torch.load` pickle RCE, unsafe `eval`/`exec`/dynamic `importlib`/`ctypes`/Jinja2 SSTI/`Math.random()` token/TLS bypass, build or VCS data-to-code RCE (`.git/config`, `.yarnrc`, `Makefile`, `setup.py`, `build.rs`), GitHub Actions `${{ ... }}` script injection, or leaked `.env`. |
| **2** | `LEVEL_2_NAIVE` | Fast-hash password trap (`sha256(password)`), ReDoS regex (`CWE-1333`), credentialed wildcard CORS, `os.path.join` traversal, unpinned MCP runner, timing-unsafe `==`, undocumented Rust `unsafe`, or missing SAST / secret scanning / SHA-pinned CI. |
| **3** | `LEVEL_3_HARDENED` | Clean semantic + SAST scan, salted slow KDFs (`scrypt`/`bcrypt`/`argon2`), secret scanning (`gitleaks`), and 40-char SHA-pinned GitHub Actions. |
| **4** | `LEVEL_4_VERIFIED` | All Level 3 controls **plus** CI dependency vulnerability auditing (`pip-audit` / `npm|pnpm|yarn audit` / `cargo audit`) and active red-team hook verification (`--prove`). |

> **Note on Level 3 vs. Level 4 locally:** Running `ai-sec-gate check .` executes fast static checks only, which cap at Level 3 (`LEVEL_3_HARDENED`). Pass `--prove` (`ai-sec-gate check . --prove`) to clone the repository into a temporary workspace, verify that `git commit` hooks actively block planted violations, and reach Level 4 (`LEVEL_4_VERIFIED`).

## Install & Integration (`pre-commit` & `uvx`)

### 1. Commit-time gate via `.pre-commit-config.yaml`

Pin `ai-sec-gate` to the immutable 40-char commit SHA of the [latest release](https://github.com/rctruta/ai-sec-gate/releases/latest) (see the live **Release** / **Pinned SHA** badges above, or resolve dynamically via `git ls-remote`) alongside `ruff` and `gitleaks`:

```yaml
repos:
  - repo: https://github.com/rctruta/ai-sec-gate
    rev: <40-char-release-sha>  # see Release / Pinned SHA badges above
    hooks:
      - id: ai-sec-gate
        # Use args: [--min-level=2] for local-only repos without .github/workflows/ yet
        # (while CI enforces --prove --with-deps-audit --min-level 4).
```

### 2. GitHub Action & Code Scanning (SARIF v2.1.0)

Drop `ai-sec-gate` into any GitHub Actions workflow in one step, optionally uploading SARIF v2.1.0 findings directly to the GitHub **Security → Code scanning** tab:

```yaml
- name: Run ai-sec-gate
  uses: rctruta/ai-sec-gate@<40-char-release-sha>  # see Release / Pinned SHA badges above
  with:
    min-level: "3"            # set to "4" with prove: "true" and with-deps-audit: "true"
    sarif-file: ai-sec-gate.sarif

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@<40-char-sha>  # pin to latest release SHA
  with:
    sarif_file: ai-sec-gate.sarif
```

> Resolve the latest release tag and 40-char commit SHA anytime (zero hardcoded drift):
> ```bash
> git ls-remote --tags --sort=-v:refname https://github.com/rctruta/ai-sec-gate 'refs/tags/v*' | head -n 1
> # Or machine-readable JSON updated automatically on every release:
> curl -fsSL https://raw.githubusercontent.com/rctruta/ai-sec-gate/badges/latest.json
> ```

### 3. CI Level-4 verification & live Shields badge via `uvx`

```bash
# Run latest release directly from PyPI and emit Shields.io badge JSON + SARIF v2.1.0
uvx ai-sec-gate check . --prove --with-deps-audit --min-level 4 \
  --badge /tmp/sec-posture.json --sarif /tmp/ai-sec-gate.sarif

# Or pin explicitly to an immutable 40-char release SHA
uvx --from git+https://github.com/rctruta/ai-sec-gate@<40-char-release-sha> \
  ai-sec-gate check . --prove --with-deps-audit --min-level 4
```

### 4. Developing `ai-sec-gate` from Source

Run these commands inside a local clone of `ai-sec-gate` (outside this repo, use `uvx ai-sec-gate ...` or `uv tool install ai-sec-gate`):

```bash
uv sync

# Fast static evaluation (caps at Level 3; prints tip when ready for --prove)
uv run ai-sec-gate check .
uv run python3 -m ai_sec_gate check . --with-clippy

# Full Level 4 verification (runs isolated red-team hook probes + JSON or Shields output)
uv run ai-sec-gate check /path/to/repo --prove --min-level 4 --format json
uv run ai-sec-gate check /path/to/repo --prove --format shields

# Run only the isolated hook prover against a local repository
uv run ai-sec-gate prove /path/to/repo
```

## Continuous Posture, Live Badges, & Honest Scope Boundaries

A static badge pasted once into a README creates a false sense of security if posture later degrades. Production-grade enforcement for solo and multi-agent repositories relies on three operational habits:

1. **Scheduled CVE Drift Checks (`schedule: cron`)**: While branch protection prevents code and hook regressions between commits, locked third-party dependencies can drop from Level 4 to Level 2 overnight when a new CVE is disclosed. Pairing `pull_request` gates with a weekly GitHub Actions `schedule` trigger re-runs `--with-deps-audit` automatically against fresh advisory databases.
2. **Truth-Backed, Version-Stamped Endpoint Badges (`--badge FILE`)**: `--badge` writes a Shields.io Endpoint JSON payload (`Level 4 · verified (vX.Y.Z)` green down to `Level 1 · broken (vX.Y.Z)` red) *before* exiting non-zero, stamping the exact `ai-sec-gate` version that ran. Publishing that JSON from `main` and scheduled CI runs ensures the README shield reflects live repository health and automatically downgrades when a scheduled audit fails.
3. **Defense-in-Depth Boundaries**:
   - *Covered by automated gates*: `.env` & secret hygiene (`gitleaks`), broken and context-naive crypto/auth primitives, Rust `// SAFETY:` invariants, lockfile & 40-char GitHub Action SHA pinning, ecosystem CVE audits, and active pre-commit hook verification.
   - *Outside static analysis (requires explicit setup & tests)*: Remote GitHub branch protection (`Require PR` + required status checks + `Include administrators`) must be enabled via GitHub repository settings or API, and application-specific authorization logic (such as cross-tenant IDOR boundaries) requires dedicated integration tests.

## Behavioral KDF & Verifier Test Helpers (`ai_sec_gate.testing`)

Verify in `pytest` that password KDFs apply fresh per-call random salts (catching deterministic `sha256` or static-salt bugs), CSPRNG token generators have high entropy, and constant-time verifiers safely reject mutated or mismatched-length inputs:

```python
import hashlib
import hmac
import os
import secrets
from ai_sec_gate.testing import (
    assert_constant_time_verifier,
    assert_salted_kdf,
    assert_token_entropy,
)

def hash_pw(pw: bytes) -> tuple[bytes, bytes]:
    salt = os.urandom(16)
    return salt, hashlib.scrypt(pw, salt=salt, n=2**14, r=8, p=1)

def verify_pw(pw: bytes, stored: tuple[bytes, bytes]) -> bool:
    salt, expected = stored
    candidate = hashlib.scrypt(pw, salt=salt, n=2**14, r=8, p=1)
    return hmac.compare_digest(expected, candidate)

assert_salted_kdf(hash_pw, verify_pw)
assert_token_entropy(lambda: secrets.token_urlsafe(24))
assert_constant_time_verifier(hmac.compare_digest, expected=b"mac-tag-bytes")
```

## Semantic Rules & Language Adapters

Declarative defaults live in `src/ai_sec_gate/rules.toml` and can be overridden per target repository under `[tool.ai_sec_gate]` in `pyproject.toml` or `.ai-sec-gate.toml`.

| Rule / Adapter | Language | What it checks |
| --- | --- | --- |
| `SEC-UNICODE-001` | AI Surface | Trojan Source bidi overrides (`CVE-2021-42574`), invisible Unicode tag smugglers (`U+E0000`..`U+E007F`), and zero-width characters in `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `SKILL.md`, and source/build files (`.py`, `.js`, `.ts`, `.rs`, `.c`, `.h`, `.sh`, `.go`, `Makefile*`). |
| `MCP-SUPPLY-001` / `MCP-SECRET-001` | AI Surface | Unpinned `npx`/`bunx`/`uvx`/`pipx` packages, non-HTTPS remote URLs, and hardcoded literal credentials in `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json`. |
| `CFG-GIT-001` / `CFG-YARN-001` / `CFG-MAKE-001` / `CFG-IAM-001` | Build & Config | Data-to-code RCE in `.git/config`/`.gitconfig`/`.gitmodules`/hooks, `.yarnrc*` plugins & `package.json` lifecycle scripts, `Makefile*` download/shell recipes, and wildcard IAM/RBAC/Terraform policies. |
| `CI-INJECT-001` / `CI-PERM-001` | GitHub Actions | `${{ ... }}` script injection inside `run:` blocks and overprivileged `write-all` / PR-triggered write permissions (including `pull_request_target` and inline mappings). |
| `SEC-SUPPRESS-001` / `SEC-SCOPE-001` | Audit & Governance | Security-lint silencing (`# noqa: S...`, `# nosec`, `# pylint: disable=...`) on dangerous sinks, config scope-tampering (`disable_rules`, wildcard excludes), and audit-mode flags (`--strict-suppressions`, `--include-ignored`). |
| `PY-CRYPTO-001` | Python | Broken hash (`md4`, `md5`, `sha1`) used without `usedforsecurity=False`. |
| `PY-CRYPTO-002` | Python | Fast hash (`sha256`, `sha512`, `blake2b`, etc.) applied to password material instead of `scrypt` / `bcrypt` / `argon2`. |
| `PY-CRYPTO-003` | Python | Toy character-shift / XOR cipher (`caesar`, `rot13`, modular `ord()`) on secret or cipher functions. |
| `PY-AUTH-004` / `PY-AUTH-005` / `PY-CRED-001` | Python | Timing-unsafe `==` on digests/tokens, disabled JWT signature verification (`verify_signature=False` / `algorithms=['none']`), hardcoded secret fallbacks in `os.getenv`/`os.environ.get`, and positional literal credentials. |
| `PY-NET-001` / `PY-PATH-001` / `PY-SSRF-001` / `PY-SSRF-002` / `PY-SSRF-003` | Python | Credentialed wildcard CORS, unguarded `os.path.join()` / `Path / untrusted` traversal, dynamic outbound URLs, DNS-rebinding TOCTOU (`getaddrinfo` before HTTP client), and SSRF redirect-following bypasses. |
| `PY-EXEC-001` / `PY-EXEC-002` / `PY-SETUP-001` / `PY-SSTI-001` | Python | `eval()`/`exec()`/`os.system()`/`shell=True`/list shell wrappers (with intra-procedural AST alias tracking), dynamic `importlib`/`__import__`/`ctypes`, malicious `setup.py` `cmdclass`/top-level execution, and Jinja2 SSTI / missing `autoescape`. |
| `PY-SQL-001` / `PY-TLS-001` / `PY-DESER-001` / `PY-ARCHIVE-001` / `PY-TEMP-001` | Python | Dynamic SQL formatting, `verify=False`/unverified SSL, unsafe `yaml.load()`, Zip/Tar Slip (`extractall`/`unpack_archive`), and `tempfile.mktemp()` races. |
| `PY-ENV-001` / `PY-TOCTOU-001` | Python | Full `os.environ` secret inheritance in external subprocesses and filesystem check-then-use (`exists()`/`is_symlink()` -> `open()`) TOCTOU races. |
| `PY-AI-001` / `PY-AI-002` | Python | Unpinned HuggingFace `trust_remote_code=True` (missing 40-char `revision` SHA) and `torch.load()` without `weights_only=True`. |
| `PY-DOS-001` | Python | Catastrophic ReDoS regex backtracking (`CWE-1333`: nested or overlapping unbounded quantifiers in `re.*`). |
| `RUFF-S*` / `PY-DEP-*` | Python | Delegates general SAST to `ruff check --select S` (skipped automatically when `ruff-check` + `S` is already in `pre-commit`) and `pip-audit` (`--with-deps-audit`). |
| `JS-SUPPLY-001` / `JS-DEP-*` | JS / TS | Verifies lockfile presence (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`) and runs `npm` / `pnpm` / `yarn` audit. |
| `JS-CRYPTO-001` / `JS-CRYPTO-002` | JS / TS | Catches broken hashes (`md5`/`sha1`) and fast hashes (`createHash('sha256')` / `subtle.digest`) applied to passwords. |
| `JS-RAND-001` / `JS-AUTH-004` / `JS-AUTH-005` / `JS-CRED-001` | JS / TS | Flags `Math.random()` on tokens/nonces, timing-unsafe `===` on digests, unverified `jwt.decode()` / `algorithms: ['none']`, and hardcoded secret fallbacks on `process.env.*`. |
| `JS-EXEC-001` / `JS-TLS-001` / `JS-NET-001` / `JS-DOS-001` | JS / TS | Flags `eval()`, `new Function()`, `shell: true`, list shell wrappers, `rejectUnauthorized: false`, credentialed wildcard/`origin: true` CORS, and ReDoS (`CWE-1333`). |
| `RS-SUPPLY-001` / `RS-BUILD-001` / `RS-DEP-*` | Rust | Checks workspace `Cargo.toml` manifests for `*` versions or unpinned `git` deps (missing `rev`), flags malicious `build.rs` shell/network/credential access, and integrates `cargo audit`. |
| `RS-UNSAFE-001` / `RS-CLIPPY-*` | Rust | Requires preceding `// SAFETY:` comments on production `unsafe` blocks and `unsafe impl`s and integrates `cargo clippy` (`--with-clippy`). |
| `RS-CRYPTO-001` / `RS-CRYPTO-002` / `RS-AUTH-004` / `RS-DOS-001` | Rust | Catches MD5/SHA-1 calls, fast SHA-2/BLAKE hashes on passwords, non-constant-time `==`, and ReDoS in backtracking `fancy_regex`/`pcre2` crates (exempting linear-time `regex::Regex`). |
| `GO-CRYPTO-001` / `GO-TLS-001` / `GO-EXEC-001` / `GO-SQL-001` / `GO-PATH-001` / `GO-AUTH-004` / `GO-CRED-001` / `GO-DEP-001` | Go | Catches `crypto/md5` & `crypto/sha1`, `InsecureSkipVerify: true`, `exec.Command("sh", "-c", dynamic)`, `fmt.Sprintf`/`+` SQLi, unguarded `filepath.Join`, timing-unsafe `==`, `os.Getenv` secret fallbacks, and integrates `govulncheck` (`--with-deps-audit`). |

## Baselines, Inline Suppressions, & `.ai-sec-gate.toml`

Adopt `ai-sec-gate` incrementally on legacy codebases without drowning in pre-existing findings:

```bash
# Snapshot existing findings into a content-fingerprinted baseline (survives line shifts)
uvx ai-sec-gate check . --write-baseline .ai-sec-gate-baseline.json

# Fail CI only on NEW findings not present in the baseline
uvx ai-sec-gate check . --baseline .ai-sec-gate-baseline.json
```

Inline suppressions require explicit rule IDs (never blind wildcards) on the flagged line or a dedicated comment line directly above it. All 30 Level 1 rules (secrets, Trojan Source Unicode, RCE/injection, broken crypto, JWT/TLS bypass) are **non-suppressible inline**:

```python
PATTERN = re.compile(r"...")  # ai-sec-gate: ignore[PY-DOS-001] input length bounded to 128 chars
```

For deep audits (e.g., reviewing untrusted PRs or third-party repositories for hidden suppressions or ignored-directory payloads):

```bash
# Flag inline/baseline suppressions and audit normally ignored directories (build/, vendor/, etc.)
uvx ai-sec-gate check . --strict-suppressions --include-ignored
```

Repository-level defaults can live in `.ai-sec-gate.toml` (or `[tool.ai_sec_gate]` in `pyproject.toml`):

```toml
[scan]
exclude = ["legacy/**", "generated/"]
disable_rules = []
baseline = ".ai-sec-gate-baseline.json"
min_level = 3
max_snippets = 5
```

## Repository Scaffolding

Enforces `ruff` (`E9`, `F`, `B`, `S`), `gitleaks`, `ai-sec-gate` Level 4 active hook verification, `ai-sec-gate check-wheel`, and SHA-pinned CI + CodeQL.

```bash
uv run pytest
uv run ai-sec-gate check . --prove --min-level 4
```

## License

Copyright 2026 Ramona C. Truta. Code is licensed under the [Apache License 2.0](https://github.com/rctruta/ai-sec-gate/blob/main/LICENSE). Documentation is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

---

<sub>Workspace bootstrapped and hardened with <a href="https://github.com/rctruta/ai-agent-utils"><code>ai-agent-utils</code></a> (<a href="https://pypi.org/project/ai-agent-utils/">PyPI</a>).</sub>
