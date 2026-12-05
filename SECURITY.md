# Security Policy

## Supported Versions

Security fixes are released on the latest minor release line (`1.x`) and published to PyPI and GitHub Releases via OIDC Trusted Publishing.

| Version | Supported |
| --- | --- |
| Latest `1.x` (`>= 1.1.1`) | Yes |
| `< 1.1.1` | Upgrade to latest |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for an unpatched security vulnerability in `ai-sec-gate`.

Instead, report vulnerabilities privately via **GitHub Private Vulnerability Reporting** under the repository's **Security** tab (`Security -> Advisories -> Report a vulnerability`). Include:

- A minimal reproduction (command, input repository/archive/config, and expected vs. actual behavior).
- The `ai-sec-gate --version` output and Python version.
- Any affected trust boundary (remote scanning, archive extraction, config loading, active prover, or output rendering).

## Threat Model & Trust Boundaries

`ai-sec-gate` is designed to inspect untrusted codebases safely in static mode, while clearly separating operations that execute target-repository code.

| Mode / Feature | Safe on Untrusted Repos? | Built-In Defenses |
| --- | --- | --- |
| `ai-sec-gate check <local-path>` (default static scan) | **Yes** (with `--no-external-sast` or isolated `ruff --isolated --no-cache`) | Read-only `git` (`core.fsmonitor=false`, `core.hooksPath=/dev/null`), `O_NOFOLLOW` symlink & root confinement, per-file byte caps, allowlisted `.ai-sec-gate.toml` keys, O(N) parsers, ANSI/bidi/Markdown output sanitization. |
| `ai-sec-gate check github:...` / `https://...` / `pypi:...` | **Yes** (static scan only) | HTTPS-only, SSRF & DNS-rebinding protection (blocks loopback, link-local/metadata, multicast, reserved, and RFC1918 private IPs before and after TCP connect), PyPI SHA-256 verification, `.git/` stripping & zip/tar bomb extraction limits, ignores remote `.ai-sec-gate.toml`, refuses `--prove`, `--with-clippy`, and `--with-deps-audit`. |
| `--prove` / `ai-sec-gate prove` | **Local trusted repos only** | Intentionally executes target repository pre-commit hooks inside a temporary clone (`core.symlinks=false`, `core.fsmonitor=false`, strict probe path confinement). Always refused on remote targets. |
| `--with-clippy` | **Local trusted repos only** | Invokes `cargo clippy`, which compiles and executes target `build.rs` scripts and procedural macros. Always refused on remote targets. |
| `--with-deps-audit` | **Local trusted repos only** | Invokes ecosystem dependency auditors (`uv pip freeze` + `pip-audit`, `npm`/`pnpm`/`yarn audit`, `cargo audit`, `govulncheck`), which can load local `.venv` interpreters, package-manager configs, or toolchains. Always refused on remote targets. |

## Verification & Supply-Chain Integrity

- **Zero runtime dependencies** (Python standard library only).
- **Adversarial self-security test suite** (`tests/test_self_security.py`) covering all 7 trust boundaries (CLI, network/SSRF/DNS rebinding, archive bombs & `.git/` injection, symlink/path confinement, config allowlisting, active prover isolation, and terminal/Markdown/Actions output sanitization).
- **SHA-pinned CI workflows** (`POSTURE-CI-SHA`) and **OIDC Trusted Publishing** to PyPI without long-lived release tokens.
