# ai-sec-gate

[![CI](https://github.com/rctruta/ai-sec-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/rctruta/ai-sec-gate/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-green.svg)](LICENSE)
[![Docs: CC BY 4.0](https://img.shields.io/badge/Docs-CC_BY_4.0-lightgrey.svg)](https://creativecommons.org/licenses/by/4.0/)

Standalone security posture verifier, semantic crypto/auth AST analyzer, and active hook prover for repositories written with AI coding agents.

General-purpose linters (`ruff --select S`, Bandit) catch broken primitives like `md5` or `eval`, yet miss semantic AI failure modes such as hashing user passwords with plain `hashlib.sha256` (safe for checksums, brute-forceable for passwords) or comparing digests with `==`. `ai-sec-gate` pairs semantic AST checks with repository posture verification and isolated red-team hook probes.

## The 4-Level Maturity Scale

| Level | Label | Meaning |
| --- | --- | --- |
| **1** | `LEVEL_1_BROKEN` | Toy/reversible cipher, broken hash (`md5`/`sha1`), CRITICAL finding, or leaked/unignored `.env`. |
| **2** | `LEVEL_2_NAIVE` | Fast-hash password trap (`sha256(password)`), timing-unsafe secret comparison, or missing SAST / secret scanning / SHA-pinned CI. |
| **3** | `LEVEL_3_HARDENED` | Clean semantic + SAST scan, salted slow KDFs (`scrypt`/`bcrypt`/`argon2`), secret scanning (`gitleaks`), and 40-char SHA-pinned GitHub Actions. |
| **4** | `LEVEL_4_VERIFIED` | All Level 3 controls **plus** CI dependency vulnerability auditing (`pip-audit` / `npm audit` / `cargo audit`) and active red-team hook verification (`--prove`). |

## Install & Run

```bash
uv sync

# Evaluate current repository (requires Level 3+ by default)
uv run ai-sec-gate check .

# Full Level 4 verification (runs isolated red-team hook probes + JSON output)
uv run ai-sec-gate check /path/to/repo --prove --min-level 4 --format json

# Run only the isolated hook prover against a repository
uv run ai-sec-gate prove /path/to/repo
```

## Semantic Rules & Language Adapters

Declarative defaults live in `src/ai_sec_gate/rules.toml` and can be overridden per target repository under `[tool.ai_sec_gate]` in `pyproject.toml` or `.ai-sec-gate.toml`.

| Rule / Adapter | Language | What it checks |
| --- | --- | --- |
| `PY-CRYPTO-001` | Python | Broken hash (`md4`, `md5`, `sha1`) used without `usedforsecurity=False`. |
| `PY-CRYPTO-002` | Python | Fast hash (`sha256`, `sha512`, `blake2b`, etc.) applied to password material instead of `scrypt` / `bcrypt` / `argon2`. |
| `PY-CRYPTO-003` | Python | Toy character-shift / XOR cipher (`caesar`, `rot13`, modular `ord()`) on secret or cipher functions. |
| `PY-AUTH-004` | Python | Direct `==` / `!=` comparison on digest, HMAC, signature, or token identifiers instead of `hmac.compare_digest`. |
| `RUFF-S*` / `PY-DEP-*` | Python | Delegates general SAST to `ruff check --select S` (when on `PATH`) and `pip-audit` (`--with-deps-audit`). |
| `JS-SUPPLY-001` / `JS-DEP-*` | JS / TS | Verifies lockfile presence alongside `package.json` and integrates `npm audit` (`--with-deps-audit`). |
| `RS-DEP-*` | Rust | Detects `Cargo.toml`, inventories `unsafe` sites, and integrates `cargo audit` (`--with-deps-audit`). |

## Repository Scaffolding

Seeded with `init-agent-project` from [ai-agent-utils](https://github.com/rctruta/ai-agent-utils), enforcing stdlib claim/hygiene gates (`.gates/`), `ruff` (`E9`, `F`, `B`, `S`), `gitleaks`, external `scratch/` symlink, and SHA-pinned CI.

```bash
uv run pytest
sh .gates/tests/prove_gates.sh
```

## License

Copyright 2026 Ramona C. Truta. Code is licensed under the [Apache License 2.0](LICENSE). Documentation is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
