# Compliance & Framework Crosswalk

> Auto-generated deterministically from `src/ai_sec_gate/rules.toml` via `ai-sec-gate compliance --write COMPLIANCE.md`. Do not hand-edit.

- **Semantic Rules:** 68
- **Repository Posture Gates:** 5
- **OWASP / Language Categories Mapped:** 12
- **NIST AI RMF 1.0 Subcategories Covered:** 7 (GOVERN 1.7, GOVERN 6.1, MANAGE 2.2, MANAGE 4.1, MAP 1.5, MEASURE 2.5, MEASURE 2.7)

## 1. Framework Coverage Summary

| OWASP / Security Category | NIST AI RMF 1.0 | Rules | Rule IDs |
| :--- | :--- | :---: | :--- |
| OWASP A01:2021 Broken Access Control | `MEASURE 2.7`, `MANAGE 2.2` | 6 | `CFG-IAM-001`, `GO-PATH-001`, `JS-PATH-001`, `PY-ARCHIVE-001`, `PY-ENV-001`, `PY-PATH-001` |
| OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | 15 | `GO-AUTH-004`, `GO-CRYPTO-001`, `JS-AUTH-004`, `JS-CRYPTO-001`, `JS-CRYPTO-002`, `JS-RAND-001`, `JS-TLS-001`, `PY-AUTH-004`, `PY-CRYPTO-001`, `PY-CRYPTO-002`, `PY-CRYPTO-003`, `RS-AUTH-004`, `RS-CRYPTO-001`, `RS-CRYPTO-002`, `RS-TLS-001` |
| OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | 13 | `CFG-MAKE-001`, `CI-INJECT-001`, `GO-EXEC-001`, `GO-SQL-001`, `JS-EXEC-001`, `JS-URL-001`, `JS-XSS-001`, `PY-EXEC-001`, `PY-EXEC-002`, `PY-SQL-001`, `PY-SSTI-001`, `PY-URL-001`, `RS-EXEC-001` |
| OWASP A04:2021 Insecure Design | `MAP 1.5`, `MEASURE 2.5` | 2 | `PY-TEMP-001`, `PY-TOCTOU-001` |
| OWASP A05:2021 Security Misconfiguration | `GOVERN 1.7`, `MEASURE 2.7` | 7 | `CI-PERM-001`, `GO-TLS-001`, `JS-NET-001`, `PY-NET-001`, `PY-TLS-001`, `SEC-SCOPE-001`, `SEC-SUPPRESS-001` |
| OWASP A06:2021 Vulnerable & Outdated Components | `GOVERN 6.1`, `MEASURE 2.5` | 4 | `GO-DEP-001`, `JS-DOS-001`, `PY-DOS-001`, `RS-DOS-001` |
| OWASP A07:2021 Identification & Authentication Failures | `MEASURE 2.7`, `MANAGE 2.2` | 6 | `GO-CRED-001`, `JS-AUTH-005`, `JS-CRED-001`, `MCP-SECRET-001`, `PY-AUTH-005`, `PY-CRED-001` |
| OWASP A08:2021 Software & Data Integrity Failures | `GOVERN 6.1`, `MEASURE 2.7` | 8 | `CFG-GIT-001`, `CFG-YARN-001`, `JS-SUPPLY-001`, `PY-AI-002`, `PY-DESER-001`, `PY-SETUP-001`, `RS-BUILD-001`, `RS-SUPPLY-001` |
| OWASP A10:2021 Server-Side Request Forgery (SSRF) | `MEASURE 2.7`, `MANAGE 2.2` | 3 | `PY-SSRF-001`, `PY-SSRF-002`, `PY-SSRF-003` |
| OWASP LLM01:2025 Prompt Injection | `MEASURE 2.7`, `MANAGE 2.2` | 1 | `SEC-UNICODE-001` |
| OWASP LLM03:2025 Supply Chain | `GOVERN 6.1`, `MAP 1.5`, `MANAGE 2.2` | 2 | `MCP-SUPPLY-001`, `PY-AI-001` |
| Rust Soundness & Memory Safety | `MEASURE 2.5`, `MANAGE 4.1` | 1 | `RS-UNSAFE-001` |

## 2. Repository Posture & Supply-Chain Gates

| Posture Check | NIST AI RMF 1.0 | Control |
| :--- | :--- | :--- |
| `POSTURE-ENV` | `GOVERN 1.7`, `MANAGE 2.2` | Keep `.env` Secrets Out of Git |
| `POSTURE-SECRETS` | `GOVERN 1.7`, `MEASURE 2.7` | Enable Automated Secret Scanning in Pre-Commit |
| `POSTURE-SAST` | `MEASURE 2.5`, `MEASURE 2.7` | Enable Static Application Security Testing (SAST) |
| `POSTURE-CI-SHA` | `GOVERN 6.1`, `MANAGE 2.2` | Pin All GitHub Actions to Immutable 40-Char Commit SHAs |
| `POSTURE-DEP-AUDIT` | `GOVERN 6.1`, `MANAGE 4.1` | Add Automated Dependency CVE Auditing in CI |

## 3. Complete Rule Crosswalk

| Rule ID | CWE | OWASP Category | NIST AI RMF 1.0 | Title |
| :--- | :--- | :--- | :--- | :--- |
| `CFG-GIT-001` | `CWE-78` | OWASP A08:2021 Software & Data Integrity Failures | `GOVERN 6.1`, `MEASURE 2.7` | Malicious Git Config or Hook Execution (`fsmonitor` / `sshCommand` / `alias`) |
| `CFG-IAM-001` | `CWE-250` | OWASP A01:2021 Broken Access Control | `MEASURE 2.7`, `MANAGE 2.2` | Over-Scoped Wildcard IAM Policy or Kubernetes RBAC Permission |
| `CFG-MAKE-001` | `CWE-78` | OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | Makefile Data-to-Code / Untrusted Shell Escalation |
| `CFG-YARN-001` | `CWE-829` | OWASP A08:2021 Software & Data Integrity Failures | `GOVERN 6.1`, `MEASURE 2.7` | Unsafe Yarn / Package-Manager Config or Lifecycle Hook RCE |
| `CI-INJECT-001` | `CWE-78` | OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | GitHub Actions Workflow Script Injection (`${{ ... }}` in `run:`) |
| `CI-PERM-001` | `CWE-250` | OWASP A05:2021 Security Misconfiguration | `GOVERN 1.7`, `MEASURE 2.7` | Overprivileged GitHub Actions Token Permissions (`write-all` / PR Write Scope) |
| `GO-AUTH-004` | `CWE-208` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | Timing-Unsafe Secret Comparison in Go (`==` / `!=`) |
| `GO-CRED-001` | `CWE-798` | OWASP A07:2021 Identification & Authentication Failures | `MEASURE 2.7`, `MANAGE 2.2` | Hardcoded Secret Fallback in Go (`os.Getenv`) |
| `GO-CRYPTO-001` | `CWE-328` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | Broken Cryptographic Hash in Go (`crypto/md5` / `crypto/sha1`) |
| `GO-DEP-001` | `CWE-1104` | OWASP A06:2021 Vulnerable & Outdated Components | `GOVERN 6.1`, `MEASURE 2.5` | Known Go Module Vulnerability (`govulncheck`) |
| `GO-EXEC-001` | `CWE-78` | OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | Shell Command Injection in Go (`exec.Command("sh", "-c", ...)`) |
| `GO-PATH-001` | `CWE-22` | OWASP A01:2021 Broken Access Control | `MEASURE 2.7`, `MANAGE 2.2` | Unguarded `filepath.Join` Path Traversal in Go |
| `GO-SQL-001` | `CWE-89` | OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | SQL Injection in Go (`fmt.Sprintf` / Concatenation) |
| `GO-TLS-001` | `CWE-295` | OWASP A05:2021 Security Misconfiguration | `GOVERN 1.7`, `MEASURE 2.7` | TLS Verification Bypass in Go (`InsecureSkipVerify: true`) |
| `JS-AUTH-004` | `CWE-208` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | Timing-Unsafe Secret Comparison in JS/TS (`===`) |
| `JS-AUTH-005` | `CWE-347` | OWASP A07:2021 Identification & Authentication Failures | `MEASURE 2.7`, `MANAGE 2.2` | JWT Verification Disabled or `alg: none` Allowed in JS/TS |
| `JS-CRED-001` | `CWE-798` | OWASP A07:2021 Identification & Authentication Failures | `MEASURE 2.7`, `MANAGE 2.2` | Hardcoded Secret Fallback in JS/TS |
| `JS-CRYPTO-001` | `CWE-328` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | Broken Hash Algorithm in JS/TS (MD4 / MD5 / SHA-1) |
| `JS-CRYPTO-002` | `CWE-916` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | Fast Hash Applied to Password Material in JS/TS |
| `JS-DOS-001` | `CWE-1333` | OWASP A06:2021 Vulnerable & Outdated Components | `GOVERN 6.1`, `MEASURE 2.5` | Regular Expression Denial of Service (ReDoS) in JS/TS |
| `JS-EXEC-001` | `CWE-78` | OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | Unsafe Dynamic Code or Shell Command Execution in JS/TS |
| `JS-NET-001` | `CWE-942` | OWASP A05:2021 Security Misconfiguration | `GOVERN 1.7`, `MEASURE 2.7` | Credentialed Wildcard CORS in JS/TS |
| `JS-PATH-001` | `CWE-22` | OWASP A01:2021 Broken Access Control | `MEASURE 2.7`, `MANAGE 2.2` | Unguarded Path Join / Traversal in JS/TS |
| `JS-RAND-001` | `CWE-338` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | Non-Cryptographic `Math.random()` Used for Security Material |
| `JS-SUPPLY-001` | `CWE-829` | OWASP A08:2021 Software & Data Integrity Failures | `GOVERN 6.1`, `MEASURE 2.7` | Missing JS/TS Dependency Lockfile |
| `JS-TLS-001` | `CWE-295` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | TLS Certificate Validation Disabled in JS/TS |
| `JS-URL-001` | `CWE-20` | OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | Incomplete URL Substring Sanitization in JS/TS (`.includes('domain.tld')`) |
| `JS-XSS-001` | `CWE-79` | OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | Unsafe HTML Injection Sink (`innerHTML` / `dangerouslySetInnerHTML`) |
| `MCP-SECRET-001` | `CWE-798` | OWASP A07:2021 Identification & Authentication Failures | `MEASURE 2.7`, `MANAGE 2.2` | Hardcoded Secret in MCP Configuration |
| `MCP-SUPPLY-001` | `CWE-829` | OWASP LLM03:2025 Supply Chain | `GOVERN 6.1`, `MAP 1.5`, `MANAGE 2.2` | Unpinned or Unencrypted MCP Server Supply Chain |
| `PY-AI-001` | `CWE-829` | OWASP LLM03:2025 Supply Chain | `GOVERN 6.1`, `MAP 1.5`, `MANAGE 2.2` | Unpinned `trust_remote_code=True` Model Loading |
| `PY-AI-002` | `CWE-502` | OWASP A08:2021 Software & Data Integrity Failures | `GOVERN 6.1`, `MEASURE 2.7` | Unsafe Pickle / Model Deserialization |
| `PY-ARCHIVE-001` | `CWE-22` | OWASP A01:2021 Broken Access Control | `MEASURE 2.7`, `MANAGE 2.2` | Unsafe Archive Extraction / Zip-Tar Slip (`extractall` / `extract` / `unpack_archive`) |
| `PY-AUTH-004` | `CWE-208` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | Timing-Unsafe Secret or Digest Comparison (`==`) |
| `PY-AUTH-005` | `CWE-347` | OWASP A07:2021 Identification & Authentication Failures | `MEASURE 2.7`, `MANAGE 2.2` | JWT Signature Verification Bypass |
| `PY-CRED-001` | `CWE-798` | OWASP A07:2021 Identification & Authentication Failures | `MEASURE 2.7`, `MANAGE 2.2` | Hardcoded Secret Fallback or Literal Credential |
| `PY-CRYPTO-001` | `CWE-328` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | Broken Cryptographic Hash (MD4 / MD5 / SHA-1) |
| `PY-CRYPTO-002` | `CWE-916` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | Fast Hash or Weak KDF Applied to Password Material |
| `PY-CRYPTO-003` | `CWE-327` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | Homegrown Toy Cipher (Caesar / XOR / Shift) |
| `PY-DESER-001` | `CWE-502` | OWASP A08:2021 Software & Data Integrity Failures | `GOVERN 6.1`, `MEASURE 2.7` | Unsafe YAML Deserialization (`yaml.load` / `yaml.unsafe_load`) |
| `PY-DOS-001` | `CWE-1333` | OWASP A06:2021 Vulnerable & Outdated Components | `GOVERN 6.1`, `MEASURE 2.5` | Regular Expression Denial of Service (ReDoS) |
| `PY-ENV-001` | `CWE-200` | OWASP A01:2021 Broken Access Control | `MEASURE 2.7`, `MANAGE 2.2` | Full `os.environ` Inheritance in Subprocesses |
| `PY-EXEC-001` | `CWE-78` | OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | Dynamic Shell or Code Injection (`eval`/`exec`/`shell=True`) |
| `PY-EXEC-002` | `CWE-94` | OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | Dynamic Module Import or Unsafe FFI Execution (`importlib` / `ctypes`) |
| `PY-NET-001` | `CWE-942` | OWASP A05:2021 Security Misconfiguration | `GOVERN 1.7`, `MEASURE 2.7` | Credentialed Wildcard CORS (`*` + `allow_credentials=True`) |
| `PY-PATH-001` | `CWE-22` | OWASP A01:2021 Broken Access Control | `MEASURE 2.7`, `MANAGE 2.2` | Unguarded Path Join / Path Traversal (`os.path.join` or `Path / untrusted`) |
| `PY-SETUP-001` | `CWE-94` | OWASP A08:2021 Software & Data Integrity Failures | `GOVERN 6.1`, `MEASURE 2.7` | Unsafe Packaging Code Execution in `setup.py` |
| `PY-SQL-001` | `CWE-89` | OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | SQL Injection via Dynamic Query Formatting |
| `PY-SSRF-001` | `CWE-918` | OWASP A10:2021 Server-Side Request Forgery (SSRF) | `MEASURE 2.7`, `MANAGE 2.2` | Potential Server-Side Request Forgery (SSRF) |
| `PY-SSRF-002` | `CWE-367` | OWASP A10:2021 Server-Side Request Forgery (SSRF) | `MEASURE 2.7`, `MANAGE 2.2` | DNS-Rebinding TOCTOU Before Re-Resolving HTTP Client |
| `PY-SSRF-003` | `CWE-918` | OWASP A10:2021 Server-Side Request Forgery (SSRF) | `MEASURE 2.7`, `MANAGE 2.2` | HTTP Redirect-Chain Host or Scheme Bypass |
| `PY-SSTI-001` | `CWE-94` | OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | Server-Side Template Injection & Unescaped Jinja2 Environment |
| `PY-TEMP-001` | `CWE-377` | OWASP A04:2021 Insecure Design | `MAP 1.5`, `MEASURE 2.5` | Insecure Temporary File Creation (`tempfile.mktemp`) |
| `PY-TLS-001` | `CWE-295` | OWASP A05:2021 Security Misconfiguration | `GOVERN 1.7`, `MEASURE 2.7` | TLS Certificate Verification Disabled in Python |
| `PY-TOCTOU-001` | `CWE-367` | OWASP A04:2021 Insecure Design | `MAP 1.5`, `MEASURE 2.5` | Symlink-Swap File Check-Then-Use Race (TOCTOU) |
| `PY-URL-001` | `CWE-20` | OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | Incomplete URL Substring Sanitization (`'domain.tld' in url`) |
| `RS-AUTH-004` | `CWE-208` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | Timing-Unsafe Secret Comparison in Rust (`==`) |
| `RS-BUILD-001` | `CWE-78` | OWASP A08:2021 Software & Data Integrity Failures | `GOVERN 6.1`, `MEASURE 2.7` | Unsafe Cargo `build.rs` Execution, Network Access, or Credential Read |
| `RS-CRYPTO-001` | `CWE-328` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | Broken Hash Algorithm in Rust (MD4 / MD5 / SHA-1) |
| `RS-CRYPTO-002` | `CWE-916` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | Fast Hash Applied to Password Material in Rust |
| `RS-DOS-001` | `CWE-1333` | OWASP A06:2021 Vulnerable & Outdated Components | `GOVERN 6.1`, `MEASURE 2.5` | Backtracking Regex ReDoS in Rust (`fancy-regex` / `pcre2`) |
| `RS-EXEC-001` | `CWE-78` | OWASP A03:2021 Injection | `MEASURE 2.7`, `MANAGE 2.2` | Rust Shell Command Invocation (`sh -c` / `cmd /C`) |
| `RS-SUPPLY-001` | `CWE-829` | OWASP A08:2021 Software & Data Integrity Failures | `GOVERN 6.1`, `MEASURE 2.7` | Unpinned Rust Dependency or Missing `Cargo.lock` |
| `RS-TLS-001` | `CWE-295` | OWASP A02:2021 Cryptographic Failures | `MEASURE 2.7`, `MANAGE 2.2` | TLS Certificate Verification Disabled in Rust |
| `RS-UNSAFE-001` | `CWE-787` | Rust Soundness & Memory Safety | `MEASURE 2.5`, `MANAGE 4.1` | Undocumented Rust `unsafe` Block (Missing `// SAFETY:` Invariant) |
| `SEC-SCOPE-001` | `CWE-693` | OWASP A05:2021 Security Misconfiguration | `GOVERN 1.7`, `MEASURE 2.7` | Scanner Scope Blind Spot (`exclude` / `ignore_dirs` Tampering) |
| `SEC-SUPPRESS-001` | `CWE-693` | OWASP A05:2021 Security Misconfiguration | `GOVERN 1.7`, `MEASURE 2.7` | Inline Security-Lint Suppression (`noqa` Security / `nosec` / `eslint-disable`) |
| `SEC-UNICODE-001` | `CWE-116` | OWASP LLM01:2025 Prompt Injection | `MEASURE 2.7`, `MANAGE 2.2` | Invisible Unicode or Trojan Source Control Characters |
