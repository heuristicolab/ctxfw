<!-- manifest_hash: ba986ce587710bf2028b112340c229f639fd2fbcb6be7751ac96b4dfe623ad19 -->
# CTXFW v4.2.3 Release Notes — OWASP Core Security Hardening

- **Release Date:** 2026-12-02
- **Formal Specification Seal (`TICKET-CTXFW-OWASP-HARDENING-2026`):** `VERIFIED` · `ACI: 1.0000` · `manifest_hash: ba986ce587710bf2028b112340c229f639fd2fbcb6be7751ac96b4dfe623ad19`
- **Axiom Specification Ledger:** [SPEC.axioms.md — Appendix M](../SPEC.axioms.md) (`86` negative invariants, `ACI: 1.0000`)
- **Automated Test Suite:** **`743 / 743` passing tests (`0` failed)** across Core, OWASP defensive tests (`tests/test_owasp_hardening_core.py`, `70` cases), `SARA`, `mcp_guard`, `PASAC`, `TaskAuth`, `Cadence`, `TraceLite`, `Provenance`, and docs parity.
- **Standards Alignment:** OWASP Top 10 (2021), OWASP ASVS v4.0.3, OWASP LLM Top 10 (2025), and CWE (`CWE-20`, `CWE-78`, `CWE-158`, `CWE-306`, `CWE-345`, `CWE-494`, `CWE-524`, `CWE-636`, `CWE-668`, `CWE-770`, `CWE-778`, `CWE-918`).

---

## 1. What Changed in `ctxfw v4.2.3`

1. **Block 1 — Reverse Proxy, Control Plane Auth, Dual-Stack SSRF Guard & Exact FinOps Math (`CRITICAL`):**
   - Changed default `--host` in `ctxfw.proxy` from `0.0.0.0` to `127.0.0.1` (`CWE-668`).
   - Eliminated unauthenticated bypass via `X-Context-Firewall-Bypass` (`CWE-306`, `CWE-636`): operational bypass now requires both `CTXFW_ALLOW_BYPASS=1` and a constant-time `hmac.compare_digest` check of `X-Context-Firewall-Admin-Token` against `CTXFW_ADMIN_TOKEN`, with security audit logging and stripping of internal operator headers before upstream forwarding.
   - Protected Control Plane endpoints (`POST /api/telemetry/push`, `GET /api/telemetry/stats`, `GET /api/telemetry/export`, `GET /dashboard`) with constant-time Bearer/admin token enforcement whenever `CTXFW_ADMIN_TOKEN` is configured or the server listens outside loopback (`127.0.0.1` / `::1`).
   - Added shared dual-stack SSRF guard module **`ctxfw.security.ssrf_guard`** (`CWE-918`): enforces `https://` unless explicit `allow_loopback=True` targets loopback; rejects `file://`, embedded credentials, cloud metadata (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, `100.100.100.200`), private/link-local/obfuscated IPs, and unsafe redirects; evaluates `ip_obj.is_loopback` prior to `ip_obj.is_reserved` for dual-stack `::1` support on Windows and POSIX. Applied to `UPSTREAM_BASE_URL`, `ANTHROPIC_UPSTREAM_BASE_URL`, and `CTXFW_TELEMETRY_ENDPOINT`.
   - Added strict fail-closed inspection mode (`CTXFW_PROXY_FAIL_CLOSED=1`) returning HTTP `503`/`422` on inspection errors, and migrated `usd_avoided` calculation to exact `Decimal` quantization with `ROUND_HALF_EVEN`.

2. **Block 2 — OS Command Injection Elimination in Service Managers (`HIGH`, `CWE-78`):**
   - Removed all `12` `subprocess.run(..., shell=True)` invocations in `src/ctxfw/service.py` (`WindowsServiceManager`, `SystemdServiceManager`, `DetachedDaemonManager`), replacing them with explicit `argv` lists (`shell=False`) for `sc.exe`, `systemctl`, `tasklist`, and `taskkill`.
   - Added strict `validate_exe_path` validation rejecting NUL bytes, newlines, quotes, and shell metacharacters prior to building commands or systemd unit files.

3. **Block 3 — Cryptographic Integrity, Read Caps & SSRF Separation in FinOps/Licensing (`HIGH`, `CWE-345`, `CWE-494`, `CWE-918`):**
   - Applied `ssrf_guard` (`https://` only) and strict response byte caps (`1,048,576` bytes in `sync_model_matrix`, `65,536` bytes in `fetch_revoked_license_ids`).
   - Required pinned RSA-2048 SHA-256 (`EMSA-PKCS1-v1_5`) signature verification against `PUBLIC_MODULUS_N`/`PUBLIC_EXPONENT_E` before atomically writing `model_matrix.json`, failing closed without overwriting local catalogs on missing or invalid signatures.
   - Separated URL/SSRF validation errors (propagated fail-closed) from transient offline network errors in `fetch_revoked_license_ids` so malicious URLs never silently degrade to `set()`. Updated `ctxfw config sync-models` to return exit code `1` on rejected syncs.

4. **Block 4 — MCP Stdio Content-Length Bounds & Method Policy Gate (`MEDIUM`, `CWE-770`, `CWE-778`, `OWASP LLM10`):**
   - Validated `1 <= content_length <= 262144` before calling `sys.stdin.read(content_length)` in `MCPServer.run_stdio_loop()` (emitting JSON-RPC `-32600` without unbounded reads).
   - Added explicit policy block in `MCPServer.dispatch()` for `sampling/*` and `elicitation/*` methods returning JSON-RPC `-32003` (`SECURITY`) and sealing a `TraceKit` audit block without polluting `stdout`.

5. **Block 5 — Fail-Closed SARA Lexical Default, Indirect-Injection Coverage & Multi-Tenant Cache Isolation (`MEDIUM`, `CWE-20`, `CWE-158`, `CWE-524`, `OWASP LLM01/LLM02`):**
   - Changed `LexicalSanitizer.sanitize(raw, *, reject_null_bytes: bool = True)` default to fail-closed.
   - Expanded deterministic detection in `src/ctxfw/sara/lexical.py` to cover hidden CSS (`display:none`, `font-size:0`, `opacity:0`), directive HTML comments, extended French role-overrides (`ignorez...`), and cloud metadata / `.env` scavenging (`169.254.169.254`, `metadata.google.internal`) while preserving `0.0%` controlled false positives (`run_sara_security_benchmark.py`: `100.0%` recall, `0.0%` FPR).
   - Added optional `tenant_id`, `project_id`, and `acl_scope` parameters to `LocalSemanticCache.generate_key()` via canonical JSON hashing for multi-tenant isolation while preserving backward-compatible legacy keys when omitted.

---

## 2. Verification & CI Attestation

- **Offline Test Suite:** `743 / 743` passing across Python `3.10`, `3.11`, `3.12`, and `3.13`.
- **Hermetic Test Isolation:** Isolated `Path.home()`, `HOME`, `USERPROFILE`, and `APPDATA` in CLI `--global` init tests (`test_cli_init.py`, `test_installer_and_doctor.py`) so running `pytest` never mutates host IDE MCP configs.
- **Standalone Multiplatform Binaries:** Verified on `ubuntu-latest`, `macos-latest`, and `windows-latest`.
