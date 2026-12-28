# Changelog

All notable changes to `ctxfw` are documented in this file. The project adheres to semantic versioning (`MAJOR.MINOR.PATCH`).

## [4.3.0] - 2026-12-28

Full release notes: [`docs/RELEASE_NOTES_v4.3.0.md`](docs/RELEASE_NOTES_v4.3.0.md)

### Added
- Seven-command CLI (`pack`, `scan`, `check`, `setup`, `doctor`, `serve`, `stats`) plus `config` and `license`; all previous command names remain as aliases.
- `ctxfw scan` (file or stdin): prompt-injection, role-override, and hidden-Unicode screening with `--json`, `--sarif` (SARIF 2.1.0), and `--strip`.
- `--json` on `doctor`, `check ledger`, and report commands; `--sarif` on `scan`, `check spec`, and `check diff`.
- `ctxfw setup --dry-run`, `--all`, and `detect_only` previews; foreign pre-commit hooks are backed up before being replaced.
- `query_audit_ledger` accepts `latest: true`; `evaluate_patch` and friends return `session_id` in `structuredContent`.
- Spec sieve reports `spec_content_sha256` and a four-row scorecard.

### Changed
- `ctxfw pack` no longer overwrites the clipboard by default (`--copy` opts in), auto-detects the project root (never `$HOME` or an ancestor), and picks Markdown fence languages by file extension.
- `ctxfw gate` / `ctxfw check diff` is a free local gate in static-only mode unless test results are supplied; only `--github-summary` and `--team-merge` require a Team license (`$249 USD/month`).
- License revocation checks are offline by default (`CTXFW_ONLINE_REVOCATION_CHECK=1` opts in).
- `ctxfw doctor` is read-only and no longer writes a synthetic session; roast banners are off by default and honor `NO_COLOR` and non-TTY output.
- MCP `tools/list` payload slimmed below 6.5 KB with annotations, `outputSchema`, and enum bounds; `prune_file` rejects unknown `depth` / `language` values.
- Proxy guidance: `ANTHROPIC_BASE_URL="http://localhost:8765"` (no `/v1` suffix); optional proxy dependencies are imported lazily; default port `8765` everywhere.
- Dashboard is fully offline (no external fonts, English UI); installer banners and agent directives are in English.

### Fixed
- Windows service health check no longer needs `httpx`; Linux `systemd` uninstall implemented; macOS `launchd` reports an explicit unsupported message.
- `action.yml` diff-range quoting and `--diff` wiring; pinned `ctxfw-version` to `4.3.0`.
- `install.sh` no longer posts lead data and backs up Claude config before mutation.

### Security
- Spec sieve rejects keyword stuffing: negatives must be real sentences, and bounds, FSM, error taxonomy, and proof sections need evidence, not keywords.
- `ctxfw check ledger` fails closed on a missing or mismatched `.tracekit.anchor`.
- Release attestation `manifest_hash: 4ce67bc167260ac9647af6e541272502fc1588fa8b0e44924cd2bbf24d721fbc`; OWASP hardening hashes preserved.

### Verification
- Offline suite: `787/787` tests passing (`tests/test_ux_overhaul_v43.py` adds the contract tests for this release).

## [4.2.3] - 2026-12-02

Full release notes: [`docs/RELEASE_NOTES_v4.2.3.md`](docs/RELEASE_NOTES_v4.2.3.md)

### Security (`OWASP Top 10 / ASVS v4.0.3 / LLM Top 10 Core Hardening`)
- **Proxy, Control Plane Auth & Dual-Stack SSRF Guard (`ctxfw.proxy`, `ctxfw.security.ssrf_guard`, `ctxfw.storage.telemetry`):** Changed default `--host` from `0.0.0.0` to `127.0.0.1`; replaced unauthenticated `X-Context-Firewall-Bypass` with dual-factor operator auth (`CTXFW_ALLOW_BYPASS=1` + constant-time `hmac.compare_digest` against `CTXFW_ADMIN_TOKEN` + audit logging, stripping admin headers upstream); protected `/api/telemetry/{push,stats,export}` and `/dashboard` when `CTXFW_ADMIN_TOKEN` is set or bound outside loopback; enforced dual-stack SSRF validation (`is_loopback` evaluated before `is_reserved` for `::1`) across `UPSTREAM_BASE_URL`, `ANTHROPIC_UPSTREAM_BASE_URL`, and `CTXFW_TELEMETRY_ENDPOINT`; added strict `CTXFW_PROXY_FAIL_CLOSED=1` mode (`503`/`422`); migrated `usd_avoided` to `Decimal` (`ROUND_HALF_EVEN`).
- **OS Command Injection Remediation (`ctxfw.service`):** Eliminated all `12` `subprocess.run(..., shell=True)` calls across `WindowsServiceManager`, `SystemdServiceManager`, and `DetachedDaemonManager` in favor of explicit `argv` lists (`shell=False`) and strict `validate_exe_path` validation.
- **FinOps Supply-Chain & Revocation Integrity (`ctxfw.finops`, `ctxfw.cli`):** Enforced HTTPS-only `ssrf_guard`, explicit response caps (`1 MiB` model matrix, `64 KiB` revocations), pinned RSA-2048 SHA-256 signature verification prior to atomic `model_matrix.json` writes, fail-closed SSRF error propagation in `fetch_revoked_license_ids`, and non-zero exit code on rejected `ctxfw config sync-models`.
- **MCP Stdio Framing & Method Policy (`ctxfw.mcp`):** Bounded `Content-Length` to `[1, 262144]` bytes before reading `stdin` (`-32600`) and blocked `sampling/*` and `elicitation/*` methods (`-32003` + sealed `TraceKit` security block).
- **SARA Fail-Closed Sanitizer & Multi-Tenant Cache Isolation (`ctxfw.sara.lexical`, `ctxfw.storage.cache`):** Changed `LexicalSanitizer.sanitize` default to `reject_null_bytes=True`; added zero-FP detectors for hidden CSS (`display:none`, `font-size:0`, `opacity:0`), directive HTML comments, extended French `ignorez...` overrides, and cloud metadata / `.env` scavenging; added optional `tenant_id`, `project_id`, and `acl_scope` parameters to `LocalSemanticCache.generate_key()`.

### Verification & Test Isolation
- Added `SPEC.axioms.md` Appendix M (`manifest_hash: ba986ce587710bf2028b112340c229f639fd2fbcb6be7751ac96b4dfe623ad19`, `ACI: 1.0000`) and `70` defensive OWASP unit tests (`tests/test_owasp_hardening_core.py`), expanding verified offline coverage to `743/743` passing tests.
- Isolated `Path.home()`, `HOME`, `USERPROFILE`, and `APPDATA` in CLI `--global` init tests (`tests/test_cli_init.py`, `tests/test_installer_and_doctor.py`) so `pytest` never mutates real host IDE MCP configs.

## [4.2.2] - 2026-11-25

Full release notes: [`docs/RELEASE_NOTES_v4.2.2.md`](docs/RELEASE_NOTES_v4.2.2.md) · Case study: [`docs/case-studies/redteam-mcp-defense-2026-11-25.md`](docs/case-studies/redteam-mcp-defense-2026-11-25.md)

### Security (`ctxfw.mcp_guard` & `MCPServer`)
- Added opt-in deterministic token-bucket burst protection (`ctxfw_mcp_burst_guard_v1`, `manifest_hash: f1329ba99a93db6abeaa6f185ce40327ce2260c53f29ef770477ff1bf22a2546`): `McpRateLimitPolicyDTO` (bounded fields + fail-closed `from_env()`), `McpBurstRateLimiter` (exact scaled integer math + `Decimal("0.0001")`, injectable `Clock` with fail-closed regression clamp, bounded LRU client map `[16, 4096]`), and Zero-Knowledge SHA-256 `client_key_hash` enforcement (`derive_client_key_hash`).
- Added append-only SQLite WAL audit table `rate_limit_audit_logs` protected by `MCG_INV_10` immutability triggers (`record_rate_limit_rejection`, `list_rate_limit_audits`) recording Class 3 `ErrorClass.BUSINESS` / `ERR_RATE_LIMIT_EXCEEDED` blocks and sealed `TraceKit` events with zero raw IP persistence.
- Integrated optional `rate_limit_policy` and `rate_limit_clock` kwargs cleanly into `MCPServer.__init__` and pre-execution gating in `handle_tools_call`, preserving `100%` backward compatibility with `v4.2.1` and `ctxfw-enterprise v1.0.1+`.

### Documentation, Specs & Verification
- Added `SPEC.axioms.md` Appendix L (`78` negative invariants, `ACI: 1.0000`) and `specs/mcp_burst_guard.spec.md`.
- Published verified bilingual live production red-team case study (`docs/case-studies/redteam-mcp-defense-2026-11-25.md` & `.es.md`) documenting `571` live requests (`$0.0000` LLM spend, `38` `SARA` interventions) and coordinated `ctxfw v4.2.2` + `ctxfw-enterprise v1.0.2` hardening.
- Expanded verified suite to `673/673` tests (`tests/test_mcp_burst_guard.py`) with `ALLOW_MERGE` across all modified modules.

## [4.2.1] - 2026-11-17

Full release notes: [`docs/RELEASE_NOTES_v4.2.1.md`](docs/RELEASE_NOTES_v4.2.1.md)

### Security & Precision (`ctxfw.sara`)
- Added [`SARA-RegDoc-60`](docs/benchmarks/REGULATORY_LEGAL_OCR_BENCHMARK.md) offline Spanish regulatory/financial noisy OCR benchmark (`30/30` TP, `30/30` TN, `100.00%` Recall, `0.00%` FPR, `-62.52%` OCR noise reduction via `normalize_regulatory_ocr_text`).
- Fixed Red-Team neutralization leaks in `LexicalSanitizer.neutralize()` under `STRIP_COMMANDS`: full directive-line trimming, 1:1 `fold_confusables(cleaned)` span projection for homoglyph-spoofed role blocks/lines, and bounded `1..4`-round URL-encoded path cleanup without collateral `%20` false positives.
- Expanded `_ENCODED_PATH_HINT_RE` (`%[0-9a-fA-F]{2}`) and `_iter_path_candidates` to catch single-hex ASCII escapes (`/%65tc/passwd`, `/.%65nv`) and nested `1..4`-round `%XX` encodings with exact `(raw_start, raw_end)` spans.
- Closed direct rule/policy/guideline override bypasses across `ES/EN/FR/DE/PT`, hardened `is_declarative_legal_repeal` (`[-128:start]` + `[end:end+180]`), and enabled `fold_confusables(cmd_scan_text)` shell detection (`rm`, `sh`, `bash`, `cat`, `curl`, `env`).
- Completed lowercase/uppercase Cyrillic and Greek confusable mappings and structured `ID <folio>` / `/2026/0451` / passive metadata header disambiguation with zero benchmark literal gaming.

### CI, Packaging & Hygiene
- Enforced pure `LF` (`\n`) generation across benchmark and pytest report writers (`tests/conftest.py`, `benchmarks/run_regulatory_ocr_benchmark.py`) and updated `.gitattributes`.
- Fixed working-directory sensitivity in `tests/test_ci_gatekeeper.py` so `pytest` passes reliably when invoked outside the repository root.
- Added `SPEC.axioms.md` Appendix K (`manifest_hash: 0d461122028fae32834105661bd6ef929a773e98766e8ebac9a97bc674c786fa`).
- Expanded test suite to `667/667` passing tests and rebuilt clean PyPI/standalone distribution artifacts.

## [4.2.0] - 2026-11-16

Full release notes: [`docs/RELEASE_NOTES_v4.2.0.md`](docs/RELEASE_NOTES_v4.2.0.md)

### Added & Hardened
- Wave 2 Blocks A–E: `ctxfw.mcp_guard` SHA-256 tool pinning, OS symlink/junction confinement, `PoC-1/2/3` dynamic containment, Gate `0d` `ToolCapabilityProfile` anti-laundering, `PASAC` 6-layer assurance gate, `TaskAuth` DPoP anti-replay + monotonic epoch freshness (`#28`), `Cadence AIMD` scheduler, `TraceLite` `-82.43%` trace reduction (`#12`) + rollback snapshot cache invalidation (`#17`), backward-BFS multi-hop causal `Provenance` (`#31`), and 7-language + intra-token confusable hygiene (`#13`).
- Windows piped UTF-8 `stdio` reconfiguration for `ctxfw mcp` and standalone PyInstaller packaging bundling all `19` `.sql`/`.json` assets.

## [4.1.1] - 2026-10-28

- Official Anthropic MCP Registry integration (`io.github.heuristicolab/ctxfw`), `server.json` validation, and PyPI ownership attestation (`529/529` tests).

## [4.1.0] - 2026-10-22

Full release notes: [`docs/RELEASE_NOTES_v4.1.0.md`](docs/RELEASE_NOTES_v4.1.0.md)

- FinOps CLI reporting (`ctxfw report --share`, `--team-merge`), `ctxfw license` offline RSA-2048 squad activation, and `ctxfw gate` CI pull request verifier.

## [4.0.0] - 2026-10-15

Full release notes: [`docs/RELEASE_NOTES_v4.0.0.md`](docs/RELEASE_NOTES_v4.0.0.md)

- Sovereign Pentad architecture: `TraceKit` SHA-256 WAL ledger (`283`-byte blocks), `TokenCast` integer circuit breaker, `RulesCompiler`, `SARA` Action Induction Firewall, and `SWE-Gate` verifier.

## [3.6.0] - [3.9.1]

See archived release dossiers:
- [`docs/RELEASE_NOTES_v3.9.1.md`](docs/RELEASE_NOTES_v3.9.1.md)
- [`docs/RELEASE_NOTES_v3.9.0.md`](docs/RELEASE_NOTES_v3.9.0.md)
- [`docs/RELEASE_NOTES_v3.8.0.md`](docs/RELEASE_NOTES_v3.8.0.md)
- [`docs/RELEASE_NOTES_v3.7.1.md`](docs/RELEASE_NOTES_v3.7.1.md)
- [`docs/RELEASE_NOTES_v3.6.0.md`](docs/RELEASE_NOTES_v3.6.0.md)
