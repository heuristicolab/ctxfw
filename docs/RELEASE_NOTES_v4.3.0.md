# ctxfw v4.3.0 Release Notes (2026-12-28)

`v4.3.0` is a usability and integrity release. It does not add new detection engines; it makes the existing ones easier to trust, install, and script. Version bump `4.2.3` -> `4.3.0` (SemVer MINOR) because the advertised MCP tool schema changed.

## Highlights

1. **Seven commands.** `pack`, `scan`, `check`, `setup`, `doctor`, `serve`, `stats`, plus `config` and `license`. Every previous name (`init`, `install`, `mcp`, `proxy`, `service`, `ci`, `gate`, `spec`, `trace`, `audit`, `benchmark`, `report`) still works. Bare `ctxfw` prints a short quickstart and exits `0`.
2. **`ctxfw scan`.** Screen a file or stdin for prompt-injection directives, role overrides, and hidden Unicode. Exit `1` on findings, `--json` / `--sarif` for pipelines, `--strip` to print neutralized text.
3. **Safer defaults.** `ctxfw pack` leaves the clipboard alone unless `--copy` is passed and auto-detects the project root without ever choosing `$HOME`. `ctxfw doctor` is read-only. The roast banner is off by default and respects `NO_COLOR` and non-TTY output.
4. **Free local diff gate.** `ctxfw gate` / `ctxfw check diff` runs offline under Apache-2.0 in static-only mode (no fabricated test results). Only `--github-summary` and `--team-merge` need a Team license (`$249 USD/month`, up to 15 developers).
5. **Offline by default.** License revocation checks make no network call unless `CTXFW_ONLINE_REVOCATION_CHECK=1`. The dashboard loads no external fonts or scripts.
6. **Slim MCP surface.** Still exactly five tools. The `tools/list` payload is under 6.5 KB with annotations, a compact `outputSchema`, and enum / numeric bounds. `prune_file` rejects unknown `depth` / `language` values. `query_audit_ledger` accepts `latest: true`.
7. **Harder spec sieve.** Negative invariants must be real RFC 2119 sentences (`never`, `shall never`, `must never`, `shall not`, `must not`; at least 4 words). Bounds, FSM, error taxonomy, and proof sections need evidence, not keywords. Results include a content SHA-256.

## Upgrade Notes

- Proxy clients: set `ANTHROPIC_BASE_URL="http://localhost:8765"` (no `/v1`). `OPENAI_BASE_URL` keeps `/v1`.
- MCP hosts that pin tool schemas will see the `4.3.0` server as a new built-in version; the built-in upgrade path in `mcp_guard` accepts it. Run `ctxfw doctor` after upgrading.
- Automation that parsed `ctxfw audit` text should switch to `--json`.

## Scope and Honest Boundaries

- Static-only `check diff` inspects Python diffs; non-Python files are reported as skipped (`--fail-on-unsupported` makes that an error).
- `scan` is deterministic lexical screening, not an LLM judge. Exploit fixtures in test suites can trigger findings; allowlist or baseline them.
- AST compaction is syntactic and does not replace cross-file type checking.

## Verification

- Offline suite: `787/787` tests passing, including `tests/test_ux_overhaul_v43.py`, `tests/test_owasp_hardening_core.py`, and `tests/test_docs_parity.py`.
- Attestation: `manifest_hash: 4ce67bc167260ac9647af6e541272502fc1588fa8b0e44924cd2bbf24d721fbc` (`ACI: 1.0000`).
