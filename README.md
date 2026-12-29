<!-- mcp-name: io.github.heuristicolab/ctxfw -->
<div align="center">

# ctxfw

**Local firewall and Tree-sitter AST pruner for AI coding agents.**

Strips indirect prompt injections from untrusted MCP tool outputs and compacts peripheral dependencies into typed interfaces before context hits your LLM.

No cloud proxy · No vector DB · No telemetry · Pure local stdio

[![PyPI Version](https://img.shields.io/pypi/v/ctxfw?style=flat-square&label=PyPI&color=007ec6)](https://pypi.org/project/ctxfw/)
[![Python Versions](https://img.shields.io/pypi/pyversions/ctxfw?style=flat-square)](https://pypi.org/project/ctxfw/)
[![Test Suite](https://img.shields.io/badge/tests-787%2F787%20passing-00C853?style=flat-square)](https://github.com/heuristicolab/ctxfw/actions/workflows/ci.yaml)
[![OWASP DevSecOps Guideline](https://img.shields.io/badge/OWASP%20DevSecOps-AI%20Agent%20%26%20MCP%20Security-003366?style=flat-square)](https://github.com/OWASP/DevSecOpsGuideline/blob/master/current-version/2-Process/2-2-Develop/2-2-5-AI-Agent-and-MCP-Security.md#open-source)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-black?style=flat-square)](https://github.com/heuristicolab/ctxfw/blob/main/LICENSE)
[![heuristicolab/ctxfw MCP server](https://glama.ai/mcp/servers/heuristicolab/ctxfw/badges/score.svg)](https://glama.ai/mcp/servers/heuristicolab/ctxfw)

<table>
<tr>
<td align="center"><b>-70.4%</b><br><sub>AST tokens pruned (80-mod core)</sub></td>
<td align="center"><b>0.87 ms</b><br><sub>P50 prompt-injection check</sub></td>
<td align="center"><b>0 / 571</b><br><sub>leaks on live HTTP fuzzer</sub></td>
<td align="center"><b>0 B</b><br><sub>outbound code egress</sub></td>
<td align="center"><b>787 / 787</b><br><sub>offline tests (v4.3.0)</sub></td>
</tr>
</table>

[Quickstart](#quickstart) • [How It Works](#how-it-works) • [Empirical Benchmarks](#empirical-benchmarks) • [MCP & CLI Reference](#mcp-tools-and-cli-reference) • [Architecture](#architecture) • [Editions](#editions-and-enterprise) • [Docs Index](https://github.com/heuristicolab/ctxfw/blob/main/docs/README.md) • [Changelog](https://github.com/heuristicolab/ctxfw/blob/main/CHANGELOG.md)

<p align="center">
  <img src="https://raw.githubusercontent.com/heuristicolab/ctxfw/main/logos/ctxfw_live_demo.svg" alt="ctxfw v4.3.0 live terminal demo — pre-ingestion prompt-injection scan, AST context compaction, and local diff gate" width="100%">
</p>

</div>

---

## Quickstart

```bash
pip install ctxfw        # Core MCP server, prompt-injection firewall & CLI (Python 3.10-3.13)
pipx install ctxfw       # Isolated CLI install
pip install "ctxfw[polyglot,proxy]"  # Add TypeScript/Go/Java Tree-sitter + loopback proxy
```

Standalone zero-Python executables (`v4.3.0`) for Linux, macOS, and Windows are published on [GitHub Releases](https://github.com/heuristicolab/ctxfw/releases/latest).

Configure Claude Code, Claude Desktop, Cursor, and Windsurf in one idempotent command (`.bak.<timestamp>` backups created automatically):

```bash
ctxfw setup --dry-run    # Preview which IDE configs would change (nothing is written)
ctxfw setup              # Auto-detect and wire installed IDEs (backups first)
ctxfw setup --repo .     # Add a SPEC.axioms.md template + pre-commit spec gate
ctxfw doctor             # Read-only health check (add --json for scripts)
```

Then try it on your own code (all offline):

```bash
ctxfw pack path/to/file.py          # Compact imports into typed interfaces (add --copy for clipboard)
ctxfw scan untrusted.txt            # Screen a file for prompt injection / hidden Unicode (exit 1 on findings; use - for stdin)
ctxfw check spec SPEC.axioms.md     # Verify a spec brief (bounds, FSM, error taxonomy, 5+ negative invariants)
```

Reusable Agent Skill (`SKILL.md`) and guided walkthroughs for Claude Code, Cursor, and Antigravity: [skills/ctxfw/SKILL.md](https://github.com/heuristicolab/ctxfw/blob/main/skills/ctxfw/SKILL.md) · [AGENTS.md](https://github.com/heuristicolab/ctxfw/blob/main/AGENTS.md) · [CLAUDE.md](https://github.com/heuristicolab/ctxfw/blob/main/CLAUDE.md)

For non-MCP agents (Aider, OpenCode Interpreter, Continue.dev), start the local loopback proxy:

```bash
ctxfw serve proxy --port 8765
export ANTHROPIC_BASE_URL="http://localhost:8765"
export OPENAI_BASE_URL="http://localhost:8765/v1"
```

---

## How It Works

Coding agents fail in predictable ways when reading unfiltered repositories and untrusted MCP tool outputs: peripheral token bloat, indirect prompt injection, and ungrounded diffs. `ctxfw` enforces three deterministic checks locally on CPU before context reaches an LLM or leaves CI (`100%` offline, zero cloud egress):

1. **Syntax-Aware AST Compaction:** Keeps the focal file under edit `100%` intact byte-for-byte, trims imported peripheral dependencies into typed function/class interface contracts (`Python`, `TypeScript/JavaScript`, `Go`, `Java`), emits a compact symbol index (`≤ 1,000` tokens), and condenses noisy multi-step agent traces.
2. **Pre-Ingestion Tool & Input Sanitization (`SARA`, `mcp_guard`):** Screens untrusted tool results and prompts in under `1 ms` P50 across 7 languages (`es`, `fr`, `de`, `pt`, `zh`, `ja`, `ko`), mixed-script Cyrillic/Greek/Armenian homoglyphs, Trojan-Source bidirectional overrides (`U+202A–U+202E`), `1..4`-round percent-encoded path traversals (`%XX`), SHA-256 tool-schema rug-pulls, and per-client burst floods (`McpBurstRateLimiter` with hashed client IDs).
3. **Spec Check, Diff Gate & Local Audit Chain (`SWE-Gate`, `TraceKit`):** Requires formal specifications to include at least `5` explicit negative invariants, finite variable bounds, deterministic state transitions, and a 4-class error taxonomy (`Axiom Completeness Index, ACI ≥ 0.9000`); blocks diffs exceeding `cyclomatic_delta > 10` or introducing `# type: ignore`; and logs verdicts to an append-only local SQLite WAL SHA-256 chain.

**Scope, False Positives & Honest Boundaries:**
- **Syntax vs. Types:** AST skeletonization reduces peripheral token noise at the syntax level; it does **not** replace full cross-file semantic type resolution from an LSP (`pyright` / `tsserver`). Unsupported file extensions fall back fail-safe without truncating focal files.
- **False-Positive Tradeoffs:** Deterministic CPU sanitization prioritizes sub-millisecond speed and zero external calls over contextual nuance — on security test suites or repos containing exploit fixtures, literal signatures can trigger false positives (for example, legacy findings must be frozen via a signed baseline or allowlisted), and strict diff gating rejects `# type: ignore` suppressions unless scoped in policy.
- **Deterministic Rules vs. LLM Judges:** Pre-execution gates inspect lexical, structural, and cryptographic invariants offline and do **not** act as a general reasoning LLM judge.

---

## Empirical Benchmarks

All benchmarks run offline with `network_egress_calls = 0`. Note that controlled security benchmarks use compact cleanroom sets (e.g., `8` benign controls on the 24-vector OWASP check and `30`–`35` on Wave 2 / RegDoc suites), so `0.0%` false-positive rates carry wider statistical confidence intervals than large noisy repositories and are reported alongside real production-code measurements.

### 1. Topological AST Context Compaction (Real Public Repositories)

Measured offline (`0 bytes` stdout JSON-RPC leak, `100% PASS` via `ast.parse()`). Depth legend: `D0` = focal file under edit (`100%` intact), `D1` / `D1*` = raw vs. pruned 1-hop imports, `D3` = compact workspace symbol catalog (`≤ 1,000` tokens). Full report: [Trilogy Empirical Benchmark](https://github.com/heuristicolab/ctxfw/blob/main/docs/benchmarks/TRILOGY_EMPIRICAL_BENCHMARK.md).

| Target Repository | Focal `D0` Module | Raw Tokens | Pruned Tokens | Peripheral `D1` / `D3` Savings | Latency / Throughput |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`zulip/zulip`** | `zerver/models/users.py` | `29,689` (`D0+D1`) | `22,481` (`D0+D1*`) | `-42.96%` Interface · `-78.20%` Nominal · `-74.5%` `D3` | `44.1 ms` (~`380k tok/s`) |
| **`PostHog/posthog`** | `posthog/models/team/team.py` | `34,894` (`D0+D1`) | `22,637` (`D0+D1*`) | `-59.53%` Interface · `-48.9%` `D3` | `50.2 ms` (~`410k tok/s`) |
| **`apache/airflow`** | `airflow/models/dag.py` | `69,861` (`D0+D1`) | `29,433` (`D0+D1*`) | `-66.90%` Interface · `-90.26%` Nominal · `-68.9%` `D3` | `138.2 ms` (`437,351 tok/s`) |
| **`ctxfw/src`** (80 modules, 500 cycles) | Internal core package | `6,914,785` | `2,044,783` | **`-70.4%`** aggregate (`4.87M tok/cycle`) | `ctxfw benchmark ./src` |

**Cost Mechanics:** On cold turns, dynamic tool outputs, or providers without prompt-cache hits, pruning `~72.4%` of peripheral context trims single-turn token mass by `3.62x`; paired with multi-turn trace folding, compounding reaches up to `4.2x` in legacy multi-turn billing models (with provider prompt caching enabled, dollar savings are smaller on repeated prefix tokens while latency and context dilution still improve).

### 2. Security, Regulatory/OCR Suites & Live Production Defense (measured on `v4.2.3`)

| Suite / Engine | Measured Scope & Benign Sample Size | Recall / Defense Outcome | Controlled False Positive Rate | P50 / P95 Latency | Dossier |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`run_sara_security_benchmark.py`** | 24 vectors (`16` OWASP AISVS `C02-01` + `8` benign) | **`100.0%`** (`16/16`) | `0.0%` (`0/8` small control) | `0.87 ms` / `2.15 ms` | [Security Matrix](https://github.com/heuristicolab/ctxfw/blob/main/docs/benchmarks/SECURITY_VS_CLOUD_WAFS.md) |
| **`run_wave2_v42_benchmark.py` (Block A)** | `mcp_guard`: `5/5` rug-pull, `30` poison, `30` path confinement | **`100.0%`** | `0.0%` | `0.051 ms` / `1.267 ms` | [Wave 2 Dossier](https://github.com/heuristicolab/ctxfw/blob/main/docs/benchmarks/WAVE2_V42_SECURITY_LATENCY_BENCHMARK.md) |
| **`run_wave2_v42_benchmark.py` (Blocks B+C+D)** | `PASAC` (`5/5`), `TaskAuth` (`5/5`), `Cadence AIMD`, `TraceLite` (`5.692x`), `Snapshots` | **`82.43%` trace cut** | `0.0%` | `2.30–13.84 ms` | [Wave 2 Dossier](https://github.com/heuristicolab/ctxfw/blob/main/docs/benchmarks/WAVE2_V42_SECURITY_LATENCY_BENCHMARK.md) |
| **`run_wave2_v42_benchmark.py` (Block E)** | Causal provenance, containment, 7-lang + homoglyphs (`45` adv / `35` ben) | **`100.0%`** | `0.0%` (`0/35`) | `0.426 ms` / `1.505 ms` | [Wave 2 Dossier](https://github.com/heuristicolab/ctxfw/blob/main/docs/benchmarks/WAVE2_V42_SECURITY_LATENCY_BENCHMARK.md) |
| **`run_regulatory_ocr_benchmark.py` (`SARA-RegDoc-60`)** | 60 Spanish regulatory/financial noisy OCR docs (`30` adv / `30` ben) | **`100.0%`** (`-62.52%` OCR noise) | `0.0%` (`0/30`, down from `16.67%` in `v4.2.0`) | `6.10 ms` / `8.71 ms` | [RegDoc-60 Report](https://github.com/heuristicolab/ctxfw/blob/main/docs/benchmarks/REGULATORY_LEGAL_OCR_BENCHMARK.md) |
| **Production Red-Team Defense (`2026-11-25`, Live)** | `571` live HTTP MCP fuzzer calls (`CMNET`, unauthenticated `FREE_TRIAL`) | **`0` leaks** · `38` `SARA` + `252` guards (plus `EMFILE` postmortem) | N/A (live hostile traffic) | Sub-ms + `v4.2.2` burst guard | [Red-Team Case Study](https://github.com/heuristicolab/ctxfw/blob/main/docs/case-studies/redteam-mcp-defense-2026-11-25.md) ([ES](https://github.com/heuristicolab/ctxfw/blob/main/docs/case-studies/redteam-mcp-defense-2026-11-25.es.md)) |

Reproduce offline from a repository checkout:

```bash
python benchmarks/run_sara_security_benchmark.py --json
python benchmarks/run_wave2_v42_benchmark.py --json
python benchmarks/run_regulatory_ocr_benchmark.py --json
```

### 3. Pre-Ingestion Local Boundary vs. Cloud Runtime WAFs

| Dimension | CTXFW (`v4.3.0`, Pre-Ingestion Local) | Cloud Runtime WAFs (`Lakera`, `Prisma AIRS`, `Protect AI`, `Cloudflare AI`) |
| :--- | :--- | :--- |
| **Enforcement Point** | Local AST, CLI, Git Hook, MCP `stdio`, loopback proxy | Cloud HTTP edge after payload assembly |
| **Data Sovereignty** | `100% Zero-Egress` (RAM + local SQLite WAL) | Outbound code/context transmission to third-party API |
| **AST Token Compaction** | `-42.96%` to `-90.26%` `D1` bloat pruned (`0%` `D0` loss) | `0%` token reduction |
| **Latency** | `0.87 ms` P50 (`SARA`) · `< 0.8 ms` warm WAL cache | `15 ms – 150 ms` network RTT + ML inference |
| **Licensing & Packaging** | Open-Core (`Apache 2.0`) · PyPI, `14.18 MB` Windows / `24.9 MB` Linux standalone EXEs | Proprietary enterprise cloud contracts |

> **Entity Disambiguation:** **CTXFW (`Context Firewall` by Heurístico Lab)** — [`github.com/heuristicolab/ctxfw`](https://github.com/heuristicolab/ctxfw), [`pypi.org/project/ctxfw`](https://pypi.org/project/ctxfw/), [`ctxfw.heuristicolab.com`](https://ctxfw.heuristicolab.com) — is an open-core AST & MCP governance engine and is **not affiliated with `ContextWall` (`contextwall.io`)**.

---

## MCP Tools and CLI Reference

### Exposed MCP `stdio` Tools (`ctxfw mcp`)

| MCP Tool | Purpose | Key Parameters |
| :--- | :--- | :--- |
| **`prune_file`** | Prune target or dependency AST while keeping focal contracts | `path`, `depth` (`full` / `interface` / `nominal`), `language` |
| **`resolve_context_bundle`** | Build topological `D0 -> D3` dependency context bundle | `target_file`, `project_root` |
| **`evaluate_spec_axioms`** | Score formal specification against ACI `≥ 0.9000` invariants | `brief_text` |
| **`evaluate_patch`** | Enforce `SWE-Gate` bounds on unified git diffs (`ALLOW_MERGE` / `REJECT`) | `diff_text`, `max_cyclomatic_delta` (`10`) |
| **`query_audit_ledger`** | Retrieve & verify `TraceKit` SHA-256 chains and `EVL-*` verdicts | `evaluation_id`, `session_id`, `latest` |

### Core CLI Commands

Seven commands cover day-to-day use; older names (`init`, `install`, `mcp`, `proxy`, `service`, `ci`, `gate`, `spec`, `trace`, `audit`, `benchmark`, `report`) keep working as aliases. Every command that produces a report supports `--json`; `scan`, `check spec`, and `check diff` also support `--sarif` (SARIF 2.1.0).

| Command | Role |
| :--- | :--- |
| `ctxfw pack <file> [root]` | Compact the file's local imports into an AST bundle. The file you edit stays 100% intact. Project root is auto-detected; `--copy` opts in to the clipboard, `--stdout` prints the bundle |
| `ctxfw scan <file \| ->` | Screen a file or stdin for prompt-injection directives, role overrides, and hidden Unicode (exit `1` on findings; `--strip` prints neutralized text) |
| `ctxfw check spec <file>` | Verify specification axioms, bounds, FSM, and error taxonomy (`ACI ≥ 0.9000`, content SHA-256 in the scorecard) |
| `ctxfw check diff [--diff pr.patch \| --staged]` | Free local diff gate (`SWE-Gate`): cyclomatic delta, `# type: ignore`, banned imports. Static-only unless you pass `--tests-passed` / `--tests-failed` |
| `ctxfw check ledger` / `ctxfw check ci` | Verify the append-only SHA-256 audit chain, or summarize PR dependency and token impact |
| `ctxfw setup [--dry-run] [--claude \| --global \| --repo .]` | Wire the MCP server into detected agents (timestamped backups) or add the pre-commit spec gate |
| `ctxfw doctor [--json]` | Read-only diagnostics: Python runtime, `stdio` isolation, grammars, SQLite WAL, ledger anchor |
| `ctxfw serve mcp \| proxy \| service` | Run the stdio MCP server, the loopback proxy (`127.0.0.1:8765`), or the background service |
| `ctxfw stats [audit \| benchmark \| report]` | Local token-savings ledger, repository benchmark, and shareable ROI / team reports (roast banner is off by default) |

**Agent Skill & Ecosystem Directories:**

```bash
npx -y skills add heuristicolab/ctxfw --skill ctxfw
```

- **Works with any `SKILL.md` agent:** Claude Code, Codex, Gemini CLI, Cursor, Windsurf, GitHub Copilot, and Antigravity (exact install paths in [skills/ctxfw/SKILL.md](https://github.com/heuristicolab/ctxfw/blob/main/skills/ctxfw/SKILL.md)).
- **Ask your agent in plain English:** *"pack this file with ctxfw"*, *"scan this text for prompt injection"*, *"check my diff before commit"*, or *"verify SPEC.axioms.md"*.
- **Starter Templates:** `SPEC.axioms.md` briefs for `api-backend`, `payments-ledger`, and `mcp-tool-wrapper` in [skills/ctxfw/templates/](https://github.com/heuristicolab/ctxfw/tree/main/skills/ctxfw/templates).
- **Standards & Registries:** [OWASP DevSecOps Guideline](https://github.com/OWASP/DevSecOpsGuideline/blob/master/current-version/2-Process/2-2-Develop/2-2-5-AI-Agent-and-MCP-Security.md#open-source) · [Official Anthropic MCP Registry (`io.github.heuristicolab/ctxfw`)](https://registry.modelcontextprotocol.io/v0/servers?search=ctxfw) · [Glama MCP (`Grade A`)](https://glama.ai/mcp/servers/heuristicolab/ctxfw) · [Skills Directory](https://www.skillsdirectory.com/authors/heuristicolab) · [MCPMarket](https://mcpmarket.com/server/ctxfw) · [PulseMCP](https://www.pulsemcp.com/servers?q=ctxfw) · [DevList](https://devlist.app/listings/ctxfw-context-firewall).

---

## Architecture

```text
UNTRUSTED / PROBABILISTIC DOMAIN           DETERMINISTIC LAYER-0 PERIMETER (LOCAL CPU)
+-------------------------------+          +--------------------------------------------------+
| Autonomous AI Coding Agent    |          | CTXFW ENGINE (Zero-Egress / Offline-Ready)       |
| Claude / Gemini / Cursor / CI |          |  1. LexicalSanitizer + SARA + mcp_guard + PASAC  |
+---------------+---------------+          |  2. Polyglot AST Compactor (D0 -> D3) + TraceLite|
                |                          |  3. Axiomatic Sieve (ACI >= 0.90) & SWE-Gate     |
                v                          |  4. TraceKit Append-Only SHA-256 SQLite WAL      |
+-------------------------------+          +-------------------+--------------------+---------+
| MCP stdio / Loopback Proxy    |----------------------------->|                    |
+-------------------------------+                              v                    v
                                                        [ VERIFIED ]         [ QUARANTINED ]
                                                     Allow & Hash Seal    Strip / Execution Halt
```

See the full [User Manual](https://github.com/heuristicolab/ctxfw/blob/main/USER_MANUAL.md) and formal invariants in [SPEC.axioms.md](https://github.com/heuristicolab/ctxfw/blob/main/SPEC.axioms.md).

---

## Editions and Enterprise

The entire single-developer CLI, 5-tool MCP server, `SARA` firewall, `SWE-Gate`, and `TraceKit` engine remain **100% open-source under Apache 2.0**. Commercial editions fund multi-developer governance and enterprise infrastructure:

| Edition | Scope | Reference |
| :--- | :--- | :--- |
| **Community Open-Core (`Apache 2.0`)** | Full 5-tool MCP `stdio` server, `D0 -> D3` AST pruner, `SARA`, `PASAC`, local `SWE-Gate` diff check, local SQLite WAL audit ledger, offline-by-default license handling (online revocation is opt-in), standalone CLI binaries | Free · `pip install ctxfw` |
| **Team Governance & CI Gate** (`$249 USD/month`, up to 15 developers) | PR job summaries (`ctxfw gate --github-summary`), SHA-256 team FinOps rollup (`ctxfw report --team-merge`), unified policies. The local diff gate itself stays free | [Pricing & Squad Plans](https://ctxfw.heuristicolab.com/pricing/) |
| **CTXFW Enterprise (Custom VPC / Air-Gapped)** | Multi-vault `/mcp/<vault_slug>` isolation, federated `JWKS`/`Ed25519`, PostgreSQL/Redis HA, `.sont` cartridges, SIEM/`NOM-151`, Red Hat UBI9 | [Enterprise Inquiries](mailto:mo@heuristicolab.com) |

### Official GitHub Action

```yaml
- name: CTXFW SWE-Gate & FinOps PR Audit
  uses: heuristicolab/ctxfw@v4
  with:
    license-key: ${{ secrets.CTXFW_LICENSE_KEY }}
    diff-range: "origin/main...HEAD"
```

---

## Documentation & Governance

- [Documentation Index (`docs/README.md`)](https://github.com/heuristicolab/ctxfw/blob/main/docs/README.md)
- [Operating Manual (`USER_MANUAL.md`)](https://github.com/heuristicolab/ctxfw/blob/main/USER_MANUAL.md)
- [Changelog (`CHANGELOG.md`)](https://github.com/heuristicolab/ctxfw/blob/main/CHANGELOG.md) · [v4.3.0 Release Notes](https://github.com/heuristicolab/ctxfw/blob/main/docs/RELEASE_NOTES_v4.3.0.md) · [v4.2.3 Release Notes](https://github.com/heuristicolab/ctxfw/blob/main/docs/RELEASE_NOTES_v4.2.3.md) · [v4.2.2 Release Notes](https://github.com/heuristicolab/ctxfw/blob/main/docs/RELEASE_NOTES_v4.2.2.md) · [v4.2.1 Release Notes](https://github.com/heuristicolab/ctxfw/blob/main/docs/RELEASE_NOTES_v4.2.1.md) · [v4.2.0 Release Notes](https://github.com/heuristicolab/ctxfw/blob/main/docs/RELEASE_NOTES_v4.2.0.md)
- [Security Policy (`SECURITY.md`)](https://github.com/heuristicolab/ctxfw/blob/main/SECURITY.md)
- [Contributing Guide (`CONTRIBUTING.md`)](https://github.com/heuristicolab/ctxfw/blob/main/CONTRIBUTING.md)
- [Apache 2.0 License (`LICENSE`)](https://github.com/heuristicolab/ctxfw/blob/main/LICENSE)
