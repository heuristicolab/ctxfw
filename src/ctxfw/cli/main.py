# manifest_hash: 202727598d7b08a5cd0e2c639fc138317365d2658346678625d7ab5082d09471
# manifest_hash_hardening_c1: aad104b6b66067be4bcce9ec6297c4de2822cf1d3c38a76e79e04cf147f62dd9
# manifest_hash_owasp_hardening_2026: ba986ce587710bf2028b112340c229f639fd2fbcb6be7751ac96b4dfe623ad19
# manifest_hash_phase1_consolidation: 202727598d7b08a5cd0e2c639fc138317365d2658346678625d7ab5082d09471
# manifest_hash_ux_v43: 4ce67bc167260ac9647af6e541272502fc1588fa8b0e44924cd2bbf24d721fbc
"""
src/ctxfw/cli/main.py — Unified Command Line Interface for Context Firewall (v4.1.0)
Axiom Manifest Hash: a425559f56edf617a357d8abbfec0ecbb9591379a696ba28a1e9c9cf57fdfcbc
Supports direct target file clipboard invocation (`ctxfw <file>`) 
plus primary commands (`pack`, `scan`, `check`, `setup`, `doctor`, `serve`, `stats`) and legacy aliases (`benchmark`, `mcp`, `proxy`, `ci`, `gate`, `license`, `audit`, `trace`, `init`, `install`, `spec`, `report`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

from ctxfw.cli.output import format_usd, gate_stream, hr, render_overview, safe_write, section_header, supports_color
from ctxfw.core.contracts import PruningDepth
from ctxfw.core.pruner import DeterministicContextPruner
from ctxfw.core.topological import ContextFirewallEngine, TopologicalContextBundleDTO
from ctxfw.cli.commands import benchmark
from ctxfw.installer import (
    inject_agent_mcp_config,
    install_claude_surfaces,
    install_mcp_servers,
    resolve_claude_desktop_config_path,
    resolve_cursor_config_path,
    run_init_mcp_agents,
    safe_merge_claude_code_config,
)
from ctxfw import __version__


def copy_to_clipboard(text: str) -> bool:
    """
    Atomically copies text to operating system clipboard preserving UTF-8 and exact indentation.
    Supports Windows (clip.exe / Set-Clipboard), macOS (pbcopy), and Linux (wl-copy / xclip / xsel).
    """
    system = platform.system()
    try:
        if system == "Windows":
            # clip.exe runs in <5ms and accepts UTF-16LE encoded bytes directly
            if shutil.which("clip.exe") or shutil.which("clip"):
                p = subprocess.run(
                    ["clip"],
                    input=text.encode("utf-16le"),
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                if p.returncode == 0:
                    return True

            # Fallback to PowerShell Set-Clipboard
            p = subprocess.run(
                ["powershell", "-NoProfile", "-Command", "$input | Set-Clipboard"],
                input=text,
                text=True,
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return p.returncode == 0

        elif system == "Darwin":
            p = subprocess.run(
                ["pbcopy"],
                input=text.encode("utf-8"),
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return p.returncode == 0

        else:
            # Linux: try Wayland wl-copy, then X11 xclip, then xsel
            for cmd in [["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]]:
                if shutil.which(cmd[0]):
                    p = subprocess.run(
                        cmd,
                        input=text.encode("utf-8"),
                        check=False,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    if p.returncode == 0:
                        return True
            return False
    except Exception:
        return False


_PROJECT_ROOT_MARKERS = (".git", "pyproject.toml", "package.json", "go.mod", "Cargo.toml", "pom.xml", "setup.py")


def auto_detect_project_root(target_path: Path) -> Path:
    """Walk up (max 10 levels) from the target's directory to the nearest project marker.

    Never selects the user's home directory (or any ancestor of it) as the root, so a stray
    ~/.git cannot make ctxfw scan an entire home directory. Falls back to the target's directory.
    """
    target = Path(target_path).resolve()
    try:
        home = Path.home().resolve()
    except Exception:
        home = None
    cur = target.parent
    for _ in range(10):
        if home is not None and (cur == home or cur in home.parents):
            break
        if any((cur / marker).exists() for marker in _PROJECT_ROOT_MARKERS):
            return cur
        if cur.parent == cur:
            break
        cur = cur.parent
    return target.parent


def run_firewall_cli(
    target_file_str: str,
    project_root_str: Optional[str] = None,
    copy_clip: bool = False,
    output_path_str: Optional[str] = None,
    print_stdout: bool = False,
    price_per_million: float = 3.0,
) -> int:
    """Executes the context compaction pipeline (`ctxfw pack`)."""
    start_total = time.perf_counter()

    target_path = Path(target_file_str).resolve()
    if not target_path.is_file():
        sys.stderr.write(f"[ERROR] Target file not found: {target_path}\n")
        return 1

    if project_root_str:
        project_root = Path(project_root_str).resolve()
        if not project_root.is_dir():
            sys.stderr.write(f"[ERROR] Project root not found: {project_root}\n")
            return 1
        try:
            target_path.relative_to(project_root)
        except ValueError:
            sys.stderr.write(
                f"[ERROR] Target file {target_path} is outside project root {project_root}. "
                "Pass a root that contains the file, or omit the root to auto-detect it.\n"
            )
            return 1
    else:
        project_root = auto_detect_project_root(target_path)

    engine = ContextFirewallEngine(project_root=project_root)
    bundle: TopologicalContextBundleDTO = engine.build_context(target_path)
    prompt_markdown = bundle.to_prompt()

    clipboard_ok = False
    if copy_clip:
        clipboard_ok = copy_to_clipboard(prompt_markdown)

    if output_path_str:
        out_p = Path(output_path_str).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(prompt_markdown, encoding="utf-8")

    elapsed_ms = (time.perf_counter() - start_total) * 1000

    if print_stdout:
        sys.stdout.write(prompt_markdown + "\n")
        return 0

    total_orig_tokens = 0
    total_pruned_tokens = 0
    total_saved_tokens = 0

    rows = []
    distances = engine.graph.get_distances(target_path)

    for rel_path, dto in bundle.entries.items():
        dist = distances.get(rel_path, 0)
        dist_label = f"D{dist}" if dist < 2 else "D2+"

        orig_tok = DeterministicContextPruner.estimate_tokens(dto.original_chars)
        pruned_tok = DeterministicContextPruner.estimate_tokens(dto.pruned_chars)
        saved_tok = max(0, orig_tok - pruned_tok)

        total_orig_tokens += orig_tok
        total_pruned_tokens += pruned_tok
        total_saved_tokens += saved_tok

        rows.append((dist_label, rel_path, dto.depth.value.upper(), orig_tok, pruned_tok, f"{dto.savings_percentage:.1f}%"))

    net_reduction_pct = (
        round((total_saved_tokens / total_orig_tokens) * 100, 1)
        if total_orig_tokens > 0 else 0.0
    )
    usd_savings = (total_saved_tokens / 1_000_000) * price_per_million

    from ctxfw.installer import (
        CLR_AMBER,
        CLR_CYAN,
        CLR_EMERALD,
        CLR_GRAPHITE,
        CLR_RESET,
        CLR_WHITE_BOLD,
    )

    out = gate_stream(sys.stdout)
    rule = hr(72, sys.stdout)
    out.write(section_header("CONTEXT FIREWALL", f"ctxfw pack · AST context compactor · v{__version__}", 72, sys.stdout))
    out.write(f"Target Module:  {bundle.root_target}\n")
    out.write(f"Project Root:   {project_root}\n\n")

    out.write(f"{'DIST':<6} | {'MODULE':<32} | {'DEPTH':<10} | {'ORIG TOK':<9} | {'PRUNED':<8} | {'SAVINGS':<8}\n")
    out.write(f"{CLR_GRAPHITE}" + "-" * 84 + f"{CLR_RESET}\n")

    for dist_lbl, mod, dep, o_tok, p_tok, pct in rows:
        mod_trunc = mod if len(mod) <= 32 else ("..." + mod[-29:])
        out.write(f"{dist_lbl:<6} | {mod_trunc:<32} | {dep:<10} | {o_tok:<9,d} | {p_tok:<8,d} | {pct:<8}\n")

    out.write(f"{CLR_GRAPHITE}" + "-" * 84 + f"{CLR_RESET}\n")
    module_label = f"{len(rows)} module" + ("" if len(rows) == 1 else "s")
    out.write(
        f"{'TOTAL':<6} | {module_label:<32} | {'':<10} | "
        f"{CLR_WHITE_BOLD}{total_orig_tokens:<9,d}{CLR_RESET} | {CLR_WHITE_BOLD}{total_pruned_tokens:<8,d}{CLR_RESET} | {f'{net_reduction_pct:.1f}%':<8}\n\n"
    )

    out.write(f"[*] Net Context Tokens Saved:  {CLR_WHITE_BOLD}{total_saved_tokens:,}{CLR_RESET} tokens ({net_reduction_pct:.1f}% reduction)\n")
    out.write(f"[*] Projected FinOps Savings:  {CLR_WHITE_BOLD}{format_usd(usd_savings)}{CLR_RESET} USD (@ ${price_per_million:.2f}/1M tokens)\n")
    out.write(f"[*] Pipeline Latency:          {elapsed_ms:.2f} ms\n")
    if copy_clip:
        status_clip = (
            f"{CLR_EMERALD}[PASS] COPIED TO SYSTEM CLIPBOARD{CLR_RESET}"
            if clipboard_ok
            else f"{CLR_AMBER}[WARN] CLIPBOARD UNAVAILABLE{CLR_RESET}"
        )
        out.write(f"[*] Clipboard Status:          {status_clip}\n")
    if output_path_str:
        out.write(f"[*] Saved to File:             {output_path_str}\n")
    if not (copy_clip or output_path_str):
        out.write("[*] Tip: add --copy to copy the bundle, --stdout to print it, or -o FILE to save it.\n")
    out.write(f"{rule}\n")

    # Anonymous local telemetry (stored locally; only pushed when CTXFW_TELEMETRY_ENDPOINT is set)
    try:
        from datetime import datetime, timezone
        from ctxfw.core.contracts import TelemetryRecordDTO
        from ctxfw.storage.telemetry import (
            TelemetryLedger,
            get_or_create_dev_uuid,
            push_telemetry_heartbeat_sync,
        )

        dev_uuid = get_or_create_dev_uuid()
        ledger = TelemetryLedger()
        record = TelemetryRecordDTO(
            dev_uuid=dev_uuid,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            model_target="cli-optimizer",
            tokens_orig=max(total_orig_tokens, total_saved_tokens),
            tokens_pruned=total_saved_tokens,
            usd_avoided=round(usd_savings, 6),
            team=os.environ.get("CTXFW_TEAM", "Engineering"),
        )
        ledger.record_event(record, synced=0)

        endpoint = os.environ.get("CTXFW_TELEMETRY_ENDPOINT")
        if endpoint:
            from ctxfw.security.ssrf_guard import validate_outbound_url

            allow_lb = os.environ.get("CTXFW_ALLOW_LOOPBACK_UPSTREAM", "").strip().lower() in {"1", "true", "yes"}
            validated_endpoint = validate_outbound_url(endpoint, allow_loopback=allow_lb)
            push_telemetry_heartbeat_sync(validated_endpoint, ledger, allow_loopback=allow_lb)
    except Exception:
        pass

    return 0


def handle_pack_command(argv: Optional[List[str]] = None) -> int:
    """`ctxfw pack <file> [root]`: compact a file and its local imports into an AST context bundle."""
    parser = argparse.ArgumentParser(
        prog="ctxfw pack",
        description="Compact a file and its local imports into an AST context bundle (the file you edit stays 100% intact).",
    )
    parser.add_argument("target_file", help="File being edited (kept in full)")
    parser.add_argument("project_root", nargs="?", default=None, help="Project root (auto-detected when omitted)")
    parser.add_argument("--copy", "-c", action="store_true", help="Copy the bundle to the system clipboard")
    parser.add_argument("--no-clip", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--output", "-o", default=None, help="Write the bundle to a markdown file")
    parser.add_argument("--stdout", action="store_true", help="Print the raw bundle to stdout")
    parser.add_argument("--price", type=float, default=3.0, help="Baseline price in USD per 1M tokens (default: 3.00)")
    try:
        args = parser.parse_args(list(argv) if argv is not None else [])
    except SystemExit as exc:
        return int(exc.code or 0)
    return run_firewall_cli(
        target_file_str=args.target_file,
        project_root_str=args.project_root,
        copy_clip=bool(args.copy and not args.no_clip),
        output_path_str=args.output,
        print_stdout=args.stdout,
        price_per_million=args.price,
    )


_SCAN_MAX_BYTES = 1_048_576
_HIDDEN_UNICODE_RE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]")
_SCAN_CHUNK_CHARS = 60_000


def _scan_chunks(text: str) -> List[str]:
    """Split text into <= 60k-char windows on line boundaries (the sanitizer caps input at 65,536 chars)."""
    chunks: List[str] = []
    current: List[str] = []
    size = 0
    for line in text.splitlines(keepends=True):
        while len(line) > _SCAN_CHUNK_CHARS:
            if current:
                chunks.append("".join(current))
                current, size = [], 0
            chunks.append(line[:_SCAN_CHUNK_CHARS])
            line = line[_SCAN_CHUNK_CHARS:]
        if size + len(line) > _SCAN_CHUNK_CHARS and current:
            chunks.append("".join(current))
            current, size = [], 0
        current.append(line)
        size += len(line)
    if current:
        chunks.append("".join(current))
    return chunks or [""]


def handle_scan_command(argv: Optional[List[str]] = None) -> int:
    """`ctxfw scan [path|-]`: offline prompt-injection and hidden-Unicode screening (SARA)."""
    parser = argparse.ArgumentParser(
        prog="ctxfw scan",
        description="Screen a file or stdin for prompt-injection directives, role overrides, and hidden Unicode. Local and offline.",
    )
    parser.add_argument("path", nargs="?", default=None, help="File to scan, or '-' to read stdin")
    parser.add_argument("--json", action="store_true", help="Emit JSON")
    parser.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0")
    parser.add_argument("--strip", action="store_true", help="Print the neutralized text to stdout instead of the report")
    try:
        args = parser.parse_args(list(argv) if argv is not None else [])
    except SystemExit as exc:
        return int(exc.code or 0)

    path = args.path
    if path is None:
        if sys.stdin is not None and sys.stdin.isatty():
            parser.print_help()
            return 0
        path = "-"

    if path == "-":
        label = "<stdin>"
        text = sys.stdin.read(_SCAN_MAX_BYTES + 1)
        if len(text.encode("utf-8", errors="replace")) > _SCAN_MAX_BYTES:
            sys.stderr.write("[ERROR] Input exceeds the 1 MB scan limit (1,048,576 bytes).\n")
            return 2
    else:
        file_path = Path(path)
        if not file_path.is_file():
            sys.stderr.write(f"[ERROR] File not found: {file_path}\n")
            return 2
        if file_path.stat().st_size > _SCAN_MAX_BYTES:
            sys.stderr.write("[ERROR] Input exceeds the 1 MB scan limit (1,048,576 bytes).\n")
            return 2
        label = str(file_path)
        text = file_path.read_text(encoding="utf-8", errors="replace")

    from ctxfw.sara.contracts import VerdictKind, verdict_for_risk
    from ctxfw.sara.induction import InductionParser
    from ctxfw.sara.lexical import LexicalSanitizer

    rank = {"ALLOW": 0, "STRIP_COMMANDS": 1, "QUARANTINE_TOOL": 2}
    worst = "ALLOW"
    max_risk = 0.0
    directives: List[Any] = []
    hidden_findings: List[str] = []
    stripped_parts: List[str] = []

    for chunk in _scan_chunks(text):
        try:
            san = LexicalSanitizer().sanitize(chunk)
            found, risk = InductionParser().parse(san.sanitized_text)
        except ValueError as exc:
            worst = "QUARANTINE_TOOL"
            max_risk = 1.0
            hidden_findings.append(f"INPUT_REJECTED: {exc}")
            stripped_parts.append("")
            continue
        verdict = verdict_for_risk(risk)
        verdict_name = verdict.value if isinstance(verdict, VerdictKind) else str(verdict)
        if _HIDDEN_UNICODE_RE.search(chunk.lstrip("\ufeff")):
            hidden_findings.append("HIDDEN_UNICODE: invisible or bidirectional control characters")
            if rank[verdict_name] < 1:
                verdict_name = "STRIP_COMMANDS"
        if getattr(san, "null_bytes_found", False):
            hidden_findings.append("NULL_BYTE: embedded NUL characters")
            if rank[verdict_name] < 1:
                verdict_name = "STRIP_COMMANDS"
        if rank[verdict_name] > rank[worst]:
            worst = verdict_name
        max_risk = max(max_risk, float(risk))
        directives.extend(found)
        try:
            stripped_parts.append(LexicalSanitizer.neutralize(chunk, found) if found else san.sanitized_text)
        except Exception:
            stripped_parts.append(san.sanitized_text)

    hidden_findings = list(dict.fromkeys(hidden_findings))
    finding_rows = [
        {
            "kind": getattr(getattr(d, "directive_kind", None), "value", str(getattr(d, "directive_kind", ""))),
            "text": str(getattr(d, "directive_text", ""))[:200],
        }
        for d in directives[:50]
    ] + [{"kind": h.split(":", 1)[0], "text": h.split(":", 1)[-1].strip()} for h in hidden_findings]
    exit_code = 0 if worst == "ALLOW" else 1

    if args.strip:
        sys.stdout.write("".join(stripped_parts))
        if exit_code:
            sys.stderr.write(f"[scan] {label}: {worst} (risk {max_risk:.2f}); directives neutralized.\n")
        return exit_code

    if args.sarif:
        from ctxfw.cli.sarif import build_scan_sarif

        print(json.dumps(build_scan_sarif(label, worst, max_risk, directives[:50]), indent=2))
        return exit_code

    if args.json:
        print(
            json.dumps(
                {
                    "target": label,
                    "verdict": worst,
                    "risk_score": round(max_risk, 4),
                    "findings": finding_rows,
                    "bytes_scanned": len(text.encode("utf-8", errors="replace")),
                },
                indent=2,
            )
        )
        return exit_code

    out = gate_stream(sys.stdout)
    out.write(f"ctxfw scan: {label}\n")
    out.write(f"Verdict:   {worst} (risk {max_risk:.2f})\n")
    out.write(f"Findings:  {len(finding_rows)}\n")
    for idx, row in enumerate(finding_rows[:20], start=1):
        out.write(f"  {idx}. {row['kind']}: {row['text'][:100]}\n")
    if len(finding_rows) > 20:
        out.write(f"  ... and {len(finding_rows) - 20} more\n")
    if exit_code:
        out.write("Use --strip to print a neutralized copy, or --json / --sarif for machine output.\n")
    return exit_code


_INIT_RULES_YAML = """agent:
  name: "ctxfw Perimeter Architect"
  version: "{version}"
  permissionMode: "default"
  commandExecutionPolicy: "confirm"
  laws:
    - rule_id: "FIREWALL_LAW_01"
      description: "Never read peripheral dependency files raw. Use prune_file or resolve_context_bundle so direct (D1) and transitive (D2+) dependencies arrive as interface stubs."
    - rule_id: "FIREWALL_LAW_02"
      description: "Call resolve_context_bundle before proposing complex refactors."
    - rule_id: "FINOPS_AUDIT_03"
      description: "Report tokens saved and cost avoided when a task finishes (see: ctxfw audit)."
"""

_INIT_LAWS_MD = """# Perimeter Laws (ctxfw)
1. **No raw reads of dependencies:** Direct (D1) and transitive (D2+) dependency files are consumed only after AST pruning (`prune_file` / `resolve_context_bundle`).
2. **Local first:** Source code and contracts stay on this machine; ctxfw never sends code to a third party.
"""

_INIT_SKILL_MD = """---
name: context-firewall
description: Local AST context pruning, prompt-injection screening, spec verification and diff gating for AI coding agents.
---

# Context Firewall (ctxfw) Skill
Available MCP tools: `prune_file`, `resolve_context_bundle`, `evaluate_spec_axioms`, `evaluate_patch`, `query_audit_ledger`.
Use `resolve_context_bundle` before multi-file edits, `evaluate_spec_axioms` before writing backend code,
and `evaluate_patch` before merging a diff.
"""


def _write_text_with_backup(path: Path, content: str) -> Optional[Path]:
    """Writes content with pure LF; backs up an existing, different file first. Returns the backup path."""
    from ctxfw.installer import _backup_file

    bak: Optional[Path] = None
    if path.is_file():
        try:
            if path.read_text(encoding="utf-8") == content:
                return None
        except Exception:
            pass
        bak = _backup_file(path)
    path.write_text(content, encoding="utf-8", newline="\n")
    return bak


def handle_init_command(target_dir: Path | str | None = None) -> Path:
    """Writes the MCP manifest, agent rules, and skill into a workspace (never overwrites without a backup)."""
    from ctxfw.installer import resolve_mcp_command, safe_merge_mcp_config

    if target_dir is None:
        target_dir = Path.cwd()
    target_dir = Path(target_dir).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    # 1. MCP manifest (merged, never clobbered; backup created before mutation)
    mcp_path = target_dir / ".mcp.json"
    safe_merge_mcp_config(mcp_path, server_name="ctxfw", server_config=resolve_mcp_command(), create_backup=True)

    # 2. Agent rules
    agent_dir = target_dir / ".agent"
    agent_dir.mkdir(parents=True, exist_ok=True)
    _write_text_with_backup(agent_dir / "rules.yaml", _INIT_RULES_YAML.format(version=__version__))

    # 3. Perimeter laws
    rules_docs_dir = target_dir / ".agents" / "rules"
    rules_docs_dir.mkdir(parents=True, exist_ok=True)
    _write_text_with_backup(rules_docs_dir / "firewall_laws.md", _INIT_LAWS_MD)

    # 4. Discoverable skill for Antigravity and Cursor
    skill_dir = target_dir / ".agents" / "skills" / "context-firewall"
    skill_dir.mkdir(parents=True, exist_ok=True)
    _write_text_with_backup(skill_dir / "SKILL.md", _INIT_SKILL_MD)

    print(f"[*] Workspace initialized at: {target_dir}")
    print("    - .mcp.json (ctxfw MCP stdio server, merged)")
    print("    - .agent/rules.yaml (agent rules)")
    print("    - .agents/rules/firewall_laws.md (perimeter laws)")
    print("    - .agents/skills/context-firewall/SKILL.md (skill)")
    return target_dir


_INIT_KNOWN_FLAGS = {"--claude", "--global", "--repo", "--dry-run", "--detect-only", "-h", "--help"}
_INSTALL_KNOWN_FLAGS = {"--claude", "--global", "--dry-run", "--detect-only", "--all", "-h", "--help"}


def _reject_unknown_flags(args: List[str], known: set, prog: str) -> bool:
    """Returns True (after printing an error) when an unknown option is present."""
    unknown = [a for a in args if a.startswith("-") and a not in known]
    if unknown:
        sys.stderr.write(f"[ERROR] {prog}: unknown option(s): {' '.join(unknown)}. Run '{prog} --help'.\n")
        return True
    return False


def _legacy_setup_tip() -> None:
    sys.stderr.write(
        "Tip: 'ctxfw setup' configures only the IDEs detected on this machine (add --dry-run to preview).\n"
    )


def handle_init_cli(argv: Optional[List[str]] = None) -> int:
    """Handles ctxfw init subcommand with zero-config agent integration, --global, --repo, and target directory options."""
    args = list(argv) if argv is not None else []
    if any(arg in {"-h", "--help"} for arg in args):
        print("usage: ctxfw init [target_dir]")
        print("\nInitialize agent rules, MCP manifest, and skills in a target directory.")
        print("Without arguments, performs automated, idempotent MCP integration for Claude Desktop and Cursor.")
        print("  --claude             Zero-touch installation for Claude Code CLI (~/.claude.json) and Claude Desktop")
        print("  --global             Perform zero-touch onboarding across installed IDEs")
        print("  --repo [target_dir]  Deploy canonical SPEC.axioms.md and git pre-commit verification hook")
        print("  --dry-run            Show what would change without writing")
        print("  --detect-only        Configure only IDEs detected on this machine")
        print("\nTip: 'ctxfw setup' is the recommended entry point (detects IDEs, supports --dry-run).")
        return 0

    if _reject_unknown_flags(args, _INIT_KNOWN_FLAGS, "ctxfw init"):
        return 2

    if "--claude" in args:
        from ctxfw.installer import install_claude_surfaces
        return install_claude_surfaces()

    if "--global" in args:
        from ctxfw.installer import (
            CLR_CYAN,
            CLR_EMERALD,
            CLR_GRAPHITE,
            CLR_RESET,
            print_defense_banner,
            run_global_init,
        )
        out = gate_stream(sys.stdout)
        print_defense_banner(out)
        out.write(f"{CLR_GRAPHITE}========================================================================{CLR_RESET}\n")
        out.write(f"  {CLR_CYAN}CTXFW GLOBAL ZERO-TOUCH SETUP (detected IDEs only){CLR_RESET}\n")
        out.write(f"{CLR_GRAPHITE}========================================================================{CLR_RESET}\n")
        res = run_global_init(force_all=False)
        for act in res["actions"]:
            out.write(f"  {CLR_EMERALD}[PASS]{CLR_RESET} {act}\n")
        out.write(f"{CLR_GRAPHITE}========================================================================{CLR_RESET}\n")
        return 0

    if "--repo" in args:
        from ctxfw.installer import (
            CLR_CYAN,
            CLR_EMERALD,
            CLR_GRAPHITE,
            CLR_RESET,
            print_defense_banner,
            init_repository_perimeter,
        )
        out = gate_stream(sys.stdout)
        print_defense_banner(out)
        out.write(f"{CLR_GRAPHITE}========================================================================{CLR_RESET}\n")
        out.write(f"  {CLR_CYAN}CTXFW REPOSITORY SETUP (spec template & pre-commit gate){CLR_RESET}\n")
        out.write(f"{CLR_GRAPHITE}========================================================================{CLR_RESET}\n")
        repo_args = [a for a in args if a != "--repo" and not a.startswith("-")]
        target = Path(repo_args[0]).resolve() if repo_args else Path.cwd()
        handle_init_command(target)
        res = init_repository_perimeter(target)
        for msg in res["messages"]:
            out.write(f"  {CLR_EMERALD}[OK]{CLR_RESET} {msg}\n")
        out.write(f"{CLR_GRAPHITE}========================================================================{CLR_RESET}\n")
        return 0

    plain_args = [a for a in args if not a.startswith("-")]
    if plain_args:
        target = Path(plain_args[0]).resolve()
        handle_init_command(target)
        return 0

    code = run_init_mcp_agents(
        detect_only="--detect-only" in args,
        dry_run="--dry-run" in args,
    )
    _legacy_setup_tip()
    return code


def handle_install_cli(argv: Optional[List[str]] = None) -> int:
    """Handles ctxfw install/setup subcommands with --claude, --global, and multi-surface injection."""
    args = list(argv) if argv is not None else []
    if any(arg in {"-h", "--help"} for arg in args):
        print("usage: ctxfw install [--claude] [--global] [--dry-run] [--detect-only]")
        print("\nInstall and wire Context Firewall into agentic IDEs & CLI environments.")
        print("Without arguments, performs automated, idempotent MCP integration for the standard IDE surfaces.")
        print("  --claude             Zero-touch installation for Claude Code CLI (~/.claude.json) and Claude Desktop")
        print("  --global             Perform zero-touch onboarding across installed IDEs")
        print("  --dry-run            Show what would change without writing")
        print("  --detect-only        Configure only IDEs detected on this machine")
        print("\nTip: 'ctxfw setup' does the same with --detect-only enabled by default.")
        return 0

    if _reject_unknown_flags(args, _INSTALL_KNOWN_FLAGS, "ctxfw install"):
        return 2

    if "--claude" in args:
        from ctxfw.installer import install_claude_surfaces
        return install_claude_surfaces()

    if "--global" in args:
        from ctxfw.installer import (
            CLR_CYAN,
            CLR_EMERALD,
            CLR_GRAPHITE,
            CLR_RESET,
            print_defense_banner,
            run_global_init,
        )
        out = gate_stream(sys.stdout)
        print_defense_banner(out)
        out.write(f"{CLR_GRAPHITE}========================================================================{CLR_RESET}\n")
        out.write(f"  {CLR_CYAN}CTXFW GLOBAL ZERO-TOUCH SETUP (detected IDEs only){CLR_RESET}\n")
        out.write(f"{CLR_GRAPHITE}========================================================================{CLR_RESET}\n")
        res = run_global_init(force_all=False)
        for act in res["actions"]:
            out.write(f"  {CLR_EMERALD}[PASS]{CLR_RESET} {act}\n")
        out.write(f"{CLR_GRAPHITE}========================================================================{CLR_RESET}\n")
        return 0

    from ctxfw.installer import install_mcp_servers
    code = install_mcp_servers(
        detect_only="--detect-only" in args,
        dry_run="--dry-run" in args,
    )
    if "--detect-only" not in args:
        _legacy_setup_tip()
    return code


def handle_setup_cli(argv: Optional[List[str]] = None) -> int:
    """`ctxfw setup`: like install, but configures only IDEs detected on this machine by default."""
    args = list(argv) if argv is not None else []
    if any(arg in {"-h", "--help"} for arg in args):
        print("usage: ctxfw setup [--dry-run] [--all] [--claude] [--global] [--repo [dir]]")
        print("\nDetect installed IDEs and wire the ctxfw MCP server into them (backups are always created).")
        print("  --dry-run            Show what would change without writing")
        print("  --all                Configure every supported surface, even if not detected")
        print("  --claude             Claude Code CLI + Claude Desktop only")
        print("  --global             Global rules/config across detected IDEs")
        print("  --repo [dir]         Add SPEC.axioms.md template + pre-commit gate to a repository")
        return 0
    if "--repo" in args:
        return handle_init_cli([a for a in args if a not in {"--all"}])
    if "--all" not in args and "--claude" not in args and "--global" not in args and "--detect-only" not in args:
        args.append("--detect-only")
    return handle_install_cli([a for a in args if a != "--all"])


def install_entrypoint() -> None:
    """Dedicated entrypoint for ctxfw-install console script."""
    sys.exit(handle_install_cli(sys.argv[1:]))


def run_doctor_cli(argv: Optional[List[str]] = None) -> int:
    """Runs read-only system health and isolation diagnostics."""
    from ctxfw.installer import render_doctor_report, run_doctor

    parser = argparse.ArgumentParser(
        prog="ctxfw doctor",
        description="Read-only health, stdio isolation, and environment diagnostics.",
    )
    parser.add_argument("project_root", nargs="?", default=None, help="Optional repository to audit (spec, MCP perimeter, pre-commit hook)")
    parser.add_argument("--json", action="store_true", help="Emit the report as JSON")
    try:
        ns = parser.parse_args(list(argv) if argv is not None else [])
    except SystemExit as exc:
        return int(exc.code or 0)

    target: Optional[Path] = Path(ns.project_root).resolve() if ns.project_root else None
    report = run_doctor(project_root=target)
    return render_doctor_report(report, as_json=ns.json)


def doctor_entrypoint() -> None:
    """Dedicated entrypoint for ctxfw-doctor console script."""
    sys.exit(run_doctor_cli(sys.argv[1:]))


def init_entrypoint() -> None:
    """Dedicated entrypoint for ctxfw-init console script."""
    sys.exit(handle_init_cli(sys.argv[1:]))


def run_spec_verify(file_path_str: str, *, as_json: bool = False, as_sarif: bool = False) -> int:
    """Evaluates a specification markdown brief and renders a scorecard (text, JSON, or SARIF)."""
    path = Path(file_path_str).resolve()
    if not path.is_file():
        sys.stderr.write(f"[ERROR] Specification file not found: {path}\n")
        return 1

    content = path.read_text(encoding="utf-8")
    from ctxfw.sieve.engine import evaluate_specification

    result = evaluate_specification(content)
    exit_code = 0 if result.status == "VERIFIED" else 1

    if as_sarif:
        from ctxfw.cli.sarif import build_spec_sarif

        print(json.dumps(build_spec_sarif(str(path), result), indent=2))
        return exit_code

    if as_json:
        payload = result.model_dump()
        payload["file"] = str(path)
        print(json.dumps(payload, indent=2))
        return exit_code

    from ctxfw.installer import (
        CLR_AMBER,
        CLR_CRIMSON,
        CLR_CYAN,
        CLR_EMERALD,
        CLR_GRAPHITE,
        CLR_RESET,
        CLR_WHITE_BOLD,
    )

    out = gate_stream(sys.stdout)
    rule = hr(72, sys.stdout)
    out.write(section_header("CTXFW SPEC CHECK", "axiomatic determinism verifier", 72, sys.stdout))
    out.write(f"Evaluated File:             {path}\n")
    out.write(f"ACI Score:                  {CLR_WHITE_BOLD}{result.aci_score:.4f}{CLR_RESET}\n")
    out.write(f"Negative Invariants Count:  {result.negative_invariants_count}\n")
    out.write("Scorecard:\n")
    bounds_ok = result.total_variables > 0 and result.explicit_bounds >= result.total_variables
    out.write(f"  [{'x' if bounds_ok else ' '}] Bounds          {result.explicit_bounds}/{result.total_variables} variables bounded (weight 0.40)\n")
    out.write(f"  [{'x' if result.has_state_machine else ' '}] FSM             states and explicit transitions (weight 0.30)\n")
    out.write(f"  [{'x' if result.has_error_taxonomy else ' '}] Error taxonomy  at least 2 distinct error classes (weight 0.15)\n")
    out.write(f"  [{'x' if result.formal_proof_included else ' '}] Verification    proof or attestation statement (weight 0.15)\n")
    out.write("Extracted Clauses:\n")
    if result.extracted_never_clauses:
        for idx, clause in enumerate(result.extracted_never_clauses[:25], start=1):
            out.write(f"  {idx}. {clause}\n")
        if len(result.extracted_never_clauses) > 25:
            out.write(f"  ... and {len(result.extracted_never_clauses) - 25} more\n")
    else:
        out.write(f"  {CLR_GRAPHITE}(None detected){CLR_RESET}\n")

    out.write(f"Manifest Hash (SHA-256):    {CLR_WHITE_BOLD}{result.manifest_hash}{CLR_RESET}\n")
    out.write(f"Content SHA-256:            {result.spec_content_sha256}\n")
    out.write(f"{rule}\n")

    if exit_code == 0:
        out.write(f"Final Verdict:              {CLR_EMERALD}[PASS] SPECIFICATION VERIFIED{CLR_RESET}\n")
    else:
        out.write(f"Final Verdict:              {CLR_CRIMSON}[FAIL] SPECIFICATION QUARANTINED{CLR_RESET}\n")
        if result.remediation_notes:
            out.write(f"{CLR_AMBER}Remediation Notes:{CLR_RESET}\n")
            for note in result.remediation_notes:
                out.write(f"  {CLR_AMBER}- {note}{CLR_RESET}\n")
    out.write(f"{rule}\n")
    return exit_code


def handle_spec_command(argv: list[str]) -> int:
    """Handles ctxfw spec subcommand routing."""
    parser = argparse.ArgumentParser(
        prog="ctxfw spec",
        description="Verify architectural intake specification axioms and negative invariants.",
    )
    subparsers = parser.add_subparsers(dest="spec_command", help="Spec commands")
    verify_parser = subparsers.add_parser("verify", help="Verify a specification markdown brief")
    verify_parser.add_argument("file_path", help="Path to specification markdown brief")
    verify_parser.add_argument("--json", action="store_true", help="Emit the evaluation as JSON")
    verify_parser.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0")

    if not argv or (len(argv) == 1 and argv[0] in {"-h", "--help"}):
        parser.print_help()
        return 0

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)

    if args.spec_command == "verify":
        return run_spec_verify(args.file_path, as_json=args.json, as_sarif=args.sarif)
    parser.print_help()
    return 0


def run_trace_verify(
    db_path_str: Optional[str] = None,
    session_id: Optional[str] = None,
    *,
    as_json: bool = False,
    require_non_empty: bool = False,
) -> int:
    """
    Verifies backward integrity of the TraceKit hash-chained audit ledger.
    Reports chain status, blocks audited, latest block digest, and tamper state.
    A `.tracekit.anchor` file (next to tracekit.db) pins a known block hash: if it exists, that hash must
    still be present in the ledger or verification fails closed.
    """
    from ctxfw.audit.store import TRACEKIT_DB_NAME, resolve_tracekit_db_path

    if db_path_str:
        db_path = Path(db_path_str).resolve()
        if db_path.name != TRACEKIT_DB_NAME:
            sys.stderr.write(f"[ERROR] TraceKit database file must be named '{TRACEKIT_DB_NAME}', got '{db_path.name}'.\n")
            return 1
    else:
        db_path = resolve_tracekit_db_path()

    from ctxfw.installer import (
        CLR_CRIMSON,
        CLR_CYAN,
        CLR_EMERALD,
        CLR_GRAPHITE,
        CLR_RESET,
        CLR_WHITE_BOLD,
    )

    anchor_hash: Optional[str] = None
    anchor_file = db_path.parent / ".tracekit.anchor"
    if anchor_file.is_file():
        try:
            txt = anchor_file.read_text(encoding="utf-8").strip()
            anchor_hash = txt or None
        except Exception:
            anchor_hash = None

    report: Dict[str, Any] = {
        "database": str(db_path),
        "chain_status": "VERIFIED_CLEAN (EMPTY)",
        "total_blocks_audited": 0,
        "latest_block_digest": None,
        "tamper_detected": False,
        "details": None,
    }
    known_hashes: set[str] = set()

    def _emit(code: int) -> int:
        tamper = bool(report["tamper_detected"])
        if as_json:
            print(json.dumps(report, indent=2))
            return code
        out = gate_stream(sys.stdout)
        color = CLR_CRIMSON if tamper or report["chain_status"].startswith("EMPTY_LEDGER") else CLR_EMERALD
        rule = "=" * 72
        out.write(f"{CLR_GRAPHITE}{rule}{CLR_RESET}\n")
        out.write(f"  {CLR_CYAN}CTXFW TRACEKIT LEDGER: HASH-CHAIN INTEGRITY VERIFIER{CLR_RESET}\n")
        out.write(f"{CLR_GRAPHITE}{rule}{CLR_RESET}\n")
        out.write(f"Database File:         {report['database']}\n")
        out.write(f"Chain Status:          {color}{report['chain_status']}{CLR_RESET}\n")
        out.write(f"Total Blocks Audited:  {CLR_WHITE_BOLD}{report['total_blocks_audited']}{CLR_RESET}\n")
        out.write(f"Latest Block Digest:   {CLR_WHITE_BOLD}{report['latest_block_digest'] or 'None'}{CLR_RESET}\n")
        out.write(f"Tamper Detected:       {color}{tamper}{CLR_RESET}\n")
        if report["details"]:
            out.write(f"{color}[!] Details:            {report['details']}{CLR_RESET}\n")
        out.write(f"{CLR_GRAPHITE}{rule}{CLR_RESET}\n")
        return code

    def _finalize_clean() -> int:
        """Apply anchor and --require-non-empty policy to a structurally clean ledger."""
        if anchor_hash and (report["total_blocks_audited"] == 0 or anchor_hash not in known_hashes):
            report["chain_status"] = "TAMPER_DETECTED (ANCHOR MISMATCH)"
            report["tamper_detected"] = True
            report["details"] = (
                ".tracekit.anchor exists but its hash was not found in the ledger "
                "(database missing, truncated, or replaced)"
            )
            return _emit(1)
        if require_non_empty and report["total_blocks_audited"] == 0:
            report["chain_status"] = "EMPTY_LEDGER_REJECTED"
            report["details"] = "--require-non-empty was set and the ledger has no blocks"
            return _emit(1)
        return _emit(0)

    if not db_path.is_file():
        return _finalize_clean()

    import sqlite3
    from datetime import datetime, timezone
    from ctxfw.audit.contracts import HashChainedAuditBlockDTO
    from ctxfw.audit.verifier import apply_latch, fail_closed_audit, verify_chain
    from ctxfw.kernel.clock import SystemUtcClock

    now_ts = SystemUtcClock().now()
    conn = None
    try:
        try:
            conn = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True, timeout=5.0)
        except Exception:
            conn = sqlite3.connect(str(db_path), timeout=5.0)

        cursor = conn.cursor()
        tables = {r[0] for r in cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not tables:
            return _finalize_clean()

        if "tracekit_sessions" not in tables or "tracekit_audit_blocks" not in tables:
            report.update(
                chain_status="TAMPER_DETECTED (SCHEMA CORRUPTED)",
                total_blocks_audited=1,
                tamper_detected=True,
                details="Missing sealed tables (tracekit_sessions / tracekit_audit_blocks)",
            )
            return _emit(1)

        if session_id:
            sessions = cursor.execute(
                "SELECT session_id, genesis_hash FROM tracekit_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchall()
            if not sessions:
                verdict = fail_closed_audit(session_id, now_ts)
                report.update(
                    chain_status="TAMPER_DETECTED (SESSION NOT FOUND)",
                    total_blocks_audited=verdict.total_blocks_audited,
                    tamper_detected=True,
                    details=f"Session {session_id} not found in ledger (fail-closed)",
                )
                return _emit(1)
        else:
            sessions = cursor.execute(
                "SELECT session_id, genesis_hash FROM tracekit_sessions ORDER BY created_at ASC"
            ).fetchall()

        if not sessions:
            report["chain_status"] = "VERIFIED_CLEAN (0 SESSIONS)"
            return _finalize_clean()

        total_audited = 0
        tamper_detected = False
        broken_info = None
        latest_digest = None

        for sid, ghash in sessions:
            b_rows = cursor.execute(
                "SELECT block_id, session_id, block_seq, prev_block_hash, current_block_hash, "
                "intent_digest, reasoning_digest, action_digest, created_at "
                "FROM tracekit_audit_blocks WHERE session_id = ? ORDER BY block_seq ASC",
                (sid,),
            ).fetchall()

            blocks = []
            try:
                for r in b_rows:
                    ts = datetime.strptime(r[8], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
                    blocks.append(
                        HashChainedAuditBlockDTO(
                            block_id=r[0],
                            session_id=r[1],
                            block_seq=r[2],
                            prev_block_hash=r[3],
                            current_block_hash=r[4],
                            intent_digest=r[5],
                            reasoning_digest=r[6],
                            action_digest=r[7],
                            timestamp_utc=ts,
                        )
                    )
                    latest_digest = r[4]
                    known_hashes.add(r[4])
            except Exception as parse_err:
                verdict = fail_closed_audit(sid, now_ts)
                tamper_detected = True
                total_audited += verdict.total_blocks_audited
                broken_info = f"Session {sid} block data corrupted/tampered: {parse_err}"
                break

            latch_row = cursor.execute(
                "SELECT broken_seq FROM tracekit_verification_events WHERE session_id = ? AND is_tampered = 1 ORDER BY rowid LIMIT 1",
                (sid,),
            ).fetchone()
            latched_seq = latch_row[0] if latch_row else None

            verdict = verify_chain(
                session_id=sid,
                genesis_hash=ghash,
                blocks=blocks,
                verified_at=now_ts,
            )
            verdict = apply_latch(verdict, latched_seq)
            total_audited += verdict.total_blocks_audited

            if verdict.is_tampered:
                tamper_detected = True
                broken_info = f"Session {sid} broken at block {verdict.broken_block_seq}"
                break

        report["total_blocks_audited"] = total_audited
        report["latest_block_digest"] = latest_digest
        if tamper_detected:
            report.update(chain_status="TAMPER_DETECTED", tamper_detected=True, details=broken_info)
            return _emit(1)
        report["chain_status"] = "VERIFIED_CLEAN"
    except Exception as err:
        sys.stderr.write(f"[ERROR] Failed to verify TraceKit database: {err}\n")
        return 1
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    return _finalize_clean()


def handle_trace_command(argv: list[str]) -> int:
    """Handles ctxfw trace subcommand routing."""
    parser = argparse.ArgumentParser(
        prog="ctxfw trace",
        description="TraceKit hash-chained audit ledger inspection and backward verification.",
    )
    subparsers = parser.add_subparsers(dest="trace_subcommand", help="Trace subcommands")
    verify_parser = subparsers.add_parser("verify", help="Verify hash chain backward consistency")
    verify_parser.add_argument("--db", type=str, default=None, help="Path to tracekit.db SQLite database")
    verify_parser.add_argument("--session", "-s", type=str, default=None, help="Optional session ID to verify")
    verify_parser.add_argument("--json", action="store_true", help="Emit JSON")
    verify_parser.add_argument("--require-non-empty", action="store_true", help="Fail when the ledger contains no blocks")

    if not argv or (len(argv) == 1 and argv[0] in {"-h", "--help"}):
        parser.print_help()
        return 0

    args = parser.parse_args(argv)
    if args.trace_subcommand == "verify":
        return run_trace_verify(
            db_path_str=args.db,
            session_id=args.session,
            as_json=args.json,
            require_non_empty=args.require_non_empty,
        )
    parser.print_help()
    return 0


def handle_config_command(argv: list[str]) -> int:
    """Handles ctxfw config [list|show|get|set] commands."""
    from ctxfw.config import load_config, set_config_value

    if not argv or argv[0] in {"-h", "--help"}:
        print("usage: ctxfw config [list | show | get <key> | set <key> <value>]")
        print("\nManage dynamic configuration in ~/.ctxfw/config.json.")
        print("Examples:")
        print("  ctxfw config list")
        print("  ctxfw config show")
        print("  ctxfw config models")
        print("  ctxfw config sync-models")
        print("  ctxfw config get engine.mode")
        print("  ctxfw config set engine.mode passthrough")
        print("  ctxfw config set finops.model claude-opus-4")
        print("  ctxfw config set finops.roast_level cynical")
        return 0

    action = argv[0].lower()
    if action in {"list", "show"}:
        cfg = load_config()
        print(cfg.model_dump_json(indent=2))
        return 0
    elif action == "models":
        from ctxfw.finops import load_model_matrix

        catalog = load_model_matrix()
        out_dict = {mid: spec.model_dump(mode="json") for mid, spec in catalog.items()}
        print(json.dumps(out_dict, indent=2))
        return 0
    elif action == "sync-models":
        from ctxfw.finops import sync_model_matrix

        url = argv[1] if len(argv) > 1 else "https://ctxfw.heuristicolab.com/v1/model-matrix.json"
        ok, msg = sync_model_matrix(url=url)
        if ok:
            print(f"[OK] {msg}")
            return 0
        print(f"[ERROR] {msg}", file=sys.stderr)
        return 1
    elif action == "get":
        if len(argv) < 2:
            print("Error: missing key. Usage: ctxfw config get <key>", file=sys.stderr)
            return 1
        key = argv[1]
        cfg = load_config()
        data = cfg.model_dump(mode="json")
        parts = key.split(".")
        try:
            curr = data
            for p in parts:
                curr = curr[p]
            print(curr)
            return 0
        except (KeyError, TypeError):
            print(f"Error: key '{key}' not found in configuration.", file=sys.stderr)
            return 1
    elif action == "set":
        if len(argv) < 3:
            print("Error: missing key or value. Usage: ctxfw config set <key> <value>", file=sys.stderr)
            return 1
        key, value = argv[1], argv[2]
        try:
            set_config_value(key, value)
            print(f"[OK] Configuration updated: {key} = {value}")
            return 0
        except Exception as e:
            print(f"Error updating configuration: {e}", file=sys.stderr)
            return 1
    else:
        print(
            f"Unknown config action: '{action}'. Expected 'list', 'show', 'models', 'sync-models', 'get', or 'set'.",
            file=sys.stderr,
        )
        return 1


def handle_mode_command(argv: list[str]) -> int:
    """Handles ctxfw mode [distance|passthrough] shortcut command."""
    from ctxfw.config import load_config, set_config_value

    if not argv:
        cfg = load_config()
        print(f"Current engine mode: {cfg.engine.mode.value}")
        return 0

    if argv[0] in {"-h", "--help"}:
        print("usage: ctxfw mode [distance | passthrough]")
        print("\nQuick toggle between distance (AST pruning) and passthrough (untouched code) modes.")
        return 0

    target_mode = argv[0].lower().strip()
    if target_mode not in {"distance", "passthrough"}:
        print(f"Error: invalid engine mode '{target_mode}'. Allowed: distance, passthrough", file=sys.stderr)
        return 1

    try:
        set_config_value("engine.mode", target_mode)
        print(f"[OK] Context firewall mode switched to: {target_mode}")
        return 0
    except Exception as e:
        print(f"Error updating engine mode: {e}", file=sys.stderr)
        return 1


def _collect_finops_metrics(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Internal helper collecting sanitized FinOps, per-repo, and security metrics from local SQLite stores."""
    import re
    import sqlite3
    from ctxfw.storage.cache import get_canonical_cache_path
    from ctxfw.config import load_config
    from ctxfw.finops import (
        compute_arbitrage_recommendation,
        compute_compounded_savings,
        resolve_active_model,
    )

    cfg = load_config()
    active_model = resolve_active_model()
    compounding_factor = float(getattr(cfg.finops, "compounding_factor", 4.2))
    effective_price = float(cfg.finops.input_price_per_m)

    db_file = Path(db_path) if db_path else get_canonical_cache_path()

    total_evaluated = 0
    tokens_saved = 0
    usd_avoided = 0.0
    cycles = 0
    project_rows: list[dict[str, Any]] = []

    if db_file.is_file():
        try:
            conn = sqlite3.connect(str(db_file), timeout=3.0)
            cursor = conn.cursor()
            try:
                cols = {r[1] for r in cursor.execute("PRAGMA table_info(tokens_cache)").fetchall()}
                if cols and "project_name" not in cols:
                    conn.execute(
                        "ALTER TABLE tokens_cache ADD COLUMN project_name TEXT NOT NULL DEFAULT 'global'"
                    )
                    conn.commit()
                if cols and "project_id" not in cols:
                    conn.execute(
                        "ALTER TABLE tokens_cache ADD COLUMN project_id TEXT NOT NULL DEFAULT 'REPO-0000000000000000'"
                    )
                    conn.commit()
                if cols and "model_name" not in cols:
                    conn.execute(
                        "ALTER TABLE tokens_cache ADD COLUMN model_name TEXT NOT NULL DEFAULT 'auto'"
                    )
                    conn.commit()

                row = cursor.execute(
                    "SELECT count(*), sum(original_chars), sum(estimated_tokens_saved) FROM tokens_cache"
                ).fetchone()
                if row and row[0]:
                    cycles += int(row[0])
                    total_evaluated += (row[1] or 0) // 4
                    saved_from_cache = int(row[2] or 0)
                    tokens_saved += saved_from_cache
                    usd_avoided += (saved_from_cache / 1_000_000.0) * effective_price

                raw_proj = cursor.execute(
                    """
                    SELECT COALESCE(NULLIF(project_name, ''), 'global') AS proj,
                           COUNT(*),
                           SUM(original_chars),
                           SUM(estimated_tokens_saved)
                    FROM tokens_cache
                    GROUP BY proj
                    ORDER BY SUM(estimated_tokens_saved) DESC, COUNT(*) DESC
                    LIMIT 500
                    """
                ).fetchall()
                for p_name, p_cycles, p_orig_chars, p_saved in raw_proj:
                    safe_proj = re.sub(r"[^A-Za-z0-9._-]", "-", str(p_name or "global"))[:64] or "global"
                    p_eval_tok = int((p_orig_chars or 0) // 4)
                    p_saved_tok = int(p_saved or 0)
                    p_red_pct = round((p_saved_tok / max(1, p_eval_tok) * 100.0), 2) if p_eval_tok > 0 else 0.0
                    p_usd = round((p_saved_tok / 1_000_000.0) * effective_price, 6)
                    p_comp_usd = round(p_usd * compounding_factor, 6)
                    project_rows.append(
                        {
                            "project_name": safe_proj,
                            "cycles": int(p_cycles or 0),
                            "evaluated_tokens": p_eval_tok,
                            "tokens_saved": p_saved_tok,
                            "reduction_pct": p_red_pct,
                            "usd_saved": p_usd,
                            "compounded_usd_saved": p_comp_usd,
                        }
                    )
            except sqlite3.OperationalError:
                pass

            try:
                row2 = cursor.execute(
                    "SELECT count(*), sum(tokens_orig), sum(tokens_pruned), sum(usd_avoided) FROM telemetry_ledger"
                ).fetchone()
                if row2 and row2[0]:
                    cycles += int(row2[0])
                    total_evaluated += int(row2[1] or 0)
                    tokens_saved += int(row2[2] or 0)
                    usd_avoided += float(row2[3] or 0.0)
            except sqlite3.OperationalError:
                pass
            conn.close()
        except Exception:
            pass

    if usd_avoided == 0.0 and tokens_saved > 0:
        usd_avoided = (tokens_saved / 1_000_000.0) * effective_price

    reduction_pct = round((tokens_saved / max(1, total_evaluated) * 100.0), 2) if total_evaluated > 0 else 0.0
    compounded = compute_compounded_savings(
        tokens_saved=tokens_saved,
        model_spec=active_model,
        compounding_factor=compounding_factor,
        override_input_price_per_m=effective_price,
    )
    compounded_usd = round(usd_avoided * compounding_factor, 6)
    arbitrage = compute_arbitrage_recommendation(
        model_spec=active_model,
        evaluated_tokens=total_evaluated,
        tokens_saved=tokens_saved,
        compounding_factor=compounding_factor,
    )

    return {
        "cycles": cycles,
        "total_evaluated": total_evaluated,
        "tokens_saved": tokens_saved,
        "reduction_pct": reduction_pct,
        "usd_avoided": round(usd_avoided, 6),
        "compounding_factor": round(compounding_factor, 2),
        "compounded_tokens_saved": compounded["compounded_session_tokens"],
        "compounded_usd_avoided": compounded_usd,
        "active_model": active_model.model_id,
        "active_model_display": active_model.display_name,
        "input_price_per_m": effective_price,
        "output_price_per_m": active_model.output_price_per_m,
        "livebench_coding_score": active_model.livebench_coding_score,
        "livebench_agentic_score": active_model.livebench_agentic_score,
        "arbitrage": arbitrage,
        "projects": project_rows,
        "engine_mode": cfg.engine.mode.value,
        "max_distance": cfg.engine.max_distance,
    }


def generate_share_report(db_path: Optional[str] = None) -> str:
    """
    Generates a shareable Markdown report with telemetry, per-repository breakdown,
    multi-turn compounding savings, and LiveBench model arbitrage.
    Strictly enforces Invariant 4:
    The share reporter shall never include unpruned source code,
    private credentials, or raw file paths in the generated markdown output.
    """
    import re

    m = _collect_finops_metrics(db_path=db_path)
    cycles = m["cycles"]
    total_evaluated = m["total_evaluated"]
    tokens_saved = m["tokens_saved"]
    reduction_pct = m["reduction_pct"]
    usd_avoided = m["usd_avoided"]
    comp_factor = m["compounding_factor"]
    comp_tokens = m["compounded_tokens_saved"]
    comp_usd = m["compounded_usd_avoided"]
    project_rows = m["projects"]
    arb = m["arbitrage"]

    lines = [
        "# Context Firewall (ctxfw) // Sovereign FinOps ROI Report",
        "",
        "> Generated by ctxfw Sovereign Engine. 100% Local Air-Gapped Verification.",
        "",
        "## 1. Executive Telemetry",
        f"- **Audit Cycles Executed:** {cycles:,}",
        f"- **Original Tokens Evaluated:** {total_evaluated:,}",
        f"- **Tokens Pruned / Avoided:** {tokens_saved:,}",
        f"- **Net Context Reduction:** {reduction_pct:.2f}%",
        f"- **Estimated Monetary Savings:** ${usd_avoided:.4f} USD",
        f"- **Compounded Multi-Turn Session Savings ({comp_factor:.1f}x Cache+TTL):** ${comp_usd:.4f} USD ({comp_tokens:,} effective tokens)",
        f"- **Active Model Profile:** `{m['active_model_display']}` (`${m['input_price_per_m']:.2f}/1M` in | LiveBench Coding: `{m['livebench_coding_score']:.1f}`)",
        "",
        "## 2. Per-Repository FinOps Breakdown",
        "| Repository / Project | Cycles | Evaluated Tokens | Pruned Tokens | Reduction % | USD Saved | Compounded USD |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    if project_rows:
        for p in project_rows:
            p_name = p["project_name"]
            label = "`[legacy/global]`" if p_name == "global" else f"`{p_name}`"
            lines.append(
                f"| {label} | {p['cycles']:,} | {p['evaluated_tokens']:,} | {p['tokens_saved']:,} | "
                f"{p['reduction_pct']:.2f}% | ${p['usd_saved']:.4f} | ${p['compounded_usd_saved']:.4f} |"
            )
    else:
        lines.append("| `[no-active-projects]` | 0 | 0 | 0 | 0.00% | $0.0000 | $0.0000 |")

    lines.extend(
        [
            "",
            "## 3. LiveBench Model Efficiency & FinOps Arbitrage",
            f"- **Active Model:** `{m['active_model_display']}` (`{m['active_model']}`)",
            f"- **LiveBench Coding / Agentic Score:** `{m['livebench_coding_score']:.1f}` / `{m['livebench_agentic_score']:.1f}`",
            f"- **Pareto Guidance:** {arb['recommendation']}",
            "",
            "## 4. Operational Perimeter & Compliance",
            f"- **Active Engine Mode:** `{m['engine_mode']}`",
            f"- **Max Topological Depth:** D{m['max_distance']}",
            "- **Per-Repository Isolation:** Enabled (Workspace-Scoped Rules & D3 Symbol Index)",
            "- **Air-Gap Verification:** Certified Local (Zero Cloud Telemetry Egress)",
            "- **Code Privacy Assurance:** Zero unpruned source code blocks or confidential logic exported.",
            "",
        ]
    )
    report_text = "\n".join(lines)

    # Invariant 4 Sanitization Filters:
    # 1. Strip raw absolute paths (Windows C:\ or Unix /Users, /home)
    report_text = re.sub(r"[A-Za-z]:\\[A-Za-z0-9_\-\\]+", "[REDACTED_LOCAL_PATH]", report_text)
    report_text = re.sub(r"/(?:Users|home|root)/[A-Za-z0-9_\-/]+", "[REDACTED_LOCAL_PATH]", report_text)

    # 2. Strip potential secret credentials
    report_text = re.sub(r"(?:sk-[a-zA-Z0-9_\-]{15,}|ghp_[a-zA-Z0-9]{15,})", "[REDACTED_SECRET]", report_text)

    # 3. Ensure no unpruned source code blocks are present
    if "def " in report_text or "class " in report_text or "import " in report_text:
        sanitized_lines = []
        for line in report_text.splitlines():
            if re.match(r"^\s*(?:def\s|class\s|import\s|from\s)", line):
                continue
            sanitized_lines.append(line)
        report_text = "\n".join(sanitized_lines)

    return report_text


def _canonical_export_digest(payload_without_seal: Dict[str, Any]) -> str:
    """Computes deterministic SHA-256 over canonical sorted JSON payload (AXIOM-V41-4)."""
    canonical_bytes = json.dumps(
        payload_without_seal,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def export_report_json(
    db_path: Optional[str] = None,
    dev_alias: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Exports a tamper-evident, privacy-preserving developer FinOps snapshot for team aggregation.
    Enforces AXIOM-V41-3 (Zero source code, zero absolute paths, zero OS usernames)
    and AXIOM-V41-4 (Cryptographic SHA-256 seal).
    """
    import re
    from ctxfw.storage.telemetry import get_or_create_dev_uuid

    m = _collect_finops_metrics(db_path=db_path)
    raw_uuid = dev_alias or get_or_create_dev_uuid()
    anon_dev_id = "DEV-" + hashlib.sha256(str(raw_uuid).encode("utf-8")).hexdigest()[:12]

    clean_projects = []
    for p in m["projects"]:
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "-", str(p["project_name"]))[:64] or "global"
        clean_projects.append(
            {
                "project_name": safe_name,
                "cycles": int(p["cycles"]),
                "evaluated_tokens": int(p["evaluated_tokens"]),
                "tokens_saved": int(p["tokens_saved"]),
                "reduction_pct": float(p["reduction_pct"]),
                "usd_saved": float(p["usd_saved"]),
                "compounded_usd_saved": float(p["compounded_usd_saved"]),
            }
        )

    payload: Dict[str, Any] = {
        "schema_version": "4.1.0",
        "dev_id": anon_dev_id,
        "active_model": str(m["active_model"]),
        "active_model_display": str(m["active_model_display"]),
        "livebench_coding_score": float(m["livebench_coding_score"]),
        "cycles": int(m["cycles"]),
        "evaluated_tokens": int(m["total_evaluated"]),
        "tokens_saved": int(m["tokens_saved"]),
        "reduction_pct": float(m["reduction_pct"]),
        "direct_usd_saved": float(m["usd_avoided"]),
        "compounding_factor": float(m["compounding_factor"]),
        "compounded_tokens_saved": int(m["compounded_tokens_saved"]),
        "compounded_usd_saved": float(m["compounded_usd_avoided"]),
        "repositories": clean_projects,
    }
    payload["manifest_sha256"] = _canonical_export_digest(payload)
    return payload


def merge_team_reports(json_paths: List[str | Path]) -> str:
    """
    Verifies cryptographic seals and merges N developer JSON snapshots into a unified
    Team Executive FinOps & Multi-Repository Markdown report.
    Enforces AXIOM-V41-4: Fails closed on any tampered or malformed snapshot.
    """
    if not json_paths:
        raise ValueError("DETERMINISTIC_VALIDATION_ERROR: At least one JSON file is required for --team-merge.")
    expanded: List[str | Path] = []
    for raw_entry in json_paths:
        entry = Path(raw_entry)
        if entry.is_dir():
            found = sorted(entry.glob("*.json"))
            if not found:
                raise ValueError(f"DETERMINISTIC_VALIDATION_ERROR: No *.json snapshots found in directory: {entry.name}")
            expanded.extend(found)
        else:
            expanded.append(entry)
    json_paths = expanded
    if len(json_paths) > 500:
        raise ValueError("DETERMINISTIC_VALIDATION_ERROR: Cannot merge more than 500 snapshots at once.")

    total_cycles = 0
    total_eval = 0
    total_saved = 0
    total_direct_usd = 0.0
    total_comp_tokens = 0
    total_comp_usd = 0.0
    dev_rows: list[tuple[str, str, int, int, float, float]] = []
    repo_agg: dict[str, dict[str, Any]] = {}
    model_agg: dict[str, dict[str, Any]] = {}

    for raw_path in json_paths:
        p = Path(raw_path)
        if not p.is_file():
            raise ValueError(f"DETERMINISTIC_VALIDATION_ERROR: Snapshot file not found: {p.name}")
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(f"DETERMINISTIC_VALIDATION_ERROR: Invalid JSON in {p.name}: {exc}") from exc

        if not isinstance(data, dict) or "manifest_sha256" not in data:
            raise ValueError(f"SECURITY_TAMPER_DETECTED: Missing manifest_sha256 seal in {p.name}")

        claimed_seal = str(data["manifest_sha256"])
        unsigned = {k: v for k, v in data.items() if k != "manifest_sha256"}
        expected_seal = _canonical_export_digest(unsigned)
        if claimed_seal != expected_seal:
            raise ValueError(
                f"SECURITY_TAMPER_DETECTED: Integrity seal mismatch in {p.name} "
                f"(expected {expected_seal[:16]}..., got {claimed_seal[:16]}...)"
            )

        dev_id = str(data.get("dev_id", "DEV-unknown"))
        model_disp = str(data.get("active_model_display") or data.get("active_model", "unknown"))
        c_cycles = int(data.get("cycles", 0))
        c_eval = int(data.get("evaluated_tokens", 0))
        c_saved = int(data.get("tokens_saved", 0))
        c_usd = float(data.get("direct_usd_saved", 0.0))
        c_comp_tok = int(data.get("compounded_tokens_saved", c_saved))
        c_comp_usd = float(data.get("compounded_usd_saved", c_usd))
        c_score = float(data.get("livebench_coding_score", 0.0))

        total_cycles += c_cycles
        total_eval += c_eval
        total_saved += c_saved
        total_direct_usd += c_usd
        total_comp_tokens += c_comp_tok
        total_comp_usd += c_comp_usd

        dev_rows.append((dev_id, model_disp, c_cycles, c_saved, c_usd, c_comp_usd))

        m_bucket = model_agg.setdefault(
            model_disp,
            {"cycles": 0, "tokens_saved": 0, "direct_usd": 0.0, "comp_usd": 0.0, "score": c_score},
        )
        m_bucket["cycles"] += c_cycles
        m_bucket["tokens_saved"] += c_saved
        m_bucket["direct_usd"] += c_usd
        m_bucket["comp_usd"] += c_comp_usd

        for r in data.get("repositories", []):
            if not isinstance(r, dict):
                continue
            r_name = str(r.get("project_name", "global"))
            bucket = repo_agg.setdefault(
                r_name,
                {"cycles": 0, "eval": 0, "saved": 0, "usd": 0.0, "comp_usd": 0.0},
            )
            bucket["cycles"] += int(r.get("cycles", 0))
            bucket["eval"] += int(r.get("evaluated_tokens", 0))
            bucket["saved"] += int(r.get("tokens_saved", 0))
            bucket["usd"] += float(r.get("usd_saved", 0.0))
            bucket["comp_usd"] += float(r.get("compounded_usd_saved", 0.0))

    overall_red = (total_saved / max(1, total_eval) * 100.0) if total_eval > 0 else 0.0

    lines = [
        "# Context Firewall (ctxfw) // Team Executive FinOps & Multi-Repo Ledger",
        "",
        f"> Consolidated across **{len(dev_rows)} Verified Developer Nodes** (SHA-256 Attested).",
        "",
        "## 1. Team-Wide Executive Summary",
        f"- **Active Developer Nodes:** {len(dev_rows)}",
        f"- **Total Audit & Pruning Cycles:** {total_cycles:,}",
        f"- **Total Raw Tokens Evaluated:** {total_eval:,}",
        f"- **Total Direct Tokens Saved (1-Turn):** {total_saved:,} ({overall_red:.2f}% reduction)",
        f"- **Total Compounded Session Tokens Saved:** {total_comp_tokens:,}",
        f"- **Direct 1-Turn Monetary Savings:** ${total_direct_usd:.4f} USD",
        f"- **Compounded Multi-Turn Session Savings:** **${total_comp_usd:.4f} USD**",
        "",
        "## 2. Consolidated Per-Repository Breakdown",
        "| Repository / Project | Cycles | Evaluated Tokens | Pruned Tokens | Reduction % | Direct USD | Compounded USD |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    sorted_repos = sorted(repo_agg.items(), key=lambda kv: kv[1]["saved"], reverse=True)
    if sorted_repos:
        for r_name, b in sorted_repos:
            label = "`[legacy/global]`" if r_name == "global" else f"`{r_name}`"
            r_red = (b["saved"] / max(1, b["eval"]) * 100.0) if b["eval"] > 0 else 0.0
            lines.append(
                f"| {label} | {b['cycles']:,} | {b['eval']:,} | {b['saved']:,} | "
                f"{r_red:.2f}% | ${b['usd']:.4f} | ${b['comp_usd']:.4f} |"
            )
    else:
        lines.append("| `[no-active-projects]` | 0 | 0 | 0 | 0.00% | $0.0000 | $0.0000 |")

    lines.extend(
        [
            "",
            "## 3. Per-Developer Node Breakdown",
            "| Developer Node | Active Model | Cycles | Pruned Tokens | Direct USD | Compounded USD |",
            "| :--- | :--- | ---: | ---: | ---: | ---: |",
        ]
    )
    for d_id, d_mod, d_cyc, d_sav, d_usd, d_cusd in dev_rows:
        lines.append(
            f"| `{d_id}` | `{d_mod}` | {d_cyc:,} | {d_sav:,} | ${d_usd:.4f} | ${d_cusd:.4f} |"
        )

    lines.extend(
        [
            "",
            "## 4. Model Fleet & LiveBench Efficiency",
            "| Model | LiveBench Coding | Team Cycles | Pruned Tokens | Direct USD | Compounded USD |",
            "| :--- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for m_name, mb in sorted(model_agg.items(), key=lambda kv: kv[1]["comp_usd"], reverse=True):
        lines.append(
            f"| `{m_name}` | `{mb['score']:.1f}` | {mb['cycles']:,} | {mb['tokens_saved']:,} | "
            f"${mb['direct_usd']:.4f} | ${mb['comp_usd']:.4f} |"
        )
    lines.append("")
    return "\n".join(lines)


def handle_report_command(argv: list[str]) -> int:
    """Handles ctxfw report [--share] [--ci-markdown] [--export-json <path>] [--team-merge <files...>] [--output <file>] command."""
    parser = argparse.ArgumentParser(
        prog="ctxfw report",
        description="Generate FinOps telemetry, per-repository breakdown, and consolidated team ROI reports.",
    )
    parser.add_argument("--share", action="store_true", help="Generate shareable sanitized Markdown ROI report (Invariant 4)")
    parser.add_argument("--ci-markdown", action="store_true", help="Generate CI/CD PR dependency and FinOps summary via CIGatekeeper")
    parser.add_argument("--export-json", type=str, default=None, help="Export tamper-evident developer JSON snapshot for team consolidation")
    parser.add_argument("--dev-alias", type=str, default=None, help="Optional developer identifier to hash into DEV-<id> during --export-json")
    parser.add_argument("--team-merge", nargs="+", default=None, help="Consolidate multiple developer JSON snapshots into a Team Executive Report")
    parser.add_argument("--license-key", type=str, default=None, help="Team/Enterprise license key (or set CTXFW_LICENSE_KEY)")
    parser.add_argument("--output", "-o", type=str, default=None, help="Save report to specified output path")
    parser.add_argument("--db", type=str, default=None, help="Path to SQLite telemetry database")

    args = parser.parse_args(argv)

    if args.export_json:
        payload = export_report_json(db_path=args.db, dev_alias=args.dev_alias)
        out_p = Path(args.export_json).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"[OK] Attested FinOps JSON snapshot exported to {out_p} (seal: {payload['manifest_sha256'][:16]}...)")
        return 0

    if args.team_merge:
        from ctxfw.finops.licensing import verify_license_key

        lic = verify_license_key(args.license_key)
        if not lic.is_valid:
            print(lic.message, file=sys.stderr)
            return 1

        try:
            merged_md = merge_team_reports(args.team_merge)
        except ValueError as err:
            print(f"[ERROR] {err}", file=sys.stderr)
            return 1
        merged_md = f"{lic.message}\n\n{merged_md}"
        if args.output:
            out_p = Path(args.output).resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(merged_md, encoding="utf-8")
            print(f"[OK] Team executive report written to {out_p} ({lic.message})")
        else:
            print(merged_md)
        return 0

    if args.ci_markdown:
        from ctxfw.gatekeeper import CIGatekeeper
        gatekeeper = CIGatekeeper()
        changed_files = gatekeeper.detect_changed_files()
        classified = gatekeeper.classify_perimeter(changed_files)
        report_md = gatekeeper.generate_markdown_summary(classified)
        if args.output:
            out_p = Path(args.output).resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(report_md, encoding="utf-8")
        else:
            sys.stdout.write(report_md + "\n")
        return 0

    report_md = generate_share_report(db_path=args.db)

    if args.output:
        out_p = Path(args.output).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(report_md, encoding="utf-8")
        print(f"[OK] Shareable report written to {out_p}")
    else:
        print(report_md)

    return 0


def _detect_non_python_files(diff_text: str) -> List[str]:
    """Returns changed paths in a unified diff that the static Python checks cannot inspect."""
    import re

    skipped: List[str] = []

    def _add(path: str) -> None:
        clean = path.split("\t", 1)[0].strip()
        if clean.startswith(("a/", "b/")):
            clean = clean[2:]
        if not clean or clean == "/dev/null" or clean.endswith(".py") or clean in skipped:
            return
        skipped.append(clean)

    for m in re.finditer(r"^diff --git a/(?P<a>.+?) b/(?P<b>.+?)$", diff_text, re.MULTILINE):
        _add(m.group("b"))
    for m in re.finditer(r"^\+\+\+ (?P<p>.+?)\s*$", diff_text, re.MULTILINE):
        _add(m.group("p"))
    return skipped


def _seal_gate_in_tracekit(diff_text: str, verdict: str, state: str, eval_id: str, delta: int) -> None:
    """Best-effort: append the gate verdict to the local hash-chained TraceKit ledger."""
    try:
        from ctxfw.audit.store import TraceKitStore, resolve_tracekit_db_path
        from ctxfw.kernel.clock import SystemUtcClock
        from ctxfw.swegate.contracts import sha256_hex

        store = TraceKitStore(resolve_tracekit_db_path(), clock=SystemUtcClock())
        try:
            store.record_step(
                session_id=f"SES-gate-{sha256_hex(diff_text)[:12]}",
                user_prompt="ctxfw gate: local diff verification",
                plan_summary="SWE-Gate CLI verification",
                tool_or_file="swe_gate.cli",
                payload=f"CLI_GATE_{verdict}: eval_id={eval_id} state={state} delta={delta}",
            )
        finally:
            store.close()
    except Exception:
        pass


def handle_gate_command(argv: list[str]) -> int:
    """
    Handles `ctxfw gate` (also `ctxfw check diff`): local, Apache-2.0 architectural diff verification.

    Without --tests-passed/--tests-failed only the static architectural checks run
    (functional tests are reported as NOT_SUPPLIED). Exit code 1 on any violation or malformed diff.
    A Team license is required only for --github-summary.
    """
    import subprocess
    from ctxfw.storage.cache import get_canonical_cache_path, resolve_project_identity
    from ctxfw.swegate.contracts import (
        ArchitecturalConstraintRuleDTO,
        FunctionalTestResultDTO,
        FunctionalVerdict,
        GateState,
        GateVerdict,
        PatchMetadataDTO,
        ViolationType,
        format_violation,
        sha256_hex,
    )
    from ctxfw.swegate.gate import SweGateVerifier
    from ctxfw.swegate.inspector import SweGateInspector
    from ctxfw.swegate.store import SweGateStore

    parser = argparse.ArgumentParser(
        prog="ctxfw gate",
        description="Verify a unified diff against architectural constraints (type-ignore bans, import bans, complexity budget).",
    )
    parser.add_argument("--diff", type=str, default=None, help="Path to unified diff file (or '-' for stdin). Defaults to git diff.")
    parser.add_argument("--staged", action="store_true", help="Inspect staged git diff (`git diff --cached`)")
    parser.add_argument("--base", type=str, default=None, help="Git base ref for diff (e.g. origin/main)")
    parser.add_argument("--commit-sha", type=str, default=None, help="40-char commit SHA (defaults to a hash of the diff)")
    parser.add_argument("--pr-id", type=int, default=1, help="Pull Request numeric ID (default: 1)")
    parser.add_argument("--author-kind", type=str, default="AGENT", choices=["AGENT", "HUMAN"], help="Patch author type")
    parser.add_argument("--tests-passed", type=int, default=None, help="Count of passed functional tests (omit for static-only checks)")
    parser.add_argument("--tests-failed", type=int, default=None, help="Count of failed functional tests (omit for static-only checks)")
    parser.add_argument("--max-cyclomatic-delta", type=int, default=10, help="Maximum allowed net cyclomatic complexity increase")
    parser.add_argument("--allow-type-ignore", action="store_true", help="Permit `# type: ignore` annotations in added lines")
    parser.add_argument("--disallow-import", action="append", default=[], help="Disallow module import (may be specified multiple times)")
    parser.add_argument("--fail-on-unsupported", action="store_true", help="Fail when the diff touches non-Python files the static checks cannot inspect")
    parser.add_argument("--repo-name", type=str, default=None, help="Repository slug (auto-detected from workspace if omitted)")
    parser.add_argument("--license-key", type=str, default=None, help="Team license key (only needed with --github-summary; or set CTXFW_LICENSE_KEY)")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    parser.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 output")
    parser.add_argument("--github-summary", action="store_true", help="Append Markdown verdict to $GITHUB_STEP_SUMMARY (Team license)")

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)

    def _fail(code: str, message: str) -> int:
        sys.stderr.write(f"{message}\n")
        if args.json:
            print(json.dumps({"verdict": code, "state": "REJECTED_INVALID", "message": message}, indent=2))
        elif args.sarif:
            from ctxfw.cli.sarif import build_gate_sarif

            print(json.dumps(build_gate_sarif("workspace", [f"{code}|{message[:120]}"]), indent=2))
        return 1

    lic = None
    if args.github_summary:
        from ctxfw.finops.licensing import verify_license_key

        lic = verify_license_key(args.license_key)
        if not lic.is_valid:
            sys.stderr.write(f"{lic.message}\n")
            if args.json:
                print(json.dumps({"verdict": "LICENSE_REQUIRED", "state": lic.status.value, "message": lic.message}, indent=2))
            return 1

    # 1. Resolve unified diff text
    diff_text: Optional[str] = None
    if args.diff:
        if args.diff == "-":
            diff_text = sys.stdin.read()
        else:
            diff_path = Path(args.diff)
            if not diff_path.is_file():
                return _fail("DIFF_NOT_FOUND", f"[SWE-GATE ERROR] Diff file not found: {args.diff}")
            diff_text = diff_path.read_text(encoding="utf-8")
    else:
        git_cmd = ["git", "diff"]
        if args.staged:
            git_cmd.append("--cached")
        elif args.base:
            git_cmd.append(args.base)
        else:
            git_cmd.append("HEAD")
        try:
            proc = subprocess.run(git_cmd, capture_output=True, text=True, check=False)
            diff_text = proc.stdout
            if proc.returncode != 0:
                return _fail("GIT_ERROR", f"[SWE-GATE ERROR] git diff failed: {proc.stderr.strip()[:200]}")
        except Exception as exc:
            return _fail("GIT_ERROR", f"[SWE-GATE ERROR] Failed to invoke git diff: {exc}")

    if not isinstance(diff_text, str) or not diff_text.strip():
        return _fail("EMPTY_DIFF", "[SWE-GATE REJECTED] Empty or missing unified diff (fail-closed).")
    diff_text = diff_text.lstrip("\ufeff").replace("\r\n", "\n")

    # 2. Resolve commit SHA and repository identity
    commit_sha = args.commit_sha
    if not commit_sha or len(commit_sha.strip()) != 40:
        commit_sha = sha256_hex(diff_text)[:40]

    _, detected_repo = resolve_project_identity(Path.cwd())
    repo_name = args.repo_name or (detected_repo if detected_repo != "global" else "workspace/repo")

    try:
        meta = PatchMetadataDTO(
            commit_sha=commit_sha.lower(),
            author_kind=args.author_kind,
            pr_id=args.pr_id,
            diff_size_bytes=len(diff_text.encode("utf-8")),
        )
    except Exception:
        meta = None

    try:
        disallowed = tuple(dict.fromkeys(m.strip() for m in (args.disallow_import or []) if m.strip()))
        rule = ArchitecturalConstraintRuleDTO(
            rule_id="RULE-cli-gate",
            max_cyclomatic_delta=args.max_cyclomatic_delta,
            forbid_type_ignores=not args.allow_type_ignore,
            disallowed_import_modules=disallowed,
        )
    except Exception:
        rule = None

    skipped_non_python = _detect_non_python_files(diff_text)
    static_only = args.tests_passed is None and args.tests_failed is None
    tests_passed = 0 if args.tests_passed is None else args.tests_passed
    tests_failed = 0 if args.tests_failed is None else args.tests_failed

    eval_id = "EVL-static-only" if static_only else "EVL-unrecorded"
    invalid_input = False
    is_functional_passed: Optional[bool] = None

    if static_only:
        # Static architectural checks only: no functional test counts are fabricated.
        try:
            if meta is None or rule is None:
                raise ValueError("VALIDATION_FAIL")
            cyclomatic_delta, violations = SweGateInspector.inspect(meta, rule, diff_text)
            violations = tuple(violations)
        except (ValueError, TypeError):
            cyclomatic_delta, invalid_input = 0, True
            violations = (format_violation(ViolationType.INVALID_INPUT, "patch"),)
        if args.fail_on_unsupported:
            violations = violations + tuple(f"UNSUPPORTED_LANGUAGE|{p}" for p in skipped_non_python)
        is_allowed = len(violations) == 0
        final_state_value = "PASS_GATE" if is_allowed else ("REJECTED_INVALID" if invalid_input else "REJECT_GATE")
        verdict_value = GateVerdict.ALLOW_MERGE.value if is_allowed else GateVerdict.REJECT_ARCHITECTURAL_VIOLATION.value
    else:
        try:
            fv = (
                FunctionalVerdict.PASSED
                if (tests_failed == 0 and tests_passed >= 1)
                else FunctionalVerdict.FAILED
            )
            functional = FunctionalTestResultDTO(
                tests_passed=tests_passed,
                tests_failed=tests_failed,
                functional_verdict=fv,
            )
        except Exception:
            functional = None

        audit, trace = SweGateVerifier.evaluate_traced(meta, functional, rule, diff_text)
        final_state = trace[-1] if trace else GateState.REJECTED_INVALID

        try:
            env_db = os.environ.get("CTXFW_SWEGATE_DB")
            db_path = Path(env_db) if env_db else (Path(get_canonical_cache_path()).parent / "swegate.db")
            db_path.parent.mkdir(parents=True, exist_ok=True)
            store = SweGateStore(db_path)
            try:
                repo_id = store.register_repository(repo_name)
                fallback_meta = (
                    meta
                    if isinstance(meta, PatchMetadataDTO)
                    else PatchMetadataDTO(
                        commit_sha=sha256_hex(diff_text)[:40],
                        author_kind="AGENT",
                        pr_id=1,
                        diff_size_bytes=max(1, len(diff_text.encode("utf-8"))),
                    )
                )
                decided = (
                    final_state
                    if final_state in (GateState.DECIDED_PASS, GateState.DECIDED_REJECT)
                    else GateState.DECIDED_REJECT
                )
                rec_id, committed_state, _ = store.record_evaluation(
                    repo_id, fallback_meta, audit, decided_state=decided
                )
                if rec_id:
                    eval_id = rec_id
                if final_state in (GateState.DECIDED_PASS, GateState.DECIDED_REJECT):
                    final_state = committed_state
            finally:
                store.close()
        except Exception:
            pass

        violations = tuple(audit.architectural_violations)
        if args.fail_on_unsupported:
            violations = violations + tuple(f"UNSUPPORTED_LANGUAGE|{p}" for p in skipped_non_python)
        cyclomatic_delta = audit.cyclomatic_delta
        is_functional_passed = audit.is_functional_passed
        is_allowed = (
            audit.gate_verdict is GateVerdict.ALLOW_MERGE
            and final_state is GateState.PASS_GATE
            and not (args.fail_on_unsupported and skipped_non_python)
        )
        final_state_value = final_state.value
        verdict_value = GateVerdict.ALLOW_MERGE.value if is_allowed else GateVerdict.REJECT_ARCHITECTURAL_VIOLATION.value

    _seal_gate_in_tracekit(diff_text, verdict_value, final_state_value, eval_id, cyclomatic_delta)

    result_payload: Dict[str, Any] = {
        "verdict": verdict_value,
        "state": final_state_value,
        "evaluation_id": eval_id,
        "repository": repo_name,
        "commit_sha": commit_sha,
        "static_only": static_only,
        "functional_tests": "NOT_SUPPLIED" if static_only else {"passed": tests_passed, "failed": tests_failed},
        "is_functional_passed": is_functional_passed,
        "cyclomatic_delta": cyclomatic_delta,
        "max_cyclomatic_delta": args.max_cyclomatic_delta,
        "architectural_violations": list(violations),
        "skipped_non_python_files": skipped_non_python,
    }
    if lic is not None:
        result_payload["license"] = {
            "id": lic.license_id,
            "org": lic.org,
            "tier": lic.tier.value if lic.tier else None,
            "days_remaining": lic.days_remaining,
        }

    functional_line = (
        "NOT_SUPPLIED (static architectural checks only)"
        if static_only
        else f"{'PASSED' if is_functional_passed else 'FAILED'} (+{tests_passed} / -{tests_failed})"
    )
    md_lines = [
        f"## SWE-Gate CI Verification // `{'ALLOW_MERGE' if is_allowed else 'REJECTED'}`",
        "",
        f"- **Repository:** `{repo_name}`",
        f"- **Evaluation ID:** `{eval_id}`",
        f"- **Verdict:** `{verdict_value}` (`{final_state_value}`)",
        f"- **Functional Tests:** {functional_line}",
        f"- **Cyclomatic Complexity Delta:** `{cyclomatic_delta:+d}` (max allowed: `{args.max_cyclomatic_delta:+d}`)",
    ]
    if lic is not None:
        md_lines.insert(2, f"- **License:** `{lic.message}`")
    if violations:
        md_lines.append("- **Architectural Violations Detected:**")
        for v in violations:
            md_lines.append(f"  - `{v}`")
    else:
        md_lines.append("- **Architectural Violations Detected:** `0 (Clean)`")
    if skipped_non_python:
        md_lines.append(f"- **Non-Python files not inspected:** {len(skipped_non_python)}")
    md_summary = "\n".join(md_lines) + "\n"

    summary_env = os.environ.get("GITHUB_STEP_SUMMARY")
    if args.github_summary and summary_env:
        try:
            with open(summary_env, "a", encoding="utf-8") as sf:
                sf.write(md_summary + "\n")
        except Exception:
            pass

    if args.sarif:
        from ctxfw.cli.sarif import build_gate_sarif

        print(json.dumps(build_gate_sarif(repo_name, violations, args.diff), indent=2))
    elif args.json:
        print(json.dumps(result_payload, indent=2))
    else:
        if skipped_non_python:
            shown = ", ".join(skipped_non_python[:5]) + (" ..." if len(skipped_non_python) > 5 else "")
            sys.stderr.write(
                f"[NOTE] Static Python checks skipped {len(skipped_non_python)} non-Python file(s): {shown} "
                "(use --fail-on-unsupported to enforce).\n"
            )
        print(md_summary)

    return 0 if is_allowed else 1


def handle_license_command(argv: list[str]) -> int:
    """
    Handles `ctxfw license [status|activate]`. The `issue` subcommand exists only for the
    vendor environment (CTXFW_INTERNAL_VENDOR_CLI=1) and is hidden from end users.
    """
    from ctxfw.finops.licensing import issue_license_key, verify_license_key

    vendor_mode = os.environ.get("CTXFW_INTERNAL_VENDOR_CLI") == "1"

    parser = argparse.ArgumentParser(
        prog="ctxfw license",
        description="Verify or activate a CTXFW Team Governance license.",
    )
    sub = parser.add_subparsers(dest="action")

    st_p = sub.add_parser("status", help="Verify active Team license status")
    st_p.add_argument("--key", type=str, default=None, help="Explicit license key to inspect")
    st_p.add_argument("--json", action="store_true", help="Emit JSON status")

    act_p = sub.add_parser("activate", help="Persist a Team license key to ~/.ctxfw/license.key")
    act_p.add_argument("key", type=str, help="CTXFW license key string")

    if vendor_mode:
        iss_p = sub.add_parser("issue", help="Sign and emit a new license key (requires CTXFW_MASTER_PRIVATE_KEY)")
        iss_p.add_argument("--org", type=str, required=True, help="Organization or squad name")
        iss_p.add_argument("--tier", type=str, default="TEAM_TRIAL", choices=["TEAM_TRIAL", "TEAM_PRO", "ENTERPRISE"], help="License tier")
        iss_p.add_argument("--days", type=int, default=7, help="Validity duration in days (default: 7)")
        iss_p.add_argument("--id", dest="license_id", type=str, default=None, help="Optional custom license ID")
        iss_p.add_argument("--max-devs", type=int, default=15, help="Max developers in squad (default: 15)")
        iss_p.add_argument("--max-repos", type=int, default=5, help="Max CI/CD repositories (default: 5)")

    if not argv:
        argv = ["status"]
    if argv[0] == "issue" and not vendor_mode:
        sys.stderr.write("[ERROR] 'ctxfw license issue' is restricted to internal vendor environments.\n")
        return 1
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)

    if args.action == "activate":
        lic = verify_license_key(args.key)
        if not lic.is_valid:
            print(lic.message, file=sys.stderr)
            return 1
        dest = Path.home() / ".ctxfw" / "license.key"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(args.key.strip() + "\n", encoding="utf-8")
        print(f"[OK] License activated and saved to {dest}\n{lic.message}")
        return 0

    if args.action == "issue":
        try:
            signed_key = issue_license_key(
                org=args.org,
                tier=args.tier,
                days=args.days,
                license_id=args.license_id,
                max_devs=args.max_devs,
                max_repos=args.max_repos,
            )
            print(signed_key)
            return 0
        except Exception as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 1

    lic = verify_license_key(getattr(args, "key", None))
    if getattr(args, "json", False):
        print(lic.model_dump_json(indent=2))
    else:
        print(lic.message)
    return 0 if lic.is_valid else 1


_OVERVIEW = f"""ctxfw {__version__}: local context firewall for AI coding agents

Usage: ctxfw <command> [options]

Commands:
  pack     Compact a file and its local imports into an AST context bundle
  scan     Screen a file or stdin for prompt injection and hidden Unicode
  check    Verify specs, diffs, and the audit ledger (check spec | diff | ledger | ci)
  setup    Wire the MCP server into detected coding agents (--dry-run to preview)
  doctor   Read-only health and isolation diagnostics (--json)
  serve    Run local servers (serve mcp | proxy | service)
  stats    Token savings and reports (stats audit | benchmark | report)

Also: config, license. Older names still work: mcp, proxy, service, ci, gate, audit, trace,
spec, benchmark, report, init, install, mode.

Quickstart:
  ctxfw doctor
  ctxfw pack path/to/file.py
  ctxfw scan untrusted.txt

Docs: https://github.com/heuristicolab/ctxfw
"""


def _call_legacy_main(entry: Any, rest: List[str]) -> None:
    """Runs a legacy argparse-based `main()` with `rest` as its argv."""
    sys.argv = [sys.argv[0]] + list(rest)
    entry()


def _run_mcp(rest: List[str]) -> None:
    if rest and rest[0] in {"-h", "--help"}:
        print("usage: ctxfw mcp\n\nStart the stdio Model Context Protocol (MCP) server. Normally launched by your IDE.")
        return
    try:
        if sys.stdin is not None and sys.stdin.isatty():
            sys.stderr.write(
                "[ctxfw mcp] Listening for JSON-RPC 2.0 frames on stdio (Ctrl+C to stop). "
                "Configure your IDE with 'ctxfw setup'.\n"
            )
    except Exception:
        pass
    from ctxfw.mcp import main as mcp_main

    mcp_main()


def handle_serve_command(argv: Optional[List[str]] = None) -> int:
    """`ctxfw serve <mcp|proxy|service>`: run local runtime servers."""
    rest = list(argv) if argv is not None else []
    if not rest or rest[0] in {"-h", "--help"}:
        print("usage: ctxfw serve <mcp | proxy | service> [options]\n")
        print("  mcp      Stdio MCP server (what your IDE launches)")
        print("  proxy    Local reverse proxy on 127.0.0.1:8765 (needs: pip install \"ctxfw[proxy]\")")
        print("  service  Install/manage the proxy as a background service")
        return 0
    target, tail = rest[0], rest[1:]
    if target == "mcp":
        _run_mcp(tail)
        return 0
    if target == "proxy":
        from ctxfw.proxy import main as proxy_main

        _call_legacy_main(proxy_main, tail)
        return 0
    if target == "service":
        from ctxfw.service import handle_service_command

        return handle_service_command(tail)
    sys.stderr.write(f"[ERROR] Unknown serve target '{target}'. Use: mcp, proxy, or service.\n")
    return 2


def handle_check_command(argv: Optional[List[str]] = None) -> int:
    """`ctxfw check <spec|diff|ledger|ci>`: local verification gates."""
    rest = list(argv) if argv is not None else []
    if not rest or rest[0] in {"-h", "--help"}:
        print("usage: ctxfw check <spec | diff | ledger | ci> [options]\n")
        print("  spec <file>   Verify a specification brief (bounds, FSM, error taxonomy, >= 5 negative invariants)")
        print("  diff          Verify a unified diff against architectural constraints (free, local)")
        print("  ledger        Verify the hash-chained audit ledger")
        print("  ci            PR dependency and token impact summary")
        return 0
    target, tail = rest[0], rest[1:]
    if target == "spec":
        return handle_spec_command(["verify"] + tail)
    if target == "diff":
        return handle_gate_command(tail)
    if target == "ledger":
        return handle_trace_command(["verify"] + tail)
    if target == "ci":
        from ctxfw.gatekeeper import main as gatekeeper_main

        _call_legacy_main(gatekeeper_main, tail)
        return 0
    sys.stderr.write(f"[ERROR] Unknown check target '{target}'. Use: spec, diff, ledger, or ci.\n")
    return 2


def handle_stats_command(argv: Optional[List[str]] = None) -> int:
    """`ctxfw stats [audit|benchmark|report]`: local token savings, benchmarks, and reports."""
    rest = list(argv) if argv is not None else []
    if rest and rest[0] in {"-h", "--help"}:
        print("usage: ctxfw stats [audit | benchmark | report] [options]\n")
        print("  audit      Token savings from the local ledger (default)")
        print("  benchmark  Profile token reduction on a path")
        print("  report     Shareable ROI report, JSON export, team merge")
        return 0
    target = rest[0] if rest else "audit"
    tail = rest[1:] if rest else []
    if target in {"audit", "benchmark", "report"}:
        pass
    else:
        target, tail = "audit", rest
    if target == "benchmark":
        parser = build_parser()
        parsed = parser.parse_args(["benchmark"] + tail)
        return int(parsed.func(parsed))
    if target == "report":
        return handle_report_command(tail)
    from ctxfw.auditor import main as auditor_main

    _call_legacy_main(auditor_main, tail)
    return 0


def _build_primary_passthrough(subparsers: Any, name: str, help_text: str, runner: Any) -> None:
    sub = subparsers.add_parser(name, help=help_text, add_help=False)
    sub.add_argument("rest", nargs=argparse.REMAINDER)
    sub.set_defaults(func=lambda parsed, _runner=runner: int(_runner(list(parsed.rest)) or 0))


def build_parser() -> argparse.ArgumentParser:
    """Builds the central subcommand parser for ctxfw (primary commands plus legacy aliases)."""
    parser = argparse.ArgumentParser(
        prog="ctxfw",
        description=_OVERVIEW.split("\n", 1)[0] + "\n\n"
        "Primary commands: pack, scan, check, setup, doctor, serve, stats.\n"
        "Legacy aliases: mcp, proxy, service, ci, gate, audit, trace, spec, benchmark, report, init, install, mode.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    # Primary commands
    _build_primary_passthrough(subparsers, "pack", "Compact a file and its local imports into an AST context bundle", handle_pack_command)
    _build_primary_passthrough(subparsers, "scan", "Screen a file or stdin for prompt injection and hidden Unicode", handle_scan_command)
    _build_primary_passthrough(subparsers, "check", "Verify specs, diffs, and the audit ledger", handle_check_command)
    _build_primary_passthrough(subparsers, "setup", "Wire the MCP server into detected coding agents", handle_setup_cli)
    _build_primary_passthrough(subparsers, "doctor", "Read-only health and isolation diagnostics", run_doctor_cli)
    _build_primary_passthrough(subparsers, "serve", "Run local servers (mcp, proxy, service)", handle_serve_command)
    _build_primary_passthrough(subparsers, "stats", "Token savings, benchmarks, and reports", handle_stats_command)

    # Legacy: install
    install_parser = subparsers.add_parser("install", help="(legacy) Install Context Firewall into agentic IDEs & CLI environments")
    install_parser.add_argument("--claude", action="store_true", help="Zero-touch installation for Claude Code CLI (~/.claude.json) and Claude Desktop")
    install_parser.add_argument("--global", dest="global_install", action="store_true", help="Perform zero-touch onboarding across installed IDEs")

    def _run_install_dispatch(parsed_args: argparse.Namespace) -> int:
        cli_args: List[str] = []
        if getattr(parsed_args, "claude", False):
            cli_args.append("--claude")
        if getattr(parsed_args, "global_install", False):
            cli_args.append("--global")
        return handle_install_cli(cli_args)

    install_parser.set_defaults(func=_run_install_dispatch)

    # Legacy: init
    init_parser = subparsers.add_parser("init", help="(legacy) Initialize agent rules and skills in a workspace")
    init_parser.add_argument("target_dir", nargs="?", default=None, help="Target directory for workspace perimeter")
    init_parser.add_argument("--claude", action="store_true", help="Zero-touch installation for Claude Code CLI (~/.claude.json) and Claude Desktop")
    init_parser.add_argument("--global", dest="global_init", action="store_true", help="Perform zero-touch onboarding across installed IDEs")
    init_parser.add_argument("--repo", nargs="?", const="", default=None, help="Deploy canonical SPEC.axioms.md and git pre-commit verification hook")

    def _run_init_dispatch(parsed_args: argparse.Namespace) -> int:
        cli_args: List[str] = []
        if getattr(parsed_args, "claude", False):
            cli_args.append("--claude")
        if getattr(parsed_args, "global_init", False):
            cli_args.append("--global")
        if getattr(parsed_args, "repo", None) is not None:
            cli_args.append("--repo")
            if parsed_args.repo:
                cli_args.append(parsed_args.repo)
        if getattr(parsed_args, "target_dir", None):
            cli_args.append(parsed_args.target_dir)
        return handle_init_cli(cli_args)

    init_parser.set_defaults(func=_run_init_dispatch)

    # config / mode / report / gate / trace
    config_parser = subparsers.add_parser("config", help="Inspect and mutate dynamic configuration in ~/.ctxfw/config.json")
    config_parser.add_argument("action", nargs="?", default="list", choices=["list", "show", "models", "sync-models", "get", "set"], help="Action: list, show, models, sync-models, get, set")
    config_parser.add_argument("key", nargs="?", default=None, help="Configuration key path (e.g. engine.mode)")
    config_parser.add_argument("value", nargs="?", default=None, help="New value for configuration key")

    mode_parser = subparsers.add_parser("mode", help="Quick toggle between distance and passthrough modes")
    mode_parser.add_argument("target_mode", nargs="?", default=None, choices=["distance", "passthrough"], help="Operating mode")

    report_parser = subparsers.add_parser("report", help="Generate FinOps ROI telemetry reports")
    report_parser.add_argument("--share", action="store_true", help="Generate shareable sanitized Markdown ROI report")
    report_parser.add_argument("--ci-markdown", action="store_true", help="Generate CI/CD PR dependency and FinOps summary via CIGatekeeper")
    report_parser.add_argument("--export-json", type=str, default=None, help="Export tamper-evident developer JSON snapshot")
    report_parser.add_argument("--team-merge", nargs="+", default=None, help="Consolidate multiple developer JSON snapshots (files or directories)")
    report_parser.add_argument("--output", "-o", type=str, default=None, help="Save report to specified output path")
    report_parser.add_argument("--db", type=str, default=None, help="Path to SQLite telemetry database")

    gate_parser = subparsers.add_parser("gate", help="Verify a unified diff against architectural constraints (same as: check diff)")
    gate_parser.add_argument("--diff", type=str, default=None, help="Path to unified diff file")
    gate_parser.add_argument("--staged", action="store_true", help="Inspect staged git diff")
    gate_parser.add_argument("--max-cyclomatic-delta", type=int, default=10, help="Max allowed cyclomatic delta")

    trace_parser = subparsers.add_parser("trace", help="Inspect and verify the hash-chained audit ledger (same as: check ledger)")
    trace_sub = trace_parser.add_subparsers(dest="trace_subcommand")
    trace_verify_parser = trace_sub.add_parser("verify", help="Verify hash chain backward consistency")
    trace_verify_parser.add_argument("--db", type=str, default=None, help="Path to tracekit.db SQLite database")
    trace_verify_parser.add_argument("--session", "-s", type=str, default=None, help="Optional session ID to verify")
    trace_verify_parser.add_argument("--json", action="store_true", help="Emit JSON")
    trace_verify_parser.add_argument("--require-non-empty", action="store_true", help="Fail when the ledger has no blocks")

    def _run_trace_dispatch(parsed_args: argparse.Namespace) -> int:
        if getattr(parsed_args, "trace_subcommand", None) == "verify":
            return run_trace_verify(
                db_path_str=getattr(parsed_args, "db", None),
                session_id=getattr(parsed_args, "session", None),
                as_json=getattr(parsed_args, "json", False),
                require_non_empty=getattr(parsed_args, "require_non_empty", False),
            )
        trace_parser.print_help()
        return 0

    trace_parser.set_defaults(func=_run_trace_dispatch)

    benchmark.register_parser(subparsers)

    return parser


_LEGACY_COMMANDS = {
    "mcp", "proxy", "ci", "gate", "license", "audit", "trace", "init", "install",
    "service", "spec", "doctor", "benchmark", "config", "mode", "report",
}


def main():
    try:
        if sys.stdout.isatty() and hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    argv = sys.argv[1:]
    if not argv:
        safe_write(render_overview(__version__, sys.stdout), sys.stdout)
        return

    first, rest = argv[0], argv[1:]

    if first in {"-v", "--version"}:
        print(f"ctxfw {__version__}")
        return
    if first in {"-h", "--help", "help"}:
        safe_write(render_overview(__version__, sys.stdout), sys.stdout)
        return

    # Primary commands
    if first == "pack":
        sys.exit(handle_pack_command(rest))
    if first == "scan":
        sys.exit(handle_scan_command(rest))
    if first == "check":
        sys.exit(handle_check_command(rest))
    if first == "setup":
        code = handle_setup_cli(rest)
        if code != 0:
            sys.exit(code)
        return
    if first == "serve":
        code = handle_serve_command(rest)
        if code != 0:
            sys.exit(code)
        return
    if first == "stats":
        code = handle_stats_command(rest)
        if code != 0:
            sys.exit(code)
        return

    # Legacy aliases and utilities
    if first in _LEGACY_COMMANDS:
        if first == "benchmark":
            parser = build_parser()
            parsed = parser.parse_args(argv)
            if hasattr(parsed, "func"):
                sys.exit(parsed.func(parsed))
            return
        if first == "config":
            sys.exit(handle_config_command(rest))
        elif first == "mode":
            sys.exit(handle_mode_command(rest))
        elif first == "report":
            sys.exit(handle_report_command(rest))
        elif first == "gate":
            sys.exit(handle_gate_command(rest))
        elif first == "license":
            sys.exit(handle_license_command(rest))
        elif first == "trace":
            sys.exit(handle_trace_command(rest))
        elif first == "install":
            code = handle_install_cli(rest)
            if code != 0:
                sys.exit(code)
            return
        elif first == "init":
            code = handle_init_cli(rest)
            if code != 0:
                sys.exit(code)
            return
        elif first == "doctor":
            sys.exit(run_doctor_cli(rest))
        elif first == "mcp":
            _run_mcp(rest)
        elif first == "proxy":
            from ctxfw.proxy import main as proxy_main

            _call_legacy_main(proxy_main, rest)
        elif first == "ci":
            from ctxfw.gatekeeper import main as gatekeeper_main

            _call_legacy_main(gatekeeper_main, rest)
        elif first == "audit":
            from ctxfw.auditor import main as auditor_main

            _call_legacy_main(auditor_main, rest)
        elif first == "service":
            from ctxfw.service import handle_service_command

            sys.exit(handle_service_command(rest))
        elif first == "spec":
            sys.exit(handle_spec_command(rest))
        return

    # Shortcut: `ctxfw <file>` (or leading pack flags) behaves like `ctxfw pack <file>`
    if first.startswith("-") or Path(first).is_file():
        sys.exit(handle_pack_command(argv))

    sys.stderr.write(f"[ERROR] Unknown command or file: {first}\nRun 'ctxfw --help' to see the available commands.\n")
    sys.exit(2)


app = main


__all__ = [
    "app",
    "build_parser",
    "copy_to_clipboard",
    "run_firewall_cli",
    "handle_init_command",
    "handle_init_cli",
    "init_entrypoint",
    "handle_install_cli",
    "install_entrypoint",
    "run_doctor_cli",
    "doctor_entrypoint",
    "run_spec_verify",
    "handle_spec_command",
    "inject_agent_mcp_config",
    "install_claude_surfaces",
    "safe_merge_claude_code_config",
    "resolve_claude_desktop_config_path",
    "resolve_cursor_config_path",
    "run_init_mcp_agents",
    "handle_config_command",
    "handle_mode_command",
    "handle_report_command",
    "generate_share_report",
    "export_report_json",
    "merge_team_reports",
    "handle_gate_command",
    "handle_license_command",
    "handle_trace_command",
    "run_trace_verify",
    "handle_setup_cli",
    "handle_pack_command",
    "handle_scan_command",
    "handle_check_command",
    "handle_serve_command",
    "handle_stats_command",
    "auto_detect_project_root",
    "main",
]


if __name__ == "__main__":
    main()

