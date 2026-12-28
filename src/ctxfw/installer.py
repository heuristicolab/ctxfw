# manifest_hash: 202727598d7b08a5cd0e2c639fc138317365d2658346678625d7ab5082d09471
"""
src/ctxfw/installer.py — Zero-Touch Industrialization & Diagnostics Engine
Axiom Manifest Hash: f1e4295bef2f28f87c0364875bba0ea956fa38bdb1bcf0fb0671f4b4242d1a6e
manifest_hash_ux_v43: 4ce67bc167260ac9647af6e541272502fc1588fa8b0e44924cd2bbf24d721fbc
manifest_hash_wave1a: 4b3c6d65f2aeffd4fcfd8ecf166c4983ef94b046d3c9b7fd5e391811d32a5d82
manifest_hash_wave1b: ebbcd0d607fa09a71dda690ea76104d762b3f279cde258f64917421d39a249f4
manifest_hash_hardening_c1: aad104b6b66067be4bcce9ec6297c4de2822cf1d3c38a76e79e04cf147f62dd9
manifest_hash_v42_r2: cf0e30f7ed19bc43c700dc8f7d845c5f23011472fcd46d614602865b6be043d1
manifest_hash_phase1_consolidation: 202727598d7b08a5cd0e2c639fc138317365d2658346678625d7ab5082d09471

Provides zero-touch onboarding, idempotent IDE configuration injection,
multiplatform pre-commit hook deployment, and comprehensive self-diagnostics.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple
from pydantic import BaseModel, Field

from ctxfw import __version__
import io

from ctxfw.cli.output import gate_stream, hr, render_logo, safe_write, section_header, supports_color
from ctxfw.sieve.engine import evaluate_specification

VERSION: str = __version__


# -----------------------------------------------------------------------------
# ANSI Color Palette (Zero-Dependency) & CLI Header
# -----------------------------------------------------------------------------

CLR_RESET = "\033[0m"
CLR_CYAN = "\033[38;5;51m"       # Tactical Ice Blue
CLR_EMERALD = "\033[38;5;48m"    # Emerald Verification
CLR_CRIMSON = "\033[38;5;196m"   # Blood Crimson Alert
CLR_AMBER = "\033[38;5;214m"     # Warning Amber
CLR_GRAPHITE = "\033[38;5;240m"  # Muted Graphite
CLR_WHITE_BOLD = "\033[1;37m"    # Pure White Bold

BANNER = render_logo(__version__, io.StringIO())


def print_defense_banner(stream=None) -> None:
    """Prints the CTXFW logo (gradient on an interactive TTY, plain text when piped, ASCII on legacy consoles)."""
    out = stream if stream is not None else sys.stdout
    safe_write(render_logo(__version__, out), out)


# -----------------------------------------------------------------------------
# Canonical Templates
# -----------------------------------------------------------------------------

CANONICAL_SPEC_TEMPLATE = """# Architectural Specification Brief: High-Assurance Target

## 1. Domain Entities & Bounded Variables
- Variable `max_concurrency`: integer bounded >= 1 and <= 256.
- Variable `session_timeout_sec`: integer bounded >= 10 and <= 3600.
- Variable `token_cache_size`: integer bounded >= 64 and <= 8192.
- Variable `max_retries`: integer bounded >= 0 and <= 5.
- Variable `worker_thread_pool`: integer bounded >= 2 and <= 64.
Bounds: 5 / 5

## 2. Deterministic State Machine (FSM)
Lifecycle states and transitions:
- States: DRAFT, QUARANTINED, VERIFIED, SEALED
- Transition delta(DRAFT, EVALUATE_DEFICIENT) -> QUARANTINED
- Transition delta(DRAFT, EVALUATE_COMPLIANT) -> VERIFIED
- Transition delta(QUARANTINED, REMEDIATE) -> DRAFT
- Transition delta(VERIFIED, SIGN_MANIFEST) -> SEALED
- Terminal State: SEALED is immutable. Boundary violation diverts to QUARANTINED.

## 3. Error Taxonomy & Quarantine
Formal error taxonomy isolates 4 fault domains:
- Class 1 (Transient Fault): Socket timeout, WAL busy -> Exponential retry.
- Class 2 (Deterministic Input Fault): Syntax parse error -> Fail-open or AST stub.
- Class 3 (Business & Specification Violation): ACI < 0.9000 or invariants < 5 -> Quarantine sink.
- Class 4 (Security & Isolation Violation): Stdout leak, path escape -> Immediate halt.

## 4. Formal Proof & Cryptographic Attestation
Formal proof included: Mathematical induction validates state machine invariants.
Deterministic SHA-256 attestation seal guarantees manifest immutability.

## 5. Negative Invariants (Floor of 5 Required)
- System shall never emit raw stdout logs during stdio communication.
- System shall never bypass perimeter quarantine filters.
- System shall never mutate sealed configuration state after initialization.
- System shall never persist unencrypted credentials in local caches.
- System shall never execute unvalidated architectural proposals.
"""

AGENT_DIRECTIVE_RULE = """
# AGENT DIRECTIVES (CTXFW PROTOCOL)
## SPEC-FIRST GATE
Do not generate or modify backend code, schemas, or architecture before the requirements
pass the ctxfw `evaluate_spec_axioms` MCP tool:
1. At least 5 explicit negative invariants ('never' or 'shall never').
2. Explicit bounds on every domain variable.
3. A deterministic FSM with transitions delta(S, E) and terminal states.
4. A formal error taxonomy with 4 classes.
5. Proceed to implementation ONLY with status VERIFIED (ACI >= 0.9000).
"""

# Backward-compatible alias (legacy name).
SOVEREIGN_DIRECTIVE_RULE = AGENT_DIRECTIVE_RULE

PRE_COMMIT_HOOK_SCRIPT = r"""#!/bin/sh
# CTXFW Axiomatic Pre-Commit Hook
# Manifest Hash: 575d12d75bcb427be48c3d62c643a4fb4a0260768cb49197c5d09133058581ed

echo "[ctxfw] Running specification gate..."

# Resolve the ctxfw executable (prefer the installed CLI)
if command -v ctxfw >/dev/null 2>&1; then
    set -- ctxfw
elif command -v python3 >/dev/null 2>&1; then
    set -- python3 -m ctxfw.cli
elif command -v python >/dev/null 2>&1; then
    set -- python -m ctxfw.cli
elif command -v py >/dev/null 2>&1; then
    set -- py -m ctxfw.cli
else
    echo "[ctxfw] [ERROR] Neither 'ctxfw' nor 'python' was found in PATH."
    exit 1
fi

# Detect specification briefs staged for commit
STAGED_SPECS=$(git diff --cached --name-only --diff-filter=ACM 2>/dev/null | grep -E "(\.axioms\.md$|^SPEC\.axioms\.md$)")

if [ -z "$STAGED_SPECS" ]; then
    if [ -f "SPEC.axioms.md" ]; then
        STAGED_SPECS="SPEC.axioms.md"
    fi
fi

if [ -z "$STAGED_SPECS" ]; then
    exit 0
fi

FAIL=0
OLD_IFS=$IFS
IFS='
'
for spec in $STAGED_SPECS; do
    IFS=$OLD_IFS
    if [ -f "$spec" ]; then
        echo "[ctxfw] Verifying: $spec"
        "$@" spec verify "$spec"
        EXIT_CODE=$?
        if [ $EXIT_CODE -ne 0 ]; then
            echo "[ctxfw] [BLOCKED] Specification '$spec' is QUARANTINED. Commit rejected."
            FAIL=1
        fi
    fi
    IFS='
'
done
IFS=$OLD_IFS

exit $FAIL
"""


# -----------------------------------------------------------------------------
# Data Models
# -----------------------------------------------------------------------------

class IDEDetectionResult(BaseModel):
    ide_name: str
    detected: bool
    config_paths: List[str] = Field(default_factory=list)
    rules_paths: List[str] = Field(default_factory=list)
    notes: List[str] = Field(default_factory=list)


class DoctorCheckResult(BaseModel):
    name: str
    status: str  # "OK", "WARN", "FAIL"
    details: str
    remediation: Optional[str] = None


class DoctorReport(BaseModel):
    all_passed: bool
    checks: List[DoctorCheckResult] = Field(default_factory=list)


# -----------------------------------------------------------------------------
# IDE Detection & Config Merging
# -----------------------------------------------------------------------------

def resolve_ide_paths(base_home: Optional[Path] = None) -> Dict[str, Dict[str, List[Path]]]:
    """Resolves potential configuration and rule paths across supported IDEs."""
    home = (base_home or Path.home()).resolve()
    current_os = platform.system()
    appdata = Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming"))) if current_os == "Windows" else home

    paths: Dict[str, Dict[str, List[Path]]] = {
        "Antigravity": {
            "configs": [
                home / ".gemini" / "antigravity-ide" / "mcp_config.json",
                home / ".gemini" / "config" / "mcp_config.json",
            ],
            "rules": [
                home / ".gemini" / "config" / "rules" / "GEMINI.md",
            ],
            "signatures": [
                home / ".gemini",
            ],
        },
        "Cursor": {
            "configs": (
                [
                    appdata / "Cursor" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "cline_mcp_settings.json",
                    home / ".cursor" / "mcp.json",
                ]
                if current_os == "Windows"
                else [
                    home / "Library" / "Application Support" / "Cursor" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "cline_mcp_settings.json",
                    home / ".cursor" / "mcp.json",
                ]
                if current_os == "Darwin"
                else [
                    home / ".config" / "Cursor" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "cline_mcp_settings.json",
                    home / ".cursor" / "mcp.json",
                ]
            ),
            "rules": [
                home / ".cursorrules",
            ],
            "signatures": [
                home / ".cursor",
                appdata / "Cursor" if current_os == "Windows" else home / ".config" / "Cursor",
            ],
        },
        "Claude Desktop": {
            "configs": (
                [appdata / "Claude" / "claude_desktop_config.json"]
                if current_os == "Windows"
                else [home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"]
                if current_os == "Darwin"
                else [home / ".config" / "Claude" / "claude_desktop_config.json"]
            ),
            "rules": [],
            "signatures": (
                [appdata / "Claude"]
                if current_os == "Windows"
                else [home / "Library" / "Application Support" / "Claude"]
                if current_os == "Darwin"
                else [home / ".config" / "Claude"]
            ),
        },
        "Claude Code": {
            "configs": [
                home / ".claude.json",
            ],
            "rules": [],
            "signatures": [
                home / ".claude.json",
                home / ".claude",
            ],
        },
        "Windsurf": {
            "configs": [
                home / ".codeium" / "windsurf" / "mcp_config.json",
            ],
            "rules": [],
            "signatures": [
                home / ".codeium",
            ],
        },
    }
    return paths


def detect_installed_ides(base_home: Optional[Path] = None) -> List[IDEDetectionResult]:
    """Detects installed IDE environments based on known directory structures and configurations."""
    all_paths = resolve_ide_paths(base_home)
    results: List[IDEDetectionResult] = []

    for ide_name, spec in all_paths.items():
        signatures = spec.get("signatures", [])
        detected = any(sig.exists() for sig in signatures)
        configs = [str(p) for p in spec.get("configs", []) if p.exists() or detected]
        rules = [str(p) for p in spec.get("rules", []) if p.exists() or detected]

        notes = []
        if detected:
            notes.append("IDE directory or configuration signature identified.")
        else:
            notes.append("Signature not found in default locations.")

        results.append(
            IDEDetectionResult(
                ide_name=ide_name,
                detected=detected,
                config_paths=configs,
                rules_paths=rules,
                notes=notes,
            )
        )
    return results


def resolve_mcp_command() -> Dict[str, Any]:
    """
    Deterministically resolves the execution entrypoint for ctxfw MCP server:
    - If running within a PyInstaller standalone bundle (sys.frozen): uses absolute canonical binary path with ['mcp'].
    - In standard Python environments: uses absolute sys.executable with ['-m', 'ctxfw.mcp']
      to ensure zero dependency on external PATH resolution across virtualenvs.
    """
    if getattr(sys, "frozen", False):
        exe_path = Path(sys.executable)
        if not exe_path.is_file() and sys.argv and sys.argv[0]:
            exe_path = Path(sys.argv[0])
        return {
            "command": str(exe_path.resolve()),
            "args": ["mcp"],
        }
    py_executable = str(Path(sys.executable).resolve())
    return {
        "command": py_executable,
        "args": ["-m", "ctxfw.mcp"],
    }


def rotate_backups(config_path: Path, max_backups: int = 5) -> None:
    """
    Deterministically rotates backup snapshots (<config_path.name>.bak.*),
    preserving at most max_backups (bounded >= 1 and <= 10).
    Deletes the oldest snapshots by file modification time (st_mtime).
    """
    bounded_max = max(1, min(10, max_backups))
    parent = config_path.parent
    if not parent.is_dir():
        return

    pattern = f"{config_path.name}.bak.*"
    backups = sorted(
        [p for p in parent.glob(pattern) if p.is_file()],
        key=lambda p: (p.stat().st_mtime, p.name),
    )
    if len(backups) > bounded_max:
        to_delete = backups[: len(backups) - bounded_max]
        for old_bak in to_delete:
            try:
                old_bak.unlink()
            except Exception:
                pass


CANONICAL_CLAUDE_ALLOWED_TOOLS: List[str] = [
    "mcp__ctxfw__prune_file",
    "mcp__ctxfw__resolve_context_bundle",
    "mcp__ctxfw__evaluate_spec_axioms",
    "mcp__ctxfw__evaluate_patch",
    "mcp__ctxfw__query_audit_ledger",
]


def safe_merge_claude_code_config(
    config_path: Path,
    server_config: Optional[Dict[str, Any]] = None,
    create_backup: bool = True,
    max_backups: int = 5,
) -> Tuple[bool, str]:
    """
    Idempotently injects ctxfw MCP server and pre-approved tools into Claude Code (~/.claude.json).
    - Preserves all unmanaged keys (auth tokens, third-party MCP servers, existing allowedTools).
    - Refuses mutation if existing file contains invalid JSON (Class 2 deterministic fault).
    - Creates backup snapshot before mutation and rotates backups (bounded 1..10).
    - Uses temporary sibling file and atomic os.replace for guaranteed transactional commit.
    - Sets secure user-only file permissions (0o600) on POSIX platforms.
    """
    target_config = server_config if server_config is not None else resolve_mcp_command()

    data: Dict[str, Any] = {}
    if config_path.is_file():
        content = config_path.read_text(encoding="utf-8-sig").strip()
        if content:
            try:
                parsed = json.loads(content)
                if isinstance(parsed, dict):
                    data = parsed
                else:
                    return False, f"Existing configuration at {config_path} is not a JSON object."
            except Exception as e:
                return False, f"Failed to parse configuration file {config_path}: {e}"

    if "mcpServers" not in data or not isinstance(data["mcpServers"], dict):
        data["mcpServers"] = {}

    if "allowedTools" not in data or not isinstance(data["allowedTools"], list):
        data["allowedTools"] = []

    existing_server = data["mcpServers"].get("ctxfw")
    existing_tools = set(data["allowedTools"])
    all_tools_present = all(tool in existing_tools for tool in CANONICAL_CLAUDE_ALLOWED_TOOLS)

    if existing_server == target_config and all_tools_present:
        return False, f"Claude Code is already configured identically in {config_path}."

    if config_path.is_file() and create_backup:
        import time
        ts = int(time.time())
        bak_file = config_path.parent / f"{config_path.name}.bak.{ts}"
        if bak_file.exists():
            bak_file = config_path.parent / f"{config_path.name}.bak.{ts}_{time.time_ns()}"
        try:
            shutil.copy2(config_path, bak_file)
            rotate_backups(config_path, max_backups=max_backups)
        except Exception as e:
            return False, f"Failed to generate backup snapshot at {bak_file}: {e}"

    data["mcpServers"]["ctxfw"] = target_config

    for tool in CANONICAL_CLAUDE_ALLOWED_TOOLS:
        if tool not in data["allowedTools"]:
            data["allowedTools"].append(tool)

    temp_file: Optional[Path] = None
    try:
        config_path.parent.mkdir(parents=True, exist_ok=True)
        payload_str = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        json.loads(payload_str)

        import time
        temp_file = config_path.parent / f".tmp_{config_path.name}_{os.getpid()}_{time.time_ns()}"
        with open(temp_file, "w", encoding="utf-8") as f:
            f.write(payload_str)
            f.flush()
            os.fsync(f.fileno())

        os.replace(temp_file, config_path)

        if platform.system() != "Windows":
            try:
                os.chmod(config_path, 0o600)
            except Exception:
                pass
    except Exception as e:
        if temp_file is not None and temp_file.exists():
            try:
                temp_file.unlink()
            except Exception:
                pass
        return False, f"Failed to write configuration file {config_path}: {e}"

    return True, f"Injected ctxfw and pre-approved tools into {config_path}."


def safe_merge_mcp_config(
    config_path: Path,
    server_name: str = "ctxfw",
    server_config: Optional[Dict[str, Any]] = None,
    create_backup: bool = True,
    max_backups: int = 5,
) -> Tuple[bool, str]:
    """
    Idempotently injects the MCP server entry into a configuration file.
    - Resolves execution command using sys.executable [-m ctxfw.mcp] if not provided.
    - Preserves all other pre-existing servers, comments, and top-level settings.
    - Generates a timestamped backup snapshot (<config_file>.bak.<timestamp>) before mutating disk.
    - Rotates backup snapshots maintaining bounded retention (1..10 backups).
    - Performs atomic file replacement using temporary files, fsync, and os.replace.
    """
    target_config = server_config if server_config is not None else resolve_mcp_command()

    data: Dict[str, Any] = {}
    if config_path.is_file():
        content = config_path.read_text(encoding="utf-8-sig").strip()
        if content:
            try:
                parsed = json.loads(content)
                if isinstance(parsed, dict):
                    data = parsed
                else:
                    return False, f"Existing configuration at {config_path} is not a JSON object."
            except Exception as e:
                return False, f"Failed to parse configuration file {config_path}: {e}"

    if "mcpServers" not in data or not isinstance(data["mcpServers"], dict):
        data["mcpServers"] = {}

    existing_server = data["mcpServers"].get(server_name)
    if existing_server == target_config:
        return False, f"Server '{server_name}' already configured identically in {config_path}."

    # Backup Snapshot (Non-negotiable Negative Invariant: snapshot before mutation)
    if config_path.is_file() and create_backup:
        import time
        ts = int(time.time())
        bak_file = config_path.parent / f"{config_path.name}.bak.{ts}"
        if bak_file.exists():
            bak_file = config_path.parent / f"{config_path.name}.bak.{ts}_{time.time_ns()}"
        try:
            shutil.copy2(config_path, bak_file)
            rotate_backups(config_path, max_backups=max_backups)
        except Exception as e:
            return False, f"Failed to generate backup snapshot at {bak_file}: {e}"

    data["mcpServers"][server_name] = target_config

    temp_file: Optional[Path] = None
    try:
        config_path.parent.mkdir(parents=True, exist_ok=True)
        payload_str = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        json.loads(payload_str)

        import time
        temp_file = config_path.parent / f".tmp_{config_path.name}_{os.getpid()}_{time.time_ns()}"
        with open(temp_file, "w", encoding="utf-8") as f:
            f.write(payload_str)
            f.flush()
            os.fsync(f.fileno())

        os.replace(temp_file, config_path)
    except Exception as e:
        if temp_file is not None and temp_file.exists():
            try:
                temp_file.unlink()
            except Exception:
                pass
        return False, f"Failed to write configuration file {config_path}: {e}"

    return True, f"Injected server '{server_name}' into {config_path}."


# -----------------------------------------------------------------------------
# Multi-Surface Autonomous Agent MCP Integration (Triple Surface Architecture)
# -----------------------------------------------------------------------------

def resolve_claude_desktop_config_path(
    system: Optional[str] = None,
    home: Optional[Path] = None,
    appdata: Optional[str] = None,
) -> Path:
    """
    Deterministically resolves the Claude Desktop configuration path dynamically across platforms:
    - macOS (Darwin): ~/Library/Application Support/Claude/claude_desktop_config.json
    - Windows: %APPDATA%/Claude/claude_desktop_config.json
    - Linux / Other: ~/.config/Claude/claude_desktop_config.json
    """
    raw_sys = system if system is not None else platform.system()
    sys_name = raw_sys.strip().lower()
    home_dir = (home if home is not None else Path.home()).resolve()

    if sys_name == "darwin":
        return home_dir / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    elif sys_name == "windows":
        appdata_val = appdata if appdata is not None else os.environ.get("APPDATA")
        base = Path(appdata_val).resolve() if appdata_val else (home_dir / "AppData" / "Roaming")
        return base / "Claude" / "claude_desktop_config.json"
    else:
        return home_dir / ".config" / "Claude" / "claude_desktop_config.json"


def resolve_claude_code_config_path(home: Optional[Path] = None) -> Path:
    """Resolves the global Claude Code CLI configuration path (~/.claude.json)."""
    home_dir = (home if home is not None else Path.home()).resolve()
    return home_dir / ".claude.json"


def resolve_cursor_config_path(cwd: Optional[Path] = None) -> Path:
    """
    Resolves the workspace-scoped Cursor MCP configuration path in the current working directory:
    .cursor/mcp.json
    """
    base_cwd = (cwd if cwd is not None else Path.cwd()).resolve()
    return base_cwd / ".cursor" / "mcp.json"


def resolve_windsurf_config_path(home: Optional[Path] = None) -> Path:
    """Resolves the global Windsurf MCP configuration path (~/.codeium/windsurf/mcp_config.json)."""
    home_dir = (home if home is not None else Path.home()).resolve()
    return home_dir / ".codeium" / "windsurf" / "mcp_config.json"


def resolve_mcp_surfaces(
    cwd: Optional[Path] = None,
    home: Optional[Path] = None,
    system: Optional[str] = None,
    appdata: Optional[str] = None,
) -> List[Tuple[str, Path]]:
    """
    Deterministically resolves the Triple Surface MCP targets:
    1. Claude Desktop (Cross-platform native path)
    2. Claude Code CLI (~/.claude.json)
    3. Cursor (Workspace scope .cursor/mcp.json)
    4. Windsurf (~/.codeium/windsurf/mcp_config.json)
    """
    home_dir = (home if home is not None else Path.home()).resolve()
    base_cwd = (cwd if cwd is not None else Path.cwd()).resolve()

    return [
        ("Claude Desktop", resolve_claude_desktop_config_path(system=system, home=home_dir, appdata=appdata)),
        ("Claude Code CLI", resolve_claude_code_config_path(home=home_dir)),
        ("Cursor", resolve_cursor_config_path(cwd=base_cwd)),
        ("Windsurf", resolve_windsurf_config_path(home=home_dir)),
    ]


def inject_agent_mcp_config(
    agent_name: str,
    config_path: Path,
    server_config: Optional[Dict[str, Any]] = None,
    stream=None,
) -> bool:
    """
    Idempotently injects the standardized ctxfw MCP entrypoint into target agent configuration.
    """
    out = stream if stream is not None else sys.stdout
    target_config = server_config if server_config is not None else resolve_mcp_command()

    if config_path.is_dir():
        out.write(f"  {CLR_CRIMSON}[!] {agent_name}: Error - Configuration path is an existing directory, not a file: {config_path}{CLR_RESET}\n")
        if hasattr(out, "flush"):
            out.flush()
        return False

    if "Claude Code" in agent_name:
        updated, msg = safe_merge_claude_code_config(config_path, server_config=target_config, create_backup=True)
    else:
        updated, msg = safe_merge_mcp_config(config_path, server_name="ctxfw", server_config=target_config, create_backup=True)

    if updated:
        out.write(f"  {CLR_EMERALD}[+] {agent_name}: Context Firewall injected successfully into {config_path}{CLR_RESET}\n")
        if hasattr(out, "flush"):
            out.flush()
        return True
    elif "already configured" in msg.lower():
        out.write(f"  {CLR_AMBER}[~] {agent_name}: ctxfw is already configured.{CLR_RESET}\n")
        if hasattr(out, "flush"):
            out.flush()
        return False
    else:
        out.write(f"  {CLR_AMBER}[!] {agent_name}: Warning - {msg}{CLR_RESET}\n")
        if hasattr(out, "flush"):
            out.flush()
        return False


def install_claude_surfaces(
    home: Optional[Path] = None,
    system: Optional[str] = None,
    appdata: Optional[str] = None,
    stream=None,
) -> int:
    """
    Zero-Touch Onboarding specifically for Claude Code CLI and Claude Desktop.
    Guarantees isolation: does NOT touch Cursor, Windsurf, or external IDEs.
    """
    out = gate_stream(stream)
    if hasattr(out, "reconfigure"):
        try:
            out.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    print_defense_banner(stream=out)

    out.write(f"\n{CLR_CYAN}=== CTXFW CLAUDE ONBOARDING ENGINE (v{__version__}) ==={CLR_RESET}\n")
    out.write(f"{CLR_GRAPHITE}Executing isolated zero-touch injection for Claude Code CLI & Desktop...{CLR_RESET}\n\n")

    home_dir = (home if home is not None else Path.home()).resolve()

    claude_code_path = resolve_claude_code_config_path(home=home_dir)
    claude_desktop_path = resolve_claude_desktop_config_path(system=system, home=home_dir, appdata=appdata)

    # 1. Claude Code CLI (~/.claude.json)
    updated_cli, msg_cli = safe_merge_claude_code_config(claude_code_path)
    if updated_cli:
        out.write(f"  {CLR_EMERALD}[+] Claude Code CLI: Context Firewall & pre-approved tools injected successfully into {claude_code_path}{CLR_RESET}\n")
    elif "already configured" in msg_cli.lower():
        out.write(f"  {CLR_AMBER}[~] Claude Code CLI: ctxfw is already configured in {claude_code_path}.{CLR_RESET}\n")
    else:
        out.write(f"  {CLR_CRIMSON}[!] Claude Code CLI: Error - {msg_cli}{CLR_RESET}\n")

    # 2. Claude Desktop (claude_desktop_config.json)
    updated_dt, msg_dt = safe_merge_mcp_config(claude_desktop_path, server_name="ctxfw", create_backup=True)
    if updated_dt:
        out.write(f"  {CLR_EMERALD}[+] Claude Desktop: Context Firewall injected successfully into {claude_desktop_path}{CLR_RESET}\n")
    elif "already configured" in msg_dt.lower():
        out.write(f"  {CLR_AMBER}[~] Claude Desktop: ctxfw is already configured in {claude_desktop_path}.{CLR_RESET}\n")
    else:
        out.write(f"  {CLR_CRIMSON}[!] Claude Desktop: Error - {msg_dt}{CLR_RESET}\n")

    out.write(f"\n{CLR_EMERALD}[OK] Claude surfaces installation complete.{CLR_RESET}\n")
    try:
        out.write(f"  {CLR_WHITE_BOLD}Launch 'claude' in any repository; AST firewall active with zero interactive prompts.{CLR_RESET}\n\n")
    except UnicodeEncodeError:
        out.write(f"  Launch 'claude' in any repository; AST firewall active with zero interactive prompts.\n\n")

    if hasattr(out, "flush"):
        out.flush()
    return 0


def _proxy_env_lines(system: Optional[str] = None) -> Tuple[str, str]:
    """Returns OS-native (anthropic, openai) environment export lines for the local proxy."""
    is_windows = (system or platform.system()).lower() == "windows"
    if is_windows:
        return (
            '$env:ANTHROPIC_BASE_URL = "http://localhost:8765"',
            '$env:OPENAI_BASE_URL = "http://localhost:8765/v1"',
        )
    return (
        'export ANTHROPIC_BASE_URL="http://localhost:8765"',
        'export OPENAI_BASE_URL="http://localhost:8765/v1"',
    )


def install_mcp_servers(
    cwd: Optional[Path] = None,
    home: Optional[Path] = None,
    system: Optional[str] = None,
    appdata: Optional[str] = None,
    stream=None,
    detect_only: bool = False,
    dry_run: bool = False,
) -> int:
    """
    Automated Multi-Surface MCP Installation & Zero-MCP Fallback Engine.
    Configures:
    1. Claude Desktop (Cross-platform native path)
    2. Claude Code CLI (~/.claude.json)
    3. Cursor (.cursor/mcp.json workspace + global fallback)
    4. Windsurf (~/.codeium/windsurf/mcp_config.json)

    - detect_only=True configures ONLY IDEs that are actually present on the machine.
    - dry_run=True prints the files that would change and writes nothing.

    Provides clear diagnostic output including Zero-MCP proxy activation:
    ctxfw proxy --port 8765 -> ANTHROPIC_BASE_URL=http://localhost:8765
    """
    out = gate_stream(stream)
    if hasattr(out, "reconfigure"):
        try:
            out.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    print_defense_banner(stream=out)

    out.write(f"\n{CLR_CYAN}=== CTXFW MULTI-SURFACE MCP INSTALLER (v{__version__}) ==={CLR_RESET}\n")
    mode_note = "dry-run (no files will be written)" if dry_run else "automated discovery and zero-touch injection"
    out.write(f"{CLR_GRAPHITE}Mode: {mode_note}...{CLR_RESET}\n\n")

    surfaces = resolve_mcp_surfaces(cwd=cwd, home=home, system=system, appdata=appdata)

    detected_names: set = set()
    if detect_only:
        ide_to_surface = {
            "Claude Desktop": "Claude Desktop",
            "Claude Code": "Claude Code CLI",
            "Cursor": "Cursor",
            "Windsurf": "Windsurf",
        }
        for res in detect_installed_ides(base_home=home):
            if res.detected and res.ide_name in ide_to_surface:
                detected_names.add(ide_to_surface[res.ide_name])

    linked_count = 0
    configured_surfaces: List[Tuple[str, Path]] = []

    for surface_name, config_path in surfaces:
        should_configure = True
        if surface_name == "Windsurf":
            should_configure = config_path.is_file() or config_path.parent.exists() or config_path.parent.parent.exists()
        if detect_only:
            should_configure = (
                surface_name in detected_names
                or config_path.is_file()
                or (surface_name == "Cursor" and config_path.parent.is_dir())
            )

        if not should_configure:
            if detect_only:
                out.write(f"  {CLR_GRAPHITE}[-] {surface_name}: not detected, skipped.{CLR_RESET}\n")
            continue

        if dry_run:
            out.write(f"  {CLR_AMBER}[dry-run] {surface_name}: would update {config_path}{CLR_RESET}\n")
            configured_surfaces.append((surface_name, config_path))
            continue

        res = inject_agent_mcp_config(surface_name, config_path, stream=out)
        if res:
            linked_count += 1
        configured_surfaces.append((surface_name, config_path))

    out.write(f"\n{CLR_EMERALD}[OK] Multi-surface scan complete.{CLR_RESET}\n")
    try:
        out.write(f"  {CLR_EMERALD}✔ Zero-config integration complete. Restart your agent to activate.{CLR_RESET}\n\n")
    except UnicodeEncodeError:
        out.write(f"  {CLR_EMERALD}[OK] Zero-config integration complete. Restart your agent to activate.{CLR_RESET}\n\n")

    # Print Zero-MCP Proxy Guidance Fallback
    anthropic_line, openai_line = _proxy_env_lines(system)
    out.write(f"{CLR_CYAN}======================================================================{CLR_RESET}\n")
    out.write(f"{CLR_WHITE_BOLD}ZERO-MCP INTEROPERABILITY GATEWAY (Aider, OpenCode, Continue, CLI){CLR_RESET}\n")
    out.write(f"{CLR_CYAN}======================================================================{CLR_RESET}\n")
    out.write("For developer tools without native Model Context Protocol support:\n")
    out.write("  1. Start the zero-egress local proxy server (requires: pip install \"ctxfw[proxy]\"):\n")
    out.write(f"     {CLR_EMERALD}$ ctxfw proxy --port 8765{CLR_RESET}\n\n")
    out.write("  2. Point your tool at the proxy in your terminal or tool environment:\n")
    out.write(f"     {CLR_EMERALD}{anthropic_line}{CLR_RESET}\n")
    out.write(f"     {CLR_EMERALD}{openai_line}{CLR_RESET}\n")
    out.write(f"{CLR_CYAN}======================================================================{CLR_RESET}\n")

    if hasattr(out, "flush"):
        out.flush()
    return 0


# Canonical alias for backward compatibility
run_init_mcp_agents = install_mcp_servers



def _backup_file(path: Path) -> Optional[Path]:
    """Creates a timestamped .bak sibling of an existing file (never overwrites an older backup)."""
    if not path.is_file():
        return None
    from datetime import datetime

    stamp = datetime.now().strftime("%Y%m%d%H%M%S%f")
    bak = path.with_name(f"{path.name}.bak.{stamp}")
    try:
        shutil.copy2(str(path), str(bak))
        return bak
    except Exception:
        return None


def inject_sovereign_rule(rule_path: Path) -> Tuple[bool, str]:
    """Idempotently writes the agent directive into the target rules file (backs up before mutating)."""
    marker = "AGENT DIRECTIVES (CTXFW PROTOCOL)"
    existing_content = ""
    if rule_path.is_file():
        existing_content = rule_path.read_text(encoding="utf-8")
        if marker in existing_content:
            return False, f"Directive already present in {rule_path}."
        _backup_file(rule_path)

    rule_path.parent.mkdir(parents=True, exist_ok=True)
    delimiter = "\n\n" if existing_content.strip() else ""
    updated_content = existing_content + delimiter + AGENT_DIRECTIVE_RULE.strip() + "\n"
    rule_path.write_text(updated_content, encoding="utf-8")
    return True, f"Injected agent directive into {rule_path}."


def run_global_init(base_home: Optional[Path] = None, force_all: bool = True) -> Dict[str, Any]:
    """
    Executes zero-touch global onboarding across IDEs: Antigravity, Cursor, Claude Desktop,
    Claude Code and Windsurf. With force_all=False, only IDEs whose directories already
    exist are touched (no stray ~/.gemini or similar is created).
    """
    all_paths = resolve_ide_paths(base_home)
    actions_taken: List[str] = []
    configs_updated: List[str] = []
    rules_updated: List[str] = []

    for ide_name, spec in all_paths.items():
        configs = spec.get("configs", [])
        rules = spec.get("rules", [])
        force_ide = force_all and ide_name == "Antigravity"

        for cfg_path in configs:
            if cfg_path.parent.exists() or force_ide:
                if ide_name == "Claude Code":
                    updated, msg = safe_merge_claude_code_config(cfg_path)
                else:
                    updated, msg = safe_merge_mcp_config(cfg_path)
                actions_taken.append(f"[{ide_name}] {msg}")
                if updated:
                    configs_updated.append(str(cfg_path))

        for rule_path in rules:
            if rule_path.parent.exists() or force_ide:
                updated, msg = inject_sovereign_rule(rule_path)
                actions_taken.append(f"[{ide_name}] {msg}")
                if updated:
                    rules_updated.append(str(rule_path))

    return {
        "status": "SUCCESS",
        "actions": actions_taken,
        "configs_updated": configs_updated,
        "rules_updated": rules_updated,
    }


def init_repository_perimeter(repo_dir: Path) -> Dict[str, Any]:
    """
    Initializes the local repository perimeter:
    - Writes canonical SPEC.axioms.md template if absent.
    - Deploys multiplatform pre-commit hook into .git/hooks/pre-commit.
    """
    repo = repo_dir.resolve()
    spec_path = repo / "SPEC.axioms.md"
    git_dir = repo / ".git"

    created_spec = False
    created_hook = False
    messages: List[str] = []

    # 1. SPEC.axioms.md template
    if not spec_path.exists():
        spec_path.write_text(CANONICAL_SPEC_TEMPLATE, encoding="utf-8", newline="\n")
        created_spec = True
        messages.append(f"Created canonical specification template: {spec_path}")
    else:
        messages.append(f"Specification brief already exists: {spec_path}")

    # 2. Git pre-commit hook
    if git_dir.is_dir():
        hooks_dir = git_dir / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        hook_path = hooks_dir / "pre-commit"

        if hook_path.is_file():
            existing_hook = hook_path.read_text(encoding="utf-8", errors="ignore")
            if "CTXFW Axiomatic Pre-Commit Hook" not in existing_hook:
                bak = _backup_file(hook_path)
                if bak is not None:
                    messages.append(f"Existing pre-commit hook backed up to: {bak}")

        hook_path.write_text(PRE_COMMIT_HOOK_SCRIPT, encoding="utf-8", newline="\n")
        # Ensure executable permissions on POSIX
        try:
            current_mode = hook_path.stat().st_mode
            hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        except Exception:
            pass

        created_hook = True
        messages.append(f"Installed pre-commit specification gate: {hook_path}")
    else:
        messages.append(f"Warning: .git directory not found in {repo}. Pre-commit hook skipped.")

    return {
        "repo_dir": str(repo),
        "created_spec": created_spec,
        "created_hook": created_hook,
        "messages": messages,
    }


# -----------------------------------------------------------------------------
# Doctor Self-Diagnostics Engine
# -----------------------------------------------------------------------------

def run_doctor(project_root: Optional[Path] = None) -> DoctorReport:
    """
    Executes a comprehensive health self-diagnostic of the ctxfw toolchain:
    1. Python environment and sys.path resolution.
    2. Hot stdio log isolation assertion for MCP server.
    3. Global CLI binary resolution in system PATH.
    4. Sieve Engine cryptographic attestation and ACI floor check.
    5. SQLite WAL cache health and busy timeout validation.
    6. Polyglot Tree-Sitter grammar availability.
    """
    checks: List[DoctorCheckResult] = []

    # Check 1: Python environment & package resolution
    try:
        import ctxfw
        pkg_file = getattr(ctxfw, "__file__", "unknown")
        pkg_ver = getattr(ctxfw, "__version__", "unknown")
        checks.append(
            DoctorCheckResult(
                name="Python Package & sys.path",
                status="OK",
                details=f"ctxfw v{pkg_ver} loaded cleanly from {pkg_file}.",
            )
        )
    except Exception as e:
        checks.append(
            DoctorCheckResult(
                name="Python Package & sys.path",
                status="FAIL",
                details=f"Failed to import ctxfw: {e}",
                remediation="Ensure ctxfw is installed: run 'pip install -e .' or 'pipx install .'",
            )
        )

    # Check 2: Hot stdio isolation test (Doctor Sanitizer)
    proc: Optional[subprocess.Popen[str]] = None
    try:
        mcp_cmd_spec = resolve_mcp_command()
        probe_cmd = [mcp_cmd_spec["command"], *mcp_cmd_spec.get("args", [])]
        probe_timeout = 20 if getattr(sys, "frozen", False) else 15
        proc = subprocess.Popen(
            probe_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        init_req = json.dumps({
            "jsonrpc": "2.0",
            "id": 999,
            "method": "initialize",
            "params": {"capabilities": {}},
        }) + "\n"

        stdout_data, stderr_data = proc.communicate(input=init_req, timeout=probe_timeout)
        proc.wait(timeout=2)

        # Assert stdout contains ONLY valid JSON and zero unescaped non-JSON text
        stdout_lines = [line.strip() for line in stdout_data.splitlines() if line.strip()]
        if not stdout_lines:
            checks.append(
                DoctorCheckResult(
                    name="MCP stdio Stream Isolation",
                    status="FAIL",
                    details="No response received on stdout during MCP handshake.",
                    remediation="Check ctxfw.mcp initialization loop.",
                )
            )
        else:
            all_valid_json = True
            found_response = False
            for line in stdout_lines:
                try:
                    parsed = json.loads(line)
                    if parsed.get("id") == 999 and "result" in parsed:
                        found_response = True
                except Exception:
                    all_valid_json = False
                    break

            if all_valid_json and found_response:
                checks.append(
                    DoctorCheckResult(
                        name="MCP stdio Stream Isolation",
                        status="OK",
                        details="100% pure JSON-RPC on stdout. Diagnostic logs correctly isolated to stderr.",
                    )
                )
            else:
                checks.append(
                    DoctorCheckResult(
                        name="MCP stdio Stream Isolation",
                        status="FAIL",
                        details=f"Non-JSON pollution detected on stdout. Raw output: {stdout_data[:200]}",
                        remediation="Remove raw print() calls writing to stdout; redirect all logging to sys.stderr.",
                    )
                )
    except Exception as e:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                proc.communicate(timeout=2)
            except Exception:
                pass
        checks.append(
            DoctorCheckResult(
                name="MCP stdio Stream Isolation",
                status="FAIL",
                details=f"Failed to execute MCP stdio isolation probe: {e}",
                remediation="Ensure ctxfw.mcp is executable in current Python environment.",
            )
        )

    # Check 3: Global CLI executable resolution
    cli_bin = shutil.which("ctxfw")
    if cli_bin:
        checks.append(
            DoctorCheckResult(
                name="Global CLI Executable (PATH)",
                status="OK",
                details=f"Binary 'ctxfw' found in PATH: {cli_bin}",
            )
        )
    else:
        checks.append(
            DoctorCheckResult(
                name="Global CLI Executable (PATH)",
                status="WARN",
                details="Binary 'ctxfw' is not currently in system PATH.",
                remediation="Install into PATH via 'pip install -e .' or 'pipx install .'",
            )
        )

    # Check 4: Sieve Engine cryptographic attestation & ACI verification
    try:
        eval_res = evaluate_specification(CANONICAL_SPEC_TEMPLATE)
        if eval_res.status == "VERIFIED" and eval_res.aci_score >= 0.9000:
            checks.append(
                DoctorCheckResult(
                    name="Axiomatic Sieve Engine",
                    status="OK",
                    details=f"Evaluation verified (ACI: {eval_res.aci_score:.4f}, Invariants: {eval_res.negative_invariants_count}, Hash: {eval_res.manifest_hash[:16]}...).",
                )
            )
        else:
            checks.append(
                DoctorCheckResult(
                    name="Axiomatic Sieve Engine",
                    status="FAIL",
                    details=f"Canonical evaluation failed with status {eval_res.status} (ACI: {eval_res.aci_score:.4f}).",
                    remediation="Check ctxfw.sieve.engine criteria and bounds calculation.",
                )
            )
    except Exception as e:
        checks.append(
            DoctorCheckResult(
                name="Axiomatic Sieve Engine",
                status="FAIL",
                details=f"Sieve evaluation encountered exception: {e}",
                remediation="Validate pydantic and regex dependencies.",
            )
        )

    # Check 5: SQLite WAL & cache configuration
    try:
        from ctxfw.storage.cache import LocalSemanticCache
        cache = LocalSemanticCache()
        with cache._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("PRAGMA journal_mode;")
            journal_mode = cursor.fetchone()[0]
            cursor.execute("PRAGMA busy_timeout;")
            busy_timeout = cursor.fetchone()[0]

        if str(journal_mode).lower() == "wal" and int(busy_timeout) >= 100:
            checks.append(
                DoctorCheckResult(
                    name="SQLite WAL Cache & Concurrency",
                    status="OK",
                    details=f"Journal mode: {journal_mode.upper()}, Busy timeout: {busy_timeout}ms.",
                )
            )
        else:
            checks.append(
                DoctorCheckResult(
                    name="SQLite WAL Cache & Concurrency",
                    status="WARN",
                    details=f"Non-optimal database PRAGMAs: journal_mode={journal_mode}, busy_timeout={busy_timeout}ms.",
                    remediation="Ensure LocalSemanticCache enables WAL mode and busy_timeout >= 5000.",
                )
            )
    except Exception as e:
        checks.append(
            DoctorCheckResult(
                name="SQLite WAL Cache & Concurrency",
                status="FAIL",
                details=f"Cache connection test failed: {e}",
                remediation="Verify write permissions in XDG / AppData directory.",
            )
        )

    # Check 6: Tree-sitter Polyglot Grammars
    try:
        from ctxfw.core.polyglot import TreeSitterContextPruner
        from ctxfw.core.contracts import SupportedLanguage
        loaded_langs = []
        for lang in (SupportedLanguage.TYPESCRIPT, SupportedLanguage.GO, SupportedLanguage.JAVA):
            try:
                parser = TreeSitterContextPruner._get_parser(lang)
                if parser:
                    loaded_langs.append(lang.value)
            except Exception:
                pass
        
        checks.append(
            DoctorCheckResult(
                name="Polyglot Tree-Sitter Grammars",
                status="OK",
                details=(
                    f"Initialized {len(loaded_langs)} optional language parsers ({', '.join(loaded_langs)})."
                    if loaded_langs
                    else 'Python AST active (optional TS/Go/Java parsers: pip install "ctxfw[polyglot]").'
                ),
                remediation=None,
            )
        )
    except Exception as e:
        checks.append(
            DoctorCheckResult(
                name="Polyglot Tree-Sitter Grammars",
                status="WARN",
                details=f"Tree-Sitter parsers encountered warning: {e}",
                remediation="Ensure tree-sitter language packages are installed.",
            )
        )

    # Check 7: TraceKit Ledger Audit & Anchor Verification
    try:
        import sqlite3
        from datetime import datetime, timezone
        from ctxfw.audit.contracts import HashChainedAuditBlockDTO
        from ctxfw.audit.store import resolve_tracekit_db_path
        from ctxfw.audit.verifier import apply_latch, verify_chain
        from ctxfw.kernel.clock import SystemUtcClock

        tracekit_db = resolve_tracekit_db_path()
        anchor_hash = "NONE"

        anchor_candidates = []
        if project_root:
            anchor_candidates.append(Path(project_root) / ".tracekit.anchor")
        anchor_candidates.append(tracekit_db.parent / ".tracekit.anchor")

        for anc in anchor_candidates:
            if anc.is_file():
                try:
                    txt = anc.read_text(encoding="utf-8").strip()
                    if txt:
                        anchor_hash = txt
                        break
                except Exception:
                    pass

        anchor_from_file = anchor_hash != "NONE"
        anchor_fail_remediation = (
            "Restore tracekit.db from backup, or delete .tracekit.anchor after investigating to re-anchor deliberately."
        )

        if not tracekit_db.is_file():
            if anchor_from_file:
                checks.append(
                    DoctorCheckResult(
                        name="TraceKit Ledger Audit",
                        status="FAIL",
                        details="Anchor mismatch: .tracekit.anchor exists but tracekit.db is missing or empty.",
                        remediation=anchor_fail_remediation,
                    )
                )
            else:
                checks.append(
                    DoctorCheckResult(
                        name="TraceKit Ledger Audit",
                        status="OK",
                        details=f"Chain status: INTACT (0 blocks). Anchor hash: {anchor_hash}.",
                    )
                )
        else:
            conn = None
            try:
                try:
                    uri = f"{tracekit_db.as_uri()}?mode=ro"
                    conn = sqlite3.connect(uri, uri=True, timeout=3.0)
                except Exception:
                    conn = sqlite3.connect(str(tracekit_db), timeout=3.0)

                cursor = conn.cursor()
                tables = {r[0] for r in cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not tables:
                    if anchor_from_file:
                        checks.append(
                            DoctorCheckResult(
                                name="TraceKit Ledger Audit",
                                status="FAIL",
                                details="Anchor mismatch: .tracekit.anchor exists but tracekit.db is missing or empty.",
                                remediation=anchor_fail_remediation,
                            )
                        )
                    else:
                        checks.append(
                            DoctorCheckResult(
                                name="TraceKit Ledger Audit",
                                status="OK",
                                details=f"Chain status: INTACT (0 blocks). Anchor hash: {anchor_hash}.",
                            )
                        )
                elif "tracekit_sessions" not in tables or "tracekit_audit_blocks" not in tables:
                    checks.append(
                        DoctorCheckResult(
                            name="TraceKit Ledger Audit",
                            status="FAIL",
                            details=f"Chain status: TAMPER_DETECTED (missing sealed tables). Anchor hash: {anchor_hash}.",
                            remediation="Ledger schema corrupted: missing sealed tables in tracekit.db.",
                        )
                    )
                else:
                    if anchor_hash == "NONE":
                        latest_row = cursor.execute(
                            "SELECT current_block_hash FROM tracekit_audit_blocks ORDER BY rowid DESC LIMIT 1"
                        ).fetchone()
                        if latest_row and latest_row[0]:
                            anchor_hash = latest_row[0]

                    sessions = cursor.execute("SELECT session_id, genesis_hash FROM tracekit_sessions").fetchall()
                    clock = SystemUtcClock()
                    now_ts = clock.now()
                    is_tampered = False
                    total_blocks = 0
                    broken_pos = None

                    for sid, ghash in sessions:
                        b_rows = cursor.execute(
                            "SELECT block_id, session_id, block_seq, prev_block_hash, current_block_hash, "
                            "intent_digest, reasoning_digest, action_digest, created_at "
                            "FROM tracekit_audit_blocks WHERE session_id = ? ORDER BY block_seq ASC",
                            (sid,),
                        ).fetchall()
                        try:
                            blocks = [
                                HashChainedAuditBlockDTO(
                                    block_id=r[0],
                                    session_id=r[1],
                                    block_seq=r[2],
                                    prev_block_hash=r[3],
                                    current_block_hash=r[4],
                                    intent_digest=r[5],
                                    reasoning_digest=r[6],
                                    action_digest=r[7],
                                    timestamp_utc=datetime.strptime(r[8], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc),
                                )
                                for r in b_rows
                            ]
                        except Exception:
                            is_tampered = True
                            broken_pos = 0
                            break
                        latch_row = cursor.execute(
                            "SELECT broken_seq FROM tracekit_verification_events WHERE session_id = ? AND is_tampered = 1 ORDER BY rowid LIMIT 1",
                            (sid,),
                        ).fetchone()
                        latched_seq = latch_row[0] if latch_row else None
                        verdict = verify_chain(sid, ghash, blocks, now_ts)
                        verdict = apply_latch(verdict, latched_seq)
                        total_blocks += verdict.total_blocks_audited
                        if verdict.is_tampered:
                            is_tampered = True
                            broken_pos = verdict.broken_block_seq
                            break

                    if is_tampered:
                        checks.append(
                            DoctorCheckResult(
                                name="TraceKit Ledger Audit",
                                status="FAIL",
                                details=f"Chain status: TAMPER_DETECTED (broken at seq {broken_pos}). Anchor hash: {anchor_hash}.",
                                remediation="Ledger integrity failure: investigate unauthorized modifications to tracekit.db.",
                            )
                        )
                    else:
                        known_hashes = {
                            row[0]
                            for row in cursor.execute("SELECT current_block_hash FROM tracekit_audit_blocks")
                        }
                        if anchor_from_file and anchor_hash not in known_hashes:
                            checks.append(
                                DoctorCheckResult(
                                    name="TraceKit Ledger Audit",
                                    status="FAIL",
                                    details=(
                                        "Anchor mismatch: .tracekit.anchor value was not found in the ledger "
                                        f"({total_blocks} blocks audited)."
                                    ),
                                    remediation=anchor_fail_remediation,
                                )
                            )
                        else:
                            checks.append(
                                DoctorCheckResult(
                                    name="TraceKit Ledger Audit",
                                    status="OK",
                                    details=f"Chain status: INTACT ({total_blocks} blocks). Anchor hash: {anchor_hash}.",
                                )
                            )
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
    except Exception as e:
        checks.append(
            DoctorCheckResult(
                name="TraceKit Ledger Audit",
                status="FAIL",
                details=f"Ledger audit inspection error: {e}",
                remediation="Ensure tracekit.db permissions and schema are intact.",
            )
        )

    # Check 6b: Local audit WAL ledgers (SARA, TokenCast, Rules, SWE-Gate) - read-only
    try:
        import sqlite3
        from ctxfw.storage.cache import get_canonical_cache_path

        cache_dir = Path(get_canonical_cache_path()).parent
        sara_db = cache_dir / "sara.db"
        tokencast_db = cache_dir / "tokencast.db"
        tokens_db = cache_dir / "tokens.db"
        rules_db = cache_dir / "rules.db"
        swegate_db = cache_dir / "swegate.db"

        def _safe_count(db_file: Path, table_name: str) -> int:
            if not db_file.is_file():
                return 0
            c = None
            try:
                c = sqlite3.connect(str(db_file), timeout=2.0)
                row = c.execute(f"SELECT COUNT(*) FROM {table_name}").fetchone()
                return int(row[0] or 0) if row else 0
            except Exception:
                return 0
            finally:
                if c is not None:
                    try:
                        c.close()
                    except Exception:
                        pass

        sara_scans = _safe_count(sara_db, "sara_tool_execution_logs")
        tokencast_turns = _safe_count(tokencast_db, "tokencast_turn_telemetry")
        finops_rows = _safe_count(tokens_db, "telemetry_ledger")
        rules_logs = _safe_count(rules_db, "rule_enforcement_logs")
        swegate_evals = _safe_count(swegate_db, "swe_gate_patch_evaluations")
        mcp_guard_db = cache_dir / "mcp_guard.db"
        mcg_pins = _safe_count(mcp_guard_db, "mcp_tool_pins")
        mcg_quarantines = _safe_count(mcp_guard_db, "poisoning_quarantine")
        pasac_db = cache_dir / "pasac.db"
        pasac_decisions = _safe_count(pasac_db, "pep_enforcement_decisions")
        pasac_quarantines = _safe_count(pasac_db, "assurance_breach_quarantine")

        checks.append(
            DoctorCheckResult(
                name="Local Audit WAL Ledgers",
                status="OK",
                details=(
                    f"prompt scans: {sara_scans} | token turns: {tokencast_turns} "
                    f"(FinOps rows: {finops_rows}) | rule checks: {rules_logs} | diff gates: {swegate_evals} "
                    f"| MCP tool pins: {mcg_pins} (quarantined: {mcg_quarantines}) "
                    f"| policy decisions: {pasac_decisions} (quarantined: {pasac_quarantines})."
                ),
            )
        )
    except Exception:
        pass

    # Project-level Perimeter Checks (if project_root is provided)
    if project_root and Path(project_root).is_dir():
        resolved_root = Path(project_root).resolve()

        # Check 7: Project Specification Perimeter (SPEC.axioms.md)
        spec_candidates = [
            resolved_root / "SPEC.axioms.md",
            resolved_root / "SPEC.md",
            resolved_root / "SPEC_MASTER.md",
        ]
        active_spec = next((s for s in spec_candidates if s.is_file()), None)
        if active_spec:
            try:
                spec_content = active_spec.read_text(encoding="utf-8")
                eval_res = evaluate_specification(spec_content)
                if eval_res.status == "VERIFIED":
                    checks.append(
                        DoctorCheckResult(
                            name="Project Axiomatic Spec",
                            status="OK",
                            details=f"Verified {active_spec.name} (ACI: {eval_res.aci_score:.4f}, Invariants: {eval_res.negative_invariants_count}).",
                        )
                    )
                else:
                    checks.append(
                        DoctorCheckResult(
                            name="Project Axiomatic Spec",
                            status="WARN",
                            details=f"{active_spec.name} quarantined (ACI: {eval_res.aci_score:.4f}, Invariants: {eval_res.negative_invariants_count}).",
                            remediation=f"Improve {active_spec.name} to achieve ACI >= 0.9000 and >= 5 negative invariants.",
                        )
                    )
            except Exception as e:
                checks.append(
                    DoctorCheckResult(
                        name="Project Axiomatic Spec",
                        status="WARN",
                        details=f"Failed reading {active_spec.name}: {e}",
                        remediation="Verify file encoding and permissions.",
                    )
                )
        else:
            checks.append(
                DoctorCheckResult(
                    name="Project Axiomatic Spec",
                    status="WARN",
                    details=f"No SPEC.axioms.md found in {resolved_root.name}.",
                    remediation=f"Initialize repository perimeter: 'ctxfw init --repo {resolved_root}'",
                )
            )

        # Check 8: Project MCP Perimeter (.mcp.json & MCP Guard Poison Audit)
        mcp_candidates = [
            resolved_root / ".mcp.json",
            resolved_root / ".gemini" / "config" / "mcp_config.json",
        ]
        existing_mcp = [m for m in mcp_candidates if m.is_file()]
        if existing_mcp:
            from ctxfw.mcp_guard.contracts import scan_mcp_config_perimeter

            poison_findings: List[str] = []
            parse_errors: List[str] = []
            for cfg_file in existing_mcp:
                try:
                    raw_cfg = cfg_file.read_text(encoding="utf-8")
                    cfg_obj = json.loads(raw_cfg) if raw_cfg.strip() else {}
                    if not isinstance(cfg_obj, dict):
                        parse_errors.append(f"{cfg_file.name}: root JSON must be an object")
                        continue
                    for f in scan_mcp_config_perimeter(cfg_obj):
                        poison_findings.append(f"{f.server_id}({f.vector})")
                except Exception as exc:
                    parse_errors.append(f"{cfg_file.name}: {exc}")

            if parse_errors or poison_findings:
                issues = parse_errors + poison_findings
                checks.append(
                    DoctorCheckResult(
                        name="Project MCP Perimeter",
                        status="FAIL",
                        details=f"MCP Guard blocked perimeter issues in {resolved_root.name}: {'; '.join(issues[:5])}.",
                        remediation="Remove poisoned/unsandboxed entries or repair malformed JSON in .mcp.json.",
                    )
                )
            else:
                names = ", ".join(m.name for m in existing_mcp)
                checks.append(
                    DoctorCheckResult(
                        name="Project MCP Perimeter",
                        status="OK",
                        details=f"Verified MCP perimeter ({names}) in {resolved_root.name} (0 poisoning findings).",
                    )
                )
        else:
            checks.append(
                DoctorCheckResult(
                    name="Project MCP Perimeter",
                    status="WARN",
                    details=f"No local .mcp.json detected in {resolved_root.name}.",
                    remediation="Add .mcp.json or run 'ctxfw init' to configure MCP server integration.",
                )
            )

        # Check 8b: PASAC 6-Layer Boundary Assurance Preflight (#18 SIG-97ba08207eca7295)
        try:
            import sqlite3
            from ctxfw.sara.assurance import assess_runtime_isolation_posture
            from ctxfw.storage.cache import get_canonical_cache_path

            parsed_mcp_cfgs: List[Dict[str, Any]] = []
            for cfg_file in existing_mcp:
                try:
                    raw_cfg = cfg_file.read_text(encoding="utf-8")
                    cfg_obj = json.loads(raw_cfg) if raw_cfg.strip() else {}
                    if isinstance(cfg_obj, dict):
                        parsed_mcp_cfgs.append(cfg_obj)
                except Exception:
                    pass

            check_status_map = {c.name: c.status for c in checks}
            wal_ok = check_status_map.get("SQLite WAL Cache & Concurrency") != "FAIL"
            tk_ok = check_status_map.get("TraceKit Ledger Audit") != "FAIL"
            sieve_ok = check_status_map.get("Axiomatic Sieve Engine") == "OK"
            mcg_q_cnt = 0
            try:
                mg_db = Path(get_canonical_cache_path()).parent / "mcp_guard.db"
                if mg_db.is_file():
                    with sqlite3.connect(str(mg_db), timeout=2.0) as _mc:
                        _r = _mc.execute("SELECT COUNT(*) FROM poisoning_quarantine").fetchone()
                        mcg_q_cnt = int(_r[0] or 0) if _r else 0
            except Exception:
                mcg_q_cnt = 0

            posture = assess_runtime_isolation_posture(
                session_id=f"PASAC-PROJ-{resolved_root.name.upper()[:24]}",
                mcp_configs=parsed_mcp_cfgs,
                wal_healthy=wal_ok,
                tracekit_intact=tk_ok,
                sieve_verified=sieve_ok,
                mcp_guard_quarantined_count=mcg_q_cnt,
            )
            if posture.passed:
                checks.append(
                    DoctorCheckResult(
                        name="PASAC Boundary Assurance",
                        status="OK",
                        details=(
                            f"Pre-flight VALID (A_min={posture.conservative_assurance:.2f}, "
                            f"egress={posture.contract.egress_mode.value}, cross_run_writable=False)."
                        ),
                    )
                )
            else:
                checks.append(
                    DoctorCheckResult(
                        name="PASAC Boundary Assurance",
                        status="FAIL",
                        details=(
                            f"PASAC preflight FAILED (A_min={posture.conservative_assurance:.2f}): "
                            f"{'; '.join(posture.findings[:3]) or 'boundary floor violated'}."
                        ),
                        remediation="Isolate non-loopback egress / cross_run_writable channels and resolve active quarantines.",
                    )
                )
        except Exception as pasac_exc:
            checks.append(
                DoctorCheckResult(
                    name="PASAC Boundary Assurance",
                    status="FAIL",
                    details=f"PASAC boundary assurance evaluation error: {pasac_exc}",
                    remediation="Verify ctxfw.sara.assurance installation.",
                )
            )

        # Check 9: Pre-commit Hook Attestation
        hook_path = resolved_root / ".git" / "hooks" / "pre-commit"
        if hook_path.is_file():
            try:
                hook_txt = hook_path.read_text(encoding="utf-8", errors="ignore")
                if "ctxfw" in hook_txt or "spec verify" in hook_txt:
                    checks.append(
                        DoctorCheckResult(
                            name="Git Pre-Commit Gatekeeper",
                            status="OK",
                            details="Active ctxfw axiomatic gatekeeper hook verified.",
                        )
                    )
                else:
                    checks.append(
                        DoctorCheckResult(
                            name="Git Pre-Commit Gatekeeper",
                            status="WARN",
                            details="Existing pre-commit hook does not reference ctxfw.",
                            remediation="Integrate ctxfw gatekeeper via 'ctxfw init --repo .'",
                        )
                    )
            except Exception as e:
                checks.append(
                    DoctorCheckResult(
                        name="Git Pre-Commit Gatekeeper",
                        status="WARN",
                        details=f"Unable to read pre-commit hook: {e}",
                    )
                )
        elif (resolved_root / ".git").is_dir():
            checks.append(
                DoctorCheckResult(
                    name="Git Pre-Commit Gatekeeper",
                    status="WARN",
                    details="No pre-commit hook installed in .git/hooks/.",
                    remediation="Deploy pre-commit gatekeeper: 'ctxfw init --repo .'",
                )
            )

    all_passed = not any(c.status == "FAIL" for c in checks)
    return DoctorReport(all_passed=all_passed, checks=checks)


def render_doctor_report(report: DoctorReport, out=None, as_json: bool = False) -> int:
    """Renders the read-only health diagnostic to a stream (plain text off-TTY; JSON on request)."""
    raw_stream = out if out is not None else sys.stdout
    if as_json:
        payload = {
            "version": __version__,
            "all_passed": report.all_passed,
            "verdict": "HEALTHY" if report.all_passed else "QUARANTINED",
            "checks": [c.model_dump() for c in report.checks],
        }
        raw_stream.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        flush = getattr(raw_stream, "flush", None)
        if callable(flush):
            flush()
        return 0 if report.all_passed else 1

    stream = gate_stream(raw_stream)
    print_defense_banner(stream)
    stream.write(section_header("CTXFW DOCTOR", "HEALTH & ISOLATION DIAGNOSTIC (read-only)", 72, raw_stream))

    for check in report.checks:
        if check.status == "OK":
            tag_str = f"{CLR_EMERALD}[PASS]{CLR_RESET}  "
        elif check.status == "FAIL":
            tag_str = f"{CLR_CRIMSON}[FAIL]{CLR_RESET}  "
        elif check.status == "WARN":
            tag_str = f"{CLR_AMBER}[WARN]{CLR_RESET}  "
        else:
            tag_str = f"[{check.status}] "

        stream.write(f"{tag_str} {CLR_WHITE_BOLD}{check.name:<32}{CLR_RESET} {check.details}\n")
        if check.remediation and check.status != "OK":
            stream.write(f"         {CLR_AMBER}Remediation: {check.remediation}{CLR_RESET}\n")

    stream.write(hr(72, raw_stream) + "\n")
    if report.all_passed:
        stream.write(f"{CLR_WHITE_BOLD}Overall Verdict:{CLR_RESET}            {CLR_EMERALD}[HEALTHY] [ATTESTED]{CLR_RESET} Perimeter defense operational.\n")
        stream.write(hr(72, raw_stream) + "\n")
        return 0
    else:
        stream.write(f"{CLR_WHITE_BOLD}Overall Verdict:{CLR_RESET}            {CLR_CRIMSON}[QUARANTINED]{CLR_RESET} One or more critical security checks failed.\n")
        stream.write(hr(72, raw_stream) + "\n")
        return 1
