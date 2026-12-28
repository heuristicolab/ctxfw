# manifest_hash_ux_v43: 4ce67bc167260ac9647af6e541272502fc1588fa8b0e44924cd2bbf24d721fbc
"""
src/ctxfw/cli/output.py — Shared terminal output hygiene.

Single source of truth for color gating (TTY + NO_COLOR), USD formatting,
and encoding-safe writes (Windows cp1252 consoles never crash).
"""
from __future__ import annotations

import os
import re
import sys
from typing import List, Optional, TextIO, cast

ANSI_RESET = "\033[0m"


def supports_color(stream: Optional[TextIO] = None) -> bool:
    """True only for an interactive TTY with NO_COLOR unset."""
    if os.environ.get("NO_COLOR"):
        return False
    out = stream if stream is not None else sys.stdout
    isatty = getattr(out, "isatty", None)
    try:
        return bool(isatty()) if callable(isatty) else False
    except Exception:
        return False


def style(text: str, ansi_code: str, stream: Optional[TextIO] = None) -> str:
    """Wrap text with an ANSI code only when the stream supports color."""
    if supports_color(stream):
        return f"{ansi_code}{text}{ANSI_RESET}"
    return text


def format_usd(amount: float) -> str:
    """Compact currency: 4 decimals under $0.10, otherwise 2 decimals."""
    if 0 < amount < 0.10:
        return f"${amount:.4f}"
    return f"${amount:.2f}"


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text: str) -> str:
    """Remove ANSI SGR escape sequences from text."""
    return _ANSI_RE.sub("", text)


class AnsiGate:
    """Stream proxy that strips ANSI escapes unless the wrapped stream is a color-capable TTY."""

    def __init__(self, stream: TextIO) -> None:
        object.__setattr__(self, "_stream", stream)
        object.__setattr__(self, "_color", supports_color(stream))

    def write(self, text: str) -> int:
        if not self._color:
            text = strip_ansi(text)
        return self._stream.write(text)

    def __getattr__(self, name: str):
        return getattr(self._stream, name)


def gate_stream(stream: Optional[TextIO] = None) -> TextIO:
    """Return a stream that never emits raw ANSI to pipes, files, or NO_COLOR sessions."""
    out = stream if stream is not None else sys.stdout
    if isinstance(out, AnsiGate):
        return out
    return cast(TextIO, AnsiGate(out))


def safe_write(text: str, stream: Optional[TextIO] = None) -> None:
    """Write text, degrading to ASCII replacement on UnicodeEncodeError."""
    out = stream if stream is not None else sys.stdout
    try:
        out.write(text)
    except UnicodeEncodeError:
        enc = getattr(out, "encoding", None) or "ascii"
        out.write(text.encode(enc, errors="replace").decode(enc, errors="replace"))
    flush = getattr(out, "flush", None)
    if callable(flush):
        try:
            flush()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Presentation layer: palette, logo, rules, badges, overview
# ---------------------------------------------------------------------------

CLR_RESET = ANSI_RESET
CLR_BOLD = "\033[1m"
CLR_DIM = "\033[2m"
CLR_EMERALD = "\033[38;5;48m"
CLR_CYAN = "\033[38;5;51m"
CLR_AMBER = "\033[38;5;214m"
CLR_CRIMSON = "\033[38;5;196m"
CLR_MUTED = "\033[38;5;244m"

LOGO_GRADIENT = (
    "\033[38;5;48m",
    "\033[38;5;49m",
    "\033[38;5;50m",
    "\033[38;5;51m",
    "\033[38;5;45m",
    "\033[38;5;39m",
)

LOGO_LINES = (
    "  ██████╗████████╗██╗  ██╗███████╗██╗    ██╗",
    " ██╔════╝╚══██╔══╝╚██╗██╔╝██╔════╝██║    ██║",
    " ██║        ██║    ╚███╔╝ █████╗  ██║ █╗ ██║",
    " ██║        ██║    ██╔██╗ ██╔══╝  ██║███╗██║",
    " ╚██████╗   ██║   ██╔╝ ██╗██║     ╚███╔███╔╝",
    "  ╚═════╝   ╚═╝   ╚═╝  ╚═╝╚═╝      ╚══╝╚══╝",
)

LOGO_ASCII_LINES = (
    "   ____ _______  ______ _       __",
    "  / __ /_  __/ |/ / __/ | /| / /",
    " / /_/ // /  |   / _/ | |/ |/ /",
    " \\____//_/  /_/|_/_/   |__/|__/",
)

_DEFAULT_SUBTITLE = "Local context firewall & AST pruner · Zero egress · Apache-2.0"
_TONE_COLORS = {"ok": CLR_EMERALD, "warn": CLR_AMBER, "fail": CLR_CRIMSON, "info": CLR_CYAN}


def supports_unicode(stream: Optional[TextIO] = None) -> bool:
    """True when the stream encoding can represent box-drawing and block characters."""
    out = stream if stream is not None else sys.stdout
    enc = getattr(out, "encoding", None) or "utf-8"
    try:
        "█─·".encode(enc)
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def hr(width: int = 72, stream: Optional[TextIO] = None) -> str:
    """Thin horizontal rule (ASCII fallback on legacy encodings)."""
    rule = ("─" if supports_unicode(stream) else "-") * width
    return f"{CLR_MUTED}{rule}{CLR_RESET}" if supports_color(stream) else rule


def badge(label: str, tone: str = "info", stream: Optional[TextIO] = None) -> str:
    """Bracketed status badge such as [PASS], colored only on an interactive TTY."""
    text = f"[{label}]"
    if supports_color(stream):
        return f"{_TONE_COLORS.get(tone, CLR_CYAN)}{text}{CLR_RESET}"
    return text


def section_header(title: str, subtitle: str = "", width: int = 72, stream: Optional[TextIO] = None) -> str:
    """Rule, bold title with optional muted subtitle, rule. Ends with a newline."""
    sep = " · " if supports_unicode(stream) else " - "
    color = supports_color(stream)
    head = f"{CLR_BOLD}{CLR_CYAN}{title}{CLR_RESET}" if color else title
    line = f"  {head}"
    if subtitle:
        sub = subtitle if supports_unicode(stream) else subtitle.replace("·", "-")
        line += f"{CLR_MUTED}{sep}{sub}{CLR_RESET}" if color else f"{sep}{sub}"
    rule = hr(width, stream)
    return f"{rule}\n{line}\n{rule}\n"


def render_logo(version: str, stream: Optional[TextIO] = None, subtitle: str = _DEFAULT_SUBTITLE) -> str:
    """CTXFW block-letter logo with an emerald-to-cyan gradient on a TTY; ASCII art on legacy encodings."""
    color = supports_color(stream)
    unicode_ok = supports_unicode(stream)
    lines = list(LOGO_LINES if unicode_ok else LOGO_ASCII_LINES)
    tag_row = len(lines) - 1 if unicode_ok else 2
    rendered: List[str] = []
    for idx, raw in enumerate(lines):
        if color:
            shade = LOGO_GRADIENT[min(idx, len(LOGO_GRADIENT) - 1)]
            row = f"{shade}{raw}{CLR_RESET}"
        else:
            row = raw
        if idx == tag_row:
            row += f"  {CLR_BOLD}v{version}{CLR_RESET}" if color else f"  v{version}"
        rendered.append(row)
    sub = subtitle if unicode_ok else subtitle.replace("·", "-")
    rendered.append(f"  {CLR_MUTED}{sub}{CLR_RESET}" if color else f"  {sub}")
    return "\n".join(rendered) + "\n"


_OVERVIEW_COMMANDS = (
    ("pack", "Compact a file and its local imports into an AST context bundle"),
    ("scan", "Screen a file or stdin for prompt injection and hidden Unicode"),
    ("check", "Verify specs, diffs, and the audit ledger (spec | diff | ledger | ci)"),
    ("setup", "Wire the MCP server into detected coding agents (--dry-run to preview)"),
    ("doctor", "Read-only health and isolation diagnostics (--json)"),
    ("serve", "Run local servers (mcp | proxy | service)"),
    ("stats", "Token savings and reports (audit | benchmark | report)"),
)


def render_overview(version: str, stream: Optional[TextIO] = None) -> str:
    """Top-level help screen shown by bare `ctxfw`, `ctxfw -h`, and `ctxfw help`."""
    color = supports_color(stream)

    def verb(name: str) -> str:
        padded = f"{name:<8}"
        return f"{CLR_CYAN}{padded}{CLR_RESET}" if color else padded

    def heading(text: str) -> str:
        return f"{CLR_BOLD}{text}{CLR_RESET}" if color else text

    rule = hr(72, stream)
    parts: List[str] = [render_logo(version, stream), rule + "\n"]
    parts.append(f"{heading('Usage')}\n  ctxfw <command> [options]\n\n")
    parts.append(f"{heading('Commands')}\n")
    for name, desc in _OVERVIEW_COMMANDS:
        parts.append(f"  {verb(name)}{desc}\n")
    parts.append("\n")
    parts.append(f"{heading('Quickstart')}\n")
    parts.append("  ctxfw doctor\n  ctxfw pack path/to/file.py\n  ctxfw scan untrusted.txt\n\n")
    parts.append(f"{heading('Also')}\n")
    parts.append("  config, license. Older names still work: mcp, proxy, service, ci, gate, audit,\n")
    parts.append("  trace, spec, benchmark, report, init, install, mode.\n\n")
    parts.append(f"{heading('Docs')}  https://github.com/heuristicolab/ctxfw\n")
    return "".join(parts)
