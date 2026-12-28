# manifest_hash_ux_v43: 4ce67bc167260ac9647af6e541272502fc1588fa8b0e44924cd2bbf24d721fbc
"""
src/ctxfw/roast.py — Optional FinOps commentary (opt-in) with TTY detection.
manifest_hash: 2a63e65e200442944f6f0c4d804a965681f4c919a9d306c26484b7903308dca1

Off by default. When a user explicitly enables it (`ctxfw config set finops.roast true`),
this module prints either a sober one-line summary or light-hearted commentary.
Strictly enforces Invariant 1:
The roast engine shall never emit ANSI color codes or humor text when stdout
is not an interactive terminal (sys.stdout.isatty() is False).
"""
from __future__ import annotations

import os
import random
import sys
from typing import Optional

from ctxfw.cli.output import format_usd
from ctxfw.config import FinOpsConfigDTO, RoastLevel, load_config

# ANSI Escape Sequences
CLR_RESET = "\033[0m"
CLR_BOLD = "\033[1m"
CLR_CYAN = "\033[36m"
CLR_AMBER = "\033[33m"
CLR_RED = "\033[31m"
CLR_GREEN = "\033[32m"
CLR_DIM = "\033[2m"

# Catalog of opt-in commentary phrases (12 items, satisfying 9 <= roast_pool_size <= 99).
# No phrase embeds hardcoded numbers: real figures are always printed on the stats line.
ROAST_CATALOG: list[str] = [
    "Boilerplate getters stayed out of your prompt. Your cloud budget noticed.",
    "Sending raw dependency graphs to an AI is like hiring a senior architect to read node_modules aloud. Not this time.",
    "Every keystroke without pruning is a small donation to someone else's GPU cluster. Not today.",
    "A comment you wrote months ago will not be hallucinated over at your expense this time.",
    "The bloat was sliced before it reached the model.",
    "Redundant whitespace and dead interfaces stayed off the invoice.",
    "Your token quota survived another round of copy-paste thanks to deterministic AST pruning.",
    "Feeding uncompressed modules to a frontier model is a faucet left running. The valve is closed.",
    "Transitive chaff was pruned. Your agent has less context drift to manage.",
    "Zero network egress, local lookup, and no tokens spent on code the model did not need.",
    "Those tokens will not die in an attention matrix.",
    "Dependencies were stubbed down to their signatures. The agent still sees the contracts.",
]


def is_interactive_terminal() -> bool:
    """Evaluates whether current standard output stream is a verified interactive TTY."""
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def generate_finops_roast(
    tokens_saved: int = 0,
    usd_avoided: float = 0.0,
    config: Optional[FinOpsConfigDTO] = None,
) -> str:
    """
    Generates a terminal-formatted FinOps summary (opt-in).
    Enforces Invariant 1: Returns empty string ("") immediately if stdout is not
    an interactive terminal (e.g., pipes, redirected files, subagents, or CI/CD runner).
    """
    # Invariant 1: Non-interactive streams (pipes, CI/CD, subagents) receive strictly clean stdout
    if not is_interactive_terminal():
        return ""

    if tokens_saved <= 0:
        return ""

    if config is None:
        try:
            config = load_config().finops
        except Exception:
            config = FinOpsConfigDTO()

    # Honor user configuration toggles
    if not config.roast or config.roast_level == RoastLevel.OFF:
        return ""

    usd_txt = format_usd(usd_avoided)

    if config.roast_level == RoastLevel.SOBER:
        return (
            f"\n[FinOps Summary] Processed with Context Firewall: "
            f"{tokens_saved:,} tokens pruned ({usd_txt} USD avoided).\n"
        )

    # RoastLevel.CYNICAL: light-hearted commentary
    roast_quote = random.choice(ROAST_CATALOG)
    stats = f"[Tokens Pruned: {tokens_saved:,} | Est. Cost Avoided: {usd_txt} USD]"
    if os.environ.get("NO_COLOR"):
        return "\n".join(["", "[CTXFW // FINOPS ROAST ENGINE]", f'"{roast_quote}"', f"   {stats}", ""])

    banner = [
        "",
        f"{CLR_AMBER}{CLR_BOLD}[CTXFW // FINOPS ROAST ENGINE]{CLR_RESET}",
        f"{CLR_CYAN}\"{roast_quote}\"{CLR_RESET}",
        f"{CLR_DIM}   [Tokens Pruned: {CLR_GREEN}{tokens_saved:,}{CLR_DIM} | Est. Cost Avoided: {CLR_GREEN}{usd_txt} USD{CLR_DIM}]{CLR_RESET}",
        "",
    ]
    return "\n".join(banner)
