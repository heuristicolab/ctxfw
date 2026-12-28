# manifest_hash_ux_v43: 4ce67bc167260ac9647af6e541272502fc1588fa8b0e44924cd2bbf24d721fbc
"""
src/ctxfw/cli/commands/benchmark.py — Native Empirical Benchmark & FinOps Profiler Subcommand
Axiom Manifest Hash: a403b7072c7ea6b37a804db8feec61058e552d2bb3240390098f9c747867d924
"""
import argparse
import json
import sys
import time
from pathlib import Path

from ctxfw.core.pruner import PolyglotASTPruner
from ctxfw.core.topological import TopologicalResolver
from ctxfw import __version__

MODEL_PRICING_1M = {
    "claude-3-5-sonnet": 3.00,
    "gpt-4o": 2.50,
    "deepseek-v3": 0.27,
    "custom": 3.00,
}

def _pricing_table() -> dict:
    """Legacy aliases plus every model in the bundled pricing matrix (input USD per 1M tokens)."""
    table = dict(MODEL_PRICING_1M)
    try:
        from ctxfw.finops import load_model_matrix

        for model_id, spec in load_model_matrix().items():
            table[model_id] = float(spec.input_price_per_m)
    except Exception:
        pass
    return table


def _resolve_price(model: str) -> float:
    """Resolve input price per 1M tokens from aliases, the model matrix, or fuzzy model names."""
    table = _pricing_table()
    if model in table:
        return table[model]
    try:
        from ctxfw.finops import resolve_model_spec

        return float(resolve_model_spec(model).input_price_per_m)
    except Exception:
        return MODEL_PRICING_1M["custom"]


def register_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "benchmark",
        help="Profile topological AST token reduction and FinOps savings."
    )
    parser.add_argument("path", help="Target root file or directory to benchmark")
    parser.add_argument(
        "--root",
        default=None,
        help="Project root directory for import resolution (default: auto-detect from target path or cwd)"
    )
    parser.add_argument(
        "--model",
        default="claude-3-5-sonnet",
        help="Model name for input pricing per 1M tokens (any model from the bundled matrix, e.g. claude-sonnet-4, gpt-4.1)"
    )
    parser.add_argument(
        "--cycles",
        type=int,
        default=500,
        help="Simulated agent tool-call cycles (default: 500)"
    )
    parser.add_argument(
        "--format",
        default="table",
        choices=["table", "json", "markdown"],
        help="Output serialization format"
    )
    parser.set_defaults(func=run_benchmark)

def run_benchmark(args: argparse.Namespace) -> int:
    if getattr(args, "root", None):
        project_root = Path(args.root).resolve()
        target_path = (project_root / args.path).resolve()
    else:
        raw_target = Path(args.path)
        target_path = raw_target.resolve() if raw_target.is_absolute() else (Path.cwd() / raw_target).resolve()
        cwd = Path.cwd().resolve()
        try:
            target_path.relative_to(cwd)
            project_root = cwd
        except ValueError:
            project_root = target_path if target_path.is_dir() else target_path.parent

    if not target_path.exists():
        print(f"[ERROR] Target path does not exist: {target_path}", file=sys.stderr)
        return 1

    if target_path.is_file():
        targets = [target_path]
    else:
        # Descubrir archivos fuente clave (excluyendo entornos y caches)
        ignored = {".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist"}
        targets = [
            p for p in target_path.rglob("*")
            if p.is_file() and p.suffix in {".py", ".ts", ".js", ".go", ".java"}
            and not any(part in ignored for part in p.parts)
        ]

    resolver = TopologicalResolver(root_dir=project_root)
    pruner = PolyglotASTPruner()
    
    start_time = time.perf_counter()
    results = []
    total_raw, total_pruned = 0, 0

    for file_path in targets:
        manifest = resolver.resolve(file_path)
        raw_tokens = manifest.total_tokens
        pruned_tokens = 0

        for dep in manifest.dependencies:
            if dep.depth_level == 0:
                pruned_tokens += dep.token_count
            else:
                try:
                    code = dep.file_path.read_text(encoding="utf-8", errors="replace")
                    res = pruner.prune_by_depth(code, dep.file_path.suffix, dep.depth_level)
                    pruned_tokens += res.pruned_tokens
                except Exception:
                    pruned_tokens += dep.token_count

        savings = ((raw_tokens - pruned_tokens) / raw_tokens * 100) if raw_tokens else 0.0
        total_raw += raw_tokens
        total_pruned += pruned_tokens

        try:
            rel_display = str(file_path.relative_to(project_root)).replace("\\", "/")
        except ValueError:
            rel_display = str(file_path).replace("\\", "/")
        results.append({
            "module": rel_display,
            "depth": "D0",
            "raw_tokens": raw_tokens,
            "pruned_tokens": pruned_tokens,
            "density": f"{raw_tokens / pruned_tokens:.2f}x" if pruned_tokens else "1.00x",
            "savings_pct": round(savings, 1)
        })

    elapsed_ms = (time.perf_counter() - start_time) * 1000
    net_savings_pct = ((total_raw - total_pruned) / total_raw * 100) if total_raw else 0.0
    cost_per_1m = _resolve_price(args.model)
    tokens_saved = total_raw - total_pruned
    total_usd_saved = (tokens_saved * args.cycles / 1_000_000) * cost_per_1m

    payload = {
        "metadata": {
            "project_root": str(project_root),
            "target": str(args.path),
            "model": args.model,
            "pricing_per_1m": cost_per_1m,
            "cycles": args.cycles,
            "latency_ms": round(elapsed_ms, 2)
        },
        "metrics": {
            "total_raw": total_raw,
            "total_pruned": total_pruned,
            "net_savings_pct": round(net_savings_pct, 1),
            "tokens_saved_per_cycle": tokens_saved,
            "projected_savings_usd": round(total_usd_saved, 2)
        },
        "breakdown": results
    }

    if args.format == "json":
        print(json.dumps(payload, indent=2))
        return 0

    if args.format == "markdown":
        _render_markdown(payload)
        return 0

    _render_table(payload)
    return 0

def _render_table(p: dict) -> None:
    print("=" * 80)
    print("  CTXFW EMPIRICAL BENCHMARK // TOPOLOGICAL AST ATTENTION PROFILER")
    print("=" * 80)
    print(f"Target Root:      {p['metadata']['target']}")
    print(f"Pricing Model:    {p['metadata']['model']} (${p['metadata']['pricing_per_1m']:.2f} / 1M input tokens)")
    print(f"Simulation Base:  {p['metadata']['cycles']} agentic tool-call cycles")
    print("-" * 80)
    print(f"{'MODULE / ROUTE':<35} | {'DEPTH':<5} | {'RAW TOK':<9} | {'PRUNED':<9} | {'SAVINGS':<8}")
    print("-" * 80)
    for r in p["breakdown"]:
        module_label = r["module"] if len(r["module"]) <= 35 else "..." + r["module"][-32:]
        print(f"{module_label:<35} | {r['depth']:<5} | {r['raw_tokens']:<9} | {r['pruned_tokens']:<9} | -{r['savings_pct']}%")
    print("-" * 80)
    m = p["metrics"]
    print(f"{'AGGREGATE PIPELINE':<35} | {'TOTAL':<5} | {m['total_raw']:<9} | {m['total_pruned']:<9} | -{m['net_savings_pct']}%")
    print("=" * 80)
    print(f"[+] Context Pruned per Cycle:   {m['tokens_saved_per_cycle']:,} tokens")
    print(f"[+] Projected FinOps Savings:   ${m['projected_savings_usd']:.2f} USD / {p['metadata']['cycles']} cycles")
    print(f"[+] Profiler Latency:           {p['metadata']['latency_ms']} ms")
    print("-" * 80)
    print(f"Audit generated via ctxfw v{__version__} (local AST context engine)")
    print("Questions or enterprise audits: mo@heuristicolab.com")
    print("Repo: https://github.com/heuristicolab/ctxfw")
    print("=" * 80)
    try:
        from ctxfw.roast import generate_finops_roast
        roast = generate_finops_roast(
            tokens_saved=m.get("tokens_saved_per_cycle", 0),
            usd_avoided=m.get("projected_savings_usd", 0.0),
        )
        if roast:
            print(roast)
    except Exception:
        pass

def _render_markdown(p: dict) -> None:
    print("| Target Module | Raw Tokens | Pruned Tokens | Reduction |")
    print("| :--- | :--- | :--- | :--- |")
    for r in p["breakdown"]:
        print(f"| `{r['module']}` | {r['raw_tokens']:,} | {r['pruned_tokens']:,} | **-{r['savings_pct']}%** |")
    m = p["metrics"]
    print(f"| **Aggregate Total** | **{m['total_raw']:,}** | **{m['total_pruned']:,}** | **-{m['net_savings_pct']}%** |")
    print("\n> **Audit generated via `ctxfw`** (local AST context engine).  ")
    print("> [Heurístico LAB](https://github.com/heuristicolab/ctxfw) | `mo@heuristicolab.com`")
