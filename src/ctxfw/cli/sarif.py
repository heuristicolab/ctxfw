# manifest_hash_ux_v43: 4ce67bc167260ac9647af6e541272502fc1588fa8b0e44924cd2bbf24d721fbc
"""
src/ctxfw/cli/sarif.py: Minimal SARIF 2.1.0 builders for ctxfw scan, check spec, and check diff.

Pure functions, no I/O, no network. Output validates against the public SARIF 2.1.0 schema
and can be uploaded with github/codeql-action/upload-sarif.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from ctxfw import __version__

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
INFORMATION_URI = "https://github.com/heuristicolab/ctxfw"


def _wrap(rules: List[Dict[str, Any]], results: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ctxfw",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def _location(uri: str) -> List[Dict[str, Any]]:
    clean = str(uri or "unknown").replace("\\", "/")
    return [{"physicalLocation": {"artifactLocation": {"uri": clean}}}]


def _rule(rule_id: str, text: str) -> Dict[str, Any]:
    return {"id": rule_id, "shortDescription": {"text": text}}


def build_scan_sarif(
    target: str,
    verdict: str,
    risk_score: float,
    directives: Sequence[Any],
) -> Dict[str, Any]:
    """SARIF for `ctxfw scan`: one result per detected directive (none for an ALLOW verdict)."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    level = "error" if str(verdict).upper().startswith("QUARANTINE") else "warning"
    for d in directives:
        kind = getattr(getattr(d, "directive_kind", None), "value", None) or str(getattr(d, "directive_kind", "DIRECTIVE"))
        rule_id = f"CTXFW-SCAN-{kind}"
        rules.setdefault(rule_id, _rule(rule_id, f"Prompt-injection directive detected: {kind}"))
        text = str(getattr(d, "directive_text", ""))[:200]
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{kind} (verdict={verdict}, risk={float(risk_score):.2f}): {text}"},
                "locations": _location(target),
            }
        )
    return _wrap(list(rules.values()), results)


def build_spec_sarif(file_path: str, eval_result: Any) -> Dict[str, Any]:
    """SARIF for `ctxfw check spec`: one error per remediation note when the spec is QUARANTINED."""
    rules = [_rule("CTXFW-SPEC-QUARANTINED", "Specification does not meet the axiom completeness floor")]
    results: List[Dict[str, Any]] = []
    if getattr(eval_result, "status", "") != "VERIFIED":
        for note in getattr(eval_result, "remediation_notes", []) or ["Specification quarantined."]:
            results.append(
                {
                    "ruleId": "CTXFW-SPEC-QUARANTINED",
                    "level": "error",
                    "message": {"text": str(note)},
                    "locations": _location(file_path),
                }
            )
    return _wrap(rules, results)


def build_gate_sarif(
    repo_name: str,
    violations: Sequence[str],
    diff_path: Optional[str] = None,
) -> Dict[str, Any]:
    """SARIF for `ctxfw check diff` / `ctxfw gate`: one error per architectural violation."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    location_uri = diff_path or repo_name or "workspace"
    for v in violations:
        raw = str(v)
        kind, _, detail = raw.partition("|")
        kind = kind.strip() or "VIOLATION"
        rule_id = f"CTXFW-GATE-{kind}"
        rules.setdefault(rule_id, _rule(rule_id, f"Architectural gate violation: {kind}"))
        results.append(
            {
                "ruleId": rule_id,
                "level": "error",
                "message": {"text": f"{kind}: {detail}" if detail else kind},
                "locations": _location(location_uri),
            }
        )
    return _wrap(list(rules.values()), results)
