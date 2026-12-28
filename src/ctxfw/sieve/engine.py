# manifest_hash_ux_v43: 4ce67bc167260ac9647af6e541272502fc1588fa8b0e44924cd2bbf24d721fbc
"""
src/ctxfw/sieve/engine.py — Deterministic Specification Sieve Engine (HU-11 Port)
Evaluates intake architectural briefs, derives negative invariant floors,
computes the Axiom Completeness Index (ACI), and generates cryptographic attestation manifests.

v4.3.0: keyword stuffing no longer scores. A section only counts when the brief contains the
evidence for it (real bounded variable lines, explicit FSM transitions, distinct error items,
a substantive proof statement).
"""
from __future__ import annotations

import hashlib
import re
from enum import Enum
from typing import Tuple
from pydantic import BaseModel, ConfigDict, Field


class QuarantineStatus(str, Enum):
    VERIFIED = "VERIFIED"
    QUARANTINED = "QUARANTINED"


class SpecEvaluationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    aci_score: float = Field(..., description="Axiom Completeness Index with 4 decimal precision")
    negative_invariants_count: int = Field(..., description="Number of distinct negative invariants extracted")
    extracted_never_clauses: list[str] = Field(default_factory=list, description="Extracted distinct negative clauses")
    status: str = Field(..., description="Classification status: VERIFIED or QUARANTINED")
    remediation_notes: list[str] = Field(default_factory=list, description="Guidance notes for triage or remediation")
    manifest_hash: str = Field(..., description="SHA-256 seal of the lexicographically sorted negative invariants")
    spec_content_sha256: str = Field(default="", description="SHA-256 of the normalized full specification text")
    explicit_bounds: int = Field(0, description="Count of variables with explicit mathematical bounds")
    total_variables: int = Field(0, description="Total identified domain variables")
    has_state_machine: bool = Field(False, description="Whether deterministic FSM states are specified")
    has_error_taxonomy: bool = Field(False, description="Whether explicit error taxonomy/quarantine is defined")
    formal_proof_included: bool = Field(False, description="Whether formal proof/attestation is included")


def compute_aci(
    explicit_bounds: int,
    total_variables: int,
    has_state_machine: bool,
    has_error_taxonomy: bool,
    formal_proof_included: bool,
) -> float:
    """
    Computes the Axiom Completeness Index (ACI) as a deterministic weighted score [0.0000, 1.0000].

    Weights:
      - Variable Bounds Coverage: 0.40 (explicit_bounds / total_variables, clamped to [0, 1])
      - Finite State Machine Determinism: 0.30
      - Error Taxonomy & Fault Domain: 0.15
      - Formal Proof / Cryptographic Attestation: 0.15
    """
    if total_variables <= 0:
        bounds_ratio = 0.0
    else:
        bounds_ratio = min(1.0, max(0.0, float(explicit_bounds) / float(total_variables)))

    score = (
        0.40 * bounds_ratio
        + 0.30 * (1.0 if has_state_machine else 0.0)
        + 0.15 * (1.0 if has_error_taxonomy else 0.0)
        + 0.15 * (1.0 if formal_proof_included else 0.0)
    )
    return float(round(score, 4))


# RFC-2119 style negatives: "shall never", "must never", "never", "shall not", "must not"
_NEVER_REGEX = re.compile(r"\b(?:shall\s+never|must\s+never|never|shall\s+not|must\s+not)\b", re.IGNORECASE)
_WORD_RE = re.compile(r"[A-Za-z0-9_]+")
_BULLET_RE = re.compile(r"^(?:[-*•+]|\d+[.)])\s+")

MIN_INVARIANT_CHARS = 16
MIN_INVARIANT_WORDS = 4


def extract_negative_invariants(brief_text: str) -> list[str]:
    """
    Extracts distinct, substantive negative constraints ('never', 'shall never', 'must never',
    'shall not', 'must not'; case-insensitive). A clause needs at least 16 characters and 4 words,
    so padding such as "never a" does not count. Deduplicates while preserving discovery order.
    """
    if not brief_text or not brief_text.strip():
        return []

    extracted: list[str] = []
    seen_normalized: set[str] = set()

    for line in brief_text.splitlines():
        cleaned = line.strip()
        if not cleaned:
            continue

        # Strip markdown bullet markers, blockquote markers, and numbering
        cleaned = re.sub(r"^(?:[-*•+]|\d+\.|>)\s+", "", cleaned).strip()

        if _NEVER_REGEX.search(cleaned):
            normalized_key = cleaned.strip("`'\" ").lower()
            if (
                len(normalized_key) >= MIN_INVARIANT_CHARS
                and len(_WORD_RE.findall(cleaned)) >= MIN_INVARIANT_WORDS
                and normalized_key not in seen_normalized
            ):
                seen_normalized.add(normalized_key)
                extracted.append(cleaned)

    return extracted


def generate_manifest_hash(negative_invariants: list[str]) -> str:
    """
    Generates a deterministic SHA-256 cryptographic attestation seal (64 hex characters)
    by sorting negative invariant clauses lexicographically.
    """
    if not negative_invariants:
        return hashlib.sha256(b"").hexdigest()

    sorted_clauses = sorted(clause.strip() for clause in negative_invariants)
    canonical_repr = "\n".join(sorted_clauses)
    return hashlib.sha256(canonical_repr.encode("utf-8")).hexdigest()


def compute_spec_content_sha256(brief_text: str) -> str:
    """SHA-256 over the whole normalized specification (LF endings, trailing spaces trimmed)."""
    normalized = "\n".join(line.rstrip() for line in (brief_text or "").replace("\r\n", "\n").strip().splitlines())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


_FSM_KEYWORD_RE = re.compile(
    r"\b(state\s+machine|fsm|state\s+transition|transition\s+map|lifecycle\s+state|statediagram)\b", re.IGNORECASE
)
_TRANSITION_MARKER_RE = re.compile(r"(->|→|\\to\b|=>|\bdelta\s*\()", re.IGNORECASE)
_STATES_LIST_RE = re.compile(r"\bstates?\s*:\s*(?P<items>.+)", re.IGNORECASE)
_ERROR_KEYWORD_RE = re.compile(
    r"\b(error\s+taxonomy|quarantine|quarantine\s+sink|error\s+handling|exception\s+hierarchy|fault\s+domain)\b",
    re.IGNORECASE,
)
_ERROR_ITEM_RE = re.compile(
    r"\b(error|exception|fault|violation|quarantine|reject|retry|halt|abort|http|class\s*\d)\b", re.IGNORECASE
)
_PROOF_KEYWORD_RE = re.compile(
    r"\b(formal\s+proof|mathematical\s+proof|proof\s+of\s+correctness|invariant\s+proof|sha-?256\s+attestation|cryptographic\s+attestation)\b",
    re.IGNORECASE,
)
_VARIABLE_LINE_RE = re.compile(
    r"\b(variable|field|parameter|param|timeout|limit|buffer|threshold|latency|concurrency)\b", re.IGNORECASE
)
_BOUND_EXPR_RE = re.compile(
    r"(<=|>=|<|>|\.\.|\[\s*\d+|\bmin\b|\bmax\b|\bbetween\b|\bbounded\b|==|\bmatches\b|\^.*\$|\bge=|\ble=)",
    re.IGNORECASE,
)
_DECLARED_RATIO_RE = re.compile(r"bounds?\s*[:=]\s*(\d+)\s*/\s*(\d+)", re.IGNORECASE)
_DECLARED_FRACTION_RE = re.compile(r"(\d+)\s*/\s*(\d+)\s*(?:bounded|bounds|explicit)", re.IGNORECASE)
_DECLARED_BOUNDS_RE = re.compile(r"(?:explicit\s*bounds|bounded\s*variables?)\s*[:=]\s*(\d+)", re.IGNORECASE)
_DECLARED_TOTAL_RE = re.compile(r"(?:total\s*variables?|domain\s*variables?)\s*[:=]\s*(\d+)", re.IGNORECASE)
_DECLARATION_LINE_RE = re.compile(
    r"^\W*(?:explicit\s*bounds|bounded\s*variables?|total\s*variables?|domain\s*variables?|bounds?)\s*[:=]", re.IGNORECASE
)
MIN_PROOF_LINE_CHARS = 40


def _detect_state_machine(brief_text: str) -> bool:
    if not _FSM_KEYWORD_RE.search(brief_text):
        return False
    if _TRANSITION_MARKER_RE.search(brief_text):
        return True
    for m in _STATES_LIST_RE.finditer(brief_text):
        items = [i for i in re.split(r"[,|/]|\band\b", m.group("items")) if _WORD_RE.search(i)]
        if len(items) >= 2:
            return True
    return False


def _detect_error_taxonomy(brief_text: str) -> bool:
    if not _ERROR_KEYWORD_RE.search(brief_text):
        return False
    items: set[str] = set()
    for line in brief_text.splitlines():
        stripped = line.strip()
        if not _BULLET_RE.match(stripped):
            continue
        if _NEVER_REGEX.search(stripped) or not _ERROR_ITEM_RE.search(stripped):
            continue
        items.add(stripped.lower())
    return len(items) >= 2


def _detect_formal_proof(brief_text: str) -> bool:
    for line in brief_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if _PROOF_KEYWORD_RE.search(stripped) and len(stripped) >= MIN_PROOF_LINE_CHARS:
            return True
    return False


def _count_bounds(brief_text: str) -> Tuple[int, int]:
    """Returns (explicit_bounds, total_variables) based on evidence, not on declared totals alone."""
    lines = brief_text.splitlines()
    variable_lines = [ln.strip() for ln in lines if _VARIABLE_LINE_RE.search(ln) and not _DECLARATION_LINE_RE.match(ln.strip())]
    actual_bounded = sum(1 for ln in variable_lines if _BOUND_EXPR_RE.search(ln))

    text_lower = brief_text.lower()
    declared_x = declared_y = None
    m_ratio = _DECLARED_RATIO_RE.search(text_lower)
    m_frac = _DECLARED_FRACTION_RE.search(text_lower)
    m_bounds = _DECLARED_BOUNDS_RE.search(text_lower)
    m_total = _DECLARED_TOTAL_RE.search(text_lower)
    if m_ratio:
        declared_x, declared_y = int(m_ratio.group(1)), int(m_ratio.group(2))
    elif m_frac:
        declared_x, declared_y = int(m_frac.group(1)), int(m_frac.group(2))
    elif m_bounds and m_total:
        declared_x, declared_y = int(m_bounds.group(1)), int(m_total.group(1))
    elif m_bounds:
        declared_x = declared_y = int(m_bounds.group(1))

    if declared_x is not None and declared_y is not None:
        # A declared ratio only counts as far as bounded variable lines back it up.
        return min(declared_x, actual_bounded), max(1, declared_y)

    return actual_bounded, len(variable_lines)


def parse_brief_metrics(brief_text: str) -> Tuple[int, int, bool, bool, bool]:
    """
    Scans markdown brief text to derive ACI parameters:
    (explicit_bounds, total_variables, has_state_machine, has_error_taxonomy, formal_proof_included).
    """
    has_fsm = _detect_state_machine(brief_text)
    has_error = _detect_error_taxonomy(brief_text)
    has_proof = _detect_formal_proof(brief_text)
    explicit_bounds, total_variables = _count_bounds(brief_text)

    if total_variables == 0 and (has_fsm or has_error or has_proof):
        total_variables = 1

    return explicit_bounds, total_variables, has_fsm, has_error, has_proof


def evaluate_specification(brief_text: str) -> SpecEvaluationResult:
    """
    Evaluates an intake brief against axiomatic determinism criteria.
    Classifies as VERIFIED if ACI >= 0.9000 and distinct negative invariants >= 5;
    otherwise classifies as QUARANTINED with comprehensive remediation notes.
    """
    negative_invariants = extract_negative_invariants(brief_text)
    exp_bounds, total_vars, has_fsm, has_error, has_proof = parse_brief_metrics(brief_text)

    aci = compute_aci(
        explicit_bounds=exp_bounds,
        total_variables=total_vars,
        has_state_machine=has_fsm,
        has_error_taxonomy=has_error,
        formal_proof_included=has_proof,
    )

    manifest_hash = generate_manifest_hash(negative_invariants)

    is_floor_met = len(negative_invariants) >= 5
    is_aci_met = aci >= 0.9000

    if is_floor_met and is_aci_met:
        status = QuarantineStatus.VERIFIED.value
        remediation_notes = ["Specification satisfies axiomatic completeness (ACI >= 0.9000) and negative invariant floor (>= 5)."]
    else:
        status = QuarantineStatus.QUARANTINED.value
        remediation_notes = []
        if not is_floor_met:
            remediation_notes.append(
                f"Negative invariants floor violated: found {len(negative_invariants)} distinct clauses, minimum required is 5 "
                f"('never', 'shall never', 'must never', 'shall not' or 'must not'; each at least {MIN_INVARIANT_WORDS} words)."
            )
        if not is_aci_met:
            remediation_notes.append(
                f"Axiom Completeness Index (ACI) {aci:.4f} is below activation threshold 0.9000."
            )
            if total_vars > 0 and (exp_bounds / total_vars) < 0.75:
                remediation_notes.append(
                    f"Ambiguous or insufficient variable bounds ({exp_bounds}/{total_vars} variables explicitly bounded; "
                    "write one `Variable` line per domain value with a numeric range such as >= 1 and <= 100)."
                )
            if not has_fsm:
                remediation_notes.append("Missing deterministic state machine: list the states and explicit transitions (for example `delta(A, EVENT) -> B`).")
            if not has_error:
                remediation_notes.append("Missing explicit error taxonomy: list at least 2 distinct error classes with their handling or quarantine routing.")
            if not has_proof:
                remediation_notes.append("Missing formal proof or attestation statement (a full sentence explaining why the invariants hold).")

    return SpecEvaluationResult(
        aci_score=aci,
        negative_invariants_count=len(negative_invariants),
        extracted_never_clauses=negative_invariants,
        status=status,
        remediation_notes=remediation_notes,
        manifest_hash=manifest_hash,
        spec_content_sha256=compute_spec_content_sha256(brief_text),
        explicit_bounds=exp_bounds,
        total_variables=total_vars,
        has_state_machine=has_fsm,
        has_error_taxonomy=has_error,
        formal_proof_included=has_proof,
    )
