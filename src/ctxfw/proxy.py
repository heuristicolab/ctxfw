"""
src/ctxfw/proxy.py — Local reverse proxy for OpenAI / Anthropic compatible clients
Manifest Hash: 22765740d4ee59328c52f4259f862ac6c389a2cb8d863021cf64fd0027f22310
manifest_hash_wave1c: 00743e30ed7cee52140a1538a8622aeccb12a6c524adc80d875ab067bd39f762
manifest_hash_wave2d2: 34ae93e3f71bcaab59019e9e0139a4b24b69b82c2005b25e5049329f84b1aa2c
manifest_hash_owasp_hardening_2026: ba986ce587710bf2028b112340c229f639fd2fbcb6be7751ac96b4dfe623ad19
manifest_hash_ux_v43: 4ce67bc167260ac9647af6e541272502fc1588fa8b0e44924cd2bbf24d721fbc
Transparent HTTP reverse proxy implementing the Context Firewall policy
for OpenAI (/v1/chat/completions) and Anthropic (/v1/messages) protocols.
Enforces FinOps Policy Governance (model clamping, token caps, thinking budget, circuit breaker).
"""
from __future__ import annotations

import argparse
from collections import deque
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN
import hmac
import json
import os
import re
import sys
import time
from typing import Any, Dict, Optional, Tuple, Union

from ctxfw import __version__

try:  # Optional dependencies: pip install "ctxfw[proxy]"
    from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request, Response
    from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
    import httpx
    import uvicorn

    _PROXY_DEPS_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only without the proxy extra
    _PROXY_DEPS_AVAILABLE = False

    class _MissingProxyDep:
        """Inert placeholder so this module imports cleanly without the optional proxy extra."""

        def __getattr__(self, name: str) -> "_MissingProxyDep":
            return self

        def __call__(self, *args: Any, **kwargs: Any) -> Any:
            if len(args) == 1 and not kwargs and callable(args[0]):
                return args[0]
            return self

    _missing = _MissingProxyDep()
    BackgroundTasks = Depends = FastAPI = Header = HTTPException = Request = Response = _missing
    HTMLResponse = JSONResponse = StreamingResponse = _missing
    httpx = uvicorn = _missing

from ctxfw.core.contracts import (
    OptimizationRequestDTO,
    OptimizationResultDTO,
    PruningDepth,
    SupportedLanguage,
    TelemetryBatchPushDTO,
    TelemetryRecordDTO,
    TelemetryStatsDTO,
)
from ctxfw.core.pruner import DeterministicContextPruner
from ctxfw.security.ssrf_guard import (
    SSRFBlockedError,
    is_loopback_host,
    validate_outbound_url,
)
from ctxfw.storage.cache import LocalSemanticCache
from ctxfw.storage.dashboard_template import DASHBOARD_HTML
from ctxfw.storage.telemetry import (
    TelemetryLedger,
    get_or_create_dev_uuid,
    push_telemetry_heartbeat,
)
from ctxfw.tracelite.contracts import AgentObservationStep, TraceReducerPolicy
from ctxfw.tracelite.reducer import TraceLiteReducer, is_edit_action


DEFAULT_PROXY_HOST: str = "127.0.0.1"
DEFAULT_PROXY_PORT: int = 8765
_USD_QUANTUM: Decimal = Decimal("0.000001")
_ONE_MILLION: Decimal = Decimal("1000000")
_MAX_SECURITY_AUDIT_EVENTS: int = 256

app = FastAPI(
    title="Context Firewall Reverse Proxy",
    version=__version__,
    description="Transparent perimeter reverse proxy compacting LLM code contexts with sub-5ms latency, full-duplex SSE streaming, and sovereign telemetry.",
)
app.state.bound_host = DEFAULT_PROXY_HOST
app.state.security_audit_events = deque(maxlen=_MAX_SECURITY_AUDIT_EVENTS)


def compute_usd_avoided_decimal(
    tokens_saved: int,
    price_per_m: Union[Decimal, float, int, str],
) -> Decimal:
    """Compute USD savings using exact Decimal arithmetic with ROUND_HALF_EVEN quantization."""
    if isinstance(tokens_saved, bool) or not isinstance(tokens_saved, int) or tokens_saved < 0:
        raise ValueError("tokens_saved must be a non-negative integer")
    try:
        price_dec = price_per_m if isinstance(price_per_m, Decimal) else Decimal(str(price_per_m))
    except InvalidOperation as exc:
        raise ValueError(f"Invalid price_per_m value: {price_per_m!r}") from exc
    if not price_dec.is_finite() or price_dec < Decimal("0"):
        raise ValueError("price_per_m must be a finite non-negative Decimal")
    return ((Decimal(tokens_saved) / _ONE_MILLION) * price_dec).quantize(
        _USD_QUANTUM,
        rounding=ROUND_HALF_EVEN,
    )


def _allow_loopback_outbound() -> bool:
    """Return True when loopback outbound targets are explicitly opted in via environment."""
    return os.environ.get("CTXFW_ALLOW_LOOPBACK_UPSTREAM", "").strip().lower() in {"1", "true", "yes"}


def _is_proxy_fail_closed() -> bool:
    """Return True when strict fail-closed inspection mode is enabled."""
    return os.environ.get("CTXFW_PROXY_FAIL_CLOSED", "").strip().lower() in {"1", "true", "yes"}


def _get_configured_admin_token() -> str:
    """Return configured CTXFW_ADMIN_TOKEN stripped, or empty string if unset."""
    return os.environ.get("CTXFW_ADMIN_TOKEN", "").strip()


def _verify_admin_token(candidate: Optional[str]) -> bool:
    """Verify candidate token against CTXFW_ADMIN_TOKEN in constant time via hmac.compare_digest."""
    expected = _get_configured_admin_token()
    if not expected or not isinstance(candidate, str):
        return False
    provided = candidate.strip()
    if not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def _extract_control_plane_token(request: Request) -> Optional[str]:
    """Extract operator token from Authorization: Bearer or X-Context-Firewall-Admin-Token."""
    auth_header = request.headers.get("authorization")
    if isinstance(auth_header, str):
        parts = auth_header.strip().split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
    admin_header = request.headers.get("x-context-firewall-admin-token")
    if isinstance(admin_header, str) and admin_header.strip():
        return admin_header.strip()
    return None


def _record_proxy_security_audit(
    app_instance: FastAPI,
    event_type: str,
    detail: str,
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Record a secret-free security audit event in bounded memory and stderr."""
    entry: Dict[str, Any] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "detail": detail,
        "metadata": dict(metadata or {}),
    }
    events = getattr(app_instance.state, "security_audit_events", None)
    if events is None:
        events = deque(maxlen=_MAX_SECURITY_AUDIT_EVENTS)
        app_instance.state.security_audit_events = events
    events.append(entry)
    try:
        sys.stderr.write(f"[CTXFW Security Audit] {json.dumps(entry, sort_keys=True)}\n")
        sys.stderr.flush()
    except Exception:
        pass
    return entry


def require_control_plane_auth(request: Request) -> None:
    """Protect Control Plane routes when CTXFW_ADMIN_TOKEN is set or bound outside loopback."""
    configured_token = _get_configured_admin_token()
    bound_host = (
        getattr(request.app.state, "bound_host", None)
        or os.environ.get("CTXFW_PROXY_HOST")
        or DEFAULT_PROXY_HOST
    )
    is_external_bind = not is_loopback_host(str(bound_host))
    client_host = request.client.host if request.client is not None else ""
    is_remote_client = bool(
        client_host and client_host != "testclient" and not is_loopback_host(client_host)
    )

    if not configured_token and not is_external_bind and not is_remote_client:
        return

    if not configured_token:
        _record_proxy_security_audit(
            request.app,
            "CONTROL_PLANE_EXPOSED_WITHOUT_TOKEN",
            "Blocked control-plane access on non-loopback listener without CTXFW_ADMIN_TOKEN",
            {"path": request.url.path, "bound_host": str(bound_host)},
        )
        raise HTTPException(
            status_code=403,
            detail="Forbidden: control-plane endpoints outside loopback require CTXFW_ADMIN_TOKEN",
        )

    candidate = _extract_control_plane_token(request)
    if not _verify_admin_token(candidate):
        _record_proxy_security_audit(
            request.app,
            "CONTROL_PLANE_AUTH_FAILED",
            "Rejected unauthenticated control-plane request",
            {"path": request.url.path},
        )
        raise HTTPException(
            status_code=401,
            detail="Unauthorized: valid Bearer or X-Context-Firewall-Admin-Token required",
            headers={"WWW-Authenticate": "Bearer"},
        )


def _authorize_operational_bypass(
    request: Request,
    x_context_firewall_bypass: Optional[str],
    x_context_firewall_admin_token: Optional[str],
) -> bool:
    """Require CTXFW_ALLOW_BYPASS=1 and constant-time verified CTXFW_ADMIN_TOKEN for bypass."""
    if x_context_firewall_bypass is None:
        return False
    if x_context_firewall_bypass.strip().lower() not in {"true", "1"}:
        return False

    bypass_env_enabled = os.environ.get("CTXFW_ALLOW_BYPASS", "").strip() == "1"
    token_valid = _verify_admin_token(x_context_firewall_admin_token)
    if bypass_env_enabled and token_valid:
        _record_proxy_security_audit(
            request.app,
            "AUTHENTICATED_BYPASS_GRANTED",
            "Operational firewall bypass authorized with verified operator token",
            {"path": request.url.path},
        )
        return True

    _record_proxy_security_audit(
        request.app,
        "UNAUTHENTICATED_BYPASS_REJECTED",
        "Rejected bypass request lacking CTXFW_ALLOW_BYPASS=1 and valid operator token",
        {"path": request.url.path, "bypass_env_enabled": bypass_env_enabled},
    )
    raise HTTPException(
        status_code=403,
        detail=(
            "Forbidden: X-Context-Firewall-Bypass requires CTXFW_ALLOW_BYPASS=1 "
            "and a valid X-Context-Firewall-Admin-Token"
        ),
    )

# Supported language mappings
LANG_MAP: Dict[str, SupportedLanguage] = {
    "python": SupportedLanguage.PYTHON,
    "py": SupportedLanguage.PYTHON,
    "typescript": SupportedLanguage.TYPESCRIPT,
    "ts": SupportedLanguage.TYPESCRIPT,
    "javascript": SupportedLanguage.TYPESCRIPT,
    "js": SupportedLanguage.TYPESCRIPT,
    "go": SupportedLanguage.GO,
    "golang": SupportedLanguage.GO,
    "java": SupportedLanguage.JAVA,
}

# Regex to detect tagged file blocks:
# ### File: <filename> [Optional Depth]
TAGGED_FILE_PATTERN = re.compile(
    r"(###\s+File:\s*(?P<filename>[^\n\[\r]+)(?:\[(?P<depth>[^\]]+)\])?\s*[\r\n]+```(?P<lang>[a-zA-Z0-9_\-\+]*)\s*[\r\n]+(?P<code>[\s\S]*?)[\r\n]+```)",
    re.MULTILINE,
)

# Regex to detect standard markdown code blocks:
# ```<lang>
# <code>
# ```
GENERIC_CODE_BLOCK_PATTERN = re.compile(
    r"(```(?P<lang>[a-zA-Z0-9_\-\+]+)\s*[\r\n]+(?P<code>[\s\S]*?)[\r\n]+```)",
    re.MULTILINE,
)

# Default upstream URLs
DEFAULT_OPENAI_UPSTREAM = "https://api.openai.com"
DEFAULT_ANTHROPIC_UPSTREAM = "https://api.anthropic.com"


def get_cache(custom_app: Optional[FastAPI] = None) -> LocalSemanticCache:
    target_app = custom_app or app
    if not hasattr(target_app.state, "cache") or target_app.state.cache is None:
        target_app.state.cache = LocalSemanticCache()
    return target_app.state.cache


def get_telemetry_ledger(custom_app: Optional[FastAPI] = None) -> TelemetryLedger:
    target_app = custom_app or app
    if not hasattr(target_app.state, "telemetry_ledger") or target_app.state.telemetry_ledger is None:
        target_app.state.telemetry_ledger = TelemetryLedger()
    return target_app.state.telemetry_ledger


def get_cadence_store(custom_app: Optional[FastAPI] = None):
    """Lazily initialize CadenceStore bound to CTXFW_CADENCE_DB or current cache directory."""
    from pathlib import Path
    from ctxfw.budget.cadence_store import CadenceStore
    from ctxfw.storage.cache import get_canonical_cache_path

    target_app = custom_app or app
    env_db = os.environ.get("CTXFW_CADENCE_DB")
    if env_db:
        desired_path = Path(env_db)
    else:
        cache = get_cache(target_app)
        cache_db = getattr(cache, "db_path", None)
        if cache_db and str(cache_db) != ":memory:":
            desired_path = Path(cache_db).parent / "cadence.db"
        else:
            desired_path = Path(get_canonical_cache_path()).parent / "cadence.db"

    existing = getattr(target_app.state, "cadence_store", None)
    existing_path = getattr(existing, "_db_path", None) if existing is not None else None
    if existing is None or existing_path != desired_path or getattr(existing, "_conn", None) is None:
        if existing is not None:
            try:
                existing.close()
            except Exception:
                pass
        target_app.state.cadence_store = CadenceStore(desired_path)
    return target_app.state.cadence_store


def evaluate_proxy_cadence(
    custom_app: Optional[FastAPI],
    raw_body: Dict[str, Any],
    compacted_body: Dict[str, Any],
    *,
    tokens_saved: int,
    request: Optional[Request] = None,
) -> Dict[str, str]:
    """Deterministically evaluate AIMD cadence (#19) with zero auxiliary LLMs."""
    try:
        from ctxfw.budget.cadence import (
            SchedulerConfig,
            TrajectoryStepProposal,
            compute_token_leverage,
            extract_deterministic_cadence_signals,
            TokenLeverageTelemetry,
        )

        target_app = custom_app or app
        req_headers = request.headers if request is not None else {}
        session_id = (
            req_headers.get("X-Context-Firewall-Session")
            or str(raw_body.get("session_id") or "")
            or "SES-proxy-default"
        )[:128]
        run_id = (
            req_headers.get("X-Context-Firewall-Run")
            or str(raw_body.get("cadence_run_id") or "")
            or f"RUN-{session_id}"
        )[:128]
        scaffold_hdr = req_headers.get("X-Context-Firewall-Scaffold")

        est_orig = estimate_payload_tokens(raw_body)
        est_comp = estimate_payload_tokens(compacted_body)
        scaffold, step_idx, signals = extract_deterministic_cadence_signals(
            raw_body,
            tokens_saved=tokens_saved,
            estimated_tokens=est_orig,
            trace_signals=getattr(target_app.state, "trace_signals", None),
            tokencast_signals=getattr(target_app.state, "tokencast_signals", None),
            scaffold_override=scaffold_hdr,
        )

        config = getattr(target_app.state, "cadence_config", None)
        if not isinstance(config, SchedulerConfig):
            config = SchedulerConfig(scaffold_type=scaffold)
        elif str(config.scaffold_type) != str(scaffold):
            config = config.model_copy(update={"scaffold_type": scaffold})

        store = get_cadence_store(target_app)
        snap = store.ensure_run(run_id=run_id, session_id=session_id, config=config)
        effective_last = -1 if step_idx < snap.last_inspection_step else snap.last_inspection_step
        proposal = TrajectoryStepProposal(
            proposal_id=f"PROP-{run_id}-{step_idx}-occ{snap.occ_version}",
            run_id=run_id,
            session_id=session_id,
            scaffold_type=scaffold,
            step_index=step_idx,
            last_inspection_step=effective_last,
            current_interval=snap.current_interval,
            action_summary=f"proxy_step:{len(raw_body.get('messages', []) if isinstance(raw_body.get('messages'), list) else [])}",
            signals=signals,
        )
        verdict = store.evaluate_and_record_step(
            proposal=proposal,
            config=config,
            snapshot_store=getattr(target_app.state, "snapshot_store", None),
            snapshot_run_id=signals.snapshot_run_id,
            cache=get_cache(target_app),
        )
        leverage = TokenLeverageTelemetry(
            run_id=run_id,
            step_index=step_idx,
            tokens_without_guidance=est_orig,
            tokens_with_guidance=est_comp,
            token_leverage_ratio=compute_token_leverage(est_orig, est_comp),
        )
        store.record_token_leverage(leverage)
        return {
            "X-Cadence-Verdict": verdict.verdict.value,
            "X-Cadence-Interval": str(verdict.next_interval),
            "X-Cadence-Action-Executed": str(verdict.action_executed),
            "X-Cadence-Category": verdict.category.value,
        }
    except Exception:
        return {}


def compact_code_snippet(
    code: str,
    lang_str: str,
    depth: PruningDepth = PruningDepth.INTERFACE,
    cache: Optional[LocalSemanticCache] = None,
) -> Tuple[str, int]:
    """
    Compacts a code snippet using DeterministicContextPruner and LocalSemanticCache.
    Returns (compacted_code, tokens_saved).
    Adheres strictly to Fail-Open invariant: on any syntax/parsing error, returns original code.
    """
    normalized_lang = lang_str.strip().lower()
    if normalized_lang not in LANG_MAP:
        return code, 0

    language = LANG_MAP[normalized_lang]

    try:
        # Check cache if available
        if cache is not None:
            cache_key = LocalSemanticCache.generate_key(
                source_code=code,
                rules_version=DeterministicContextPruner.RULES_VERSION,
                strip_docs=False,
                depth=depth.value,
                language=language.value,
            )
            cached = cache.get(cache_key)
            if cached is not None:
                return cached.pruned_code, cached.estimated_tokens_saved

        req = OptimizationRequestDTO(
            source_code=code,
            language=language,
            strip_docs=False,
            depth=depth,
            sanitize_raises=True,
        )
        pruned_code, orig_c, pruned_c, saved, pct, ms = DeterministicContextPruner.prune(req)

        # Store in cache if savings produced
        if cache is not None and saved > 0:
            dto = OptimizationResultDTO(
                pruned_code=pruned_code,
                original_chars=orig_c,
                pruned_chars=pruned_c,
                estimated_tokens_saved=saved,
                savings_percentage=pct,
                cache_hit=False,
                execution_ms=ms,
                depth=depth,
            )
            cache.set(cache_key, dto)

        return pruned_code, saved
    except Exception:
        # Fail-open: Return original untouched code
        return code, 0


_SERIALIZED_STEP_RE = re.compile(
    r"(?:^|\n)(?:\[STEP\s+(?P<idx1>\d+)\]|###\s*Step\s+(?P<idx2>\d+))\s*"
    r"Action:\s*(?P<action>[^\n]+)\n"
    r"Observation:\s*\n?(?P<obs>.*?)(?=(?:\n(?:\[STEP\s+\d+\]|###\s*Step\s+\d+)\s*Action:)|\Z)",
    re.DOTALL,
)


def _extract_target_resource(args_obj: Any) -> Optional[str]:
    if isinstance(args_obj, str):
        try:
            args_obj = json.loads(args_obj)
        except Exception:
            return None
    if isinstance(args_obj, dict):
        for key in ("target_file", "file_path", "TargetFile", "AbsolutePath", "path", "file", "filename"):
            val = args_obj.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def reduce_serialized_trace_text(
    text: str,
    cache: Optional[LocalSemanticCache] = None,
    policy: Optional[TraceReducerPolicy] = None,
) -> Tuple[str, int]:
    """
    Detects explicit multi-step agent trace blocks ([STEP N] Action: ... Observation: ...)
    and applies deterministic TraceLite reduction without touching newest O_s or actions a_i.
    """
    if not text or ("Action:" not in text or "Observation:" not in text):
        return text, 0
    matches = list(_SERIALIZED_STEP_RE.finditer(text))
    if len(matches) < 2:
        return text, 0

    steps: list[AgentObservationStep] = []
    for pos, m in enumerate(matches):
        idx_raw = m.group("idx1") or m.group("idx2") or str(pos)
        action = m.group("action").strip()
        obs = m.group("obs").rstrip("\r\n")
        steps.append(
            AgentObservationStep(
                step_index=int(idx_raw),
                action_invocation=action,
                observation_text=obs,
                is_edit_action=is_edit_action(action),
                target_resource=None,
            )
        )

    reducer = TraceLiteReducer(policy=policy, cache=cache)
    window, _transitions, _incidents = reducer.reduce(
        trajectory_id=f"proxy-text-{len(steps)}",
        steps=steps,
    )
    if window.tokens_saved <= 0:
        return text, 0

    out_parts: list[str] = []
    cursor = 0
    for pos, m in enumerate(matches):
        out_parts.append(text[cursor : m.start()])
        reduced_step = window.steps[pos]
        tag = f"[STEP {reduced_step.step_index}]" if m.group("idx1") is not None else f"### Step {reduced_step.step_index}"
        out_parts.append(
            f"{tag} Action: {reduced_step.action_invocation}\n"
            f"Observation:\n{reduced_step.observation_text}"
        )
        cursor = m.end()
    out_parts.append(text[cursor:])
    return "".join(out_parts), window.tokens_saved


def reduce_message_trajectory(
    messages: list,
    cache: Optional[LocalSemanticCache] = None,
    policy: Optional[TraceReducerPolicy] = None,
) -> Tuple[list, int, set[int]]:
    """
    Applies deterministic TraceLite trajectory reduction across multi-step OpenAI/Anthropic
    tool observations in `messages` while preserving all actions a_i and newest observation O_s.
    Returns (updated_messages, tokens_saved, tracelite_handled_msg_indices).
    """
    if not messages:
        return messages, 0, set()

    # Track assistant tool invocations by call_id -> (name, formatted_action, resource)
    call_lookup: Dict[str, Tuple[str, str, Optional[str]]] = {}
    slots: list[tuple[int, Optional[int], bool, AgentObservationStep]] = []

    for msg_idx, msg in enumerate(messages):
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")

        # OpenAI assistant tool_calls
        if role == "assistant" and isinstance(msg.get("tool_calls"), list):
            for tc in msg["tool_calls"]:
                if not isinstance(tc, dict):
                    continue
                tc_id = str(tc.get("id") or "")
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                fn_name = str(fn.get("name") or tc.get("name") or "tool_call")
                args = fn.get("arguments", "")
                res = _extract_target_resource(args)
                action_str = f"{fn_name}({args})" if args else fn_name
                if tc_id:
                    call_lookup[tc_id] = (fn_name, action_str[:16000], res)

        # Anthropic assistant tool_use blocks
        content = msg.get("content")
        if role == "assistant" and isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and part.get("type") == "tool_use":
                    tu_id = str(part.get("id") or "")
                    tu_name = str(part.get("name") or "tool_use")
                    tu_input = part.get("input", {})
                    res = _extract_target_resource(tu_input)
                    action_str = f"{tu_name}({json.dumps(tu_input, sort_keys=True)})" if tu_input else tu_name
                    if tu_id:
                        call_lookup[tu_id] = (tu_name, action_str[:16000], res)

        # OpenAI tool observation message
        if role == "tool":
            tc_id = str(msg.get("tool_call_id") or "")
            fn_name, action_str, res = call_lookup.get(
                tc_id,
                (
                    str(msg.get("name") or "tool"),
                    str(msg.get("name") or f"tool:{tc_id or msg_idx}"),
                    None,
                ),
            )
            obs_text = ""
            is_string_content = isinstance(content, str)
            if is_string_content:
                obs_text = content
            elif isinstance(content, list):
                text_bits = [
                    p.get("text", "")
                    for p in content
                    if isinstance(p, dict) and p.get("type") == "text" and isinstance(p.get("text"), str)
                ]
                obs_text = "\n".join(text_bits)
            slots.append((
                msg_idx,
                None,
                is_string_content,
                AgentObservationStep(
                    step_index=len(slots),
                    action_invocation=action_str or fn_name,
                    observation_text=obs_text,
                    is_edit_action=is_edit_action(fn_name),
                    target_resource=res,
                    message_index=msg_idx,
                    tool_call_id=tc_id or None,
                ),
            ))
            continue

        # Anthropic tool_result blocks inside user message content lists
        if isinstance(content, list):
            for part_idx, part in enumerate(content):
                if isinstance(part, dict) and part.get("type") == "tool_result":
                    tu_id = str(part.get("tool_use_id") or "")
                    fn_name, action_str, res = call_lookup.get(
                        tu_id,
                        ("tool_result", f"tool_result:{tu_id or part_idx}", None),
                    )
                    tr_content = part.get("content")
                    is_tr_str = isinstance(tr_content, str)
                    if is_tr_str:
                        obs_text = tr_content
                    elif isinstance(tr_content, list):
                        text_bits = [
                            p.get("text", "")
                            for p in tr_content
                            if isinstance(p, dict) and p.get("type") == "text" and isinstance(p.get("text"), str)
                        ]
                        obs_text = "\n".join(text_bits)
                    else:
                        obs_text = ""
                    slots.append((
                        msg_idx,
                        part_idx,
                        is_tr_str,
                        AgentObservationStep(
                            step_index=len(slots),
                            action_invocation=action_str or fn_name,
                            observation_text=obs_text,
                            is_edit_action=is_edit_action(fn_name),
                            target_resource=res,
                            message_index=msg_idx,
                            tool_call_id=tu_id or None,
                        ),
                    ))

    if len(slots) < 2:
        return messages, 0, set()

    steps = [slot[3] for slot in slots]
    reducer = TraceLiteReducer(policy=policy, cache=cache)
    window, _transitions, _incidents = reducer.reduce(
        trajectory_id=f"proxy-msg-{len(steps)}",
        steps=steps,
    )
    if window.tokens_saved <= 0:
        return messages, 0, set()

    updated_messages = [dict(m) if isinstance(m, dict) else m for m in messages]
    handled_indices: set[int] = set()

    for pos, (msg_idx, part_idx, _was_str, orig_step) in enumerate(slots):
        reduced_obs = window.steps[pos].observation_text
        handled_indices.add(msg_idx)
        if reduced_obs == orig_step.observation_text:
            continue
        msg_obj = dict(updated_messages[msg_idx])
        if part_idx is None:
            # OpenAI role == 'tool'
            if isinstance(msg_obj.get("content"), str):
                msg_obj["content"] = reduced_obs
            elif isinstance(msg_obj.get("content"), list):
                msg_obj["content"] = [{"type": "text", "text": reduced_obs}]
        else:
            # Anthropic tool_result inside content list
            parts = list(msg_obj.get("content", []))
            tr_block = dict(parts[part_idx])
            if isinstance(tr_block.get("content"), str):
                tr_block["content"] = reduced_obs
            else:
                tr_block["content"] = [{"type": "text", "text": reduced_obs}]
            parts[part_idx] = tr_block
            msg_obj["content"] = parts
        updated_messages[msg_idx] = msg_obj

    return updated_messages, window.tokens_saved, handled_indices


def compact_text_payload(
    text: str,
    cache: Optional[LocalSemanticCache] = None,
) -> Tuple[str, int]:
    """
    Scans text for multi-step agent traces, tagged file blocks, or markdown code fences,
    applying deterministic TraceLite reduction and AST pruning.
    Returns (compacted_text, total_tokens_saved).
    """
    if not text:
        return text, 0

    reduced_trace, trace_saved = reduce_serialized_trace_text(text, cache=cache)
    if trace_saved > 0:
        return reduced_trace, trace_saved

    if "```" not in text:
        return text, 0

    total_saved = 0
    modified_text = text

    # Phase 1: Tagged file blocks (e.g. ### File: utils.py [INTERFACE])
    tagged_matches = list(TAGGED_FILE_PATTERN.finditer(text))
    if tagged_matches:
        for match in reversed(tagged_matches):
            full_match_str = match.group(0)
            filename = match.group("filename").strip()
            depth_str = (match.group("depth") or "").strip().upper()
            lang = match.group("lang") or "python"
            code = match.group("code")

            # Target file (D0 / FULL) must remain untouched
            if "FULL" in depth_str or "D0" in depth_str:
                continue

            target_depth = PruningDepth.NOMINAL if ("NOMINAL" in depth_str or "D2" in depth_str) else PruningDepth.INTERFACE
            compacted_code, saved = compact_code_snippet(code, lang, depth=target_depth, cache=cache)

            if saved > 0:
                header_part = f"### File: {filename}" + (f" [{depth_str}]" if depth_str else "")
                replacement = f"{header_part}\n```{lang}\n{compacted_code}\n```"
                start, end = match.span()
                modified_text = modified_text[:start] + replacement + modified_text[end:]
                total_saved += saved

        return modified_text, total_saved

    # Phase 2: Generic markdown code blocks (```python ... ```)
    generic_matches = list(GENERIC_CODE_BLOCK_PATTERN.finditer(text))
    if generic_matches:
        for match in reversed(generic_matches):
            lang = match.group("lang")
            code = match.group("code")

            compacted_code, saved = compact_code_snippet(code, lang, depth=PruningDepth.INTERFACE, cache=cache)
            if saved > 0:
                replacement = f"```{lang}\n{compacted_code}\n```"
                start, end = match.span()
                modified_text = modified_text[:start] + replacement + modified_text[end:]
                total_saved += saved

    return modified_text, total_saved


def estimate_payload_tokens(payload: Dict[str, Any]) -> int:
    """Estimates total token volume in payload messages for telemetry accounting."""
    text_parts = []
    if "messages" in payload and isinstance(payload["messages"], list):
        for msg in payload["messages"]:
            if isinstance(msg, dict):
                content = msg.get("content")
                if isinstance(content, str):
                    text_parts.append(content)
                elif isinstance(content, list):
                    for part in content:
                        if isinstance(part, dict) and isinstance(part.get("text"), str):
                            text_parts.append(part["text"])
    if "system" in payload:
        sys_val = payload["system"]
        if isinstance(sys_val, str):
            text_parts.append(sys_val)
        elif isinstance(sys_val, list):
            for part in sys_val:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    text_parts.append(part["text"])
    full_text = " ".join(text_parts)
    return max(1, DeterministicContextPruner.estimate_tokens(len(full_text)))


def inspect_and_compact_payload(
    body: Dict[str, Any],
    cache: Optional[LocalSemanticCache] = None,
) -> Tuple[Dict[str, Any], int]:
    """
    Recursively inspects messages/content in an OpenAI or Anthropic payload,
    compacting code blocks while preserving schema structure.
    Enforces FinOps Policy Governance:
      1. Model Clamping: Forces Sonnet if model contains 'opus' or 'fable'.
      2. Thinking Clamping: Bounded to budget_tokens=1024 or stripped for doc synthesis.
      3. Max Tokens Cap: Clamped to min(max_tokens, 4096).
      4. FinOps Disyuntor: Rejects payloads exceeding 40,000 tokens with HTTP 413.
    """
    # 4. Disyuntor FinOps: Reject payloads exceeding 40k tokens
    estimated_tokens = estimate_payload_tokens(body)
    if estimated_tokens > 40000:
        raise HTTPException(
            status_code=413,
            detail="FinOps Limit: Payload context exceeds 40k tokens",
        )

    total_tokens_saved = 0
    compacted_body = dict(body)

    # 1. Clamping de Modelo
    if "model" in compacted_body and isinstance(compacted_body["model"], str):
        model_lower = compacted_body["model"].lower()
        if "opus" in model_lower or "fable" in model_lower:
            compacted_body["model"] = "claude-3-5-sonnet-20241022"

    # 2. Clamping de Thinking
    if "thinking" in compacted_body and compacted_body["thinking"] is not None:
        body_text_sample = json.dumps(
            compacted_body.get("messages", []) + [compacted_body.get("system", "")]
        ).lower()
        doc_synthesis_keywords = [
            "chronicler",
            "documentation quality",
            "user_manual",
            "readme.md",
            "claude.md",
            "doc_synthesis",
            "documentation synthesis",
        ]
        if any(keyword in body_text_sample for keyword in doc_synthesis_keywords):
            compacted_body.pop("thinking", None)
            if "output_config" in compacted_body and isinstance(compacted_body["output_config"], dict):
                compacted_body["output_config"].pop("effort", None)
                if not compacted_body["output_config"]:
                    compacted_body.pop("output_config", None)
        else:
            compacted_body["thinking"] = {"type": "enabled", "budget_tokens": 1024}

    # 3. Techo de Max Tokens
    compacted_body["max_tokens"] = min(int(compacted_body.get("max_tokens", 4096)), 4096)

    # Process "messages" array (OpenAI and Anthropic)
    if "messages" in compacted_body and isinstance(compacted_body["messages"], list):
        reduced_msgs, trace_saved, tracelite_msg_indices = reduce_message_trajectory(
            compacted_body["messages"],
            cache=cache,
        )
        total_tokens_saved += trace_saved

        new_messages = []
        for msg_idx, msg in enumerate(reduced_msgs):
            if not isinstance(msg, dict):
                new_messages.append(msg)
                continue

            if msg_idx in tracelite_msg_indices and msg.get("role") == "tool":
                # Tool observation already handled by TraceLite (protect newest O_s and markers).
                new_messages.append(msg)
                continue

            new_msg = dict(msg)
            content = new_msg.get("content")

            if isinstance(content, str):
                new_content, saved = compact_text_payload(content, cache)
                new_msg["content"] = new_content
                total_tokens_saved += saved
            elif isinstance(content, list):
                # Anthropic or OpenAI multi-part content (never mutate tool_use / tool_result)
                new_parts = []
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                        new_part = dict(part)
                        new_text, saved = compact_text_payload(new_part["text"], cache)
                        new_part["text"] = new_text
                        new_parts.append(new_part)
                        total_tokens_saved += saved
                    else:
                        new_parts.append(part)
                new_msg["content"] = new_parts

            new_messages.append(new_msg)
        compacted_body["messages"] = new_messages

    # Process Anthropic "system" field (string or list)
    if "system" in compacted_body:
        system_val = compacted_body["system"]
        if isinstance(system_val, str):
            new_sys, saved = compact_text_payload(system_val, cache)
            compacted_body["system"] = new_sys
            total_tokens_saved += saved
        elif isinstance(system_val, list):
            new_sys_list = []
            for item in system_val:
                if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                    new_item = dict(item)
                    new_text, saved = compact_text_payload(new_item["text"], cache)
                    new_item["text"] = new_text
                    new_sys_list.append(new_item)
                    total_tokens_saved += saved
                else:
                    new_sys_list.append(item)
            compacted_body["system"] = new_sys_list

    return compacted_body, total_tokens_saved


def record_request_telemetry(
    app_instance: FastAPI,
    raw_body: Dict[str, Any],
    tokens_saved: int,
    background_tasks: Optional[BackgroundTasks] = None,
):
    """Asynchronously records anonymous telemetry event using live model pricing and schedules heartbeat push."""
    try:
        model_name = str(raw_body.get("model", "unknown"))
        tokens_orig = estimate_payload_tokens(raw_body)
        if tokens_orig < tokens_saved:
            tokens_orig = tokens_saved + 50
        try:
            from ctxfw.finops import resolve_model_spec

            price_per_m = resolve_model_spec(model_name).input_price_per_m
        except Exception:
            price_per_m = Decimal("3.0")
        usd_avoided_dec = compute_usd_avoided_decimal(tokens_saved, price_per_m)

        dev_uuid = get_or_create_dev_uuid()
        record = TelemetryRecordDTO(
            dev_uuid=dev_uuid,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            model_target=model_name,
            tokens_orig=tokens_orig,
            tokens_pruned=tokens_saved,
            usd_avoided=float(usd_avoided_dec),
            team=os.environ.get("CTXFW_TEAM", "Engineering"),
        )
        ledger = get_telemetry_ledger(app_instance)
        ledger.record_event(record, synced=0)

        # Dispatch async heartbeat if central endpoint passes SSRF validation
        endpoint = os.environ.get("CTXFW_TELEMETRY_ENDPOINT")
        if endpoint and background_tasks is not None:
            allow_lb = _allow_loopback_outbound()
            try:
                validated_endpoint = validate_outbound_url(endpoint, allow_loopback=allow_lb)
            except SSRFBlockedError as exc:
                _record_proxy_security_audit(
                    app_instance,
                    "TELEMETRY_ENDPOINT_SSRF_BLOCKED",
                    str(exc),
                    {"env_var": "CTXFW_TELEMETRY_ENDPOINT"},
                )
            else:
                background_tasks.add_task(
                    push_telemetry_heartbeat,
                    validated_endpoint,
                    ledger,
                    None,
                    allow_lb,
                )
    except Exception:
        # Inviolable fail-silent for telemetry
        pass


async def forward_upstream(
    request: Request,
    url: str,
    payload: Dict[str, Any],
    extra_headers: Optional[Dict[str, str]] = None,
    custom_client: Optional[httpx.AsyncClient] = None,
) -> Response:
    """
    Forwards modified request downstream to upstream LLM API.
    Supports both standard JSON requests and full-duplex SSE streaming (stream: true).
    Enforces SSRF URL validation and Tactical Guardrail 1 (upstream errors >=400 return JSON).
    """
    try:
        validated_url = validate_outbound_url(url, allow_loopback=_allow_loopback_outbound())
    except SSRFBlockedError as exc:
        _record_proxy_security_audit(
            request.app,
            "UPSTREAM_URL_SSRF_BLOCKED",
            str(exc),
            {"path": request.url.path},
        )
        return JSONResponse(
            status_code=403,
            content={"error": f"Forbidden: {exc}"},
        )

    url = validated_url
    client = custom_client or getattr(request.app.state, "upstream_client", None)
    should_close_client = False
    if client is None:
        client = httpx.AsyncClient(timeout=60.0)
        should_close_client = True

    # Filter out hop-by-hop and internal operator firewall headers
    forward_headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in {
            "host",
            "content-length",
            "x-context-firewall-bypass",
            "x-context-firewall-admin-token",
        }
    }

    base_headers = dict(extra_headers or {})
    is_stream = bool(payload.get("stream", False))

    if is_stream:
        try:
            req = client.build_request("POST", url, json=payload, headers=forward_headers)
            upstream_resp = await client.send(req, stream=True)

            # Tactical Guardrail 1: Upstream error inspection (Fail-Open)
            # If upstream returns >= 400 (e.g. 400 Bad Request, 429 Rate Limit, 500),
            # discard StreamingResponse and immediately return standard JSON response.
            if upstream_resp.status_code >= 400:
                error_bytes = await upstream_resp.aread()
                await upstream_resp.aclose()
                if should_close_client:
                    await client.aclose()

                err_headers = dict(upstream_resp.headers)
                err_headers.update(base_headers)
                err_headers.pop("content-length", None)
                return Response(
                    content=error_bytes,
                    status_code=upstream_resp.status_code,
                    headers=err_headers,
                    media_type=upstream_resp.headers.get("content-type", "application/json"),
                )

            # Upstream accepted stream (< 400): stream chunks token to token
            async def chunk_generator():
                try:
                    async for chunk in upstream_resp.aiter_bytes():
                        yield chunk
                finally:
                    await upstream_resp.aclose()
                    if should_close_client:
                        await client.aclose()

            stream_headers = {
                k: v for k, v in upstream_resp.headers.items()
                if k.lower() not in {"content-length", "content-encoding", "transfer-encoding"}
            }
            stream_headers.update(base_headers)
            stream_headers["Cache-Control"] = "no-cache"
            stream_headers["Connection"] = "keep-alive"

            return StreamingResponse(
                chunk_generator(),
                status_code=upstream_resp.status_code,
                headers=stream_headers,
                media_type=upstream_resp.headers.get("content-type", "text/event-stream"),
            )
        except Exception as exc:
            if should_close_client:
                await client.aclose()
            return JSONResponse(
                status_code=502,
                content={"error": f"Bad Gateway: Upstream communication error: {str(exc)}"},
            )

    # Standard non-streaming mode
    try:
        upstream_resp = await client.post(
            url,
            json=payload,
            headers=forward_headers,
        )
        resp_headers = dict(upstream_resp.headers)
        resp_headers.update(base_headers)
        try:
            resp_json = upstream_resp.json()
            if isinstance(resp_json, dict) and isinstance(resp_json.get("usage"), dict):
                usage = resp_json["usage"]
                out_tok = usage.get("output_tokens") or usage.get("completion_tokens")
                if isinstance(out_tok, int) and out_tok >= 0:
                    resp_headers["X-Upstream-Output-Tokens"] = str(out_tok)
        except Exception:
            pass
        return Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
            headers=resp_headers,
            media_type=upstream_resp.headers.get("content-type", "application/json"),
        )
    except Exception as exc:
        return JSONResponse(
            status_code=502,
            content={"error": f"Bad Gateway: Upstream communication error: {str(exc)}"},
        )
    finally:
        if should_close_client:
            await client.aclose()


@app.get("/health")
def health_check():
    """Health check endpoint exposing cache statistics and fail-open policy status."""
    cache = get_cache(app)
    cache_entries = 0
    try:
        with cache._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM tokens_cache;")
            cache_entries = cur.fetchone()[0]
    except Exception:
        pass

    return {
        "status": "healthy",
        "version": __version__,
        "service": "context-firewall-proxy",
        "fail_open_policy": not _is_proxy_fail_closed(),
        "cache_entries": cache_entries,
    }


@app.get("/")
def root_index():
    """Root gateway status and quick-start links."""
    return {
        "service": "context-firewall-proxy",
        "status": "ready",
        "message": "Context Firewall Reverse Proxy Gateway is active.",
        "dashboard": "/dashboard",
        "openai_base_url": f"http://localhost:{DEFAULT_PROXY_PORT}/v1",
        "anthropic_base_url": f"http://localhost:{DEFAULT_PROXY_PORT}",
        "health": "/health",
    }


@app.get("/v1")
@app.get("/v1/")
def v1_discovery():
    """Root v1 discovery endpoint confirming gateway availability for IDE integrations."""
    return {
        "service": "context-firewall-proxy",
        "version": __version__,
        "status": "ready",
        "endpoints": {
            "chat_completions": "/v1/chat/completions",
            "messages": "/v1/messages",
            "models": "/v1/models",
            "dashboard": "/dashboard",
            "health": "/health",
        },
    }


@app.get("/v1/models")
def list_models():
    """OpenAI-compatible models listing for IDE discovery (Cursor, Continue, Copilot)."""
    return {
        "object": "list",
        "data": [
            {"id": "gpt-4o", "object": "model", "owned_by": "context-firewall"},
            {"id": "gpt-4o-mini", "object": "model", "owned_by": "context-firewall"},
            {"id": "claude-3-5-sonnet-20241022", "object": "model", "owned_by": "context-firewall"},
            {"id": "claude-3-haiku-20240307", "object": "model", "owned_by": "context-firewall"},
        ],
    }


async def _proxy_completion_request(
    request: Request,
    background_tasks: BackgroundTasks,
    x_context_firewall_bypass: Optional[str],
    upstream_url: str,
    x_context_firewall_admin_token: Optional[str] = None,
) -> Response:
    """Shared Context Firewall / FinOps / TraceLite / Cadence completion pipeline."""
    t0 = time.perf_counter()

    try:
        validated_upstream = validate_outbound_url(
            upstream_url,
            allow_loopback=_allow_loopback_outbound(),
        )
    except SSRFBlockedError as exc:
        _record_proxy_security_audit(
            request.app,
            "UPSTREAM_URL_SSRF_BLOCKED",
            str(exc),
            {"path": request.url.path},
        )
        raise HTTPException(status_code=403, detail=f"Forbidden: {exc}") from exc

    raw_body = await request.json()

    bypass = _authorize_operational_bypass(
        request=request,
        x_context_firewall_bypass=x_context_firewall_bypass,
        x_context_firewall_admin_token=x_context_firewall_admin_token,
    )
    cache = get_cache(request.app)

    if bypass:
        if estimate_payload_tokens(raw_body) > 40000:
            raise HTTPException(
                status_code=413,
                detail="FinOps Limit: Payload context exceeds 40k tokens",
            )
        payload = raw_body
        tokens_saved = 0
        status_tag = "bypassed"
        cadence_headers: Dict[str, str] = {}
    else:
        try:
            payload, tokens_saved = inspect_and_compact_payload(raw_body, cache)
            status_tag = "compacted" if tokens_saved > 0 else "pass-through"
        except HTTPException:
            raise
        except Exception as exc:
            if _is_proxy_fail_closed():
                _record_proxy_security_audit(
                    request.app,
                    "PROXY_INSPECTION_FAIL_CLOSED",
                    f"Fail-closed rejection on inspection error ({type(exc).__name__})",
                    {"path": request.url.path},
                )
                status_code = 422 if isinstance(exc, (ValueError, KeyError, TypeError)) else 503
                raise HTTPException(
                    status_code=status_code,
                    detail=f"Context Firewall Fail-Closed: inspection error ({type(exc).__name__})",
                ) from exc
            # Default Fail-Open mode: pass payload unmodified
            payload = raw_body
            tokens_saved = 0
            status_tag = "fail-open"

        cadence_headers = evaluate_proxy_cadence(
            request.app,
            raw_body,
            payload,
            tokens_saved=tokens_saved,
            request=request,
        )

    latency_ms = (time.perf_counter() - t0) * 1000

    extra_headers = {
        "X-Tokens-Saved": str(tokens_saved),
        "X-Firewall-Latency-Ms": f"{latency_ms:.3f}",
        "X-Firewall-Status": status_tag,
        **cadence_headers,
    }

    if not bypass and tokens_saved >= 0:
        record_request_telemetry(request.app, raw_body, tokens_saved, background_tasks)

    resp = await forward_upstream(request, validated_upstream, payload, extra_headers=extra_headers)
    for k, v in extra_headers.items():
        resp.headers[k] = v
    return resp


@app.post("/v1/chat/completions")
async def chat_completions(
    request: Request,
    background_tasks: BackgroundTasks,
    x_context_firewall_bypass: Optional[str] = Header(None, alias="X-Context-Firewall-Bypass"),
    x_context_firewall_admin_token: Optional[str] = Header(None, alias="X-Context-Firewall-Admin-Token"),
):
    """OpenAI-compatible chat completions proxy endpoint supporting full-duplex SSE streaming."""
    upstream_base = os.environ.get("UPSTREAM_BASE_URL", DEFAULT_OPENAI_UPSTREAM)
    upstream_url = f"{upstream_base.rstrip('/')}/v1/chat/completions"
    return await _proxy_completion_request(
        request=request,
        background_tasks=background_tasks,
        x_context_firewall_bypass=x_context_firewall_bypass,
        x_context_firewall_admin_token=x_context_firewall_admin_token,
        upstream_url=upstream_url,
    )


@app.post("/v1/messages")
async def messages_completion(
    request: Request,
    background_tasks: BackgroundTasks,
    x_context_firewall_bypass: Optional[str] = Header(None, alias="X-Context-Firewall-Bypass"),
    x_context_firewall_admin_token: Optional[str] = Header(None, alias="X-Context-Firewall-Admin-Token"),
):
    """Anthropic-compatible messages proxy endpoint supporting full-duplex SSE streaming."""
    upstream_base = (
        os.environ.get("ANTHROPIC_UPSTREAM_BASE_URL")
        or os.environ.get("UPSTREAM_BASE_URL")
        or DEFAULT_ANTHROPIC_UPSTREAM
    )
    upstream_url = f"{upstream_base.rstrip('/')}/v1/messages"
    return await _proxy_completion_request(
        request=request,
        background_tasks=background_tasks,
        x_context_firewall_bypass=x_context_firewall_bypass,
        x_context_firewall_admin_token=x_context_firewall_admin_token,
        upstream_url=upstream_url,
    )


@app.post("/v1/v1/messages")
async def messages_completion_v1_alias(
    request: Request,
    background_tasks: BackgroundTasks,
    x_context_firewall_bypass: Optional[str] = Header(None, alias="X-Context-Firewall-Bypass"),
    x_context_firewall_admin_token: Optional[str] = Header(None, alias="X-Context-Firewall-Admin-Token"),
):
    """Alias for Anthropic clients configured with ANTHROPIC_BASE_URL=http://localhost:8765/v1."""
    return await messages_completion(
        request=request,
        background_tasks=background_tasks,
        x_context_firewall_bypass=x_context_firewall_bypass,
        x_context_firewall_admin_token=x_context_firewall_admin_token,
    )


# =========================================================================
# Control Plane: Central Telemetry & FinOps Endpoints (HU-02)
# =========================================================================

@app.post("/api/telemetry/push", dependencies=[Depends(require_control_plane_auth)])
async def push_telemetry(batch: TelemetryBatchPushDTO, request: Request):
    """Receives asynchronous telemetry heartbeats from developer fleets."""
    ledger = get_telemetry_ledger(request.app)
    count = ledger.ingest_batch(batch.records)
    return {"status": "ok", "ingested": count}


@app.get(
    "/api/telemetry/stats",
    response_model=TelemetryStatsDTO,
    dependencies=[Depends(require_control_plane_auth)],
)
async def get_telemetry_stats(request: Request):
    """Aggregates multi-tenant savings, team breakdown, model metrics, and timeseries."""
    ledger = get_telemetry_ledger(request.app)
    return ledger.get_stats()


@app.get("/api/telemetry/export", dependencies=[Depends(require_control_plane_auth)])
async def export_telemetry(request: Request, format: str = "csv"):
    """Exports corporate accounting ledger in CSV or JSON format."""
    ledger = get_telemetry_ledger(request.app)
    data = ledger.export_data(format_type=format)
    if format.lower() == "json":
        return Response(
            content=data,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="finops_ledger.json"'},
        )
    return Response(
        content=data,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="finops_ledger.csv"'},
    )


@app.get("/dashboard", response_class=HTMLResponse, dependencies=[Depends(require_control_plane_auth)])
async def dashboard_view():
    """Renders the interactive web FinOps Control Plane."""
    return HTMLResponse(content=DASHBOARD_HTML, status_code=200)


def build_proxy_arg_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for ctxfw-proxy with loopback default host."""
    parser = argparse.ArgumentParser(description=f"ctxfw proxy: local reverse proxy (v{__version__})")
    parser.add_argument("--host", type=str, default=DEFAULT_PROXY_HOST, help="Host address to bind")
    parser.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT, help=f"Port to listen on (default: {DEFAULT_PROXY_PORT})")
    parser.add_argument("--upstream", type=str, default=None, help="Upstream base URL")
    return parser


def main():
    if not _PROXY_DEPS_AVAILABLE:
        sys.stderr.write(
            '[ERROR] ctxfw proxy requires optional dependencies. Install them with: pip install "ctxfw[proxy]"\n'
        )
        sys.exit(1)
    parser = build_proxy_arg_parser()
    args = parser.parse_args()

    app.state.bound_host = args.host
    os.environ["CTXFW_PROXY_HOST"] = args.host

    if args.upstream:
        validate_outbound_url(args.upstream, allow_loopback=_allow_loopback_outbound())
        os.environ["UPSTREAM_BASE_URL"] = args.upstream

    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
