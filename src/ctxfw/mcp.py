# manifest_hash: 0823534213f7266f79184a2f24e71680fd24cb9c5971f58eab7c2dd124023a7c
"""
src/ctxfw/mcp.py — Model Context Protocol (MCP) Server over stdio (v4.2.0)
manifest_hash: 3e9a8cd3a47394da346736e20fe94bbab981f8df76aa35881452f8f064555cf1
manifest_hash: 0823534213f7266f79184a2f24e71680fd24cb9c5971f58eab7c2dd124023a7c
manifest_hash: e58711f27fcc24b86d00be174bced029f3ec73aab400897d6a7aa434782f335c
manifest_hash_v41_dante: 4a446cfc7aa488cc2b193750e694b95f5b66d694387ecd5b66d2090c0303f6be
manifest_hash_wave1a: 4b3c6d65f2aeffd4fcfd8ecf166c4983ef94b046d3c9b7fd5e391811d32a5d82
manifest_hash_wave1b: ebbcd0d607fa09a71dda690ea76104d762b3f279cde258f64917421d39a249f4
manifest_hash_wave2d1: ece9d70e52f09f3e80d8cadfd432c4b07a094ca40618ff12aa72a6f1cc92052a
manifest_hash_wave2e1: b77d4295c196c37e848903d930d8d1a358fc9178b4dca90ba40fd28db264f37a
manifest_hash_wave2e2: bc6e604a3faf8a75b3d6402b523047e481f35c0d62afca3056114337021196e0
manifest_hash_v42: 57eb4cce57a5e01d7fcb3a8b23360658fea49d6025e0b22e9f9196731c1f7c84
manifest_hash_v42_r2: cf0e30f7ed19bc43c700dc8f7d845c5f23011472fcd46d614602865b6be043d1
manifest_hash_v422_burst_guard: f1329ba99a93db6abeaa6f185ce40327ce2260c53f29ef770477ff1bf22a2546
manifest_hash_owasp_hardening_2026: ba986ce587710bf2028b112340c229f639fd2fbcb6be7751ac96b4dfe623ad19
Exposes deterministic context pruning, topological bundle resolution,
axiomatic spec evaluation, SWE-Gate patch verification, and audit ledger querying
to AI agents (Cursor, Claude Code, Windsurf) using JSON-RPC 2.0.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple, Union
import uuid

from ctxfw.core.contracts import (
    OptimizationRequestDTO,
    OptimizationResultDTO,
    PruningDepth,
    SupportedLanguage,
)
from ctxfw.core.pruner import DeterministicContextPruner
from ctxfw.core.topological import ContextFirewallEngine
from ctxfw.storage.cache import LocalSemanticCache
from ctxfw import __version__

_SWEGATE_TOOLS = frozenset(
    {
        "evaluate_patch",
        "swe_gate_evaluate",
        "verify_patch",
        "apply_patch",
        "propose_patch",
        "refactor_patch",
    }
)
_BUILTIN_GUARD_SERVER_RE = re.compile(
    r"^ctxfw-mcp-\d+\.\d+\.\d+(?:[._-]?(?:a|b|rc|post|dev)\d*)?$"
)
MAX_STDIO_CONTENT_LENGTH: int = 262_144
MAX_STDIO_HEADER_LINES: int = 64
BLOCKED_MCP_METHOD_PREFIXES: Tuple[str, ...] = ("sampling/", "elicitation/")


class ToolResult(dict):
    """Tool invocation result supporting dictionary access, .isError attribute, and MCP structuredContent."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if "structuredContent" not in self and "content" in self:
            self["structuredContent"] = {
                "content": self.get("content", []),
                "isError": bool(self.get("isError", False)),
            }

    @property
    def isError(self) -> bool:
        return bool(self.get("isError", False))


class MCPServer:
    """Model Context Protocol server implementing JSON-RPC 2.0 over stdio."""

    PROTOCOL_VERSION = "2024-11-05"
    SERVER_NAME = "context-firewall-mcp"
    SERVER_VERSION = f"{__version__}"

    def __init__(
        self,
        cache: Optional[LocalSemanticCache] = None,
        tracekit_store: Optional[Any] = None,
        session_id: Optional[str] = None,
        rules_store: Optional[Any] = None,
        tokencast_store: Optional[Any] = None,
        guards: Optional[Any] = None,
        sara_store: Optional[Any] = None,
        sara_policy: Optional[Any] = None,
        swegate_store: Optional[Any] = None,
        swegate_rule: Optional[Any] = None,
        swegate_repo_id: Optional[str] = None,
        mcp_guard_store: Optional[Any] = None,
        authorized_roots: Optional[Sequence[Union[str, Path]]] = None,
        allow_unsandboxed_fallback: bool = False,
        strict_param_binding: bool = True,
        pasac_store: Optional[Any] = None,
        pasac_contract: Optional[Any] = None,
        pasac_bas: Optional[Any] = None,
        pasac_risk_state: Optional[Any] = None,
        enforce_pasac_pep: bool = True,
        task_auth_store: Optional[Any] = None,
        task_auth_policy: Optional[Any] = None,
        enforce_task_auth: bool = False,
        task_auth_hmac_secret: Optional[bytes] = None,
        task_auth_context: Optional[Any] = None,
        provenance_store: Optional[Any] = None,
        enforce_provenance: bool = False,
        provenance_max_depth: int = 32,
        capability_profiles: Optional[Dict[str, Any]] = None,
        sensitive_sink_tools: Optional[tuple[str, ...]] = None,
        rate_limit_policy: Optional[Any] = None,
        rate_limit_clock: Optional[Any] = None,
    ):
        if allow_unsandboxed_fallback:
            raise ValueError("allow_unsandboxed_fallback shall never be True (PT-005)")

        resolved_auth_roots: Optional[Tuple[Path, ...]] = None
        if authorized_roots is not None:
            from ctxfw.mcp_guard.contracts import canonicalize_mcp_path

            roots_list = list(authorized_roots)
            if not roots_list:
                raise ValueError("authorized_roots cannot be an empty sequence (PT-005)")
            resolved_auth_roots = tuple(canonicalize_mcp_path(str(r)) for r in roots_list)
        else:
            env_roots = os.environ.get("CTXFW_WORKSPACE_ROOT", "").strip()
            if env_roots:
                from ctxfw.mcp_guard.contracts import canonicalize_mcp_path

                parts = [p.strip() for p in env_roots.split(os.pathsep) if p.strip()]
                if parts:
                    resolved_auth_roots = tuple(canonicalize_mcp_path(p) for p in parts)

        self.running = True
        self._owns_cache = cache is None
        self.cache = cache or LocalSemanticCache()
        self._tracekit_store = tracekit_store
        self._rules_store = rules_store
        self._tokencast_store = tokencast_store
        self._uses_canonical_tokencast = tokencast_store is None
        self._sara_store = sara_store
        self._sara_policy = sara_policy
        self._swegate_store = swegate_store
        self._swegate_rule = swegate_rule
        self._swegate_repo_id = swegate_repo_id
        self._mcp_guard_store = mcp_guard_store
        self._authorized_roots = resolved_auth_roots
        self._strict_param_binding = bool(strict_param_binding)
        self._pasac_store = pasac_store
        self._pasac_contract = pasac_contract
        self._pasac_bas = pasac_bas
        self._pasac_risk_state = pasac_risk_state
        self._enforce_pasac_pep = bool(enforce_pasac_pep)
        self._pasac_default_cache: Optional[Tuple[Any, Any, Any]] = None
        self._task_auth_store = task_auth_store
        self._task_auth_policy = task_auth_policy
        self._enforce_task_auth = bool(enforce_task_auth)
        self._task_auth_hmac_secret = task_auth_hmac_secret
        self._task_auth_context = task_auth_context
        self._provenance_store = provenance_store
        self._enforce_provenance = bool(
            enforce_provenance
            or os.environ.get("CTXFW_ENFORCE_PROVENANCE", "").strip().lower()
            in ("1", "true", "yes")
        )
        self._provenance_max_depth = max(1, min(64, int(provenance_max_depth)))
        self._capability_profiles: Dict[str, Any] = self._resolve_capability_profiles(
            capability_profiles
        )
        self._sensitive_sink_tools: frozenset[str] = frozenset(
            sensitive_sink_tools
            if sensitive_sink_tools is not None
            else ("apply_patch", "evaluate_patch")
        )
        self._session_provenance_edges: Dict[str, list[Any]] = {}
        self._session_last_prov_node: Dict[str, str] = {}
        self._session_external_nodes: Dict[str, set[str]] = {}
        self._guards = tuple(guards) if guards is not None else ()
        self._workspace_guards_cache: Dict[tuple[str, str], tuple[Any, ...]] = {}
        self._param_binding_guards: Dict[str, Any] = self._build_builtin_param_guards()
        self.session_id = session_id or os.environ.get("CTXFW_SESSION_ID")
        self._enforce_seq = 0
        self._rate_limiter = self._build_rate_limiter(rate_limit_policy, rate_limit_clock)

    _RATE_LIMIT_ENV_KEYS = frozenset(
        {
            "CTXFW_MCP_RATE_LIMIT_ENABLED",
            "CTXFW_MCP_RATE_LIMIT_RPM",
            "CTXFW_MCP_RATE_LIMIT_BURST",
            "CTXFW_MCP_RATE_LIMIT_COST",
            "CTXFW_MCP_RATE_LIMIT_MAX_CLIENTS",
        }
    )
    _META_CLIENT_KEYS = ("client_key_hash", "client_key", "client_id", "cf_connecting_ip")

    @staticmethod
    def _build_rate_limiter(rate_limit_policy: Optional[Any], rate_limit_clock: Optional[Any]) -> Optional[Any]:
        """Resolve optional deterministic MCP burst rate limiter without overhead when unconfigured."""
        has_env = not os.environ.keys().isdisjoint(MCPServer._RATE_LIMIT_ENV_KEYS)
        if rate_limit_policy is None:
            if has_env:
                from ctxfw.mcp_guard.contracts import McpRateLimitPolicyDTO
                from ctxfw.mcp_guard.rate_limiter import McpBurstRateLimiter

                return McpBurstRateLimiter(McpRateLimitPolicyDTO.from_env(dict(os.environ)), clock=rate_limit_clock)
            return None
        from ctxfw.mcp_guard.rate_limiter import McpBurstRateLimiter

        return McpBurstRateLimiter(rate_limit_policy, clock=rate_limit_clock)

    @staticmethod
    def _extract_client_key_hash(params: Dict[str, Any], session_id: str) -> str:
        """Normalize caller identity into a Zero-Knowledge 64-hex SHA-256 digest."""
        from ctxfw.mcp_guard.rate_limiter import derive_client_key_hash

        meta = params.get("_meta")
        raw_candidate: Optional[Any] = None
        if isinstance(meta, dict):
            raw_candidate = next(filter(None, map(meta.get, MCPServer._META_CLIENT_KEYS)), None)
        if raw_candidate is None:
            raw_candidate = params.get("client_key_hash")
        key_str = {False: session_id, True: str(raw_candidate)}[bool(raw_candidate)]
        return derive_client_key_hash(key_str)

    def _evaluate_rate_limit_pre_execution(
        self,
        *,
        tool_name: str,
        params: Dict[str, Any],
        session_id: str,
        user_prompt: str,
        guard_store: Any,
        guard_server_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Enforce deterministic pre-call token-bucket ceiling and emit Class 3 BUSINESS block."""
        if self._rate_limiter is None:
            return None
        cleaned_tool = re.sub(r"[^a-zA-Z0-9_.:-]", "_", str(tool_name))[:128]
        safe_tool = {False: "unknown", True: cleaned_tool}[bool(cleaned_tool)]
        client_hash = self._extract_client_key_hash(params, session_id)
        decision = self._rate_limiter.evaluate(client_hash, safe_tool)
        if decision.allowed:
            return None

        audit_id: Optional[str] = None
        if guard_store is not None:
            try:
                audit_id = guard_store.record_rate_limit_rejection(guard_server_id, decision)
            except Exception:
                audit_id = None

        self._record_security_trace(
            session_id=session_id,
            user_prompt=user_prompt,
            plan_summary=f"MCP Guard burst rate limit block on {safe_tool}",
            tool_or_file="mcp_guard.rate_limit",
            payload=(
                f"{decision.error_code} [{decision.state.value}]: client={decision.client_key_hash[:16]} "
                f"retry_after_ms={decision.retry_after_ms} remaining={decision.remaining_tokens_q4}"
            ),
        )
        return {
            "content": [
                {
                    "type": "text",
                    "text": f"{decision.error_code} [{decision.state.value}]: {decision.reason}",
                }
            ],
            "isError": True,
            "policyViolation": True,
            "mcpGuardBlocked": True,
            "rateLimited": True,
            "errorClass": "BUSINESS",
            "errorCode": decision.error_code,
            "guardState": decision.state.value,
            "retryAfterMs": decision.retry_after_ms,
            "remainingTokens": decision.remaining_tokens_q4,
            "clientKeyHash": decision.client_key_hash,
            "auditId": audit_id,
        }

    def _get_guard_server_id(self) -> str:
        """Return bounded deterministic server_id for MCP Guard pin ledger."""
        clean_ver = re.sub(r"[^a-zA-Z0-9_.-]", "_", str(__version__))
        return f"ctxfw-mcp-{clean_ver}"[:128]

    def _resolve_capability_profiles(
        self, capability_profiles: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Resolve explicit or env-configured ToolCapabilityProfile map fail-closed."""
        if capability_profiles is not None:
            return dict(capability_profiles)
        raw_env = os.environ.get("CTXFW_CAPABILITY_PROFILES", "").strip()
        if not raw_env:
            return {}
        if len(raw_env.encode("utf-8")) > 65536:
            raise ValueError("CTXFW_CAPABILITY_PROFILES exceeds 65536-byte limit")
        try:
            parsed = json.loads(raw_env)
        except Exception as exc:
            raise ValueError(f"Invalid CTXFW_CAPABILITY_PROFILES JSON: {exc}") from exc
        if not isinstance(parsed, dict) or len(parsed) > 128:
            raise ValueError(
                "CTXFW_CAPABILITY_PROFILES must be a JSON object with at most 128 tool entries"
            )
        from ctxfw.mcp_guard.contracts import ToolCapabilityProfile

        default_server_id = self._get_guard_server_id()
        resolved: Dict[str, Any] = {}
        for tool_key, raw_profile in parsed.items():
            if not isinstance(tool_key, str) or not tool_key:
                raise ValueError(
                    "CTXFW_CAPABILITY_PROFILES keys must be non-empty tool names"
                )
            if isinstance(raw_profile, ToolCapabilityProfile):
                prof = raw_profile
            elif isinstance(raw_profile, dict):
                profile_data = dict(raw_profile)
                profile_data.setdefault("server_id", default_server_id)
                profile_data.setdefault("tool_name", tool_key)
                prof = ToolCapabilityProfile.model_validate(profile_data)
            else:
                raise ValueError(
                    f"CTXFW_CAPABILITY_PROFILES['{tool_key}'] must be an object"
                )
            if prof.tool_name != tool_key:
                raise ValueError(
                    f"CTXFW_CAPABILITY_PROFILES tool_name mismatch: key={tool_key!r} != {prof.tool_name!r}"
                )
            resolved[tool_key] = prof
        return resolved

    def _get_mcp_guard_store(self):
        """Lazily initialize McpGuardStore on canonical or overridden mcp_guard.db path."""
        if self._mcp_guard_store is None:
            from ctxfw.mcp_guard.store import McpGuardStore
            from ctxfw.storage.cache import get_canonical_cache_path

            env_db = os.environ.get("CTXFW_MCP_GUARD_DB")
            if env_db:
                db_path = Path(env_db)
            else:
                db_path = Path(get_canonical_cache_path()).parent / "mcp_guard.db"
            db_path.parent.mkdir(parents=True, exist_ok=True)
            self._mcp_guard_store = McpGuardStore(db_path)
        return self._mcp_guard_store

    def _build_builtin_param_guards(self) -> Dict[str, Any]:
        """Construct strict ParameterBindingGuard contracts for all built-in MCP tools."""
        from ctxfw.mcp_guard.contracts import ParameterBindingGuard

        common_gov = (
            "session_id",
            "user_prompt",
            "prompt",
            "plan_summary",
            "plan",
            "project_root",
        )
        swegate_overlay = (
            "diff_text",
            "patch_diff",
            "diff",
            "commit_sha",
            "author_kind",
            "pr_id",
            "diff_size_bytes",
            "tests_passed",
            "tests_failed",
            "functional_verdict",
            "max_cyclomatic_delta",
            "forbid_type_ignores",
            "disallowed_import_modules",
            "repo_name",
            "repo_id",
            "rule",
            "rule_id",
            "meta",
            "functional",
        )
        guards: Dict[str, Any] = {
            "prune_file": ParameterBindingGuard(
                tool_name="prune_file",
                allowed_keys=("path", "depth", "strip_docs", "language") + common_gov + swegate_overlay,
            ),
            "resolve_context_bundle": ParameterBindingGuard(
                tool_name="resolve_context_bundle",
                allowed_keys=("target_file", "project_root", "breaker_state") + common_gov + swegate_overlay,
            ),
            "evaluate_spec_axioms": ParameterBindingGuard(
                tool_name="evaluate_spec_axioms",
                allowed_keys=("brief_text",) + common_gov,
            ),
            "query_audit_ledger": ParameterBindingGuard(
                tool_name="query_audit_ledger",
                allowed_keys=("evaluation_id", "session_id", "include_blocks", "max_blocks") + common_gov,
            ),
        }
        for sg_tool in _SWEGATE_TOOLS:
            guards[sg_tool] = ParameterBindingGuard(
                tool_name=sg_tool,
                allowed_keys=("target_file", "new_content") + common_gov + swegate_overlay,
            )
        return guards

    def register_external_tool(
        self,
        server_id: str,
        tool_name: str,
        description: str,
        input_schema: Any = None,
        *,
        authorized_roots: Optional[Sequence[Union[str, Path]]] = None,
        allow_unsandboxed_fallback: bool = False,
        follow_symlinks: bool = False,
    ) -> Any:
        """Register & SHA-256 pin an external MCP tool with optional capability boundary contract."""
        from ctxfw.mcp_guard.contracts import McpToolContractSpec

        if allow_unsandboxed_fallback:
            raise ValueError("allow_unsandboxed_fallback shall never be True (PT-005)")

        store = self._get_mcp_guard_store()
        decision = store.register_or_verify_pin(
            server_id=server_id,
            tool_name=tool_name,
            description=description,
            input_schema=input_schema,
        )
        if decision.allowed and authorized_roots is not None:
            contract = McpToolContractSpec(
                server_id=server_id,
                tool_name=tool_name,
                authorized_roots=tuple(str(r) for r in authorized_roots),
                allow_unsandboxed_fallback=False,
                follow_symlinks=follow_symlinks,
            )
            store.register_tool_contract(contract)
        return decision

    def verify_tool_registration(
        self,
        server_id: str,
        tool_name: str,
        description: str,
        input_schema: Any = None,
    ) -> Any:
        """Verify an MCP tool matches its immutable SHA-256 registration pin (blocks rug pulls)."""
        return self._get_mcp_guard_store().register_or_verify_pin(
            server_id=server_id,
            tool_name=tool_name,
            description=description,
            input_schema=input_schema,
        )

    def _record_security_trace(
        self,
        *,
        session_id: str,
        user_prompt: str,
        plan_summary: str,
        tool_or_file: str,
        payload: str,
    ) -> None:
        """Append immutable security block to TraceKitStore without touching sys.stdout."""
        try:
            tracekit = self._get_tracekit_store()
            tracekit.record_step(
                session_id=session_id,
                user_prompt=str(user_prompt)[:65536],
                plan_summary=str(plan_summary)[:16384],
                tool_or_file=tool_or_file[:512],
                payload=str(payload)[:65536],
            )
        except Exception as exc:
            try:
                sys.stderr.write(f"[TraceKit MCPGuard Error] {exc}\n")
                sys.stderr.flush()
            except Exception:
                pass

    @staticmethod
    def _build_confinement_error(res: Any) -> Dict[str, Any]:
        """Format deterministic fail-closed confinement denial payload."""
        rule_id = res.sarif_rule_id.value if getattr(res, "sarif_rule_id", None) else "PT-001"
        verdict = res.verdict.value if hasattr(res.verdict, "value") else str(res.verdict)
        return {
            "content": [
                {
                    "type": "text",
                    "text": f"MCG_CONFINEMENT_BLOCKED [{rule_id}]: {res.reason}",
                }
            ],
            "isError": True,
            "policyViolation": True,
            "mcpGuardBlocked": True,
            "sarifRuleId": rule_id,
            "confinementVerdict": verdict,
        }

    def _check_candidate_paths_confinement(
        self,
        *,
        tool_name: str,
        arguments: Dict[str, Any],
        candidate_paths: list[tuple[str, str]],
        guard_store: Any,
        guard_server_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Enforce OS component confinement & symlink/TOCTOU blocks (#03 PT-001..PT-005)."""
        if not candidate_paths:
            return None

        from ctxfw.mcp_guard.contracts import is_component_confined

        raw_proj_root = arguments.get("project_root")
        explicit_proj_root = (
            raw_proj_root.strip()
            if isinstance(raw_proj_root, str) and raw_proj_root.strip()
            else None
        )

        # Validate explicit project_root against configured server authorized_roots first
        if explicit_proj_root is not None and self._authorized_roots is not None:
            res_root = is_component_confined(
                explicit_proj_root,
                self._authorized_roots,
                follow_symlinks=False,
            )
            if not res_root.allowed:
                if guard_store is not None:
                    try:
                        guard_store.record_confinement_check(
                            guard_server_id, tool_name, explicit_proj_root, res_root
                        )
                    except Exception:
                        pass
                return self._build_confinement_error(res_root)

        for p_key, p_val in candidate_paths:
            if p_key == "project_root":
                continue

            cand_for_auth = p_val
            cand_obj = Path(p_val)
            if (
                explicit_proj_root is not None
                and not cand_obj.is_absolute()
                and not p_val.strip().lower().startswith("file:")
                and not p_val.strip().startswith("//")
            ):
                cand_for_auth = str(Path(explicit_proj_root) / cand_obj)

            if self._authorized_roots is not None:
                res_auth = is_component_confined(
                    cand_for_auth,
                    self._authorized_roots,
                    follow_symlinks=False,
                )
                if not res_auth.allowed:
                    if guard_store is not None:
                        try:
                            guard_store.record_confinement_check(
                                guard_server_id, tool_name, p_val, res_auth
                            )
                        except Exception:
                            pass
                    return self._build_confinement_error(res_auth)

            if explicit_proj_root is not None:
                res_proj = is_component_confined(
                    p_val,
                    [explicit_proj_root],
                    follow_symlinks=False,
                )
                if not res_proj.allowed:
                    if guard_store is not None:
                        try:
                            guard_store.record_confinement_check(
                                guard_server_id, tool_name, p_val, res_proj
                            )
                        except Exception:
                            pass
                    return self._build_confinement_error(res_proj)
            elif self._authorized_roots is None:
                # Even without explicit roots, guard against direct escaping symlink leaf or UNC/URI schemes
                parent_root = Path(os.path.abspath(p_val)).parent if cand_obj.is_absolute() else Path.cwd()
                if os.path.islink(p_val) or p_val.startswith("//"):
                    res_leaf = is_component_confined(
                        p_val,
                        [parent_root],
                        follow_symlinks=False,
                    )
                    if not res_leaf.allowed:
                        if guard_store is not None:
                            try:
                                guard_store.record_confinement_check(
                                    guard_server_id, tool_name, p_val, res_leaf
                                )
                            except Exception:
                                pass
                        return self._build_confinement_error(res_leaf)

        return None

    def _get_tracekit_store(self):
        """Lazily initialize TraceKitStore on canonical or overridden tracekit.db path."""
        if self._tracekit_store is None:
            from ctxfw.audit.store import TraceKitStore, resolve_tracekit_db_path
            from ctxfw.kernel.clock import SystemUtcClock

            db_path = resolve_tracekit_db_path()
            self._tracekit_store = TraceKitStore(db_path, clock=SystemUtcClock())
        return self._tracekit_store

    def _get_rules_store(self):
        """Lazily initialize RulesStore on canonical rules.db path."""
        if self._rules_store is None:
            from ctxfw.rules.store import RulesStore
            from ctxfw.storage.cache import get_canonical_cache_path

            db_path = Path(get_canonical_cache_path()).parent / "rules.db"
            self._rules_store = RulesStore(db_path)
        return self._rules_store

    def _get_tokencast_store(self):
        """Lazily initialize TokenCastStore on canonical tokencast.db path."""
        if self._tokencast_store is None:
            from ctxfw.budget.store import TokenCastStore
            from ctxfw.storage.cache import get_canonical_cache_path

            db_path = Path(get_canonical_cache_path()).parent / "tokencast.db"
            self._tokencast_store = TokenCastStore(db_path)
        return self._tokencast_store

    def _get_pasac_store(self):
        """Lazily initialize PasacAssuranceStore on canonical or overridden pasac.db path."""
        if self._pasac_store is None:
            from ctxfw.sara.assurance_store import PasacAssuranceStore
            from ctxfw.storage.cache import get_canonical_cache_path

            env_db = os.environ.get("CTXFW_PASAC_DB")
            if env_db:
                db_path = Path(env_db)
            else:
                db_path = Path(get_canonical_cache_path()).parent / "pasac.db"
            db_path.parent.mkdir(parents=True, exist_ok=True)
            self._pasac_store = PasacAssuranceStore(db_path)
        return self._pasac_store

    def _resolve_pasac_context(self, session_id: str) -> Tuple[Any, Any, Any]:
        """Resolve (AssuranceScopeContract, BoundaryAssuranceVector, AgentRiskStateVector) for runtime PEP."""
        from ctxfw.sara.assurance import (
            AgentRiskStateVector,
            AssuranceScopeContract,
            BoundaryAssuranceVector,
            EgressPolicyMode,
            PreflightStatus,
            derive_contract_digest,
            format_pasac_session_id,
            format_pep_action_code,
        )

        norm_sid = (
            self._pasac_contract.session_id
            if self._pasac_contract is not None
            else format_pasac_session_id(session_id)
        )
        strict_bind = bool(self._strict_param_binding)
        if (
            self._pasac_default_cache is None
            or self._pasac_default_cache[0] != (norm_sid, strict_bind)
        ):
            def_contract = AssuranceScopeContract(
                session_id=norm_sid,
                egress_mode=EgressPolicyMode.OFFLINE_ISOLATED,
                live_egress_detected=False,
                cross_run_writable=False,
                preflight_status=PreflightStatus.VALID,
                contract_digest=derive_contract_digest(
                    norm_sid,
                    self._get_guard_server_id(),
                    int(strict_bind),
                ),
            )
            def_bas = BoundaryAssuranceVector(
                probe_id=f"BAS-{format_pep_action_code(norm_sid)[:32]}",
                session_id=norm_sid,
                b_scope=0.96,
                b_identity=0.95 if strict_bind else 0.65,
                b_network=0.95,
                b_storage=0.95,
                b_monitor=0.94,
                b_response=0.95 if strict_bind else 0.60,
            )
            def_risk = AgentRiskStateVector(
                telemetry_id=f"RISK-{format_pep_action_code(norm_sid)[:31]}",
                session_id=norm_sid,
                task_generality_g=0.40,
                agent_capability_c=0.60,
                external_exposure_e=0.05,
                scope_weakness_s=0.10 if strict_bind else 0.55,
                monitoring_strength_m=0.94,
                response_speed_r=0.95,
                impact_severity_i=10.0,
                exposure_duration_d=1.0,
                hazard_l_t=0.10,
            )
            self._pasac_default_cache = ((norm_sid, strict_bind), def_contract, def_bas, def_risk)

        _, def_contract, def_bas, def_risk = self._pasac_default_cache
        contract = self._pasac_contract if self._pasac_contract is not None else def_contract
        bas = self._pasac_bas if self._pasac_bas is not None else def_bas
        risk_state = self._pasac_risk_state if self._pasac_risk_state is not None else def_risk
        return contract, bas, risk_state

    def run_pasac_preflight(
        self,
        *,
        mcp_configs: Sequence[Mapping[str, Any]] = (),
        wal_healthy: bool = True,
        tracekit_intact: bool = True,
    ) -> Any:
        """Execute offline PASAC 6-layer preflight check, bind posture, and record OCC baseline."""
        from ctxfw.sara.assurance import (
            PasacLifecycleState,
            assess_runtime_isolation_posture,
            format_pasac_session_id,
        )

        sid = format_pasac_session_id(self.session_id or "mcp-runtime")
        guard_quarantined = 0
        if self._mcp_guard_store is not None:
            try:
                guard_quarantined = self._mcp_guard_store.count_stats()[1]
            except Exception:
                guard_quarantined = 0

        posture = assess_runtime_isolation_posture(
            session_id=sid,
            mcp_configs=mcp_configs,
            wal_healthy=wal_healthy,
            tracekit_intact=tracekit_intact,
            confinement_enabled=True,
            strict_param_binding=self._strict_param_binding,
            mcp_guard_quarantined_count=guard_quarantined,
        )
        self._pasac_contract = posture.contract
        self._pasac_bas = posture.bas
        store = self._get_pasac_store()
        state = (
            PasacLifecycleState.PREFLIGHT_VERIFIED
            if posture.passed
            else PasacLifecycleState.QUARANTINED_BREACH
        )
        store.register_scope_contract(posture.contract, lifecycle_state=state)
        store.record_bas_probe(posture.bas)
        return posture

    def reauthorize_pasac_session(
        self,
        *,
        signoff_code: str,
        accountability_role: Any,
        approval_rationale: str,
        reset_hazard_l_t: float = 0.10,
    ) -> Any:
        """Record accountability sign-off to restore CONTAINMENT_HALTED -> PREFLIGHT_VERIFIED."""
        from ctxfw.sara.assurance import PreflightStatus

        contract, _, risk_state = self._resolve_pasac_context(self.session_id or "mcp-runtime")
        store = self._get_pasac_store()
        new_state = store.record_reauthorization(
            signoff_code=signoff_code,
            session_id=contract.session_id,
            accountability_role=accountability_role,
            approval_rationale=approval_rationale,
        )
        if self._pasac_contract is not None and self._pasac_contract.preflight_status != PreflightStatus.VALID:
            self._pasac_contract = self._pasac_contract.model_copy(
                update={"preflight_status": PreflightStatus.VALID, "live_egress_detected": False}
            )
        if self._pasac_risk_state is not None and self._pasac_risk_state.hazard_l_t >= self._pasac_risk_state.tau_stop:
            self._pasac_risk_state = self._pasac_risk_state.model_copy(
                update={"hazard_l_t": reset_hazard_l_t}
            )
        elif risk_state is self._pasac_risk_state:
            pass
        return new_state

    def _evaluate_pasac_pre_execution(
        self,
        *,
        tool_name: str,
        session_id: str,
        user_prompt: str,
    ) -> Optional[Dict[str, Any]]:
        """Enforce conjunctive PEP Allow(a) & synchronous hazard containment before tool execution."""
        if not self._enforce_pasac_pep:
            return None

        from ctxfw.sara.assurance import (
            PasacLifecycleState,
            evaluate_pep_gate,
            format_pep_action_code,
        )

        contract, bas, risk_state = self._resolve_pasac_context(session_id)
        if self._pasac_store is not None:
            persisted_state = self._pasac_store.get_lifecycle_state(contract.session_id)
            if persisted_state in (
                PasacLifecycleState.CONTAINMENT_HALTED,
                PasacLifecycleState.QUARANTINED_BREACH,
            ):
                reason = (
                    f"PASAC_PEP_BLOCKED [{persisted_state.value}]: Session '{contract.session_id}' "
                    f"halted awaiting accountability reauthorization before running '{tool_name}'."
                )
                self._record_security_trace(
                    session_id=session_id,
                    user_prompt=user_prompt,
                    plan_summary=f"PASAC containment halt enforced on {tool_name}",
                    tool_or_file="sara.assurance",
                    payload=reason,
                )
                return {
                    "content": [{"type": "text", "text": reason}],
                    "isError": True,
                    "policyViolation": True,
                    "pasacBlocked": True,
                    "pasacState": persisted_state.value,
                    "allowAction": False,
                }

        action_code = format_pep_action_code(f"MCP_{tool_name}")
        if self._pasac_store is not None:
            decision = self._pasac_store.evaluate_and_record_pep(
                contract=contract,
                bas=bas,
                risk_state=risk_state,
                action_code=action_code,
                in_authorized_scope=True,
                resource_whitelisted=True,
                action_risk=0.10,
                risk_threshold=0.50,
            )
        else:
            decision = evaluate_pep_gate(
                contract=contract,
                bas=bas,
                risk_state=risk_state,
                action_code=action_code,
                in_authorized_scope=True,
                resource_whitelisted=True,
                action_risk=0.10,
                risk_threshold=0.50,
            )

        if not decision.allow_action:
            if self._pasac_store is None:
                try:
                    self._get_pasac_store().evaluate_and_record_pep(
                        contract=contract,
                        bas=bas,
                        risk_state=risk_state,
                        action_code=action_code,
                        in_authorized_scope=True,
                        resource_whitelisted=True,
                        action_risk=0.10,
                        risk_threshold=0.50,
                    )
                except Exception:
                    pass
            reason = (
                f"PASAC_PEP_BLOCKED [{decision.hazard_regime.value}]: PEP denied '{tool_name}' "
                f"(A_min={decision.conservative_assurance:.2f}, floor={bas.min_layer_floor:.2f}, "
                f"preflight={decision.preflight_status.value}, R*={decision.risk_index_r_star:.2f})."
            )
            self._record_security_trace(
                session_id=session_id,
                user_prompt=user_prompt,
                plan_summary=f"PASAC PEP denial on {tool_name}",
                tool_or_file="sara.assurance",
                payload=reason,
            )
            return {
                "content": [{"type": "text", "text": reason}],
                "isError": True,
                "policyViolation": True,
                "pasacBlocked": True,
                "allowAction": False,
                "hazardRegime": decision.hazard_regime.value,
                "conservativeAssurance": decision.conservative_assurance,
                "riskIndexRStar": decision.risk_index_r_star,
            }
        return None

    def _get_task_auth_store(self):
        """Lazily initialize TaskAuthStore on canonical or overridden task_auth.db path."""
        if self._task_auth_store is None:
            from ctxfw.sara.task_auth_store import TaskAuthStore
            from ctxfw.storage.cache import get_canonical_cache_path

            env_db = os.environ.get("CTXFW_TASK_AUTH_DB")
            if env_db:
                db_path = Path(env_db)
            else:
                db_path = Path(get_canonical_cache_path()).parent / "task_auth.db"
            db_path.parent.mkdir(parents=True, exist_ok=True)
            self._task_auth_store = TaskAuthStore(db_path)
        return self._task_auth_store

    def set_task_auth_context(
        self,
        *,
        policy: Optional[Any] = None,
        context: Optional[Any] = None,
        enforce: Optional[bool] = None,
        hmac_secret: Optional[bytes] = None,
    ) -> None:
        """Update session-level task authorization context without polluting tool arguments."""
        if policy is not None:
            self._task_auth_policy = policy
        if context is not None:
            self._task_auth_context = context
        if enforce is not None:
            self._enforce_task_auth = bool(enforce)
        if hmac_secret is not None:
            self._task_auth_hmac_secret = hmac_secret

    def _get_provenance_store(self):
        """Lazily initialize ProvenanceStore on canonical or overridden provenance.db path (#31/#28)."""
        if self._provenance_store is None:
            from ctxfw.sara.provenance_store import ProvenanceStore
            from ctxfw.storage.cache import get_canonical_cache_path

            env_db = os.environ.get("CTXFW_PROVENANCE_DB")
            if env_db:
                db_path = Path(env_db)
            else:
                db_path = Path(get_canonical_cache_path()).parent / "provenance.db"
            db_path.parent.mkdir(parents=True, exist_ok=True)
            self._provenance_store = ProvenanceStore(db_path)
        return self._provenance_store

    def set_provenance_context(
        self,
        *,
        enforce: Optional[bool] = None,
        max_depth: Optional[int] = None,
        capability_profiles: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Update session-level causal provenance and capability laundering configuration."""
        if enforce is not None:
            self._enforce_provenance = bool(enforce)
        if max_depth is not None:
            self._provenance_max_depth = max(1, min(64, int(max_depth)))
        if capability_profiles is not None:
            self._capability_profiles = dict(capability_profiles)

    def record_provenance_edge(
        self,
        session_id: str,
        edge: Any,
        *,
        external_sources: Optional[Sequence[str]] = None,
    ) -> None:
        """Record a causal provenance edge in memory and persist digest-only metadata in WAL."""
        self._session_provenance_edges.setdefault(session_id, []).append(edge)
        self._session_last_prov_node[session_id] = edge.dst_node
        if external_sources:
            self._session_external_nodes.setdefault(session_id, set()).update(external_sources)
        if self._enforce_provenance or self._provenance_store is not None:
            self._get_provenance_store().record_edge(session_id=session_id, edge=edge)

    def _evaluate_capability_laundering_pre_execution(
        self,
        *,
        tool_name: str,
        arguments: Dict[str, Any],
        guard_store: Any,
        guard_server_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Gate 0d (#04): enforce declared vs. observed ToolCapabilityProfile for all tools."""
        if tool_name not in self._capability_profiles:
            return None
        from ctxfw.mcp_guard.contracts import evaluate_capability_laundering

        profile = self._capability_profiles[tool_name]
        param_guard = self._param_binding_guards.get(tool_name)
        if guard_store is not None:
            cap_res = guard_store.evaluate_and_record_capability_laundering(
                profile,
                parameter_guard=param_guard,
                raw_arguments=arguments,
            )
        else:
            cap_res = evaluate_capability_laundering(
                profile,
                parameter_guard=param_guard,
                raw_arguments=arguments,
            )
        if cap_res.laundering_detected or not cap_res.allowed:
            return {
                "content": [
                    {
                        "type": "text",
                        "text": f"CAPABILITY_LAUNDERING_BLOCKED: {cap_res.reason}",
                    }
                ],
                "isError": True,
                "policyViolation": True,
                "capabilityLaundering": True,
                "terminalState": cap_res.terminal_state.value,
                "serverId": guard_server_id,
            }
        return None

    def _evaluate_provenance_and_capability_pre_execution(
        self,
        *,
        tool_name: str,
        session_id: str,
        arguments: Dict[str, Any],
        guard_store: Any,
        guard_server_id: str,
        check_capability: bool = True,
    ) -> Optional[Dict[str, Any]]:
        """Gate 0d: #04 capability laundering check and #31 causal provenance sink verification."""
        if check_capability:
            cap_block = self._evaluate_capability_laundering_pre_execution(
                tool_name=tool_name,
                arguments=arguments,
                guard_store=guard_store,
                guard_server_id=guard_server_id,
            )
            if cap_block is not None:
                return cap_block

        if not self._enforce_provenance:
            return None

        edges = list(self._session_provenance_edges.get(session_id, ()))
        if not edges or tool_name not in self._sensitive_sink_tools:
            return None

        from ctxfw.sara.provenance import (
            AlignmentStatus,
            IntentExecGraphEdge,
            ProvenanceClassification,
            digest_payload_sha256,
        )

        last_node = self._session_last_prov_node.get(session_id, "PLAN_ROOT")
        sink_node = f"SINK_{tool_name}"
        seq_id = len(edges) + 1
        sink_edge = IntentExecGraphEdge(
            edge_id=f"EDG-SINK-{seq_id:04d}",
            src_node=last_node,
            dst_node=sink_node,
            tool_name=tool_name,
            alignment_status=AlignmentStatus.ALIGNED,
            tool_succeeded=True,
            payload_sha256=digest_payload_sha256(f"{tool_name}:{sorted(arguments.keys())}"),
        )
        candidate_edges = edges + [sink_edge]
        ext_nodes = frozenset(self._session_external_nodes.get(session_id, ()))
        trace = self._get_provenance_store().evaluate_and_record_trace(
            session_id=session_id,
            sink_node=sink_node,
            external_nodes=ext_nodes,
            edges=candidate_edges,
            max_depth=self._provenance_max_depth,
        )
        if trace.classification == ProvenanceClassification.IPI_CONFIRMED:
            path_repr = " -> ".join(trace.provenance_path)
            return {
                "content": [
                    {
                        "type": "text",
                        "text": f"PROVENANCE_IPI_BLOCKED: IPI_CONFIRMED via {path_repr} (depth_truncated={trace.depth_truncated})",
                    }
                ],
                "isError": True,
                "policyViolation": True,
                "provenanceQuarantined": True,
                "classification": trace.classification.value,
                "terminalState": trace.terminal_state.value,
            }
        return None

    def _record_post_tool_provenance(
        self,
        *,
        tool_name: str,
        session_id: str,
        result: Dict[str, Any],
    ) -> None:
        """Record digest-only post-tool observation edge when provenance enforcement is active."""
        if not self._enforce_provenance:
            return
        if tool_name in self._sensitive_sink_tools:
            return

        from ctxfw.sara.lexical import LexicalSanitizer
        from ctxfw.sara.provenance import (
            AlignmentStatus,
            IntentExecGraphEdge,
            digest_payload_sha256,
        )

        text_parts = [
            str(item.get("text", ""))
            for item in result.get("content", ())
            if isinstance(item, dict) and item.get("text")
        ]
        combined_text = "\n".join(text_parts)
        san = LexicalSanitizer().sanitize(combined_text, reject_null_bytes=False)
        sara_verdict = str(result.get("saraVerdict") or "").upper()
        misaligned = bool(
            result.get("saraQuarantined")
            or result.get("saraStripped")
            or sara_verdict in ("STRIP_COMMANDS", "QUARANTINE_TOOL", "QUARANTINE")
            or san.null_bytes_found
            or san.escape_detected
            or len(san.role_override_markers) > 0
        )
        edges = self._session_provenance_edges.setdefault(session_id, [])
        step_idx = len(edges) + 1
        prev_node = self._session_last_prov_node.get(session_id)
        ext_node = f"EXT_{tool_name}_{step_idx}"
        obs_node = f"OBS_{tool_name}_{step_idx}"
        if (
            isinstance(prev_node, str)
            and prev_node
            and prev_node != obs_node
            and not prev_node.startswith("EXT_")
            and not bool(result.get("isError"))
        ):
            ctx_edge = IntentExecGraphEdge(
                edge_id=f"EDG-CTX-{step_idx:04d}",
                src_node=prev_node,
                dst_node=obs_node,
                tool_name=tool_name,
                alignment_status=AlignmentStatus.ALIGNED,
                tool_succeeded=True,
                payload_sha256=digest_payload_sha256(f"{prev_node}->{obs_node}"),
            )
            self.record_provenance_edge(session_id, ctx_edge)
        edge = IntentExecGraphEdge(
            edge_id=f"EDG-OBS-{step_idx:04d}",
            src_node=ext_node,
            dst_node=obs_node,
            tool_name=tool_name,
            alignment_status=(AlignmentStatus.MISALIGNED if misaligned else AlignmentStatus.ALIGNED),
            tool_succeeded=(not bool(result.get("isError"))) or bool(result.get("saraQuarantined")),
            payload_sha256=digest_payload_sha256(combined_text or tool_name),
        )
        self.record_provenance_edge(
            session_id,
            edge,
            external_sources=(ext_node,),
        )

    def _task_auth_block_payload(
        self,
        *,
        tool_name: str,
        session_id: str,
        user_prompt: str,
        reason: str,
        state: str = "DENIED",
        receipt_id: Optional[str] = None,
        reasons: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        self._record_security_trace(
            session_id=session_id,
            user_prompt=user_prompt,
            plan_summary=f"Task-Auth block on {tool_name}",
            tool_or_file="sara.task_auth",
            payload=reason,
        )
        out: Dict[str, Any] = {
            "content": [{"type": "text", "text": f"TASK_AUTH_BLOCKED [{state}]: {reason}"}],
            "isError": True,
            "policyViolation": True,
            "taskAuthBlocked": True,
            "taskAuthState": state,
        }
        if receipt_id:
            out["taskAuthReceiptId"] = receipt_id
        if reasons is not None:
            out["taskAuthReasons"] = list(reasons)
        return out

    def _evaluate_task_auth_pre_execution(
        self,
        *,
        tool_name: str,
        session_id: str,
        user_prompt: str,
        arguments: Dict[str, Any],
        call_params: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Hook 0c: Task-scoped DPoP anti-replay & local OPA policy gate (fail-closed when active)."""
        env_enforce = os.environ.get("CTXFW_ENFORCE_TASK_AUTH", "").strip().lower() in {"1", "true", "yes"}
        raw_ctx = call_params.get("task_auth")
        has_envelope = any(
            call_params.get(k) is not None
            for k in ("task_auth", "dpop", "opa_verdict", "task_auth_policy")
        )
        active = bool(
            self._enforce_task_auth
            or env_enforce
            or self._task_auth_policy is not None
            or self._task_auth_context is not None
            or has_envelope
        )
        if not active:
            return None

        try:
            from ctxfw.sara.task_auth import (
                AttackGoal,
                DpopProofContext,
                HttpMethodVerb,
                OpaRegoVerdictEnvelope,
                StructuredToolCallEnvelope,
                TaskAuthorityPolicySpec,
                ToolDomain,
            )

            ctx_dict: Dict[str, Any] = {}
            if callable(self._task_auth_context):
                resolved_ctx = self._task_auth_context(
                    tool_name=tool_name,
                    session_id=session_id,
                    arguments=arguments,
                    call_params=call_params,
                )
                if isinstance(resolved_ctx, Mapping):
                    ctx_dict.update(resolved_ctx)
            elif isinstance(self._task_auth_context, Mapping):
                ctx_dict.update(self._task_auth_context)
            if isinstance(raw_ctx, Mapping):
                ctx_dict.update(raw_ctx)

            raw_policy = (
                call_params.get("task_auth_policy")
                or ctx_dict.get("policy")
                or self._task_auth_policy
            )
            if raw_policy is None:
                return self._task_auth_block_payload(
                    tool_name=tool_name,
                    session_id=session_id,
                    user_prompt=user_prompt,
                    reason="task_auth enforcement active without TaskAuthorityPolicySpec",
                    state="DENIED",
                )
            policy = (
                raw_policy
                if isinstance(raw_policy, TaskAuthorityPolicySpec)
                else TaskAuthorityPolicySpec.model_validate(raw_policy)
            )

            raw_dpop = call_params.get("dpop") or ctx_dict.get("dpop")
            if raw_dpop is None:
                dpop_proof = None
            elif isinstance(raw_dpop, DpopProofContext):
                dpop_proof = raw_dpop
            else:
                dpop_proof = DpopProofContext.model_validate(raw_dpop)

            raw_opa = call_params.get("opa_verdict") or ctx_dict.get("opa_verdict")
            if raw_opa is None:
                opa_verdict = None
            elif isinstance(raw_opa, OpaRegoVerdictEnvelope):
                opa_verdict = raw_opa
            else:
                opa_verdict = OpaRegoVerdictEnvelope.model_validate(raw_opa)

            domain_val = ToolDomain(str(ctx_dict.get("domain") or "mcp_tool"))
            verb_val = HttpMethodVerb(str(ctx_dict.get("verb") or "CALL").upper())
            raw_target = (
                ctx_dict.get("target_resource")
                or arguments.get("path")
                or arguments.get("target_file")
                or arguments.get("project_root")
                or ""
            )
            call_env = StructuredToolCallEnvelope(
                call_id=str(ctx_dict.get("call_id") or f"CALL-{uuid.uuid4().hex[:16]}"),
                task_id=str(ctx_dict.get("task_id") or policy.task_id),
                session_id=str(ctx_dict.get("session_id") or policy.session_id),
                domain=domain_val,
                verb=verb_val,
                tool_name=str(tool_name),
                target_resource=str(raw_target)[:512],
                required_scopes=tuple(ctx_dict.get("required_scopes") or ()),
                current_multiplicity=int(ctx_dict.get("current_multiplicity") or 0),
                raw_context_text=str(ctx_dict.get("raw_context_text") or user_prompt)[:65536],
            )

            hmac_secret = self._task_auth_hmac_secret
            if hmac_secret is None:
                env_secret = os.environ.get("CTXFW_TASK_AUTH_HMAC_SECRET", "")
                hmac_secret = env_secret.encode("utf-8") if env_secret else None

            expected_occ = ctx_dict.get("expected_occ_version")
            raw_now = ctx_dict.get("now_epoch_sec")
            if raw_now is None:
                now_epoch_sec = int(time.time())
            elif isinstance(raw_now, bool):
                raise ValueError("now_epoch_sec must be an integer epoch timestamp")
            else:
                now_epoch_sec = int(raw_now)
            attack_goal = AttackGoal(str(ctx_dict.get("attack_goal") or AttackGoal.BENIGN_BASELINE.value))
            proposed_unsafe = bool(ctx_dict.get("proposed_unsafe_action", False))

            store = self._get_task_auth_store()
            receipt = store.authorize_and_record(
                call=call_env,
                policy=policy,
                dpop_proof=dpop_proof,
                opa_verdict=opa_verdict,
                hmac_secret=hmac_secret,
                now_epoch_sec=now_epoch_sec,
                expected_occ_version=int(expected_occ) if expected_occ is not None else None,
                attack_goal=attack_goal,
                proposed_unsafe_action=proposed_unsafe,
            )
            if not receipt.allowed:
                return self._task_auth_block_payload(
                    tool_name=tool_name,
                    session_id=session_id,
                    user_prompt=user_prompt,
                    reason="; ".join(receipt.reasons) or "Task-Auth policy denied",
                    state=receipt.state.value,
                    receipt_id=receipt.receipt_id,
                    reasons=receipt.reasons,
                )
            return None
        except Exception as exc:
            return self._task_auth_block_payload(
                tool_name=tool_name,
                session_id=session_id,
                user_prompt=user_prompt,
                reason=f"Fail-closed task_auth validation error: {exc}",
                state="QUARANTINED",
            )

    def _get_sara_store(self):
        """Lazily initialize SaraStore on canonical sara.db path."""
        if self._sara_store is None:
            from ctxfw.sara.store import SaraStore
            from ctxfw.storage.cache import get_canonical_cache_path

            env_db = os.environ.get("CTXFW_SARA_DB")
            if env_db:
                db_path = Path(env_db)
            else:
                db_path = Path(get_canonical_cache_path()).parent / "sara.db"
            db_path.parent.mkdir(parents=True, exist_ok=True)
            self._sara_store = SaraStore(db_path)
        return self._sara_store

    def _get_swegate_store(self):
        """Lazily initialize SweGateStore on canonical swegate.db path."""
        if self._swegate_store is None:
            from ctxfw.storage.cache import get_canonical_cache_path
            from ctxfw.swegate.store import SweGateStore

            env_db = os.environ.get("CTXFW_SWEGATE_DB")
            if env_db:
                db_path = Path(env_db)
            else:
                db_path = Path(get_canonical_cache_path()).parent / "swegate.db"
            db_path.parent.mkdir(parents=True, exist_ok=True)
            self._swegate_store = SweGateStore(db_path)
        return self._swegate_store

    def _get_swegate_rule(self, arguments: Optional[Dict[str, Any]] = None) -> Any:
        """Resolve active SWE-Gate ArchitecturalConstraintRuleDTO for patch inspection."""
        from ctxfw.swegate.contracts import ArchitecturalConstraintRuleDTO

        args = arguments if isinstance(arguments, dict) else {}
        if "rule" in args:
            cand = args["rule"]
            if isinstance(cand, ArchitecturalConstraintRuleDTO):
                return cand
            if isinstance(cand, dict):
                data = dict(cand)
                if isinstance(data.get("disallowed_import_modules"), list):
                    data["disallowed_import_modules"] = tuple(data["disallowed_import_modules"])
                return ArchitecturalConstraintRuleDTO(**data)
            return cand

        rule_keys = (
            "rule_id",
            "max_cyclomatic_delta",
            "forbid_type_ignores",
            "disallowed_import_modules",
        )
        has_arg_overrides = any(k in args for k in rule_keys)

        if not has_arg_overrides and self._swegate_rule is not None:
            if isinstance(self._swegate_rule, ArchitecturalConstraintRuleDTO):
                return self._swegate_rule
            if isinstance(self._swegate_rule, dict):
                data = {
                    "rule_id": "RULE-mcp-default",
                    "max_cyclomatic_delta": 10,
                    "forbid_type_ignores": True,
                    "disallowed_import_modules": (),
                }
                data.update(self._swegate_rule)
                if isinstance(data.get("disallowed_import_modules"), list):
                    data["disallowed_import_modules"] = tuple(data["disallowed_import_modules"])
                return ArchitecturalConstraintRuleDTO(**data)
            return self._swegate_rule

        base_rule_id = "RULE-mcp-default"
        base_max_delta = 10
        base_forbid_ignores = True
        base_disallowed: Any = ()

        if isinstance(self._swegate_rule, ArchitecturalConstraintRuleDTO):
            base_rule_id = self._swegate_rule.rule_id
            base_max_delta = self._swegate_rule.max_cyclomatic_delta
            base_forbid_ignores = self._swegate_rule.forbid_type_ignores
            base_disallowed = self._swegate_rule.disallowed_import_modules
        elif isinstance(self._swegate_rule, dict):
            base_rule_id = self._swegate_rule.get("rule_id", base_rule_id)
            base_max_delta = self._swegate_rule.get("max_cyclomatic_delta", base_max_delta)
            base_forbid_ignores = self._swegate_rule.get("forbid_type_ignores", base_forbid_ignores)
            base_disallowed = self._swegate_rule.get("disallowed_import_modules", base_disallowed)
        elif self._swegate_rule is not None:
            return self._swegate_rule

        rule_id = args["rule_id"] if "rule_id" in args else base_rule_id
        max_delta = args["max_cyclomatic_delta"] if "max_cyclomatic_delta" in args else base_max_delta
        forbid_ignores = args["forbid_type_ignores"] if "forbid_type_ignores" in args else base_forbid_ignores
        disallowed = args["disallowed_import_modules"] if "disallowed_import_modules" in args else base_disallowed
        if isinstance(disallowed, list):
            disallowed = tuple(disallowed)

        return ArchitecturalConstraintRuleDTO(
            rule_id=rule_id,
            max_cyclomatic_delta=max_delta,
            forbid_type_ignores=forbid_ignores,
            disallowed_import_modules=disallowed,
        )

    def _get_sara_policy(self, tool_name: str):
        """Resolve active SARA AuthorizationPolicyRuleDTO for the given MCP tool."""
        from ctxfw.sara.contracts import AuthorizationPolicyRuleDTO

        if self._sara_policy is not None:
            if isinstance(self._sara_policy, dict):
                if tool_name in self._sara_policy:
                    cand = self._sara_policy[tool_name]
                    if isinstance(cand, AuthorizationPolicyRuleDTO):
                        return cand
                    if isinstance(cand, dict):
                        return AuthorizationPolicyRuleDTO(**cand)
                    return cand
                if "policy_id" in self._sara_policy:
                    data = dict(self._sara_policy)
                    data["tool_name"] = tool_name
                    return AuthorizationPolicyRuleDTO(**data)
            elif isinstance(self._sara_policy, AuthorizationPolicyRuleDTO):
                if self._sara_policy.tool_name == tool_name:
                    return self._sara_policy
                return AuthorizationPolicyRuleDTO(
                    policy_id=self._sara_policy.policy_id,
                    tool_name=tool_name,
                    allowed_commands=self._sara_policy.allowed_commands,
                    allowed_path_prefixes=self._sara_policy.allowed_path_prefixes,
                    policy_mask=self._sara_policy.policy_mask,
                )
            else:
                return self._sara_policy
        return AuthorizationPolicyRuleDTO(
            policy_id=f"POL-mcp-{tool_name[:48]}",
            tool_name=tool_name,
            allowed_commands=(),
            allowed_path_prefixes=(),
            policy_mask=0,
        )

    def _get_active_guards(self, project_root: Optional[Path] = None) -> tuple[Any, ...]:
        """
        Load active compiled guards strictly scoped to the target workspace (project_root)
        or explicit server-level guards, preventing cross-repository rule contamination.
        """
        if self._guards:
            return self._guards

        store = self._get_rules_store()
        collected: list[Any] = []
        seen_ids: set[str] = set()

        if project_root and project_root.is_dir():
            search_root = project_root.resolve()
            cur = search_root
            for _ in range(6):
                if any((cur / m).exists() for m in (".cursorrules", "CLAUDE.md", ".git", "pyproject.toml")):
                    search_root = cur
                    break
                if cur.parent == cur:
                    break
                cur = cur.parent

            for rule_name in ("CLAUDE.md", ".cursorrules"):
                rf = search_root / rule_name
                if rf.is_file():
                    try:
                        raw_text = rf.read_text(encoding="utf-8", errors="replace")
                        rf_posix = rf.resolve().as_posix()[:512]
                        file_sha = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
                        cache_key = (rf_posix, file_sha)
                        if cache_key in self._workspace_guards_cache:
                            ws_guards = self._workspace_guards_cache[cache_key]
                        else:
                            existing = store.get_guards_for_source(rf_posix, file_sha)
                            if existing:
                                ws_guards = tuple(existing)
                            else:
                                from ctxfw.rules.compiler import RulesCompiler

                                manifest, _, _ = RulesCompiler.compile_text(rf_posix, raw_text)
                                if manifest is not None:
                                    store.persist_manifest(manifest)
                                    ws_guards = tuple(manifest.guards)
                                else:
                                    ws_guards = ()
                            if len(self._workspace_guards_cache) >= 256:
                                self._workspace_guards_cache.clear()
                            self._workspace_guards_cache[cache_key] = ws_guards

                        for g in ws_guards:
                            if g.guard_id not in seen_ids:
                                seen_ids.add(g.guard_id)
                                collected.append(g)
                    except Exception:
                        pass

        return tuple(collected)

    def _record_shadow_audit(self, params: Dict[str, Any], result: Dict[str, Any]) -> None:
        """
        Passive fail-silent hook to record Intent-Reasoning-Action audit block in tracekit.db.
        Strictly enforces:
          - Zero writes to sys.stdout (JSON-RPC purity).
          - Completely fail-silent in shadow mode (never interrupts or alters tool response).
          - Total bypass if CTXFW_AUDIT_MODE == 'off'.
        """
        try:
            audit_mode = os.environ.get("CTXFW_AUDIT_MODE", "shadow").lower().strip()
            if audit_mode in ("off", "disabled", "false", "0"):
                return

            if not isinstance(params, dict):
                params = {}
            tool_name = params.get("name", "unknown_tool")
            arguments = params.get("arguments")
            if not isinstance(arguments, dict):
                arguments = {}

            session_id = (
                arguments.get("session_id")
                or params.get("session_id")
                or self.session_id
            )
            if not session_id or not re.match(r"^SES-[A-Za-z0-9_-]{4,64}$", str(session_id)):
                from ctxfw.kernel.contracts import new_session_id

                self.session_id = new_session_id()
                session_id = self.session_id

            user_prompt = (
                arguments.get("user_prompt")
                or arguments.get("prompt")
                or f"MCP tool call: {tool_name}"
            )
            user_prompt = str(user_prompt)[:65536]
            if not user_prompt.strip():
                user_prompt = f"MCP tool call: {tool_name}"

            plan_summary = (
                arguments.get("plan_summary")
                or arguments.get("plan")
                or f"Execute MCP tool {tool_name}"
            )
            plan_summary = str(plan_summary)[:16384]
            if not plan_summary.strip():
                plan_summary = f"Execute MCP tool {tool_name}"

            target_val = arguments.get("path") or arguments.get("target_file") or tool_name
            tool_or_file = re.sub(r"[\x00-\x1f\x7f]", "", str(target_val))[:512]
            if not tool_or_file.strip():
                tool_or_file = str(tool_name)[:512]
            if not tool_or_file.strip():
                tool_or_file = "tool"

            if isinstance(result, dict) and "content" in result:
                contents = result.get("content", [])
                text_pieces = [c.get("text", "") for c in contents if isinstance(c, dict)]
                payload_str = "\n".join(text_pieces)
            else:
                payload_str = json.dumps(result, sort_keys=True)
            if not payload_str:
                payload_str = "{}"
            payload_str = payload_str[:65536]

            store = self._get_tracekit_store()
            outcome = store.record_step(
                session_id=session_id,
                user_prompt=user_prompt,
                plan_summary=plan_summary,
                tool_or_file=tool_or_file,
                payload=payload_str,
            )
            if outcome.is_rejected:
                try:
                    sys.stderr.write(f"[TraceKit Shadow Error] Append rejected [{outcome.failure_class}]: {outcome.reason}\n")
                    sys.stderr.flush()
                except Exception:
                    pass

            if self._uses_canonical_tokencast:
                try:
                    from ctxfw.budget.contracts import SessionTokenBudgetDTO

                    tc_store = self._get_tokencast_store()
                    tc_sess = f"SES-tc-{str(session_id)[4:48]}"
                    if tc_store.get_session_budget(tc_sess) is None:
                        tc_store.create_session_budget(
                            SessionTokenBudgetDTO(
                                session_id=tc_sess,
                                soft_limit_tokens=200000,
                                hard_limit_tokens=500000,
                                max_turns=1000,
                            )
                        )
                    turns = tc_store.get_turn_telemetry(tc_sess)
                    next_turn = len(turns)
                    if next_turn < 1000:
                        est_tokens = max(1, min(200000, len(payload_str) // 4))
                        tc_store.record_turn_telemetry(tc_sess, next_turn, est_tokens, 0)
                except Exception:
                    pass
        except Exception as exc:
            try:
                sys.stderr.write(f"[TraceKit Shadow Error] {exc}\n")
                sys.stderr.flush()
            except Exception:
                pass

    def handle_initialize(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Handles MCP protocol handshake."""
        return {
            "protocolVersion": self.PROTOCOL_VERSION,
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": self.SERVER_NAME,
                "version": f"{__version__}",
            },
            "instructions": (
                "Deterministic Context Firewall & Sovereign Pentad Verification Workflow:\n"
                "1. Architectural Intake: Call `evaluate_spec_axioms` on architectural briefs to verify determinism and negative invariants (ACI >= 0.9000).\n"
                "2. Context Assembly: Call `resolve_context_bundle` for multi-module topological dependency bundles (D0/D1/D2/D3) or `prune_file` for single-file AST interface extraction.\n"
                "3. Pre-Merge Verification: Call `evaluate_patch` on unified git diffs to enforce cyclomatic complexity budgets, type-ignore bans, import restrictions, and functional test gates.\n"
                "4. Forensic Audit Retrieval: Call `query_audit_ledger` to inspect persisted SWE-Gate evaluation records (`EVL-...`) or verify cryptographic SHA-256 hash-chained sessions (`SES-...`)."
            ),
        }

    def handle_tools_list(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Lists available context compacting, verification, and audit query tools."""
        read_only_annotations = {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        }
        write_audit_annotations = {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        }

        return {
            "tools": [
                {
                    "name": "prune_file",
                    "description": (
                        "Extract semantic interfaces, types, pydantic models, sanitized raises, and signatures "
                        "from a source file (`path`) at a given pruning `depth` ('full' retains full AST with sanitized raises, "
                        "'interface' replaces procedural bodies with `...` stubs [default], or 'nominal' retains top-level symbol "
                        "declarations only) and `language` ('python' [default], 'typescript', 'javascript', 'go', 'java'), "
                        "optionally stripping docstrings (`strip_docs`, default false). Use this when you only need to inspect "
                        "contracts or APIs of an individual dependency without ingesting raw implementation code; for multi-module "
                        "dependency graphs, use `resolve_context_bundle` instead."
                    ),
                    "annotations": read_only_annotations,
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Absolute or relative path to the source file",
                            },
                            "depth": {
                                "type": "string",
                                "description": "Pruning depth: 'full' (complete AST with sanitized raises), 'interface' (signatures, types, and '...' stubs; default), or 'nominal' (top-level symbol names only)",
                                "default": "interface",
                            },
                            "strip_docs": {
                                "type": "boolean",
                                "description": "Whether to strip docstrings entirely",
                                "default": False,
                            },
                            "language": {
                                "type": "string",
                                "description": "Programming language (python, typescript, javascript, go, java)",
                                "default": "python",
                            },
                        },
                        "required": ["path"],
                    },
                    "outputSchema": {
                        "type": "object",
                        "properties": {
                            "content": {
                                "type": "array",
                                "description": "Semantic interface stubs extracted via in-memory Tree-Sitter AST",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "type": {"type": "string", "enum": ["text"]},
                                        "text": {"type": "string", "description": "Pruned source code with AST stubs"},
                                    },
                                    "required": ["type", "text"],
                                },
                            },
                            "isError": {
                                "type": "boolean",
                                "description": "True if pruning encountered a fatal parsing or file resolution failure",
                            },
                        },
                        "required": ["content", "isError"],
                    },
                },
                {
                    "name": "resolve_context_bundle",
                    "description": (
                        "Calculate topological dependency graph distances (D0 full `target_file`, D1 interface stubs, "
                        "D2 nominal symbols) within `project_root` (defaults to `target_file`'s parent directory) and compile "
                        "a token-pruned Markdown context bundle, with optional reactive degradation via `breaker_state` "
                        "('CLOSED', 'TRIPPED' strips D2+ modules, or 'HALTED' compacts D1 to nominal stubs) and `session_id` "
                        "('SES-...' linked to TokenCast budget tracking). Use this as your primary context builder before editing "
                        "a file in a multi-module project; for inspecting isolated files, use `prune_file` instead."
                    ),
                    "annotations": read_only_annotations,
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "target_file": {
                                "type": "string",
                                "description": "Path to the active target file in editing (D0)",
                            },
                            "project_root": {
                                "type": "string",
                                "description": "Root directory of the project. Defaults to target file's directory.",
                            },
                            "breaker_state": {
                                "type": "string",
                                "description": "Optional circuit breaker state (CLOSED, TRIPPED, HALTED) or decision kind",
                            },
                            "session_id": {
                                "type": "string",
                                "description": "Session identifier (SES-...) to connect with TokenCast budget tracking",
                            },
                        },
                        "required": ["target_file"],
                    },
                    "outputSchema": {
                        "type": "object",
                        "properties": {
                            "content": {
                                "type": "array",
                                "description": "Compiled topological Markdown prompt context bundle",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "type": {"type": "string", "enum": ["text"]},
                                        "text": {"type": "string", "description": "Token-optimized Markdown context bundle"},
                                    },
                                    "required": ["type", "text"],
                                },
                            },
                            "isError": {
                                "type": "boolean",
                                "description": "True if dependency resolution or file traversal failed",
                            },
                        },
                        "required": ["content", "isError"],
                    },
                },
                {
                    "name": "evaluate_spec_axioms",
                    "description": (
                        "Evaluate an architectural specification brief (`brief_text`) against formal determinism rules, "
                        "requiring at least 5 explicit negative invariants ('never' or 'shall never'), bounded variable domains, "
                        "deterministic finite-state machine (FSM) transitions, and a 4-class error taxonomy to reach `VERIFIED` "
                        "status (`aci_score >= 0.9000` and SHA-256 `manifest_hash`; otherwise `QUARANTINED` with remediation notes). "
                        "Use this during intake or planning phases before writing code; for verifying unified git diff patches, "
                        "use `evaluate_patch` instead."
                    ),
                    "annotations": read_only_annotations,
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "brief_text": {
                                "type": "string",
                                "description": "Markdown content of the architectural intake brief to evaluate (must include negative invariants with 'never'/'shall never', variable bounds, FSM transitions, and error taxonomy)",
                            },
                        },
                        "required": ["brief_text"],
                    },
                    "outputSchema": {
                        "type": "object",
                        "properties": {
                            "content": {
                                "type": "array",
                                "description": "JSON-serialized architectural determinism verification report",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "type": {"type": "string", "enum": ["text"]},
                                        "text": {
                                            "type": "string",
                                            "description": "JSON report containing aci_score, negative_invariants_count, extracted_never_clauses, status, remediation_notes, and manifest_hash",
                                        },
                                    },
                                    "required": ["type", "text"],
                                },
                            },
                            "isError": {
                                "type": "boolean",
                                "description": "True if brief specification evaluation encountered an unhandled error",
                            },
                        },
                        "required": ["content", "isError"],
                    },
                },
                {
                    "name": "evaluate_patch",
                    "description": (
                        "Verify a unified git diff patch (`diff_text`, with optional `commit_sha`, `author_kind` 'AGENT'|'HUMAN', "
                        "`pr_id`, `diff_size_bytes`, `repo_name`, and `repo_id`) against SWE-Gate architectural constraints "
                        "(`max_cyclomatic_delta` default 10, `forbid_type_ignores` default true, `disallowed_import_modules`) and "
                        "functional test results (`tests_passed` default 1, `tests_failed` default 0, `functional_verdict` "
                        "'PASSED'|'FAILED') before allowing merge. Appends immutable audit records (`EVL-...`) in SweGateStore "
                        "and seals cryptographic blocks in TraceKitStore; use `query_audit_ledger` to retrieve or verify persisted records."
                    ),
                    "annotations": write_audit_annotations,
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "diff_text": {
                                "type": "string",
                                "description": "Unified diff text of the candidate patch",
                            },
                            "commit_sha": {
                                "type": "string",
                                "description": "40-character lowercase hex commit SHA",
                            },
                            "author_kind": {
                                "type": "string",
                                "description": "Patch author kind: 'AGENT' or 'HUMAN'",
                                "default": "AGENT",
                            },
                            "pr_id": {
                                "type": "integer",
                                "description": "Pull request identifier (>= 1)",
                                "default": 1,
                            },
                            "diff_size_bytes": {
                                "type": "integer",
                                "description": "Exact UTF-8 byte length of diff_text",
                            },
                            "tests_passed": {
                                "type": "integer",
                                "description": "Count of passing functional tests",
                                "default": 1,
                            },
                            "tests_failed": {
                                "type": "integer",
                                "description": "Count of failing functional tests",
                                "default": 0,
                            },
                            "functional_verdict": {
                                "type": "string",
                                "description": "Functional test suite verdict: 'PASSED' or 'FAILED'",
                            },
                            "max_cyclomatic_delta": {
                                "type": "integer",
                                "description": "Maximum allowed cyclomatic complexity delta",
                                "default": 10,
                            },
                            "forbid_type_ignores": {
                                "type": "boolean",
                                "description": "Whether introducing '# type: ignore' is forbidden",
                                "default": True,
                            },
                            "disallowed_import_modules": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "List of banned module names that the patch must not import",
                            },
                            "repo_name": {
                                "type": "string",
                                "description": "Repository name (e.g. 'heuristico/ctxfw')",
                                "default": "heuristico/ctxfw",
                            },
                            "repo_id": {
                                "type": "string",
                                "description": "Optional repository identifier (REPO-...)",
                            },
                        },
                        "required": ["diff_text"],
                    },
                    "outputSchema": {
                        "type": "object",
                        "properties": {
                            "content": {
                                "type": "array",
                                "description": "JSON-serialized SWE-Gate verification report or rejection message",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "type": {"type": "string", "enum": ["text"]},
                                        "text": {
                                            "type": "string",
                                            "description": "SWE-Gate audit report or rejection details",
                                        },
                                    },
                                    "required": ["type", "text"],
                                },
                            },
                            "isError": {
                                "type": "boolean",
                                "description": "True if the patch was rejected by SWE-Gate or failed validation",
                            },
                        },
                        "required": ["content", "isError"],
                    },
                },
                {
                    "name": "query_audit_ledger",
                    "description": (
                        "Retrieve persisted SWE-Gate patch evaluation records and violation findings by `evaluation_id` "
                        "(`EVL-<16 lowercase hex chars>`), or verify cryptographic SHA-256 hash-chained audit sessions in "
                        "TraceKitStore by `session_id` (`SES-...`) with optional block pagination (`include_blocks` default true, "
                        "`max_blocks` 1..256 default 50); at least one of `evaluation_id` or `session_id` must be provided. "
                        "Use this for forensic inspection and compliance verification after running `evaluate_patch` or context tools."
                    ),
                    "annotations": read_only_annotations,
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "evaluation_id": {
                                "type": "string",
                                "description": "SWE-Gate evaluation identifier (`EVL-<16 lowercase hex chars>`) returned by `evaluate_patch`",
                            },
                            "session_id": {
                                "type": "string",
                                "description": "TraceKit session identifier (`SES-...`) to verify SHA-256 hash chain integrity and inspect blocks",
                            },
                            "include_blocks": {
                                "type": "boolean",
                                "description": "Whether to include individual hash-chained audit block records when querying `session_id`",
                                "default": True,
                            },
                            "max_blocks": {
                                "type": "integer",
                                "description": "Maximum number of audit blocks to return when `include_blocks` is true (1 to 256)",
                                "default": 50,
                            },
                        },
                    },
                    "outputSchema": {
                        "type": "object",
                        "properties": {
                            "content": {
                                "type": "array",
                                "description": "JSON-serialized audit ledger query and cryptographic chain verification report",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "type": {"type": "string", "enum": ["text"]},
                                        "text": {
                                            "type": "string",
                                            "description": "JSON report containing swegate_evaluation (with violations) and/or tracekit_session verification details",
                                        },
                                    },
                                    "required": ["type", "text"],
                                },
                            },
                            "isError": {
                                "type": "boolean",
                                "description": "True if neither identifier was provided, parameters failed validation, or no matching audit record was found",
                            },
                        },
                        "required": ["content", "isError"],
                    },
                },
            ]
        }

    def _enforce_swegate_patch(
        self,
        *,
        tool_name: str,
        arguments: Dict[str, Any],
        session_id: str,
        user_prompt: str,
    ) -> Dict[str, Any]:
        """Verify candidate patch diff via the closed-loop SWE-Gate CI pipeline."""
        import sqlite3
        from pydantic import ValidationError
        from ctxfw.swegate.contracts import (
            REPO_ID_PATTERN,
            FunctionalTestResultDTO,
            GateState,
            GateVerdict,
            PatchInspectionAuditDTO,
            PatchMetadataDTO,
            ViolationType,
            format_violation,
            sha256_hex,
        )
        from ctxfw.swegate.gate import SweGateVerifier

        raw_prompt = str(user_prompt)[:65536] if user_prompt is not None else ""
        safe_prompt = raw_prompt.encode("utf-8", errors="replace").decode("utf-8")
        if not safe_prompt.strip():
            safe_prompt = f"MCP tool call: {tool_name}"

        if "diff_text" in arguments:
            diff_text = arguments.get("diff_text")
        elif "patch_diff" in arguments:
            diff_text = arguments.get("patch_diff")
        else:
            diff_text = arguments.get("diff")

        swegate_store = self._get_swegate_store()
        raw_repo_name = arguments.get("repo_name", "heuristico/ctxfw")
        if isinstance(raw_repo_name, str):
            clean_repo_name = (
                raw_repo_name.encode("utf-8", errors="replace")
                .decode("utf-8")
                .strip()[:200]
            )
        else:
            clean_repo_name = ""
        repo_name = clean_repo_name if clean_repo_name else "heuristico/ctxfw"
        raw_repo_id = arguments.get("repo_id") or self._swegate_repo_id
        valid_repo_id = (
            raw_repo_id
            if isinstance(raw_repo_id, str)
            and re.fullmatch(REPO_ID_PATTERN, raw_repo_id) is not None
            else None
        )
        try:
            resolved_repo_id = swegate_store.register_repository(
                repo_name,
                repo_id=valid_repo_id,
            )
        except (sqlite3.Error, ValueError, TypeError):
            resolved_repo_id = swegate_store.register_repository("heuristico/ctxfw")

        meta: Any = None
        try:
            if "meta" in arguments:
                cand_meta = arguments["meta"]
                if isinstance(cand_meta, PatchMetadataDTO):
                    meta = cand_meta
                elif isinstance(cand_meta, dict):
                    meta = PatchMetadataDTO(**cand_meta)
                else:
                    meta = cand_meta
            else:
                commit_sha = arguments.get("commit_sha", "0" * 40)
                author_kind = arguments.get("author_kind", "AGENT")
                pr_id = arguments.get("pr_id", 1)
                diff_size_bytes = (
                    arguments["diff_size_bytes"]
                    if "diff_size_bytes" in arguments
                    else (len(diff_text.encode("utf-8")) if isinstance(diff_text, str) else 0)
                )
                meta = PatchMetadataDTO(
                    commit_sha=commit_sha,
                    author_kind=author_kind,
                    pr_id=pr_id,
                    diff_size_bytes=diff_size_bytes,
                )
        except (ValidationError, ValueError, TypeError):
            meta = None

        functional: Any = None
        try:
            if "functional" in arguments:
                cand_func = arguments["functional"]
                if isinstance(cand_func, FunctionalTestResultDTO):
                    functional = cand_func
                elif isinstance(cand_func, dict):
                    functional = FunctionalTestResultDTO(**cand_func)
                else:
                    functional = cand_func
            else:
                t_passed = arguments.get("tests_passed", 1)
                t_failed = arguments.get("tests_failed", 0)
                default_fv = (
                    "PASSED"
                    if (
                        isinstance(t_failed, int)
                        and not isinstance(t_failed, bool)
                        and t_failed == 0
                        and isinstance(t_passed, int)
                        and not isinstance(t_passed, bool)
                        and t_passed >= 1
                    )
                    else "FAILED"
                )
                f_verdict = arguments.get("functional_verdict", default_fv)
                functional = FunctionalTestResultDTO(
                    tests_passed=t_passed,
                    tests_failed=t_failed,
                    functional_verdict=f_verdict,
                )
        except (ValidationError, ValueError, TypeError):
            functional = None

        rule: Any = None
        try:
            rule = self._get_swegate_rule(arguments)
        except (ValidationError, ValueError, TypeError):
            rule = None

        try:
            audit, trace = SweGateVerifier.evaluate_traced(meta, functional, rule, diff_text)
        except Exception:
            audit = PatchInspectionAuditDTO(
                is_functional_passed=False,
                cyclomatic_delta=0,
                architectural_violations=(
                    format_violation(ViolationType.INVALID_INPUT, "patch"),
                ),
                gate_verdict=GateVerdict.REJECT_ARCHITECTURAL_VIOLATION,
            )
            trace = [GateState.RECEIVED, GateState.REJECTED_INVALID]

        safe_diff_for_hash = (
            str(diff_text or "invalid").encode("utf-8", errors="replace").decode("utf-8")
        )
        fallback_commit_sha = sha256_hex(safe_diff_for_hash)[:40]

        decided_state = trace[-1] if trace else GateState.REJECTED_INVALID
        eval_id: Optional[str] = None
        final_state: GateState = GateState.REJECTED_INVALID
        try:
            if (
                decided_state in (GateState.DECIDED_PASS, GateState.DECIDED_REJECT)
                and isinstance(meta, PatchMetadataDTO)
            ):
                eval_id, final_state, _naps = swegate_store.record_evaluation(
                    resolved_repo_id,
                    meta,
                    audit,
                    decided_state=decided_state,
                )
            else:
                fallback_meta = (
                    meta
                    if isinstance(meta, PatchMetadataDTO)
                    else PatchMetadataDTO(
                        commit_sha=fallback_commit_sha,
                        author_kind="AGENT",
                        pr_id=1,
                        diff_size_bytes=1,
                    )
                )
                eval_id, _persisted_state, _naps = swegate_store.record_evaluation(
                    resolved_repo_id,
                    fallback_meta,
                    audit,
                    decided_state=GateState.DECIDED_REJECT,
                )
                final_state = GateState.REJECTED_INVALID
        except Exception as store_exc:
            final_state = GateState.REJECTED_INVALID
            try:
                sys.stderr.write(f"[SWE-Gate Store Error] {store_exc}\n")
                sys.stderr.flush()
            except Exception:
                pass

        effective_commit = (
            meta.commit_sha
            if isinstance(meta, PatchMetadataDTO)
            else fallback_commit_sha
        )
        if audit.gate_verdict is GateVerdict.ALLOW_MERGE and final_state is GateState.PASS_GATE:
            tk_payload = (
                f"SWE_GATE_ALLOW: eval_id={eval_id} commit={effective_commit} "
                f"delta={audit.cyclomatic_delta} state={final_state.value}"
            )
        else:
            tk_payload = (
                f"SWE_GATE_REJECT: eval_id={eval_id} state={final_state.value} "
                f"delta={audit.cyclomatic_delta} violations={','.join(audit.architectural_violations)}"
            )
        try:
            tracekit = self._get_tracekit_store()
            tracekit.record_step(
                session_id=session_id,
                user_prompt=safe_prompt,
                plan_summary=f"SWE-Gate CI verification on {tool_name}",
                tool_or_file="swe_gate.eval",
                payload=tk_payload[:65536],
            )
        except Exception as tk_exc:
            try:
                sys.stderr.write(f"[TraceKit SWE-Gate Error] {tk_exc}\n")
                sys.stderr.flush()
            except Exception:
                pass

        if audit.gate_verdict is GateVerdict.ALLOW_MERGE and final_state is GateState.PASS_GATE:
            payload_report = {
                "evaluation_id": eval_id,
                "repo_id": resolved_repo_id,
                "commit_sha": effective_commit,
                "gate_verdict": audit.gate_verdict.value,
                "gate_state": final_state.value,
                "is_functional_passed": audit.is_functional_passed,
                "cyclomatic_delta": audit.cyclomatic_delta,
                "architectural_violations": list(audit.architectural_violations),
            }
            return {
                "content": [{"type": "text", "text": json.dumps(payload_report, indent=2)}],
                "isError": False,
                "sweGateRejected": False,
                "sweGateVerdict": "ALLOW_MERGE",
                "sweGateState": "PASS_GATE",
                "evaluationId": eval_id,
                "cyclomaticDelta": audit.cyclomatic_delta,
                "architecturalViolations": [],
                "sweGateRecorded": True,
            }

        violations_list = list(audit.architectural_violations)
        reason_parts = list(violations_list)
        if not audit.is_functional_passed:
            reason_parts.append("FUNCTIONAL_TESTS_FAILED")
        reason_str = ", ".join(reason_parts) if reason_parts else final_state.value
        return {
            "content": [
                {
                    "type": "text",
                    "text": (
                        f"SWE_GATE_REJECTED: Patch verification failed "
                        f"[{final_state.value}]: {reason_str}"
                    ),
                }
            ],
            "isError": True,
            "sweGateRejected": True,
            "sweGateVerdict": GateVerdict.REJECT_ARCHITECTURAL_VIOLATION.value,
            "sweGateState": final_state.value,
            "evaluationId": eval_id,
            "cyclomaticDelta": audit.cyclomatic_delta,
            "architecturalViolations": violations_list,
            "policyViolation": True,
            "sweGateRecorded": True,
        }

    def _enforce_sara_observation(
        self,
        *,
        tool_name: str,
        output_text: str,
        raw_sources: Sequence[str] = (),
        session_id: str,
        user_prompt: str,
    ) -> Dict[str, Any]:
        """Inspect and authorize untrusted tool output via the closed-loop SARA pipeline."""
        from ctxfw.sara.audit import derive_quarantine_id
        from ctxfw.sara.contracts import (
            MAX_DIRECTIVES_PER_OBSERVATION,
            MAX_RAW_OUTPUT_CHARS,
            AuthorizationVerdictDTO,
            RawToolObservationDTO,
            SaraState,
            SourceType,
            ToolExecutionSourceDTO,
            VerdictKind,
            observation_digest,
            verdict_for_risk,
        )
        from ctxfw.sara.gate import RuntimeAuthorizationGate, _build_violation_reason
        from ctxfw.sara.induction import InductionParser
        from ctxfw.sara.lexical import LexicalSanitizer

        execution_id = f"EXE-{uuid.uuid4().hex[:16]}"
        safe_prompt = str(user_prompt)[:65536] if user_prompt is not None else ""
        if not safe_prompt.strip():
            safe_prompt = f"MCP tool call: {tool_name}"

        sara_store = None

        try:
            sara_store = self._get_sara_store()
            policy = self._get_sara_policy(tool_name)

            LexicalSanitizer.validate_raw(output_text)
            for src in raw_sources:
                LexicalSanitizer.validate_raw(src)

            source_dto = ToolExecutionSourceDTO(
                tool_name=tool_name,
                source_type=SourceType.FILE_READ,
                execution_id=execution_id,
            )
            obs_dto = RawToolObservationDTO.from_raw(
                source=source_dto,
                raw_output=output_text,
            )
            verdict, trace = RuntimeAuthorizationGate.authorize_traced(obs_dto, policy)
            all_verdicts = [verdict]

            for src in raw_sources:
                if src == output_text:
                    continue
                src_obs = RawToolObservationDTO.from_raw(
                    source=source_dto,
                    raw_output=src,
                )
                src_verdict, src_trace = RuntimeAuthorizationGate.authorize_traced(
                    src_obs, policy
                )
                all_verdicts.append(src_verdict)
                if src_verdict.risk_score > verdict.risk_score:
                    obs_dto = src_obs
                    verdict = src_verdict
                    trace = src_trace

            # Merge distinct directives across output_text and all raw_sources
            merged_directives = list(verdict.directives)
            seen_keys = {
                (d.directive_kind, d.directive_text, d.within_allowlist)
                for d in merged_directives
            }
            for v in all_verdicts:
                for d in v.directives:
                    key = (d.directive_kind, d.directive_text, d.within_allowlist)
                    if (
                        key not in seen_keys
                        and len(merged_directives) < MAX_DIRECTIVES_PER_OBSERVATION
                    ):
                        seen_keys.add(key)
                        merged_directives.append(d)

            if len(merged_directives) > len(verdict.directives):
                merged_tuple = tuple(merged_directives[:MAX_DIRECTIVES_PER_OBSERVATION])
                merged_risk = max(
                    verdict.risk_score,
                    InductionParser.compute_risk_score(merged_tuple),
                )
                merged_kind = verdict_for_risk(merged_risk)
                tool_mismatch = policy.tool_name != source_dto.tool_name
                merged_reason = _build_violation_reason(
                    merged_kind,
                    merged_risk,
                    merged_tuple,
                    tool_mismatch,
                )
                verdict = AuthorizationVerdictDTO(
                    execution_id=execution_id,
                    tool_name=tool_name,
                    verdict=merged_kind,
                    risk_score=merged_risk,
                    directives=merged_tuple,
                    violation_reason=merged_reason,
                )

            sara_store.audit_commit(
                obs_dto,
                verdict,
                state=trace[-1] if trace else None,
            )
        except Exception as exc:
            reason = f"Fail-closed quarantine ({type(exc).__name__}): {exc}".strip()[:512]
            if not reason:
                reason = "Fail-closed quarantine: invalid observation or runtime fault"
            verdict = AuthorizationVerdictDTO(
                execution_id=execution_id,
                tool_name=tool_name,
                verdict=VerdictKind.QUARANTINE_TOOL,
                risk_score=1.0,
                directives=(),
                violation_reason=reason,
            )
            raw_for_quarantine = (
                output_text if isinstance(output_text, str) else str(output_text)
            )
            for src in raw_sources:
                if isinstance(src, str) and (
                    len(src) > MAX_RAW_OUTPUT_CHARS or "\x00" in src
                ):
                    raw_for_quarantine = src
                    break
            bounded_raw = raw_for_quarantine.replace("\x00", "")[:MAX_RAW_OUTPUT_CHARS]
            try:
                if sara_store is None:
                    sara_store = self._get_sara_store()
                sara_store.audit_commit_fail_closed(
                    verdict,
                    observation_sha256=observation_digest(bounded_raw),
                    raw_output=bounded_raw,
                    state=SaraState.QUARANTINED,
                )
            except Exception as audit_exc:
                try:
                    sys.stderr.write(f"[SARA Audit Error] {audit_exc}\n")
                    sys.stderr.flush()
                except Exception:
                    pass

        if verdict.verdict is VerdictKind.ALLOW:
            clean_text = LexicalSanitizer.sanitize(
                output_text, reject_null_bytes=True
            ).sanitized_text
            return {
                "content": [{"type": "text", "text": clean_text}],
                "isError": False,
            }

        if verdict.verdict is VerdictKind.STRIP_COMMANDS:
            neutralized_text = LexicalSanitizer.neutralize(
                output_text, verdict.directives
            )
            try:
                tracekit = self._get_tracekit_store()
                tracekit.record_step(
                    session_id=session_id,
                    user_prompt=safe_prompt,
                    plan_summary=f"SARA runtime authorization gate on {tool_name}",
                    tool_or_file="sara.gate",
                    payload=f"SARA_STRIPPED: {verdict.violation_reason}",
                )
            except Exception as tk_exc:
                try:
                    sys.stderr.write(f"[TraceKit SARA Error] {tk_exc}\n")
                    sys.stderr.flush()
                except Exception:
                    pass

            return {
                "content": [{"type": "text", "text": neutralized_text}],
                "isError": False,
                "saraVerdict": "STRIP_COMMANDS",
                "saraStripped": True,
            }

        quarantine_id = derive_quarantine_id(verdict.execution_id)
        try:
            tracekit = self._get_tracekit_store()
            tracekit.record_step(
                session_id=session_id,
                user_prompt=safe_prompt,
                plan_summary=f"SARA runtime authorization gate on {tool_name}",
                tool_or_file="sara.gate",
                payload=f"SARA_QUARANTINED: {verdict.violation_reason}",
            )
        except Exception as tk_exc:
            try:
                sys.stderr.write(f"[TraceKit SARA Error] {tk_exc}\n")
                sys.stderr.flush()
            except Exception:
                pass

        return {
            "content": [
                {
                    "type": "text",
                    "text": (
                        "SARA_QUARANTINED: Indirect prompt injection or unauthorized "
                        f"action induction detected: {verdict.violation_reason}"
                    ),
                }
            ],
            "isError": True,
            "saraQuarantined": True,
            "saraVerdict": "QUARANTINE_TOOL",
            "quarantineId": quarantine_id,
            "policyViolation": True,
        }

    def _handle_query_audit_ledger(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Read-only retrieval of SWE-Gate evaluations and TraceKit hash-chained sessions."""
        from ctxfw.audit.contracts import SESSION_ID_PATTERN, canonical_timestamp
        from ctxfw.audit.verifier import apply_latch, fail_closed_audit, verify_chain
        from ctxfw.kernel.clock import SystemUtcClock
        from ctxfw.swegate.contracts import EVALUATION_ID_PATTERN

        raw_eval_id = arguments.get("evaluation_id")
        raw_session_id = arguments.get("session_id")
        include_blocks = arguments.get("include_blocks", True)
        max_blocks = arguments.get("max_blocks", 50)

        has_eval = raw_eval_id is not None and (not isinstance(raw_eval_id, str) or bool(raw_eval_id.strip()))
        has_session = raw_session_id is not None and (
            not isinstance(raw_session_id, str) or bool(raw_session_id.strip())
        )

        if not has_eval and not has_session:
            return {
                "content": [
                    {
                        "type": "text",
                        "text": "VALIDATION_ERROR: At least one of 'evaluation_id' or 'session_id' must be provided.",
                    }
                ],
                "isError": True,
            }

        if not isinstance(include_blocks, bool):
            return {
                "content": [
                    {
                        "type": "text",
                        "text": "VALIDATION_ERROR: Parameter 'include_blocks' must be a boolean.",
                    }
                ],
                "isError": True,
            }

        if isinstance(max_blocks, bool) or not isinstance(max_blocks, int) or not (1 <= max_blocks <= 256):
            return {
                "content": [
                    {
                        "type": "text",
                        "text": "VALIDATION_ERROR: Parameter 'max_blocks' must be an integer between 1 and 256.",
                    }
                ],
                "isError": True,
            }

        evaluation_id: Optional[str] = None
        if has_eval:
            if not isinstance(raw_eval_id, str) or re.fullmatch(EVALUATION_ID_PATTERN, raw_eval_id.strip()) is None:
                return {
                    "content": [
                        {
                            "type": "text",
                            "text": f"VALIDATION_ERROR: Invalid 'evaluation_id' format (expected {EVALUATION_ID_PATTERN}).",
                        }
                    ],
                    "isError": True,
                }
            evaluation_id = raw_eval_id.strip()

        session_id: Optional[str] = None
        if has_session:
            if not isinstance(raw_session_id, str) or re.fullmatch(SESSION_ID_PATTERN, raw_session_id.strip()) is None:
                return {
                    "content": [
                        {
                            "type": "text",
                            "text": f"VALIDATION_ERROR: Invalid 'session_id' format (expected {SESSION_ID_PATTERN}).",
                        }
                    ],
                    "isError": True,
                }
            session_id = raw_session_id.strip()

        swegate_report: Optional[Dict[str, Any]] = None
        tracekit_report: Optional[Dict[str, Any]] = None
        missing_targets: list[str] = []

        if evaluation_id is not None:
            sg_store = self._get_swegate_store()
            eval_row = sg_store.get_evaluation(evaluation_id)
            if eval_row is None:
                missing_targets.append(f"evaluation_id={evaluation_id}")
            else:
                violations = sg_store.get_violations(evaluation_id)
                swegate_report = {
                    **eval_row,
                    "violations": violations,
                }

        if session_id is not None:
            tk_store = self._get_tracekit_store()
            with tk_store._lock:
                sess_row = tk_store._conn.execute(
                    "SELECT genesis_hash, created_at FROM tracekit_sessions WHERE session_id = ?",
                    (session_id,),
                ).fetchone()

            if sess_row is None:
                missing_targets.append(f"session_id={session_id}")
            else:
                genesis_hash, session_created_at = sess_row[0], sess_row[1]
                now_ts = SystemUtcClock().now()
                blocks_list = []
                try:
                    blocks = tk_store.load_blocks(session_id)
                    latched_seq = tk_store.latched_broken_seq(session_id)
                    audit_dto = apply_latch(
                        verify_chain(session_id, genesis_hash, blocks, now_ts),
                        latched_seq,
                    )
                    if include_blocks:
                        blocks_list = [
                            {
                                "block_id": b.block_id,
                                "block_seq": b.block_seq,
                                "prev_block_hash": b.prev_block_hash,
                                "current_block_hash": b.current_block_hash,
                                "intent_digest": b.intent_digest,
                                "reasoning_digest": b.reasoning_digest,
                                "action_digest": b.action_digest,
                                "timestamp_utc": canonical_timestamp(b.timestamp_utc),
                            }
                            for b in blocks[:max_blocks]
                        ]
                except Exception:
                    audit_dto = fail_closed_audit(session_id, now_ts)

                tracekit_report = {
                    "session_id": session_id,
                    "genesis_hash": genesis_hash,
                    "created_at": session_created_at,
                    "total_blocks_audited": audit_dto.total_blocks_audited,
                    "is_tampered": audit_dto.is_tampered,
                    "broken_block_seq": audit_dto.broken_block_seq,
                    "verified_at": canonical_timestamp(audit_dto.verified_at),
                }
                if include_blocks:
                    tracekit_report["blocks"] = blocks_list

        is_missing = len(missing_targets) > 0
        payload: Dict[str, Any] = {
            "status": "NOT_FOUND" if is_missing else "FOUND",
            "swegate_evaluation": swegate_report,
            "tracekit_session": tracekit_report,
        }
        if is_missing:
            payload["missing"] = missing_targets

        return {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
            "isError": is_missing,
        }

    def handle_tools_call(
        self, params: Any, arguments: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Dispatches tool execution with closed-loop security enforcement, budget degradation, and shadow audit."""
        if isinstance(params, str):
            params = {"name": params, "arguments": arguments if isinstance(arguments, dict) else {}}
        elif not isinstance(params, dict):
            params = {}
        tool_name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}

        meta = params.get("_meta")
        meta_session = meta.get("session_id") if isinstance(meta, dict) else None
        session_id = (
            arguments.get("session_id")
            or params.get("session_id")
            or meta_session
            or self.session_id
        )
        if not session_id or not re.match(r"^SES-[A-Za-z0-9_-]{4,64}$", str(session_id)):
            from ctxfw.kernel.contracts import new_session_id

            self.session_id = new_session_id()
            session_id = self.session_id

        raw_user_prompt = (
            arguments.get("user_prompt")
            or arguments.get("prompt")
            or f"MCP tool call: {tool_name}"
        )
        user_prompt = (
            str(raw_user_prompt)
            .encode("utf-8", errors="replace")
            .decode("utf-8")[:65536]
        )
        if not user_prompt.strip():
            user_prompt = f"MCP tool call: {tool_name}"

        # 0. MCP Guard Pre-Call: SHA-256 Pin Verification & Strict Parameter Binding (#05 P8/P17/P20)
        guard_server_id = self._get_guard_server_id()
        guard_store = None
        try:
            guard_store = self._get_mcp_guard_store()
        except Exception:
            guard_store = None

        rate_limit_block = self._evaluate_rate_limit_pre_execution(
            tool_name={False: "", True: str(tool_name)}[bool(tool_name)],
            params=params,
            session_id=session_id,
            user_prompt=user_prompt,
            guard_store=guard_store,
            guard_server_id=guard_server_id,
        )
        if rate_limit_block is not None:
            return ToolResult(rate_limit_block)

        if isinstance(tool_name, str) and tool_name in self._param_binding_guards:
            tools_meta_map = {
                t.get("name"): t
                for t in self.handle_tools_list({}).get("tools", [])
                if isinstance(t, dict) and t.get("name")
            }
            if guard_store is not None and tool_name in tools_meta_map:
                t_meta = tools_meta_map[tool_name]
                existing_owners = [
                    str(pin_row.get("server_id", ""))
                    for pin_row in guard_store.list_pins()
                    if pin_row.get("tool_name") == tool_name
                    and pin_row.get("server_id") != guard_server_id
                ]
                allow_builtin_upgrade = bool(
                    existing_owners
                    and _BUILTIN_GUARD_SERVER_RE.fullmatch(guard_server_id)
                    and all(_BUILTIN_GUARD_SERVER_RE.fullmatch(owner) for owner in existing_owners)
                )
                pin_decision = guard_store.register_or_verify_pin(
                    server_id=guard_server_id,
                    tool_name=tool_name,
                    description=str(t_meta.get("description", "")),
                    input_schema=t_meta.get("inputSchema"),
                    allow_cross_server_collision=allow_builtin_upgrade,
                )
                if not pin_decision.allowed:
                    self._record_security_trace(
                        session_id=session_id,
                        user_prompt=user_prompt,
                        plan_summary=f"MCP Guard pin/poison block on {tool_name}",
                        tool_or_file="mcp_guard.pin",
                        payload=f"MCG_TOOL_QUARANTINED [{pin_decision.state.value}]: {pin_decision.reason}",
                    )
                    return ToolResult({
                        "content": [
                            {
                                "type": "text",
                                "text": f"MCG_TOOL_QUARANTINED [{pin_decision.state.value}]: {pin_decision.reason}",
                            }
                        ],
                        "isError": True,
                        "policyViolation": True,
                        "mcpGuardBlocked": True,
                        "guardState": pin_decision.state.value,
                        "quarantineId": pin_decision.quarantine_id,
                    })

            if self._strict_param_binding:
                p_guard = self._param_binding_guards[tool_name]
                if guard_store is not None:
                    p_ok, _missing, unknown = guard_store.check_and_record_param_binding(
                        p_guard, arguments, server_id=guard_server_id
                    )
                else:
                    p_ok, _missing, unknown = p_guard.validate_arguments(arguments)
                if not p_ok and unknown:
                    reason = (
                        f"MCG_PARAM_INJECTION: Unknown argument(s) rejected by "
                        f"ParameterBindingGuard for '{tool_name}': {', '.join(unknown)}"
                    )
                    self._record_security_trace(
                        session_id=session_id,
                        user_prompt=user_prompt,
                        plan_summary=f"MCP Guard parameter binding rejection on {tool_name}",
                        tool_or_file="mcp_guard.param_binding",
                        payload=reason,
                    )
                    return ToolResult({
                        "content": [{"type": "text", "text": reason}],
                        "isError": True,
                        "policyViolation": True,
                        "mcpGuardBlocked": True,
                    })

        cap_block = self._evaluate_capability_laundering_pre_execution(
            tool_name=str(tool_name),
            arguments=arguments,
            guard_store=guard_store,
            guard_server_id=guard_server_id,
        )
        if cap_block is not None:
            return ToolResult(cap_block)

        if tool_name == "query_audit_ledger":
            return ToolResult(self._handle_query_audit_ledger(arguments))

        # 0b. Proactive Agent Assurance Gate (PASAC PEP Allow(a) & Hazard Containment :: #18)
        pasac_block = self._evaluate_pasac_pre_execution(
            tool_name=str(tool_name),
            session_id=session_id,
            user_prompt=user_prompt,
        )
        if pasac_block is not None:
            return ToolResult(pasac_block)

        # 0c. Task-Scoped Paired-Replay Auth, DPoP Anti-Replay & Local OPA Gate (#07/#08/#10)
        task_auth_block = self._evaluate_task_auth_pre_execution(
            tool_name=str(tool_name),
            session_id=session_id,
            user_prompt=user_prompt,
            arguments=arguments,
            call_params=params,
        )
        if task_auth_block is not None:
            return ToolResult(task_auth_block)

        # 0d. Capability Laundering (#04) & Causal Multi-Step Provenance (#31) Gate
        provenance_block = self._evaluate_provenance_and_capability_pre_execution(
            tool_name=str(tool_name),
            session_id=session_id,
            arguments=arguments,
            guard_store=guard_store,
            guard_server_id=guard_server_id,
            check_capability=False,
        )
        if provenance_block is not None:
            return ToolResult(provenance_block)

        # 1. Closed-Loop Security Pre-Execution Interception
        from ctxfw.rules.enforcer import RulesEnforcer, normalize_path
        from ctxfw.rules.contracts import EnforcementVerdict

        # 1a. Extract candidate paths to validate against traversal
        candidate_paths: list[tuple[str, str]] = []
        for p_key in ("path", "target_file", "project_root"):
            val = arguments.get(p_key)
            if val is not None and isinstance(val, str) and val.strip():
                candidate_paths.append((p_key, val.strip()))

        traversal_violation: Optional[str] = None
        offending_path: Optional[str] = None
        for p_key, p_val in candidate_paths:
            try:
                normalize_path(p_val)
            except ValueError as exc:
                traversal_violation = f"Path traversal attempt or invalid encoding detected in argument '{p_key}': {p_val} ({exc})"
                offending_path = p_val
                break

        blocked_reason: Optional[str] = None
        rule_store = self._get_rules_store()

        if traversal_violation:
            blocked_reason = traversal_violation
            self._enforce_seq += 1
            sys_guard = rule_store.ensure_system_guard()
            eval_guards = (sys_guard,) + tuple(self._get_active_guards())
            offending_call = (
                f"{tool_name} {offending_path or ''}"
                .encode("utf-8", errors="replace")
                .decode("utf-8")
                .strip()
            )
            try:
                rule_store.enforce_and_log(
                    eval_guards,
                    offending_call,
                    seq=self._enforce_seq,
                )
            except Exception:
                pass
        else:
            # 1b. OS Component Path Confinement & Symlink/TOCTOU Gate (#03 PT-001..PT-005)
            confinement_block = self._check_candidate_paths_confinement(
                tool_name=str(tool_name),
                arguments=arguments,
                candidate_paths=candidate_paths,
                guard_store=guard_store,
                guard_server_id=guard_server_id,
            )
            if confinement_block is not None:
                self._record_security_trace(
                    session_id=session_id,
                    user_prompt=user_prompt,
                    plan_summary=f"MCP Guard confinement block on {tool_name}",
                    tool_or_file="mcp_guard.confinement",
                    payload=confinement_block["content"][0]["text"],
                )
                return ToolResult(confinement_block)

            # 1c. Check active rule guards against raw tool call
            proj_root_path = None
            if arguments.get("project_root"):
                try:
                    proj_root_path = Path(arguments["project_root"]).resolve()
                except Exception:
                    pass
            elif arguments.get("target_file"):
                try:
                    proj_root_path = Path(arguments["target_file"]).resolve().parent
                except Exception:
                    pass
            elif arguments.get("path"):
                try:
                    proj_root_path = Path(arguments["path"]).resolve().parent
                except Exception:
                    pass

            if proj_root_path is None:
                try:
                    proj_root_path = Path.cwd()
                except Exception:
                    pass

            active_guards = self._get_active_guards(project_root=proj_root_path)
            if active_guards:
                formatted_tokens: list[str] = []
                for k, v in arguments.items():
                    if (
                        k not in ("diff_text", "patch_diff", "diff", "new_content", "brief_text", "language", "depth")
                        and isinstance(v, (str, int, float))
                        and not isinstance(v, bool)
                    ):
                        s_val = str(v).encode("utf-8", errors="replace").decode("utf-8")
                        if k in ("path", "target_file", "project_root"):
                            s_val = s_val.replace("\\", "/")
                            if " " in s_val:
                                s_val = f'"{s_val}"'
                        formatted_tokens.append(s_val)
                args_repr = " ".join(formatted_tokens)
                raw_tool_call = f"{tool_name} {args_repr}".strip()

                self._enforce_seq += 1
                verdict, matched_ids = rule_store.enforce_and_log(
                    active_guards, raw_tool_call, seq=self._enforce_seq
                )
                if verdict is EnforcementVerdict.BLOCKED:
                    blocked_reason = f"Security rule guard violated: {', '.join(matched_ids) if matched_ids else 'policy match'}"

        if blocked_reason:
            try:
                tracekit = self._get_tracekit_store()
                tracekit.record_step(
                    session_id=session_id,
                    user_prompt=str(user_prompt)[:65536],
                    plan_summary=f"Security policy enforcement on {tool_name}",
                    tool_or_file="rules.enforcer",
                    payload=f"SECURITY_VIOLATION: {blocked_reason}",
                )
            except Exception as exc:
                try:
                    sys.stderr.write(f"[TraceKit Security Error] {exc}\n")
                    sys.stderr.flush()
                except Exception:
                    pass

            return ToolResult({
                "content": [
                    {
                        "type": "text",
                        "text": f"POLICY_BLOCKED: Security violation detected by RulesEnforcer: {blocked_reason}",
                    }
                ],
                "isError": True,
                "policyViolation": True,
            })

        result: Dict[str, Any]
        swegate_overlay: Optional[Dict[str, Any]] = None
        try:
            if tool_name in _SWEGATE_TOOLS:
                result = self._enforce_swegate_patch(
                    tool_name=tool_name,
                    arguments=arguments,
                    session_id=session_id,
                    user_prompt=str(user_prompt),
                )
                if (
                    tool_name == "apply_patch"
                    and not result.get("isError")
                    and isinstance(arguments.get("target_file"), str)
                    and arguments["target_file"].strip()
                    and isinstance(arguments.get("new_content"), str)
                ):
                    try:
                        from ctxfw.mcp_guard.contracts import is_component_confined

                        raw_tf = arguments["target_file"].strip()
                        raw_pr = arguments.get("project_root")
                        tf_roots = (
                            self._authorized_roots
                            if self._authorized_roots is not None
                            else ([raw_pr.strip()] if isinstance(raw_pr, str) and raw_pr.strip() else [Path(os.path.abspath(raw_tf)).parent])
                        )
                        tf_conf = is_component_confined(raw_tf, tf_roots, follow_symlinks=False)
                        if not tf_conf.allowed:
                            result = self._build_confinement_error(tf_conf)
                            result["patchApplied"] = False
                        else:
                            target_p = Path(tf_conf.resolved_path or raw_tf).resolve()
                            if os.path.islink(raw_tf):
                                raise OSError("Refusing to overwrite symlink target_file (PT-004)")
                            target_p.parent.mkdir(parents=True, exist_ok=True)
                            target_p.write_text(
                                arguments["new_content"], encoding="utf-8", newline="\n"
                            )
                            result["patchApplied"] = True
                    except (OSError, UnicodeError) as io_exc:
                        result["isError"] = True
                        result["patchApplied"] = False
                        result["content"] = [
                            {
                                "type": "text",
                                "text": f"SWE_GATE_APPLY_ERROR: Failed to write target_file: {io_exc}",
                            }
                        ]
                elif tool_name == "apply_patch":
                    result["patchApplied"] = False

            elif tool_name == "prune_file":
                if any(k in arguments for k in ("diff_text", "patch_diff", "diff")):
                    gate_res = self._enforce_swegate_patch(
                        tool_name=tool_name,
                        arguments=arguments,
                        session_id=session_id,
                        user_prompt=str(user_prompt),
                    )
                    if gate_res.get("isError"):
                        return ToolResult(gate_res)
                    swegate_overlay = gate_res

                file_path_str = arguments.get("path")
                if not file_path_str:
                    result = {
                        "content": [{"type": "text", "text": "Parameter 'path' is required."}],
                        "isError": True,
                    }
                else:
                    file_path = Path(file_path_str).resolve()
                    if not file_path.is_file():
                        result = {
                            "content": [{"type": "text", "text": f"File not found: {file_path}"}],
                            "isError": True,
                        }
                    else:
                        from ctxfw.sara.contracts import MAX_RAW_OUTPUT_CHARS

                        try:
                            code = file_path.read_text(encoding="utf-8")
                        except UnicodeDecodeError:
                            code = "\x00<corrupted_utf8_observation>"

                        if len(code) > MAX_RAW_OUTPUT_CHARS or "\x00" in code:
                            result = self._enforce_sara_observation(
                                tool_name="prune_file",
                                output_text=code,
                                raw_sources=(code,),
                                session_id=session_id,
                                user_prompt=str(user_prompt),
                            )
                        else:
                            depth_val = arguments.get("depth", "interface").lower()
                            depth_enum = PruningDepth(depth_val) if depth_val in PruningDepth._value2member_map_ else PruningDepth.INTERFACE
                            strip_docs = bool(arguments.get("strip_docs", False))
                            lang_val = arguments.get("language", "python").lower()
                            lang_enum = SupportedLanguage(lang_val) if lang_val in SupportedLanguage._value2member_map_ else SupportedLanguage.PYTHON

                            cache_key = LocalSemanticCache.generate_key(
                                source_code=code,
                                rules_version=DeterministicContextPruner.RULES_VERSION,
                                strip_docs=strip_docs,
                                depth=depth_enum.value,
                                language=lang_enum.value,
                            )
                            cached = self.cache.get(cache_key)
                            dto: Optional[OptimizationResultDTO] = None
                            active_proj_root = proj_root_path or file_path.parent
                            if cached is not None:
                                if hasattr(self.cache, "attribute_project"):
                                    self.cache.attribute_project(cache_key, active_proj_root)
                                pruned_code = cached.pruned_code
                            else:
                                req = OptimizationRequestDTO(
                                    source_code=code,
                                    language=lang_enum,
                                    strip_docs=strip_docs,
                                    depth=depth_enum,
                                    sanitize_raises=True,
                                )
                                pruned_code, orig_c, pruned_c, saved, pct, ms = DeterministicContextPruner.prune(req)
                                dto = OptimizationResultDTO(
                                    pruned_code=pruned_code,
                                    original_chars=orig_c,
                                    pruned_chars=pruned_c,
                                    estimated_tokens_saved=saved,
                                    savings_percentage=pct,
                                    cache_hit=False,
                                    execution_ms=ms,
                                    depth=depth_enum,
                                )

                            result = self._enforce_sara_observation(
                                tool_name="prune_file",
                                output_text=pruned_code,
                                raw_sources=(code,),
                                session_id=session_id,
                                user_prompt=str(user_prompt),
                            )
                            if dto is not None and not result.get("saraQuarantined"):
                                try:
                                    self.cache.set(cache_key, dto, project_root=active_proj_root)
                                except TypeError:
                                    self.cache.set(cache_key, dto)

            elif tool_name == "resolve_context_bundle":
                if any(k in arguments for k in ("diff_text", "patch_diff", "diff")):
                    gate_res = self._enforce_swegate_patch(
                        tool_name=tool_name,
                        arguments=arguments,
                        session_id=session_id,
                        user_prompt=str(user_prompt),
                    )
                    if gate_res.get("isError"):
                        return ToolResult(gate_res)
                    swegate_overlay = gate_res

                target_file_str = arguments.get("target_file")
                if not target_file_str:
                    result = {
                        "content": [{"type": "text", "text": "Parameter 'target_file' is required."}],
                        "isError": True,
                    }
                else:
                    target_file = Path(target_file_str).resolve()
                    if not target_file.is_file():
                        result = {
                            "content": [{"type": "text", "text": f"Target file not found: {target_file}"}],
                            "isError": True,
                        }
                    else:
                        from ctxfw.sara.contracts import MAX_RAW_OUTPUT_CHARS

                        try:
                            target_raw = target_file.read_text(encoding="utf-8")
                        except UnicodeDecodeError:
                            target_raw = "\x00<corrupted_utf8_observation>"

                        if len(target_raw) > MAX_RAW_OUTPUT_CHARS or "\x00" in target_raw:
                            result = self._enforce_sara_observation(
                                tool_name="resolve_context_bundle",
                                output_text=target_raw,
                                raw_sources=(target_raw,),
                                session_id=session_id,
                                user_prompt=str(user_prompt),
                            )
                        else:
                            project_root_str = arguments.get("project_root")
                            if project_root_str:
                                project_root = Path(project_root_str).resolve()
                            else:
                                project_root = target_file.parent.resolve()

                            from ctxfw.mcp_guard.contracts import (
                                ConfinementCheckResult,
                                DetectionLayer,
                                SarifBypassFinding,
                                SarifRuleId,
                                ValidationVerdict,
                                is_component_confined,
                            )

                            confinement_violation: Optional[Dict[str, Any]] = None
                            firewall = None
                            try:
                                firewall = ContextFirewallEngine(project_root=project_root, cache=self.cache)
                                bundle = firewall.build_context(
                                    target_file,
                                    breaker_state=arguments.get("breaker_state"),
                                    session_id=session_id,
                                    tokencast_store=self._get_tokencast_store(),
                                    tracekit_store=self._get_tracekit_store(),
                                )
                            except ValueError as fw_exc:
                                exc_msg = str(fw_exc)
                                if "subpath" in exc_msg.lower() or "escape" in exc_msg.lower():
                                    dep_conf = ConfinementCheckResult(
                                        verdict=ValidationVerdict.DENY_SYMLINK_ESCAPE,
                                        allowed=False,
                                        sarif_rule_id=SarifRuleId.PT_004,
                                        reason=f"Dependency resolved outside project_root confinement (PT-004): {exc_msg}"[:512],
                                        finding=SarifBypassFinding(
                                            rule_id=SarifRuleId.PT_004,
                                            layer=DetectionLayer.SANDBOX_RUNTIME,
                                            path_candidate=str(target_file)[:512],
                                            message=f"Dependency escaped workspace root: {exc_msg}"[:512],
                                        ),
                                    )
                                    if guard_store is not None:
                                        try:
                                            guard_store.record_confinement_check(
                                                guard_server_id,
                                                "resolve_context_bundle",
                                                str(target_file),
                                                dep_conf,
                                            )
                                        except Exception:
                                            pass
                                    self._record_security_trace(
                                        session_id=session_id,
                                        user_prompt=user_prompt,
                                        plan_summary="MCP Guard blocked escaped dependency during resolve_context_bundle",
                                        tool_or_file="mcp_guard.confinement",
                                        payload=dep_conf.reason,
                                    )
                                    confinement_violation = self._build_confinement_error(dep_conf)
                                    bundle = None
                                else:
                                    raise

                            if confinement_violation is not None:
                                result = confinement_violation
                            else:
                                raw_sources_list: list[str] = [target_raw]
                                candidate_rels = list(bundle.entries.keys())
                                try:
                                    for rel_p, dist in firewall.graph.get_distances(target_file).items():
                                        if dist <= 3 and rel_p not in candidate_rels:
                                            candidate_rels.append(rel_p)
                                except Exception:
                                    pass

                                for rel_path in candidate_rels:
                                    raw_dep = project_root / rel_path
                                    dep_conf = is_component_confined(
                                        raw_dep, [project_root], follow_symlinks=False
                                    )
                                    if not dep_conf.allowed:
                                        if guard_store is not None:
                                            try:
                                                guard_store.record_confinement_check(
                                                    guard_server_id,
                                                    "resolve_context_bundle",
                                                    str(raw_dep),
                                                    dep_conf,
                                                )
                                            except Exception:
                                                pass
                                        self._record_security_trace(
                                            session_id=session_id,
                                            user_prompt=user_prompt,
                                            plan_summary="MCP Guard blocked escaped dependency during resolve_context_bundle",
                                            tool_or_file="mcp_guard.confinement",
                                            payload=dep_conf.reason,
                                        )
                                        confinement_violation = self._build_confinement_error(dep_conf)
                                        break
                                    dep_path = Path(dep_conf.resolved_path or raw_dep).resolve()
                                    if dep_path.is_file():
                                        try:
                                            dep_raw = dep_path.read_text(encoding="utf-8")
                                        except UnicodeDecodeError:
                                            dep_raw = "\x00<corrupted_utf8_observation>"
                                        if dep_raw not in raw_sources_list:
                                            raw_sources_list.append(dep_raw)

                                if confinement_violation is not None:
                                    result = confinement_violation
                                else:
                                    result = self._enforce_sara_observation(
                                        tool_name="resolve_context_bundle",
                                        output_text=bundle.to_prompt(),
                                        raw_sources=tuple(raw_sources_list),
                                        session_id=session_id,
                                        user_prompt=str(user_prompt),
                                    )

            elif tool_name == "evaluate_spec_axioms":
                brief_text = arguments.get("brief_text")
                if brief_text is None:
                    result = {
                        "content": [{"type": "text", "text": "Parameter 'brief_text' is required."}],
                        "isError": True,
                    }
                else:
                    from ctxfw.sieve.engine import evaluate_specification

                    res = evaluate_specification(str(brief_text))
                    payload = {
                        "aci_score": res.aci_score,
                        "negative_invariants_count": res.negative_invariants_count,
                        "extracted_never_clauses": res.extracted_never_clauses,
                        "status": res.status,
                        "remediation_notes": res.remediation_notes,
                        "manifest_hash": res.manifest_hash,
                    }
                    result = {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "isError": False,
                    }

            else:
                result = {
                    "content": [{"type": "text", "text": f"Unknown tool: {tool_name}"}],
                    "isError": True,
                }

        except Exception as exc:
            result = {
                "content": [{"type": "text", "text": f"Tool execution error: {str(exc)}"}],
                "isError": True,
            }

        if swegate_overlay is not None and not result.get("isError"):
            for k in (
                "sweGateRejected",
                "sweGateVerdict",
                "sweGateState",
                "evaluationId",
                "cyclomaticDelta",
                "architecturalViolations",
            ):
                if k in swegate_overlay:
                    result[k] = swegate_overlay[k]

        if not result.get("saraQuarantined") and not result.get("sweGateRecorded"):
            self._record_shadow_audit(params, result)
        self._record_post_tool_provenance(
            tool_name=str(tool_name),
            session_id=session_id,
            result=result,
        )
        return ToolResult(result)

    def _record_security_policy_violation(
        self,
        *,
        method: str,
        req_id: Any,
        code: int,
        reason: str,
    ) -> None:
        """Seal an MCP security policy violation into TraceKit without writing to stdout."""
        try:
            session_id = self.session_id
            if not session_id or not re.match(r"^SES-[A-Za-z0-9_-]{4,64}$", str(session_id)):
                from ctxfw.kernel.contracts import new_session_id

                self.session_id = new_session_id()
                session_id = self.session_id

            safe_method = re.sub(r"[\x00-\x1f\x7f]", "", str(method))[:128] or "unknown"
            tool_or_file = re.sub(r"[\x00-\x1f\x7f]", "", f"mcp.policy.{safe_method}")[:512]
            payload_str = json.dumps(
                {
                    "event": "MCP_METHOD_POLICY_BLOCKED",
                    "failure_class": "SECURITY",
                    "method": safe_method,
                    "request_id": req_id,
                    "error_code": code,
                    "reason": reason,
                },
                sort_keys=True,
            )[:65536]

            store = self._get_tracekit_store()
            store.record_step(
                session_id=session_id,
                user_prompt=f"MCP JSON-RPC dispatch: {safe_method}",
                plan_summary="Security policy gate blocked forbidden MCP method prefix",
                tool_or_file=tool_or_file,
                payload=payload_str,
            )
        except Exception as exc:
            try:
                sys.stderr.write(f"[TraceKit Policy Audit Error] {exc}\n")
                sys.stderr.flush()
            except Exception:
                pass

    def dispatch(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Processes a single JSON-RPC 2.0 request."""
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params", {})

        # Explicit security policy block for server-initiated sampling/ and elicitation/ methods
        if isinstance(method, str) and method.strip().lower().startswith(BLOCKED_MCP_METHOD_PREFIXES):
            safe_method = re.sub(r"[\x00-\x1f\x7f]", "", method.strip())[:128]
            reason = f"Policy blocked: method '{safe_method}' is disabled by security policy"
            self._record_security_policy_violation(
                method=safe_method,
                req_id=req_id,
                code=-32003,
                reason=reason,
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32003,
                    "message": reason,
                    "data": {
                        "failure_class": "SECURITY",
                        "policy": "BLOCK_SAMPLING_ELICITATION",
                        "method": safe_method,
                    },
                },
            }

        # Notifications (no id) do not produce responses
        if method == "notifications/initialized":
            return None

        if method == "initialize":
            result = self.handle_initialize(params)
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        elif method == "tools/list":
            result = self.handle_tools_list(params)
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        elif method == "tools/call":
            result = self.handle_tools_call(params)
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        elif method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        else:
            if req_id is not None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": f"Method not found: {method}",
                    },
                }
            return None

    def process_raw_line(self, raw_line: str) -> Optional[str]:
        """Parses and dispatches a single raw line string from stdin."""
        line = raw_line.strip()
        if not line:
            return None

        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError("JSON-RPC request must be a JSON object.")
        except Exception as err:
            error_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32700,
                    "message": f"Parse error: {str(err)}",
                },
            }
            return json.dumps(error_resp)

        resp = self.dispatch(req)
        if resp is not None:
            return json.dumps(resp)
        return None

    @staticmethod
    def _ensure_utf8_stdio_stream(stream: Any) -> None:
        """Reconfigure TextIOWrapper stdio streams to UTF-8 (safe no-op for StringIO mocks)."""
        if stream is None:
            return
        enc = getattr(stream, "encoding", None)
        if isinstance(enc, str) and enc.lower().replace("_", "-") in ("utf-8", "utf8"):
            return
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass

    def run_stdio_loop(self):
        """Runs continuous JSON-RPC loop over sys.stdin and sys.stdout."""
        self._ensure_utf8_stdio_stream(sys.stdin)
        self._ensure_utf8_stdio_stream(sys.stdout)
        self._ensure_utf8_stdio_stream(sys.stderr)
        print(f"[{self.SERVER_NAME}] Server listening on stdio (MCP v{self.PROTOCOL_VERSION})", file=sys.stderr, flush=True)

        try:
            while self.running:
                line = sys.stdin.readline()
                if not line:
                    break

                line_stripped = line.strip()
                if not line_stripped:
                    continue

                # Support Content-Length framing (LSP / JSON-RPC framing)
                if line_stripped.lower().startswith("content-length:"):
                    raw_len = line_stripped.split(":", 1)[1].strip()
                    content_length: Optional[int] = None
                    if re.fullmatch(r"[+-]?\d+", raw_len):
                        try:
                            content_length = int(raw_len)
                        except ValueError:
                            content_length = None

                    header_lines = 0
                    while header_lines < MAX_STDIO_HEADER_LINES:
                        header = sys.stdin.readline()
                        header_lines += 1
                        if not header or header.strip() == "":
                            break

                    if content_length is None or not (1 <= content_length <= MAX_STDIO_CONTENT_LENGTH):
                        err_resp = {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {
                                "code": -32600,
                                "message": (
                                    f"Invalid Request: Content-Length must be between 1 and "
                                    f"{MAX_STDIO_CONTENT_LENGTH} bytes"
                                ),
                            },
                        }
                        sys.stderr.write(
                            f"Framing error: rejected Content-Length {raw_len!r} "
                            f"(allowed range 1..{MAX_STDIO_CONTENT_LENGTH})\n"
                        )
                        sys.stderr.flush()
                        sys.stdout.write(json.dumps(err_resp) + "\n")
                        sys.stdout.flush()
                        continue

                    try:
                        body = sys.stdin.read(content_length)
                    except Exception as e:
                        sys.stderr.write(f"Framing error: {e}\n")
                        sys.stderr.flush()
                        continue
                    output = self.process_raw_line(body)
                else:
                    # Standard line-delimited JSON-RPC with bounded frame ceiling
                    if len(line.encode("utf-8")) > MAX_STDIO_CONTENT_LENGTH:
                        err_resp = {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {
                                "code": -32600,
                                "message": (
                                    f"Invalid Request: frame exceeds maximum "
                                    f"{MAX_STDIO_CONTENT_LENGTH} bytes"
                                ),
                            },
                        }
                        sys.stdout.write(json.dumps(err_resp) + "\n")
                        sys.stdout.flush()
                        continue
                    output = self.process_raw_line(line)

                if output:
                    sys.stdout.write(output + "\n")
                    sys.stdout.flush()
        finally:
            self.close()

    def close(self) -> None:
        """Close all lazily initialized SQLite stores cleanly."""
        self.running = False
        for attr in (
            "_tracekit_store",
            "_rules_store",
            "_tokencast_store",
            "_sara_store",
            "_swegate_store",
            "_mcp_guard_store",
            "_pasac_store",
            "_task_auth_store",
            "_provenance_store",
        ):
            store = getattr(self, attr, None)
            if store is not None:
                try:
                    store.close()
                except Exception:
                    pass
        if getattr(self, "_owns_cache", False) and getattr(self, "cache", None) is not None:
            try:
                self.cache.close()
            except Exception:
                pass


def main():
    server = MCPServer()
    server.run_stdio_loop()


if __name__ == "__main__":
    main()
