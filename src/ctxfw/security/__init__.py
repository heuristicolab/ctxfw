# manifest_hash: ba986ce587710bf2028b112340c229f639fd2fbcb6be7751ac96b4dfe623ad19
"""
src/ctxfw/security/__init__.py — Sovereign Perimeter Security Guards
====================================================================
Exports deterministic SSRF and outbound URL validation primitives shared
across proxy, FinOps catalog synchronization, telemetry, and licensing.
"""
from __future__ import annotations

from ctxfw.security.ssrf_guard import (
    LOOPBACK_HOSTNAMES,
    MAX_SAFE_REDIRECTS,
    MAX_URL_LENGTH,
    METADATA_HOSTNAMES,
    METADATA_IPS,
    SSRFBlockedError,
    is_loopback_host,
    safe_urlopen,
    validate_ip_address,
    validate_outbound_url,
)

__all__ = [
    "LOOPBACK_HOSTNAMES",
    "MAX_SAFE_REDIRECTS",
    "MAX_URL_LENGTH",
    "METADATA_HOSTNAMES",
    "METADATA_IPS",
    "SSRFBlockedError",
    "is_loopback_host",
    "safe_urlopen",
    "validate_ip_address",
    "validate_outbound_url",
]
