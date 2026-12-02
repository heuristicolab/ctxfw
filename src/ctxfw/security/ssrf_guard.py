# manifest_hash: ba986ce587710bf2028b112340c229f639fd2fbcb6be7751ac96b4dfe623ad19
"""
src/ctxfw/security/ssrf_guard.py — Deterministic Outbound URL & SSRF Guard
===========================================================================
Mitigates CWE-918 (SSRF) and OWASP ASVS V12.6.1 / V13.1.1 across proxy upstreams,
telemetry heartbeats, model matrix synchronization, and license revocation fetches.

Invariants enforced:
  - HTTPS scheme mandatory unless `allow_loopback=True` is explicitly set for a loopback target.
  - Rejects `file://`, non-HTTP(S) schemes, embedded credentials (`user:pass@`),
    backslashes/control characters, cloud metadata endpoints (`169.254.169.254`,
    `169.254.170.2`, `metadata.google.internal`, `100.100.100.200`), private,
    link-local, reserved, multicast, unspecified, and non-global IPs.
  - Evaluates `ip_obj.is_loopback` BEFORE `ip_obj.is_private` / `ip_obj.is_reserved`
    so dual-stack IPv6 loopback (`::1`) behaves identically on Windows and Linux.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any, Dict, Optional, Union
import urllib.parse
import urllib.request

MAX_URL_LENGTH: int = 2048
MAX_SAFE_REDIRECTS: int = 3

METADATA_HOSTNAMES: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.azure.internal",
    }
)

METADATA_IPS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)

LOOPBACK_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
    }
)

_CONTROL_OR_WHITESPACE_RE = re.compile(r"[\x00-\x20\x7f]")
_NUMERIC_HOST_RE = re.compile(r"^[0-9a-fA-FxX.]+$")

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class SSRFBlockedError(ValueError):
    """Fail-closed security error raised when an outbound URL violates SSRF invariants."""


def _unwrap_ip(ip_obj: IPAddress) -> IPAddress:
    """Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254 -> 169.254.169.254)."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def is_loopback_host(host: str) -> bool:
    """Return True iff `host` is a loopback address (`127.0.0.0/8`, `::1`, or `localhost`).

    Strictly evaluates `ip_obj.is_loopback` BEFORE `is_reserved` / `is_private` for
    dual-stack IPv6 (`::1`) compatibility across Windows and POSIX.
    """
    if not isinstance(host, str):
        return False
    cleaned = host.strip().lower()
    if not cleaned:
        return False
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    cleaned = cleaned.rstrip(".")
    if not cleaned or "%" in cleaned:
        return False
    if cleaned in LOOPBACK_HOSTNAMES or cleaned.endswith(".localhost"):
        return True
    try:
        ip_obj = _unwrap_ip(ipaddress.ip_address(cleaned))
    except ValueError:
        return False
    return bool(ip_obj.is_loopback)


def validate_ip_address(ip_obj: IPAddress, *, allow_loopback: bool = False) -> None:
    """Validate a single IPv4/IPv6 address against SSRF policy.

    Order invariant:
      1. Unwrap IPv4-mapped IPv6 addresses.
      2. Block explicit cloud metadata IPs unconditionally.
      3. Check `ip_obj.is_loopback` BEFORE `ip_obj.is_private` / `ip_obj.is_reserved`
         (required because Python reports `IPv6Address('::1').is_reserved == True`).
      4. Reject link-local, private, reserved, multicast, unspecified, and non-global IPs.
    """
    ip_norm = _unwrap_ip(ip_obj)

    if str(ip_norm).lower() in METADATA_IPS:
        raise SSRFBlockedError(f"SSRF blocked: cloud metadata IP '{ip_norm}' is forbidden")

    # CRITICAL dual-stack order: evaluate is_loopback BEFORE is_private / is_reserved
    if ip_norm.is_loopback:
        if allow_loopback:
            return
        raise SSRFBlockedError(
            f"SSRF blocked: loopback IP '{ip_norm}' is forbidden unless allow_loopback=True"
        )

    if ip_norm.is_link_local:
        raise SSRFBlockedError(f"SSRF blocked: link-local IP '{ip_norm}' is forbidden")
    if ip_norm.is_private:
        raise SSRFBlockedError(f"SSRF blocked: private IP '{ip_norm}' is forbidden")
    if ip_norm.is_reserved:
        raise SSRFBlockedError(f"SSRF blocked: reserved IP '{ip_norm}' is forbidden")
    if ip_norm.is_multicast:
        raise SSRFBlockedError(f"SSRF blocked: multicast IP '{ip_norm}' is forbidden")
    if ip_norm.is_unspecified:
        raise SSRFBlockedError(f"SSRF blocked: unspecified IP '{ip_norm}' is forbidden")
    if not ip_norm.is_global:
        raise SSRFBlockedError(f"SSRF blocked: non-global IP '{ip_norm}' is forbidden")


def _parse_literal_ip(host: str) -> Optional[IPAddress]:
    """Parse standard IPv4/IPv6 literals and obfuscated numeric/hex/octal IPv4 forms."""
    try:
        return _unwrap_ip(ipaddress.ip_address(host))
    except ValueError:
        pass

    if _NUMERIC_HOST_RE.fullmatch(host):
        try:
            packed = socket.inet_aton(host)
        except OSError as exc:
            raise SSRFBlockedError(
                f"SSRF blocked: malformed numeric or obfuscated IP hostname '{host}'"
            ) from exc
        return ipaddress.IPv4Address(packed)

    return None


def validate_outbound_url(
    url: str,
    *,
    allow_loopback: bool = False,
    resolve_dns: bool = False,
) -> str:
    """Deterministically validate an outbound URL against SSRF & scheme/IP invariants.

    Args:
        url: Candidate outbound URL string.
        allow_loopback: When True, permits `http://` or `https://` targeting loopback
                        hosts (`127.0.0.1`, `::1`, `localhost`). Plaintext `http://`
                        to non-loopback targets remains strictly forbidden.
        resolve_dns: When True, resolves domain hostnames via `socket.getaddrinfo`
                     and verifies every resolved IP address against SSRF rules.

    Returns:
        The validated URL string unchanged.

    Raises:
        SSRFBlockedError: If any scheme, credential, hostname, port, or IP invariant fails.
    """
    if not isinstance(url, str):
        raise SSRFBlockedError("SSRF blocked: outbound URL must be a string")
    if not url or len(url) > MAX_URL_LENGTH:
        raise SSRFBlockedError(
            f"SSRF blocked: URL length must be between 1 and {MAX_URL_LENGTH} characters"
        )
    if _CONTROL_OR_WHITESPACE_RE.search(url):
        raise SSRFBlockedError("SSRF blocked: URL shall never contain whitespace or control characters")

    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise SSRFBlockedError(f"SSRF blocked: malformed URL ({exc})") from exc

    scheme = parsed.scheme.lower()
    if scheme == "file":
        raise SSRFBlockedError("SSRF blocked: file:// URI scheme is strictly forbidden")
    if scheme not in {"https", "http"}:
        raise SSRFBlockedError(
            f"SSRF blocked: unsupported URL scheme '{scheme or '<empty>'}'; only https is permitted"
        )

    if not parsed.netloc:
        raise SSRFBlockedError("SSRF blocked: URL missing network location (host)")
    if "\\" in parsed.netloc:
        raise SSRFBlockedError("SSRF blocked: backslash authority confusion in URL netloc is forbidden")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SSRFBlockedError("SSRF blocked: embedded credentials in URL are strictly forbidden")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError(f"SSRF blocked: invalid port in URL ({exc})") from exc
    if port is not None and not (1 <= port <= 65535):
        raise SSRFBlockedError(f"SSRF blocked: port {port} out of range [1, 65535]")

    raw_host = parsed.hostname
    if not raw_host:
        raise SSRFBlockedError("SSRF blocked: URL missing hostname")
    if "%" in raw_host:
        raise SSRFBlockedError("SSRF blocked: IPv6 zone identifier or percent-encoding in hostname is forbidden")

    host = raw_host.rstrip(".").lower()
    if not host:
        raise SSRFBlockedError("SSRF blocked: empty hostname after normalization")

    if (
        host in METADATA_HOSTNAMES
        or host.endswith(".google.internal")
        or host.endswith(".metadata.internal")
        or host.endswith(".ec2.internal")
    ):
        raise SSRFBlockedError(f"SSRF blocked: cloud metadata hostname '{host}' is forbidden")

    is_target_loopback = False
    literal_ip = _parse_literal_ip(host)
    if literal_ip is not None:
        validate_ip_address(literal_ip, allow_loopback=allow_loopback)
        is_target_loopback = bool(literal_ip.is_loopback)
    elif host in LOOPBACK_HOSTNAMES or host.endswith(".localhost"):
        if not allow_loopback:
            raise SSRFBlockedError(
                f"SSRF blocked: loopback hostname '{host}' is forbidden unless allow_loopback=True"
            )
        is_target_loopback = True
    elif resolve_dns:
        target_port = port or (443 if scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, target_port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise SSRFBlockedError(f"SSRF blocked: DNS resolution failed for '{host}': {exc}") from exc
        if not infos:
            raise SSRFBlockedError(f"SSRF blocked: DNS returned no addresses for '{host}'")
        resolved_ips: list[IPAddress] = []
        for _family, _socktype, _proto, _canonname, sockaddr in infos:
            addr_text = str(sockaddr[0]).split("%", 1)[0]
            ip_obj = _unwrap_ip(ipaddress.ip_address(addr_text))
            validate_ip_address(ip_obj, allow_loopback=allow_loopback)
            resolved_ips.append(ip_obj)
        is_target_loopback = all(ip_obj.is_loopback for ip_obj in resolved_ips)

    if scheme == "http" and not (allow_loopback and is_target_loopback):
        raise SSRFBlockedError(
            "SSRF blocked: plaintext http:// is forbidden; https:// is required unless allow_loopback=True for loopback"
        )

    return url


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler enforcing SSRF validation and hop bounds on every redirect."""

    def __init__(self, *, allow_loopback: bool = False, max_redirects: int = MAX_SAFE_REDIRECTS) -> None:
        self._allow_loopback = allow_loopback
        self._max_redirects = max(0, min(max_redirects, MAX_SAFE_REDIRECTS))
        self._hops = 0

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        self._hops += 1
        if self._hops > self._max_redirects:
            raise SSRFBlockedError(
                f"SSRF blocked: redirect chain exceeded maximum {self._max_redirects} hops"
            )
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_outbound_url(resolved, allow_loopback=self._allow_loopback)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def safe_urlopen(
    url: str,
    *,
    timeout: float = 5.0,
    headers: Optional[Dict[str, str]] = None,
    allow_loopback: bool = False,
    max_redirects: int = MAX_SAFE_REDIRECTS,
) -> Any:
    """Open an outbound HTTP(S) request with SSRF validation, no `file://` handler, and safe redirects."""
    validated_url = validate_outbound_url(url, allow_loopback=allow_loopback)
    handlers: list[Any] = [
        urllib.request.HTTPSHandler(),
        _SafeRedirectHandler(allow_loopback=allow_loopback, max_redirects=max_redirects),
        urllib.request.HTTPErrorProcessor(),
    ]
    if allow_loopback:
        handlers.insert(0, urllib.request.HTTPHandler())
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(validated_url, headers=headers or {})
    return opener.open(req, timeout=timeout)
