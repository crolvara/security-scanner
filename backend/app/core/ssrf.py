"""SSRF protection.

A scanner that fetches an arbitrary user-supplied URL from the server is itself
an SSRF weapon: without guards it can be pointed at internal services, the cloud
metadata endpoint (169.254.169.254), or localhost. This module resolves the host
and rejects any request whose target resolves to a private / reserved / loopback
/ link-local address. It is invoked before the initial request AND on every
redirect hop, so an attacker cannot use a 302 to bounce us into the intranet.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

from app.config import get_settings

ALLOWED_SCHEMES = {"http", "https"}

# Cloud metadata / well-known dangerous hosts (belt-and-braces on top of the
# range checks below).
_BLOCKED_HOSTNAMES = {
    "metadata.google.internal",
    "metadata",
}


class SsrfError(ValueError):
    """Raised when a target is rejected for SSRF-safety reasons."""


def _ip_is_forbidden(ip: ipaddress._BaseAddress) -> bool:
    """True if the address must never be reached by the scanner."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _resolve(host: str) -> list[ipaddress._BaseAddress]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SsrfError(f"Host could not be resolved: {host}") from exc
    addrs: list[ipaddress._BaseAddress] = []
    for info in infos:
        sockaddr = info[4]
        addrs.append(ipaddress.ip_address(sockaddr[0]))
    return addrs


def validate_target(url: str) -> str:
    """Validate a URL for SSRF-safety. Returns the normalized URL or raises.

    Rejects non-http(s) schemes, missing hosts, blocked hostnames, and any host
    that resolves (even partially) to a private/reserved address. Rejecting when
    *any* resolved IP is forbidden closes the door on split-horizon DNS tricks.
    """
    settings = get_settings()
    parsed = urlparse(url)

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise SsrfError("Only http:// and https:// URLs are allowed.")
    if not parsed.hostname:
        raise SsrfError("The URL has no valid host.")

    host = parsed.hostname.lower()
    if settings.allow_private_targets:
        return url  # explicit dev override

    if host in _BLOCKED_HOSTNAMES:
        raise SsrfError("This host is blocked for security reasons.")

    # A literal IP in the URL: validate directly.
    try:
        literal = ipaddress.ip_address(host)
        if _ip_is_forbidden(literal):
            raise SsrfError("Access to internal/reserved IP addresses is forbidden.")
        return url
    except ValueError:
        pass  # not a literal IP — resolve it

    for ip in _resolve(host):
        if _ip_is_forbidden(ip):
            raise SsrfError(
                "The target resolves to an internal network and is blocked (SSRF protection)."
            )
    return url


def resolve_and_validate(host: str) -> str:
    """Resolve a host, ensure EVERY resolved IP is allowed, and return a single
    validated IP to connect to.

    This is the authoritative SSRF gate: because the returned IP is the exact one
    the caller then connects to, there is no window between validation and connect
    for a DNS rebinding attack to swap in a private address. `validate_target`
    stays as a cheap pre-check (scheme/host/literal), but this function is what
    actually pins the connection.

    In dev (`ALLOW_PRIVATE_TARGETS=true`) the host is returned unchanged so the
    normal resolver/happy-eyeballs path applies to local mock targets.
    """
    settings = get_settings()
    if settings.allow_private_targets:
        return host

    host = host.lower()

    # Literal IP in the target: validate and connect to it directly.
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if _ip_is_forbidden(literal):
            raise SsrfError("Access to internal/reserved IP addresses is forbidden.")
        return host

    if host in _BLOCKED_HOSTNAMES:
        raise SsrfError("This host is blocked for security reasons.")

    ips = _resolve(host)
    for ip in ips:
        if _ip_is_forbidden(ip):
            raise SsrfError(
                "The target resolves to an internal network and is blocked (SSRF protection)."
            )
    # Prefer an IPv4 address for connectivity; any of them is already validated.
    for ip in ips:
        if isinstance(ip, ipaddress.IPv4Address):
            return str(ip)
    return str(ips[0])
