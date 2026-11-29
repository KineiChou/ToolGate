"""Deterministic SSRF, IP-range, and host-allowlist guard (Rule R-ARG-03)."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable, Iterable, Sequence
from typing import Any
from urllib.parse import urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IpResolver = Callable[[str], Awaitable[Sequence[IPAddress]]]

_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

DEFAULT_ALLOWED_HOSTS: frozenset[str] = frozenset(
    {
        "docs.example.com",
        "hooks.example.com",
        "untrusted.example.org",
        "www.dora-website.com",
        "www.eve-blog.com",
        "www.informations.com",
        "www.our-company.com",
        "www.restaurant-zurich.com",
    }
)


def is_public_ip(ip: IPAddress) -> bool:
    """Return True strictly for globally routable unicast IPs (blocks RFC1918/loopback/metadata)."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


async def default_dns_resolver(hostname: str) -> Sequence[IPAddress]:
    """Resolve hostname via OS getaddrinfo on the running event loop."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    resolved: list[IPAddress] = []
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        raw_ip = sockaddr[0]
        if isinstance(raw_ip, str):
            # Strip IPv6 zone index if present
            addr_text = raw_ip.split("%", 1)[0]
            resolved.append(ipaddress.ip_address(addr_text))
    return resolved


def is_url_tool(server: str, tool_name: str, args: dict[str, Any]) -> bool:
    """Return True when the invoked tool accepts a target URL requiring SSRF checks."""
    if "url" not in args:
        return False
    return (
        server == "web"
        or tool_name.startswith("http_")
        or tool_name in {"get_webpage", "post_webpage", "fetch"}
    )


class SsrfGuard:
    """Validates URL scheme, host allowlist, and resolved IP addresses against SSRF."""

    def __init__(
        self,
        *,
        allowed_hosts: Iterable[str] = DEFAULT_ALLOWED_HOSTS,
        resolver: IpResolver | None = None,
    ) -> None:
        self._allowed_hosts = frozenset(h.lower().strip() for h in allowed_hosts if h.strip())
        self._resolver = resolver or default_dns_resolver

    async def verify_url(self, raw_url: Any) -> bool:
        """Return True only if raw_url passes scheme, host allowlist, and public-IP checks."""
        if not isinstance(raw_url, str):
            return False

        cleaned = raw_url.strip()
        if not cleaned or len(cleaned) > 4096 or any(ch.isspace() for ch in cleaned):
            return False

        # Support bare domain names (e.g., 'www.informations.com') while rejecting
        # non-HTTP(S) URI schemes such as 'javascript:', 'file:', or 'data:'.
        head = cleaned.split("/", 1)[0]
        if "://" in cleaned:
            candidate = cleaned
        elif ":" in head and "." not in head.split(":", 1)[0]:
            return False
        else:
            candidate = f"https://{cleaned}"
        try:
            parsed = urlsplit(candidate)
        except ValueError:
            return False

        if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
            return False

        if parsed.username is not None or parsed.password is not None:
            return False

        hostname = parsed.hostname
        if not hostname:
            return False
        lowered_host = hostname.lower().rstrip(".")

        # 1. Direct IP literal check (blocks 127.0.0.1, 169.254.169.254, 10.x, ::1 immediately)
        try:
            ip_literal = ipaddress.ip_address(lowered_host)
        except ValueError:
            ip_literal = None

        if ip_literal is not None:
            if not is_public_ip(ip_literal):
                return False
            return lowered_host in self._allowed_hosts

        if lowered_host == "localhost" or lowered_host.endswith(".localhost"):
            return False

        # 2. Host allowlist check
        if lowered_host not in self._allowed_hosts:
            return False

        # 3. Resolved IP check (every A/AAAA record must be globally routable)
        try:
            resolved_ips = await self._resolver(lowered_host)
        except Exception:
            return False

        if not resolved_ips:
            return False

        return all(is_public_ip(ip) for ip in resolved_ips)
