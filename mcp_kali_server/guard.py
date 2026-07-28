"""Engagement-scope enforcement.

When a scope allow-list is configured, every target-taking tool validates the
target's host against it and refuses out-of-scope requests. This is a guardrail
against accidentally testing systems outside the authorized engagement.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from .runtime import get_config


class ScopeError(PermissionError):
    """Raised when a target is not covered by the configured engagement scope."""


def target_host(target: str) -> str:
    """Extract the bare host/IP from a URL, ``host:port`` or plain host string."""
    target = target.strip()
    if "://" in target:
        parsed = urlparse(target)
        return (parsed.hostname or "").strip()
    # strip any path and port
    host = target.split("/", 1)[0]
    # keep CIDR intact; only strip a :port when it is not part of an IPv6 literal
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host


def _matches(host: str, entry: str) -> bool:
    host = host.lower().rstrip(".")
    entry = entry.strip().lower().rstrip(".")
    if not entry:
        return False

    # CIDR / IP range
    if "/" in entry:
        try:
            network = ipaddress.ip_network(entry, strict=False)
            return ipaddress.ip_address(host) in network
        except ValueError:
            return False

    # wildcard domain: "*.example.com" or ".example.com"
    if entry.startswith("*."):
        entry = entry[1:]  # -> ".example.com"
    if entry.startswith("."):
        base = entry[1:]
        return host == base or host.endswith(entry)

    # exact host / IP
    return host == entry


def in_scope(target: str) -> bool:
    cfg = get_config()
    if not cfg.scope:
        return True
    host = target_host(target)
    if not host:
        return False
    return any(_matches(host, entry) for entry in cfg.scope)


def ensure_in_scope(target: str) -> None:
    """Raise :class:`ScopeError` if ``target`` is outside the configured scope."""
    if not in_scope(target):
        raise ScopeError(
            f"Target {target!r} is not in the configured engagement scope. "
            f"Add it to 'scope' in the config to authorize testing it."
        )
