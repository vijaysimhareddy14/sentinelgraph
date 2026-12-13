"""IP helpers. 'Internal' means RFC1918 / loopback / link-local only (documentation and other
special-use ranges count as external, which is the safe default for a SOC)."""
from __future__ import annotations

import ipaddress

_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def is_internal(ip: str | None) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return any(a in n for n in _INTERNAL if a.version == n.version)


def is_external(ip: str | None) -> bool:
    try:
        ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return not is_internal(ip)
