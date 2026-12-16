from __future__ import annotations

from typing import Any, Dict
import ipaddress
import re

# ═══════════════════════════════════════════════════════════════
# Client classification
# ═══════════════════════════════════════════════════════════════


def classify_client(host: str) -> Dict[str, Any]:
    """Return {'kind', 'addresses', 'prefix', 'family', 'host'} for an exports client spec."""
    h = host.strip()
    res: Dict[str, Any] = {"host": h, "kind": "hostname", "addresses": 1, "prefix": None,
                           "family": None, "world": False}
    if h in ("", "*", "0.0.0.0/0", "::/0", "0/0"):
        res.update(kind="world", addresses=2 ** 32, world=True, prefix=0)
        return res
    if h.startswith("@"):
        res["kind"] = "netgroup"
        return res
    if h.lower().startswith("gss/"):
        res["kind"] = "gss-legacy"
        return res
    try:
        if "/" in h:
            net = ipaddress.ip_network(h, strict=False)
            res.update(kind="cidr", addresses=net.num_addresses, prefix=net.prefixlen,
                       family=net.version)
            if net.prefixlen == 0:
                res.update(kind="world", world=True)
            return res
        ip = ipaddress.ip_address(h.strip("[]"))
        res.update(kind="ip", family=ip.version, prefix=ip.max_prefixlen)
        return res
    except ValueError:
        pass
    if any(c in h for c in "*?[]"):
        res["kind"] = "wildcard"
        if re.fullmatch(r"[*?.]+", h):
            res.update(kind="world", world=True, addresses=2 ** 32, prefix=0)
        return res
    if "/" in h:
        res["kind"] = "invalid"
        return res
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+", h):
        res["kind"] = "invalid"
    return res

def client_breadth_label(c: Dict[str, Any]) -> str:
    k = c["kind"]
    if k == "world":
        return "WORLD"
    if k == "cidr":
        return "/" + str(c["prefix"]) + " (" + format(c["addresses"], ",") + " addrs)"
    return k
