from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .ini_parser import ini_get
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# idmapd rules
# ═══════════════════════════════════════════════════════════════


_PLACEHOLDER_DOMAINS = {"localdomain", "local", "example.com", "example.org", "example.net",
                        "domain.com", "localhost", "localhost.localdomain", "your.domain",
                        "mydomain.com", "domain", "changeme"}

def audit_idmapd(ini: Optional[Dict[str, Any]], src: Dict[str, Any], nfs_domain: str,
                 relevant: bool) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    fnd: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {"present": ini is not None}
    if ini is None:
        if relevant:
            fnd.append(finding("NFS-I005", src["path"], 0, src["path"], src["status"]))
        return fnd, summary
    dom = ini_get(ini, "general", "domain")
    summary["domain"] = dom[0] if dom else ""
    if not dom or not dom[0].strip():
        fnd.append(finding("NFS-I001", src["path"], 0, "[General] Domain", "Domain not set"))
    else:
        d = dom[0].strip().lower()
        if d in _PLACEHOLDER_DOMAINS or d.endswith(".localdomain") or d.endswith(".example"):
            fnd.append(finding("NFS-I002", dom[1], dom[2], "[General] Domain", "Domain = " + dom[0]))
        if nfs_domain and nfs_domain.strip().lower() != d:
            fnd.append(finding("NFS-I006", dom[1], dom[2], "Domain",
                               "idmapd: " + dom[0] + " / nfs.conf: " + nfs_domain))
    for key in ("nobody-user", "nobody-group"):
        v = ini_get(ini, "mapping", key)
        if v and v[0].strip().lower() in ("root", "0", "wheel", "sudo", "admin"):
            fnd.append(finding("NFS-I003", v[1], v[2], "[Mapping] " + key, key + " = " + v[0]))
    meth = ini_get(ini, "translation", "method")
    summary["method"] = meth[0] if meth else "nsswitch"
    static = ini.get("data", {}).get("static", {})
    for princ, (val, f, lno) in static.items():
        if val.strip().lower() in ("root", "0"):
            fnd.append(finding("NFS-I004", f, lno, "[Static] " + princ, princ + " = " + val))
    return fnd, summary
