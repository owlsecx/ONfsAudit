from __future__ import annotations

from typing import Any, Dict, List, Optional
import difflib
import os

from .config import CONFIG
from .export_options import _BOOL_OPTS, _VALUE_OPTS
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# Export rules
# ═══════════════════════════════════════════════════════════════


_ROOT_PATHS = {"/"}
_SYSTEM_PATHS = {"/etc", "/root", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib64",
                 "/opt", "/proc", "/sys", "/dev", "/run", "/srv/../etc"}
_HOME_PATHS = {"/home", "/export/home", "/users", "/Users"}
_VARTMP_PATHS = {"/var", "/tmp", "/var/tmp", "/var/lib", "/var/log", "/var/spool", "/var/mail"}

def _norm_path(p: str) -> str:
    q = os.path.normpath(p.replace("//", "/")) if p else "/"
    return "/" if q in (".", "") else q

def path_class(p: str) -> str:
    """Classify an export path: root | system | home | vartmp | data."""
    n = _norm_path(p)
    if n in _ROOT_PATHS:
        return "root"
    top = "/" + n.strip("/").split("/")[0]
    if n in _SYSTEM_PATHS or top in _SYSTEM_PATHS:
        return "system"
    if n in _HOME_PATHS or n.startswith("/home/") or n.startswith("/export/home"):
        return "home"
    if n in _VARTMP_PATHS or top in ("/var", "/tmp"):
        return "vartmp"
    return "data"

def is_broad(ci: Dict[str, Any], prefix_limit: Optional[int] = None) -> bool:
    lim = int(prefix_limit if prefix_limit is not None else CONFIG.get("broad_cidr_prefix", 16))
    if ci["world"]:
        return True
    if ci["kind"] == "cidr":
        if ci["family"] == 6:
            return ci["prefix"] < max(lim + 32, 48)
        return ci["prefix"] < lim
    return ci["kind"] == "wildcard"

def is_wide(ci: Dict[str, Any]) -> bool:
    """Wider than the 'wide' threshold (/24 by default) — used for write-related rules."""
    if is_broad(ci):
        return True
    if ci["kind"] == "cidr":
        lim = int(CONFIG.get("wide_cidr_prefix", 24))
        if ci["family"] == 6:
            return ci["prefix"] < lim + 40
        return ci["prefix"] < lim
    return ci["kind"] in ("netgroup",)

def _ev_client(c: Dict[str, Any]) -> str:
    return c["raw"] or c["host"]

def check_client_scope(e: Dict[str, Any], c: Dict[str, Any]) -> List[Dict[str, Any]]:
    fnd: List[Dict[str, Any]] = []
    ci, eff = c["info"], c["effective"]
    tgt = e["path"] + " → " + c["host"]
    if c["space_bug"]:
        fnd.append(finding("NFS-E003", e["file"], e["line"], tgt, e["raw"],
                           "The fragment '" + c["raw"] + "' has no host — it applies to every client."))
    if ci["world"]:
        if eff["rw"]:
            fnd.append(finding("NFS-E002", e["file"], e["line"], tgt, _ev_client(c)))
        else:
            fnd.append(finding("NFS-E001", e["file"], e["line"], tgt, _ev_client(c),
                               severity="high" if path_class(e["path"]) != "data" else "medium"))
        if e["no_clients"]:
            fnd.append(finding("NFS-E064", e["file"], e["line"], e["path"], e["raw"]))
    elif ci["kind"] == "cidr" and is_broad(ci):
        sev = "high" if (eff["rw"] or ci["prefix"] < 12) else "medium"
        fnd.append(finding("NFS-E004", e["file"], e["line"], tgt, _ev_client(c),
                           "Client network " + c["host"] + " covers " + format(ci["addresses"], ",")
                           + " addresses.", severity=sev))
    elif ci["kind"] == "cidr" and is_wide(ci) and eff["rw"]:
        fnd.append(finding("NFS-E004", e["file"], e["line"], tgt, _ev_client(c),
                           "Writable to " + format(ci["addresses"], ",") + " addresses.",
                           severity="low"))
    elif ci["kind"] == "wildcard":
        fnd.append(finding("NFS-E005", e["file"], e["line"], tgt, _ev_client(c),
                           severity="high" if eff["rw"] else "medium"))
    elif ci["kind"] == "hostname" and eff["rw"] and "krb5" not in "".join(eff["sec"]):
        fnd.append(finding("NFS-E006", e["file"], e["line"], tgt, _ev_client(c)))
    elif ci["kind"] == "netgroup":
        fnd.append(finding("NFS-E007", e["file"], e["line"], tgt, _ev_client(c)))
    return fnd

def check_squash(e: Dict[str, Any], c: Dict[str, Any]) -> List[Dict[str, Any]]:
    fnd: List[Dict[str, Any]] = []
    ci, eff = c["info"], c["effective"]
    tgt = e["path"] + " → " + c["host"]
    krb = any(s.startswith("krb5") for s in eff["sec"]) and "sys" not in eff["sec"]
    if not eff["root_squash"] and not eff["all_squash"]:
        sev = "critical" if (is_wide(ci) or eff["rw"] or path_class(e["path"]) != "data") else "high"
        fnd.append(finding("NFS-E010", e["file"], e["line"], tgt, _ev_client(c), severity=sev))
    elif not eff["root_squash"] and eff["all_squash"]:
        fnd.append(finding("NFS-E010", e["file"], e["line"], tgt, _ev_client(c),
                           "no_root_squash is set but all_squash still maps root; the option "
                           "is misleading and becomes dangerous if all_squash is removed.",
                           severity="low"))
    if eff["rw"] and not eff["all_squash"] and not krb and (is_wide(ci) or ci["kind"] in ("wildcard",)):
        fnd.append(finding("NFS-E011", e["file"], e["line"], tgt, _ev_client(c),
                           severity="high" if ci["world"] else "medium"))
    for k in ("anonuid", "anongid"):
        v = eff.get(k)
        if v is None:
            continue
        try:
            iv = int(str(v), 10)
        except ValueError:
            fnd.append(finding("NFS-E061", e["file"], e["line"], tgt, k + "=" + str(v),
                               k + " must be numeric."))
            continue
        if iv == 0:
            fnd.append(finding("NFS-E012", e["file"], e["line"], tgt, k + "=" + str(v),
                               severity="critical" if eff["rw"] else "high"))
        elif 0 < iv < 1000 and iv not in (65534, 65535):
            fnd.append(finding("NFS-E013", e["file"], e["line"], tgt, k + "=" + str(v)))
    if eff["rw"] and eff["root_squash"] and "root_squash" not in c["explicit"] \
            and "all_squash" not in c["explicit"]:
        fnd.append(finding("NFS-E014", e["file"], e["line"], tgt, _ev_client(c)))
    return fnd

def check_auth(e: Dict[str, Any], c: Dict[str, Any]) -> List[Dict[str, Any]]:
    fnd: List[Dict[str, Any]] = []
    eff = c["effective"]
    tgt = e["path"] + " → " + c["host"]
    sec = eff["sec"]
    krb = [s for s in sec if s.startswith("krb5")]
    if not krb:
        sev = "medium"
        if eff["rw"] and (is_wide(c["info"]) or path_class(e["path"]) in ("home", "system", "root")):
            sev = "high"
        elif not eff["rw"]:
            sev = "low"
        if "none" in sec or "null" in sec:
            sev = "high"
        fnd.append(finding("NFS-E020", e["file"], e["line"], tgt, "sec=" + ":".join(sec),
                           severity=sev))
    else:
        if "sys" in sec or "none" in sec:
            fnd.append(finding("NFS-E021", e["file"], e["line"], tgt, "sec=" + ":".join(sec),
                               severity="high" if eff["rw"] else "medium"))
        if "krb5p" not in sec:
            fnd.append(finding("NFS-E022", e["file"], e["line"], tgt, "sec=" + ":".join(sec)))
    return fnd

def check_transport(e: Dict[str, Any], c: Dict[str, Any]) -> List[Dict[str, Any]]:
    fnd: List[Dict[str, Any]] = []
    eff = c["effective"]
    tgt = e["path"] + " → " + c["host"]
    if not eff["secure"]:
        sev = "high" if (eff["rw"] or path_class(e["path"]) in ("home", "system", "root")) else "medium"
        if any(s.startswith("krb5") for s in eff["sec"]) and "sys" not in eff["sec"]:
            sev = "low"
        fnd.append(finding("NFS-E030", e["file"], e["line"], tgt, "insecure", severity=sev))
    if not eff["secure_locks"]:
        fnd.append(finding("NFS-E031", e["file"], e["line"], tgt,
                           ",".join(x for x in ("insecure_locks", "no_auth_nlm") if x in c["explicit"])))
    if not eff["sync"] and eff["rw"]:
        fnd.append(finding("NFS-E032", e["file"], e["line"], tgt, "async"))
    return fnd

def check_tree(e: Dict[str, Any], c: Dict[str, Any], mountpoints: List[str]) -> List[Dict[str, Any]]:
    fnd: List[Dict[str, Any]] = []
    eff = c["effective"]
    tgt = e["path"] + " → " + c["host"]
    if eff["subtree_check"]:
        fnd.append(finding("NFS-E040", e["file"], e["line"], tgt, "subtree_check",
                           severity="low" if eff["rw"] else "info"))
    else:
        p = _norm_path(e["path"])
        is_mp = p in mountpoints or eff.get("mountpoint")
        if not is_mp and p != "/" and len(mountpoints) > 1 and "no_subtree_check" in c["explicit"]:
            fnd.append(finding("NFS-E041", e["file"], e["line"], tgt, "no_subtree_check",
                               p + " is not a mount point in fstab — file-handle guessing may "
                               "escape to the parent filesystem.",
                               severity="medium" if eff["rw"] else "low"))
    if eff["crossmnt"] or eff["nohide"]:
        opt = "crossmnt" if eff["crossmnt"] else "nohide"
        sev = "medium" if (is_wide(c["info"]) or path_class(e["path"]) in ("root", "system")) else "low"
        fnd.append(finding("NFS-E042", e["file"], e["line"], tgt, opt, severity=sev))
    fsid = str(eff.get("fsid") or "").lower()
    if fsid in ("0", "root"):
        if eff["rw"] or is_broad(c["info"]):
            fnd.append(finding("NFS-E044", e["file"], e["line"], tgt, "fsid=" + fsid,
                               severity="medium" if eff["rw"] else "low"))
    return fnd

def check_path(e: Dict[str, Any], clients: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    fnd: List[Dict[str, Any]] = []
    pc = path_class(e["path"])
    any_rw = any(c["effective"]["rw"] for c in clients)
    who = ", ".join(c["host"] for c in clients)
    if pc == "root":
        fnd.append(finding("NFS-E050", e["file"], e["line"], e["path"], e["raw"]))
    elif pc == "system":
        fnd.append(finding("NFS-E051", e["file"], e["line"], e["path"], e["raw"]))
    elif pc == "home":
        sev = "high" if (any_rw and any(is_wide(c["info"]) or not c["effective"]["secure"]
                                        for c in clients)) else "medium"
        fnd.append(finding("NFS-E052", e["file"], e["line"], e["path"], e["raw"], severity=sev))
    elif pc == "vartmp":
        fnd.append(finding("NFS-E053", e["file"], e["line"], e["path"], e["raw"]))
    if any_rw and pc in ("root", "system", "vartmp") and _norm_path(e["path"]) not in ("/tmp", "/var/tmp"):
        fnd.append(finding("NFS-E054", e["file"], e["line"], e["path"], e["raw"],
                           "Writable by: " + who))
    return fnd

def check_hygiene(e: Dict[str, Any], c: Dict[str, Any]) -> List[Dict[str, Any]]:
    fnd: List[Dict[str, Any]] = []
    tgt = e["path"] + " → " + c["host"]
    for u in c["unknown"]:
        sug = difflib_suggest(u.split("=")[0])
        fnd.append(finding("NFS-E061", e["file"], e["line"], tgt, u,
                           "Unknown option '" + u + "'" + (" — did you mean '" + sug + "'?" if sug else ".")))
    for x in c["contradictions"]:
        fnd.append(finding("NFS-E062", e["file"], e["line"], tgt, x))
    return fnd

_KNOWN_OPTS = sorted(set(_BOOL_OPTS) | _VALUE_OPTS)

def difflib_suggest(word: str) -> str:
    import difflib
    m = difflib.get_close_matches(word.lower(), _KNOWN_OPTS, n=1, cutoff=0.7)
    return m[0] if m else ""

def audit_exports(parsed: Dict[str, Any], mountpoints: List[str]) -> List[Dict[str, Any]]:
    fnd: List[Dict[str, Any]] = []
    for er in parsed["errors"]:
        fnd.append(finding("NFS-E060", er["file"], er["line"], "", er["raw"], er["error"]))
    seen_paths: Dict[str, Dict[str, Any]] = {}
    fsids: Dict[str, List[str]] = {}
    pseudo_roots: List[str] = []
    for e in parsed["entries"]:
        for pr in e["problems"]:
            fnd.append(finding("NFS-E060", e["file"], e["line"], e["path"], e["raw"], pr))
        key = _norm_path(e["path"])
        if key in seen_paths:
            prev = seen_paths[key]
            fnd.append(finding("NFS-E063", e["file"], e["line"], e["path"], e["raw"],
                               "Also exported at " + prev["file"] + ":" + str(prev["line"]) + "."))
        else:
            seen_paths[key] = e
        clients = e["clients"]
        for c in clients:
            fnd += check_client_scope(e, c)
            fnd += check_squash(e, c)
            fnd += check_auth(e, c)
            fnd += check_transport(e, c)
            fnd += check_tree(e, c, mountpoints)
            fnd += check_hygiene(e, c)
        fsid_vals = {str(c["effective"]["fsid"]).lower() for c in clients if c["effective"].get("fsid")}
        for fv in fsid_vals:
            if fv in ("0", "root"):
                pseudo_roots.append(e["path"])
            fsids.setdefault(fv, [])
            if key not in fsids[fv]:
                fsids[fv].append(key)
        if clients:
            fnd += check_path(e, clients)
    for fv, paths in fsids.items():
        if len(paths) > 1 and fv not in ("0", "root"):
            fnd.append(finding("NFS-E043", "", 0, ", ".join(paths), "fsid=" + fv,
                               "fsid=" + fv + " is used by " + str(len(paths)) + " exports."))
    if len(set(pseudo_roots)) > 1:
        fnd.append(finding("NFS-E045", "", 0, ", ".join(sorted(set(pseudo_roots))), "fsid=0"))
    return dedupe(fnd)

def dedupe(fnd: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    out = []
    for f in fnd:
        k = (f["rule"], f["file"], f["line"], f["target"], f["evidence"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out
