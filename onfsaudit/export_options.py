from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# Export options — exports(5) semantics
# ═══════════════════════════════════════════════════════════════


# option → (flag key, value)
_BOOL_OPTS: Dict[str, Tuple[str, bool]] = {
    "rw": ("rw", True), "ro": ("rw", False),
    "root_squash": ("root_squash", True), "no_root_squash": ("root_squash", False),
    "all_squash": ("all_squash", True), "no_all_squash": ("all_squash", False),
    "secure": ("secure", True), "insecure": ("secure", False),
    "sync": ("sync", True), "async": ("sync", False),
    "subtree_check": ("subtree_check", True), "no_subtree_check": ("subtree_check", False),
    "secure_locks": ("secure_locks", True), "auth_nlm": ("secure_locks", True),
    "insecure_locks": ("secure_locks", False), "no_auth_nlm": ("secure_locks", False),
    "hide": ("nohide", False), "nohide": ("nohide", True),
    "crossmnt": ("crossmnt", True), "nocrossmnt": ("crossmnt", False),
    "wdelay": ("wdelay", True), "no_wdelay": ("wdelay", False),
    "acl": ("acl", True), "no_acl": ("acl", False),
    "pnfs": ("pnfs", True), "no_pnfs": ("pnfs", False),
    "security_label": ("security_label", True),
    "mountpoint": ("mountpoint", True), "mp": ("mountpoint", True),
}
_VALUE_OPTS = {"fsid", "anonuid", "anongid", "sec", "refer", "replicas", "mountpoint", "mp",
               "xprtsec"}

_SEC_FLAVOURS = {"sys", "krb5", "krb5i", "krb5p", "none", "lkey", "lkeyi", "lkeyp",
                 "spkm3", "spkm3i", "spkm3p", "null", "unix"}

EXPORT_DEFAULTS: Dict[str, Any] = {
    "rw": False, "root_squash": True, "all_squash": False, "secure": True, "sync": True,
    "subtree_check": False, "secure_locks": True, "nohide": False, "crossmnt": False,
    "wdelay": True, "acl": True, "pnfs": False, "security_label": False,
    "mountpoint": False, "fsid": None, "anonuid": None, "anongid": None,
    "sec": ["sys"], "refer": None, "replicas": None, "xprtsec": None,
}

OPTION_HELP: Dict[str, str] = {
    "rw": "Allow both reads and writes. Default is ro.",
    "ro": "Read-only export (default).",
    "root_squash": "Map requests from UID/GID 0 to the anonymous UID/GID (default).",
    "no_root_squash": "Trust remote root — remote UID 0 stays root on the share. DANGEROUS.",
    "all_squash": "Map every UID/GID to the anonymous account (anonuid/anongid).",
    "no_all_squash": "Keep client-supplied UIDs (default). With AUTH_SYS the client chooses them.",
    "secure": "Require requests from privileged source ports < 1024 (default).",
    "insecure": "Accept requests from any source port — unprivileged clients can forge AUTH_SYS.",
    "sync": "Reply only after data reaches stable storage (default).",
    "async": "Reply before data is committed — faster, risks silent data loss on crash.",
    "subtree_check": "Verify each file handle lies inside the exported subtree (stale handles on rename).",
    "no_subtree_check": "Skip subtree verification (default) — safe only when exporting a whole filesystem.",
    "secure_locks": "Require authentication of NLM lock requests (default). Alias auth_nlm.",
    "insecure_locks": "Do not authenticate lock requests. Alias no_auth_nlm.",
    "nohide": "Make filesystems mounted below another export visible (NFSv2/3).",
    "hide": "Hide child filesystems (default).",
    "crossmnt": "Like nohide for every child mount of this export.",
    "wdelay": "Batch related writes (default).",
    "no_wdelay": "Commit writes immediately (only meaningful with sync).",
    "fsid": "Filesystem identifier: number, UUID, or 0/root for the NFSv4 pseudo-root.",
    "anonuid": "UID used for squashed requests (default 65534).",
    "anongid": "GID used for squashed requests (default 65534).",
    "sec": "Colon-separated security flavours: sys, krb5, krb5i, krb5p.",
    "mountpoint": "Only export if the path is a mount point (alias mp).",
    "refer": "NFSv4 referral to another server (path@host).",
    "replicas": "NFSv4 replica locations.",
    "pnfs": "Enable parallel NFS layouts.",
    "security_label": "Pass SELinux security labels to NFSv4.2 clients.",
    "acl": "Send ACLs (default).",
    "no_acl": "Do not send ACLs (legacy XFS).",
    "xprtsec": "Transport-layer security: none, tls, mtls (RPC-with-TLS).",
}

def parse_option_string(s: str) -> Tuple[List[Tuple[str, Optional[str]]], List[str]]:
    """Parse 'rw,sync,sec=krb5p' → [(name, value)], plus list of problems."""
    opts: List[Tuple[str, Optional[str]]] = []
    problems: List[str] = []
    for part in s.split(","):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
            k = k.strip().lower(); v = v.strip()
            if not v:
                problems.append("option '" + k + "' has an empty value")
            opts.append((k, v))
        else:
            opts.append((part.lower(), None))
    return opts, problems

def apply_options(base: Dict[str, Any], opts: List[Tuple[str, Optional[str]]]
                  ) -> Tuple[Dict[str, Any], List[str], List[str], set]:
    """Overlay parsed options on 'base'. Returns (effective, unknown, contradictions, explicit)."""
    eff = dict(base)
    eff["sec"] = list(base.get("sec") or ["sys"])
    unknown: List[str] = []
    contra: List[str] = []
    seen: Dict[str, Tuple[str, bool]] = {}
    explicit: set = set()
    for name, val in opts:
        if val is None and name in _BOOL_OPTS:
            key, b = _BOOL_OPTS[name]
            if key in seen and seen[key][1] != b:
                contra.append(seen[key][0] + " vs " + name)
            seen[key] = (name, b)
            eff[key] = b
            explicit.add(name)
        elif val is not None and name in _VALUE_OPTS:
            explicit.add(name)
            if name == "sec":
                fl = [x.strip().lower() for x in val.split(":") if x.strip()]
                bad = [x for x in fl if x not in _SEC_FLAVOURS]
                if bad:
                    unknown.append("sec=" + ":".join(bad))
                eff["sec"] = [("sys" if x == "unix" else x) for x in fl if x in _SEC_FLAVOURS] or ["sys"]
            elif name in ("mountpoint", "mp"):
                eff["mountpoint"] = True
            else:
                eff[name] = val
        else:
            unknown.append(name if val is None else name + "=" + val)
    return eff, unknown, contra, explicit
