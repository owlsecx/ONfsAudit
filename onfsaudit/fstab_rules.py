from __future__ import annotations

from typing import Any, Dict, List

from .export_rules import _norm_path, dedupe
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# fstab rules
# ═══════════════════════════════════════════════════════════════


_SYS_MOUNTS = {"/", "/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root", "/var"}

def audit_fstab(fs: Dict[str, Any]) -> List[Dict[str, Any]]:
    fnd: List[Dict[str, Any]] = []
    for er in fs["errors"]:
        fnd.append(finding("NFS-F012", er["file"], er["line"], "", er["raw"], er["error"]))
    for m in fs["mounts"]:
        o = m["options"]
        tgt = m["device"] + " → " + m["mount"]
        rw = "ro" not in o
        f, ln, raw = m["file"], m["line"], m["raw"]
        if "soft" in o:
            if "timeo" not in o and "retrans" not in o:
                fnd.append(finding("NFS-F001", f, ln, tgt, raw,
                                   severity="high" if rw else "medium"))
            if rw:
                fnd.append(finding("NFS-F002", f, ln, tgt, "soft,rw"))
            if "intr" not in o and "softreval" not in o:
                fnd.append(finding("NFS-F004", f, ln, tgt, "soft without intr"))
        if "nolock" in o:
            v = str(m["vers"] or "")
            fnd.append(finding("NFS-F003", f, ln, tgt, "nolock",
                               severity="low" if v.startswith("4") else "medium"))
        sec = (o.get("sec") or "sys").lower()
        if not sec.startswith("krb5"):
            fnd.append(finding("NFS-F005", f, ln, tgt, "sec=" + sec))
        vers = str(m["vers"] or "")
        if vers.startswith("2"):
            fnd.append(finding("NFS-F006", f, ln, tgt, "vers=" + vers))
        elif vers.startswith("3"):
            fnd.append(finding("NFS-F013", f, ln, tgt, "vers=" + vers))
        if "nosuid" not in o:
            fnd.append(finding("NFS-F007", f, ln, tgt, raw))
        if "nodev" not in o:
            fnd.append(finding("NFS-F008", f, ln, tgt, raw))
        if "udp" in o or str(o.get("proto") or "").lower().startswith("udp") \
                or str(o.get("mountproto") or "").lower().startswith("udp"):
            fnd.append(finding("NFS-F009", f, ln, tgt, "udp"))
        if "user" in o or "users" in o or "owner" in o:
            fnd.append(finding("NFS-F010", f, ln, tgt, ",".join(k for k in ("user", "users", "owner") if k in o)))
        mp = _norm_path(m["mount"]) if m["mount"].startswith("/") else m["mount"]
        if mp in _SYS_MOUNTS:
            fnd.append(finding("NFS-F011", f, ln, tgt, m["mount"],
                               severity="high" if mp in ("/", "/usr", "/bin", "/sbin") else "medium"))
    return dedupe(fnd)
