from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import re

from .file_access import Context, _strip_comment, _unescape_octal, read_text

# ═══════════════════════════════════════════════════════════════
# /etc/fstab NFS mounts
# ═══════════════════════════════════════════════════════════════


_NFS_TYPES = {"nfs", "nfs4", "nfs3"}

def parse_fstab(text: str, src: str = "/etc/fstab") -> Dict[str, Any]:
    mounts: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    others: List[Dict[str, Any]] = []
    for lno, raw in enumerate((text or "").splitlines(), 1):
        line = _strip_comment(raw).strip()
        if not line:
            continue
        f = line.split()
        if len(f) < 3:
            if ":" in f[0] or "nfs" in line:
                errors.append({"file": src, "line": lno, "raw": raw.strip(),
                               "error": "fewer than 3 fields"})
            continue
        dev, mnt, typ = f[0], _unescape_octal(f[1]), f[2].lower()
        opts_s = f[3] if len(f) > 3 else "defaults"
        is_nfs = typ in _NFS_TYPES or (typ == "auto" and re.match(r"^[^/\s]+:/", dev) is not None)
        if not is_nfs:
            others.append({"device": dev, "mount": mnt, "type": typ})
            continue
        m = re.match(r"^(\[[^\]]+\]|[^:]+):(/.*)?$", dev)
        if not m:
            errors.append({"file": src, "line": lno, "raw": raw.strip(),
                           "error": "NFS device is not server:/path"})
            server, rpath = dev, ""
        else:
            server, rpath = m.group(1), m.group(2) or "/"
        opts: Dict[str, Optional[str]] = {}
        for o in opts_s.split(","):
            o = o.strip()
            if not o:
                continue
            if "=" in o:
                k, v = o.split("=", 1)
                opts[k.lower()] = v
            else:
                opts[o.lower()] = None
        vers = opts.get("vers") or opts.get("nfsvers")
        if vers is None:
            vers = "4" if typ == "nfs4" else ("3" if typ == "nfs3" else None)
        if "v2" in opts:
            vers = "2"
        elif "v3" in opts:
            vers = "3"
        mounts.append({"file": src, "line": lno, "raw": raw.strip(), "device": dev,
                       "server": server, "remote": rpath, "mount": mnt, "type": typ,
                       "options": opts, "vers": vers})
    return {"mounts": mounts, "errors": errors, "others": others}

def load_fstab(ctx: Context, explicit: Optional[str] = None) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    p = Path(explicit).expanduser() if explicit else ctx.path("/etc/fstab")
    disp = str(p) if explicit else ctx.display(p)
    text, status = read_text(p)
    src = {"kind": "fstab", "path": disp, "status": status,
           "lines": len(text.splitlines()) if text else 0}
    if text is None:
        return {"mounts": [], "errors": [], "others": []}, src
    return parse_fstab(text, disp), src

def local_mountpoints(fstab: Dict[str, Any]) -> List[str]:
    pts = {"/"}
    for o in fstab.get("others", []):
        if o["mount"].startswith("/"):
            pts.add(o["mount"].rstrip("/") or "/")
    return sorted(pts)
