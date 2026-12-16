from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import re
import stat

from .export_rules import _norm_path
from .file_access import Context, _unescape_octal, read_text
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# Cross-file / collected-tree rules
# ═══════════════════════════════════════════════════════════════


def _mode_of(p: Path) -> Optional[int]:
    try:
        return p.stat().st_mode
    except OSError:
        return None

def audit_tree(ctx: Context, exports: Dict[str, Any], nfsconf_sum: Dict[str, Any]
               ) -> List[Dict[str, Any]]:
    fnd: List[Dict[str, Any]] = []
    entries = exports["entries"]
    if not entries:
        return fnd
    uses_krb = any(any(s.startswith("krb5") for s in c["effective"]["sec"])
                   for e in entries for c in e["clients"])
    kt = ctx.path("/etc/krb5.keytab")
    if uses_krb and not kt.exists():
        fnd.append(finding("NFS-X001", ctx.display(kt), 0, "/etc/krb5.keytab", "missing"))
    if ctx.is_tree or Path("/etc/hosts.deny").exists():
        allow, _ = read_text(ctx.path("/etc/hosts.allow"))
        deny, _ = read_text(ctx.path("/etc/hosts.deny"))
        blob = ((allow or "") + "\n" + (deny or "")).lower()
        if nfsconf_sum.get("vers3", True) and not re.search(r"^\s*(rpcbind|portmap|mountd)", blob, re.M):
            fnd.append(finding("NFS-X002", ctx.display(ctx.path("/etc/hosts.deny")), 0,
                               "TCP wrappers", "no rpcbind/mountd rule"))
    if ctx.is_tree:
        for e in entries:
            p = ctx.path(e["path"])
            mode = _mode_of(p)
            if mode is None:
                fnd.append(finding("NFS-E046", e["file"], e["line"], e["path"], "not found in tree"))
                continue
            if stat.S_ISDIR(mode) and (mode & stat.S_IWOTH) and not (mode & stat.S_ISVTX):
                fnd.append(finding("NFS-E065", e["file"], e["line"], e["path"],
                                   "mode " + oct(stat.S_IMODE(mode))))
    etab_text, _ = read_text(ctx.path("/var/lib/nfs/etab"))
    if etab_text:
        configured = {_norm_path(e["path"]) for e in entries}
        for lno, line in enumerate(etab_text.splitlines(), 1):
            parts = line.split()
            if not parts or not parts[0].startswith("/"):
                continue
            ep = _norm_path(_unescape_octal(parts[0]))
            if ep not in configured:
                fnd.append(finding("NFS-X003", ctx.display(ctx.path("/var/lib/nfs/etab")), lno,
                                   ep, line.strip()))
    return fnd
