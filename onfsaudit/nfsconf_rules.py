from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import re

from .ini_parser import ini_get, to_bool
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# nfs.conf / legacy rules
# ═══════════════════════════════════════════════════════════════


def _ini_bool(ini: Dict[str, Any], sec: str, key: str, default: Optional[bool]) -> Tuple[Optional[bool], str, int]:
    v = ini_get(ini, sec, key)
    if v is None:
        return default, "", 0
    b = to_bool(v[0])
    return (default if b is None else b), v[1], v[2]

def audit_nfsconf(ini: Optional[Dict[str, Any]], src: Dict[str, Any],
                  exports_present: bool, uses_sys: bool) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    fnd: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {"present": ini is not None}
    if ini is None:
        if exports_present:
            fnd.append(finding("NFS-C009", src["path"], 0, src["path"], src["status"]))
        return fnd, summary
    path = src["path"]
    for er in ini["errors"]:
        fnd.append(finding("NFS-C011", er["file"], er["line"], "", er["raw"], er["error"]))
    v2, f2, l2 = _ini_bool(ini, "nfsd", "vers2", False)
    v3, f3, l3 = _ini_bool(ini, "nfsd", "vers3", True)
    v4, f4, l4 = _ini_bool(ini, "nfsd", "vers4", True)
    v40, f40, l40 = _ini_bool(ini, "nfsd", "vers4.0", True)
    udp, fu, lu = _ini_bool(ini, "nfsd", "udp", False)
    rdma, fr, lr = _ini_bool(ini, "nfsd", "rdma", False)
    summary.update({"vers2": v2, "vers3": v3, "vers4": v4, "vers4.0": v40, "udp": udp, "rdma": rdma})
    if v2:
        fnd.append(finding("NFS-C001", f2 or path, l2, "[nfsd] vers2", "vers2=y"))
    if v3 and exports_present:
        fnd.append(finding("NFS-C002", f3 or path, l3, "[nfsd] vers3",
                           "vers3=y" if f3 else "vers3 (default: enabled)",
                           severity="low" if f3 else "info"))
    if v4 and v40 and exports_present:
        fnd.append(finding("NFS-C007", f40 or path, l40, "[nfsd] vers4.0",
                           "vers4.0=y" if f40 else "vers4.0 (default: enabled)",
                           severity="low" if f40 else "info"))
    if udp:
        fnd.append(finding("NFS-C003", fu or path, lu, "[nfsd] udp", "udp=y"))
    if rdma:
        fnd.append(finding("NFS-C008", fr or path, lr, "[nfsd] rdma", "rdma=y"))
    host = ini_get(ini, "nfsd", "host")
    summary["host"] = host[0] if host else ""
    if exports_present and not host:
        fnd.append(finding("NFS-C006", path, 0, "[nfsd] host", "host= not set"))
    if exports_present and v3:
        if not ini_get(ini, "mountd", "port"):
            fnd.append(finding("NFS-C004", path, 0, "[mountd] port", "port= not set"))
        if not ini_get(ini, "statd", "port") or not ini_get(ini, "lockd", "port"):
            fnd.append(finding("NFS-C005", path, 0, "[statd]/[lockd] port", "port= not set"))
    mg = ini_get(ini, "mountd", "manage-gids")
    if exports_present and uses_sys and mg is not None and to_bool(mg[0]) is False:
        fnd.append(finding("NFS-C010", mg[1], mg[2], "[mountd] manage-gids", "manage-gids=" + mg[0]))
    dom = ini_get(ini, "nfsidmap", "domain") or ini_get(ini, "general", "domain")
    summary["domain"] = dom[0] if dom else ""
    threads = ini_get(ini, "nfsd", "threads")
    summary["threads"] = threads[0] if threads else ""
    return fnd, summary

def audit_legacy(docs: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], Dict[str, bool]]:
    fnd: List[Dict[str, Any]] = []
    flags = {"v2": False, "udp": False}
    for d in docs:
        for var, (val, lno) in d["vars"].items():
            if var not in ("RPCNFSDOPTS", "RPCNFSDARGS", "RPCMOUNTDOPTS", "RPCMOUNTDARGS",
                           "RPCNFSDCOUNT", "MOUNTD_NFS_V2", "MOUNTD_NFS_V3", "STATDARG",
                           "RPCSVCGSSDOPTS", "NEED_SVCGSSD", "NEED_GSSD"):
                continue
            low = " " + val.lower() + " "
            if re.search(r"(-v|--nfs-version)[ =]?2\b", low) or (var == "MOUNTD_NFS_V2" and to_bool(val)):
                flags["v2"] = True
                fnd.append(finding("NFS-C001", d["file"], lno, var, var + "=" + val,
                                   "Legacy daemon arguments enable NFSv2."))
            if re.search(r"(^|\s)(-u|--udp)(\s|$)", low):
                flags["udp"] = True
                fnd.append(finding("NFS-C003", d["file"], lno, var, var + "=" + val))
            if re.search(r"(-n|--no-nfs-version)[ =]?4", low):
                fnd.append(finding("NFS-X005", d["file"], lno, var, var + "=" + val,
                                   "NFSv4 is disabled, forcing clients onto NFSv3 / AUTH_SYS."))
            if var in ("RPCMOUNTDOPTS", "RPCMOUNTDARGS") and "--no-tcp" in low:
                fnd.append(finding("NFS-X005", d["file"], lno, var, var + "=" + val,
                                   "mountd restricted to UDP."))
            if var == "NEED_SVCGSSD" and to_bool(val) is False:
                d.setdefault("svcgssd_off", lno)
    return fnd, flags
