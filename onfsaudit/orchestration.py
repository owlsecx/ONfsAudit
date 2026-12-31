from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import sys
import time

from .identity_constants import __version__
from .client_classification import client_breadth_label
from .colour_design_system import no_color
from .crossfile_rules import audit_tree
from .export_rules import audit_exports, dedupe, path_class
from .exports_parser import load_exports
from .file_access import Context
from .finding_model import sev_at_least, sev_rank
from .fstab_mounts import load_fstab, local_mountpoints
from .fstab_rules import audit_fstab
from .idmapd_rules import audit_idmapd
from .ini_parser import load_ini
from .legacy_daemon import load_legacy
from .nfsconf_rules import audit_legacy, audit_nfsconf
from .rule_catalogue import finding, pass_finding
from .scoring import compute_score
from .ui_primitives import progress_bar, stamp

# ═══════════════════════════════════════════════════════════════
# Audit orchestration
# ═══════════════════════════════════════════════════════════════


def run_audit(root: Optional[str] = None, exports_file: Optional[str] = None,
              nfsconf_file: Optional[str] = None, idmapd_file: Optional[str] = None,
              fstab_file: Optional[str] = None, progress: bool = False) -> Dict[str, Any]:
    """Run every module and return a report dict. Read-only; never raises on bad input."""
    ctx = Context(root)
    t0 = time.time()
    steps = ["exports", "fstab", "nfs.conf", "legacy", "idmapd", "tree", "score"]
    sources: List[Dict[str, Any]] = []
    findings_: List[Dict[str, Any]] = []

    def _tick(i: int, label: str) -> None:
        if progress and not no_color():
            sys.stdout.write("\r" + progress_bar(i, len(steps), label=label.ljust(12)))
            sys.stdout.flush()

    _tick(0, "exports")
    exports, src_e = load_exports(ctx, exports_file)
    sources += src_e
    _tick(1, "fstab")
    fstab, src_f = load_fstab(ctx, fstab_file)
    sources.append(src_f)
    mps = local_mountpoints(fstab)
    findings_ += audit_exports(exports, mps)
    findings_ += audit_fstab(fstab)
    exports_present = bool(exports["entries"])
    uses_sys = any("sys" in c["effective"]["sec"] for e in exports["entries"] for c in e["clients"])
    _tick(2, "nfs.conf")
    nfs_ini, src_n = load_ini(ctx, "/etc/nfs.conf", nfsconf_file, "nfs.conf")
    sources.append(src_n)
    f_n, nsum = audit_nfsconf(nfs_ini, src_n, exports_present, uses_sys)
    findings_ += f_n
    _tick(3, "legacy")
    legacy_docs, src_l = ([], []) if (exports_file or nfsconf_file) and not root else load_legacy(ctx)
    sources += src_l
    f_l, lflags = audit_legacy(legacy_docs)
    findings_ += f_l
    if lflags["v2"]:
        nsum["vers2"] = True
    _tick(4, "idmapd")
    id_ini, src_i = load_ini(ctx, "/etc/idmapd.conf", idmapd_file, "idmapd")
    sources.append(src_i)
    uses_v4 = nsum.get("vers4", True) is not False or any(
        str(m["vers"] or "4").startswith("4") for m in fstab["mounts"])
    f_i, isum = audit_idmapd(id_ini, src_i, nsum.get("domain", ""),
                             (exports_present or bool(fstab["mounts"])) and uses_v4)
    findings_ += f_i
    _tick(5, "tree")
    if not (exports_file and not root):
        findings_ += audit_tree(ctx, exports, nsum)
    if not exports_present and not fstab["mounts"]:
        findings_.append(finding("NFS-X004", "", 0, "host", "no exports / NFS mounts"))
    findings_ = dedupe(findings_)
    findings_.sort(key=lambda f: (-sev_rank(f["severity"]), f["file"], f["line"], f["rule"]))
    _tick(6, "score")
    rep: Dict[str, Any] = {
        "tool": "ONfsAudit", "version": __version__, "generated": stamp(),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "root": str(ctx.root) if ctx.root else "", "mode": "tree" if ctx.is_tree else "live",
        "sources": sources, "exports": [_export_summary(e) for e in exports["entries"]],
        "parse_errors": exports["errors"], "fstab": fstab["mounts"], "nfsconf": nsum,
        "idmapd": isum, "findings": findings_,
    }
    rep["passes"] = derive_passes(rep)
    rep["score"] = compute_score(findings_)
    rep["elapsed"] = round(time.time() - t0, 3)
    if progress and not no_color():
        sys.stdout.write("\r" + progress_bar(len(steps), len(steps), label="done".ljust(12)) + "\n")
    return rep

def _export_summary(e: Dict[str, Any]) -> Dict[str, Any]:
    cl = []
    for c in e["clients"]:
        eff = c["effective"]
        cl.append({"host": c["host"], "kind": c["info"]["kind"],
                   "scope": client_breadth_label(c["info"]),
                   "rw": eff["rw"], "root_squash": eff["root_squash"],
                   "all_squash": eff["all_squash"], "secure": eff["secure"],
                   "sync": eff["sync"], "subtree_check": eff["subtree_check"],
                   "sec": eff["sec"], "fsid": eff.get("fsid"),
                   "crossmnt": eff["crossmnt"], "nohide": eff["nohide"],
                   "secure_locks": eff["secure_locks"],
                   "anonuid": eff.get("anonuid"), "anongid": eff.get("anongid"),
                   "options": ",".join(k if v is None else k + "=" + v for k, v in c["options"]),
                   "space_bug": c["space_bug"]})
    return {"path": e["path"], "file": e["file"], "line": e["line"], "raw": e["raw"],
            "class": path_class(e["path"]), "clients": cl}

def derive_passes(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Positive checks — for each export, note controls that are correctly in place."""
    out: List[Dict[str, Any]] = []
    bad_targets = {f["target"].split(" → ")[0] for f in rep["findings"]
                   if sev_at_least(f["severity"], "medium")}
    for e in rep["exports"]:
        if e["path"] in bad_targets:
            continue
        out.append(pass_finding("exports", "Export has no medium+ findings", e["file"], e["path"]))
    n = rep.get("nfsconf", {})
    if n.get("present") and not n.get("vers2") and not n.get("udp"):
        out.append(pass_finding("nfs.conf", "NFSv2 and UDP disabled"))
    if rep.get("idmapd", {}).get("domain"):
        out.append(pass_finding("idmapd", "idmapd Domain set: " + rep["idmapd"]["domain"]))
    for m in rep["fstab"]:
        o = m["options"]
        if "nosuid" in o and "nodev" in o and "soft" not in o:
            out.append(pass_finding("fstab", "Hardened NFS mount", m["file"], m["mount"]))
    return out
