from __future__ import annotations

from .accepted import accepted_text
from typing import Any, Dict, List, Optional

from .colour_design_system import C, color
from .config import CONFIG
from .finding_model import MITRE, SEVERITIES, _SEV_COLOR, sev_label
from .rule_catalogue import CATEGORY_NAMES
from .scoring import _GRADE_COLOR, filter_findings, score_bar
from .ui_primitives import info, ok, print_header, section, table, wrap_print

# ═══════════════════════════════════════════════════════════════
# Terminal rendering
# ═══════════════════════════════════════════════════════════════


def _loc(f: Dict[str, Any]) -> str:
    if not f["file"]:
        return ""
    return f["file"] + (":" + str(f["line"]) if f["line"] else "")

def render_findings(fnd: List[Dict[str, Any]], min_sev: str = "info", verbose: bool = True) -> None:
    shown = filter_findings(fnd, min_sev)
    if not shown:
        ok("No findings at or above '" + min_sev + "'.")
        return
    by_cat: Dict[str, List[Dict[str, Any]]] = {}
    for f in shown:
        by_cat.setdefault(f["category"], []).append(f)
    for cat in ("exports", "nfs.conf", "idmapd", "fstab", "tree"):
        items = by_cat.get(cat)
        if not items:
            continue
        section(CATEGORY_NAMES.get(cat, cat) + "  (" + str(len(items)) + ")")
        for f in items:
            print("  │ " + sev_label(f["severity"]) + " " + color(f["rule"], C.DIM) + "  "
                  + color(f["title"], C.WHITE + C.BOLD))
            meta = []
            if f["target"]:
                meta.append(color("target: ", C.DIM) + color(f["target"], C.CYAN))
            if _loc(f):
                meta.append(color("at: ", C.DIM) + _loc(f))
            if meta:
                print("  │            " + "   ".join(meta))
            if verbose:
                if f["evidence"]:
                    print("  │            " + color("evidence: ", C.DIM) + color(f["evidence"][:110], C.YELLOW))
                wrap_print(f["detail"], indent=15)
                print("  │            " + color("fix: ", C.GREEN) + color(f["remediation"][:200], C.WHITE))
                print("  │            " + color(f["cwe"] + " · " + f["mitre"] + " "
                                             + MITRE.get(f["mitre"], ""), C.DIM))
        print(color("  └" + "─" * 40, C.DIM))

def render_score(rep: Dict[str, Any]) -> None:
    sc = rep["score"]
    section("Risk Score")
    g = sc["grade"]
    print("  │ Grade  " + color(" " + g + " ", _GRADE_COLOR.get(g, C.WHITE) + C.BOLD)
          + "   Score " + score_bar(sc["score"]) + " " + color(str(sc["score"]) + "/100", C.BOLD))
    cnt = sc["counts"]
    parts = []
    for s in SEVERITIES[:-1]:
        parts.append(color(s + "=" + str(cnt.get(s, 0)), _SEV_COLOR[s]))
    print("  │ " + "  ".join(parts))

def render_sources(rep: Dict[str, Any]) -> None:
    section("Sources")
    rows = []
    for s in rep["sources"]:
        st = s["status"]
        clr = C.GREEN if st == "ok" else (C.DIM if st == "missing" else C.ORANGE)
        rows.append([s["kind"], s["path"], color(st, clr), str(s["lines"])])
    table(["Kind", "Path", "Status", "Lines"], rows, max_col=60)

def render_exports_table(rep: Dict[str, Any]) -> None:
    section("Export Inventory")
    if not rep["exports"]:
        info("No exports defined.")
        return
    rows = []
    for e in rep["exports"]:
        for c in e["clients"]:
            scope = c["scope"]
            sc_clr = C.RED if scope == "WORLD" else (C.ORANGE if c["kind"] in ("wildcard", "cidr") else C.WHITE)
            rows.append([
                e["path"], color(c["host"], sc_clr), scope,
                color("rw", C.ORANGE) if c["rw"] else "ro",
                color("NO", C.RED + C.BOLD) if not c["root_squash"] else color("yes", C.GREEN),
                "all" if c["all_squash"] else "-",
                color(":".join(c["sec"]), C.GREEN if any(s.startswith("krb5") for s in c["sec"]) else C.ORANGE),
                color("insecure", C.RED) if not c["secure"] else "secure",
            ])
    table(["Path", "Client", "Scope", "Mode", "RootSq", "AllSq", "Sec", "Ports"], rows, max_col=30)

def render_fstab_table(rep: Dict[str, Any]) -> None:
    if not rep["fstab"]:
        return
    section("NFS Client Mounts (fstab)")
    rows = []
    for m in rep["fstab"]:
        o = m["options"]
        rows.append([m["device"], m["mount"], str(m["vers"] or "auto"),
                     color("soft", C.ORANGE) if "soft" in o else "hard",
                     color("nolock", C.ORANGE) if "nolock" in o else "lock",
                     "yes" if "nosuid" in o else color("no", C.ORANGE),
                     str(o.get("sec") or "sys")])
    table(["Device", "Mount", "Vers", "Mode", "Lock", "nosuid", "Sec"], rows, max_col=36)

def render_daemon(rep: Dict[str, Any]) -> None:
    n = rep.get("nfsconf", {})
    i = rep.get("idmapd", {})
    section("Server Daemon & ID Mapping")
    def yn(v: Any) -> str:
        if v is None:
            return color("default", C.DIM)
        return color("enabled", C.ORANGE) if v else color("disabled", C.GREEN)
    if n.get("present"):
        print("  │ NFSv2 " + yn(n.get("vers2")) + "   NFSv3 " + yn(n.get("vers3")) + "   NFSv4 "
              + yn(n.get("vers4")) + "   v4.0 " + yn(n.get("vers4.0")) + "   UDP " + yn(n.get("udp")))
        print("  │ nfsd host: " + color(n.get("host") or "(all interfaces)", C.CYAN)
              + "   threads: " + color(str(n.get("threads") or "default"), C.CYAN))
    else:
        print("  │ " + color("nfs.conf not present — distribution defaults apply", C.DIM))
    if i.get("present"):
        print("  │ idmapd Domain: " + color(i.get("domain") or "(unset)", C.CYAN)
              + "   Method: " + color(str(i.get("method")), C.CYAN))

def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen = set()
    out = []
    for f in rep["findings"]:
        if f["severity"] in ("info", "pass") or f["rule"] in seen:
            continue
        seen.add(f["rule"])
        out.append(f)
        if len(out) >= n:
            break
    return out

def render_report(rep: Dict[str, Any], min_sev: Optional[str] = None, verbose: bool = True) -> None:
    ms = min_sev or CONFIG.get("min_severity", "info")
    print_header("ONfsAudit Report — " + (rep["root"] or "live system") + "  (" + rep["generated"] + ")")
    render_sources(rep)
    render_exports_table(rep)
    render_fstab_table(rep)
    render_daemon(rep)
    render_findings(rep["findings"], ms, verbose)
    if CONFIG.get("show_pass", True) and rep.get("passes"):
        section("Passed Checks")
        for p in rep["passes"]:
            print("  │ " + sev_label("pass") + " " + p["title"]
                  + (color("  " + p["target"], C.DIM) if p["target"] else ""))
    render_score(rep)
    top = top_actions(rep)
    if top:
        section("Top Priority Fixes")
        for i, x in enumerate(top, 1):
            print("  │ " + str(i) + ". " + sev_label(x["severity"]) + " " + x["title"])
            print("  │      " + color(x["remediation"], C.DIM))
    print()
    print(accepted_text(rep), end="")
