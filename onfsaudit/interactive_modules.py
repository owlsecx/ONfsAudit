from __future__ import annotations

from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .recognise import why_unknown
from .accepted import load_accepted
from .accepted import apply_accepted
from pathlib import Path
from typing import Any, Dict, Optional
import concurrent.futures as cf
import os
import sys
import tempfile
import textwrap
import time

from .identity_constants import __author__, __license__, __version__, __website__
from .client_classification import client_breadth_label
from .colour_design_system import C, color, no_color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import run_demo
from .export_options import EXPORT_DEFAULTS, OPTION_HELP, _BOOL_OPTS
from .export_rules import audit_exports, path_class
from .exports_parser import load_exports, parse_exports
from .file_access import Context, read_text
from .finding_model import CWE, MITRE, SEVERITIES, sev_label
from .hardened_exports import generate_hardened_exports, offer_clipboard, offer_export, offer_save, recommended_nfs_conf
from .orchestration import run_audit
from .rendering import render_daemon, render_exports_table, render_findings, render_fstab_table, render_report
from .report_formats import _FORMATS, report_to_txt
from .rule_catalogue import CATEGORY_NAMES, RULES
from .scoring import compute_score, score_bar
from .ui_primitives import ask, err, hint, info, ok, print_header, section, table

# ═══════════════════════════════════════════════════════════════
# Interactive modules
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {"report": None, "parsed": None}

def _run_with_spinner(**kw: Any) -> Dict[str, Any]:
    info("Auditing NFS configuration (read-only) ...")
    t0 = time.time()
    with cf.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(run_audit, **kw)
        frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        i = 0
        while not fut.done():
            if not no_color():
                sys.stdout.write(f"\r  {color(frames[i % len(frames)], C.CYAN)} "
                                 f"{color(f'working… {time.time()-t0:4.1f}s', C.DIM)}")
                sys.stdout.flush()
            i += 1
            time.sleep(0.1)
        if not no_color():
            sys.stdout.write("\r" + " " * 40 + "\r")
        rep = fut.result()
    return rep

def _remember(rep: Dict[str, Any], **kw: Any) -> None:
    _LAST["report"] = rep
    root = kw.get("root")
    try:
        _LAST["parsed"] = load_exports(Context(root), kw.get("exports_file"))[0]
    except Exception:
        _LAST["parsed"] = None

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def _after(rep: Dict[str, Any], label: str) -> None:
    offer_export(rep, label)
    offer_clipboard(report_to_txt(rep, CONFIG.get("min_severity", "info")))

def _ask_existing_path(prompt: str, want_dir: bool = False, default: str = "") -> Optional[str]:
    p = ask(prompt, default).strip().strip("'\"")
    if not p:
        return None
    pp = Path(p).expanduser()
    if want_dir and not pp.is_dir():
        err("Not a directory: " + str(pp)); return None
    if not want_dir and not pp.exists():
        err("File not found: " + str(pp)); return None
    return str(pp)

def module_live() -> None:
    print_header("Audit Live System (/etc)")
    info("Reads /etc/exports, /etc/exports.d, /etc/nfs.conf, /etc/idmapd.conf, /etc/fstab.")
    hint("Nothing is mounted, executed or modified.")
    kw: Dict[str, Any] = {}
    rep = _without_accepted(_run_with_spinner(**kw))
    if not any(s["status"] == "ok" for s in rep["sources"]):
        err("Nothing to audit: no NFS configuration found.")
        return
    _remember(rep, **kw)
    render_report(rep)
    _after(rep, "live")

def module_tree() -> None:
    print_header("Audit Collected Root Tree")
    info("Point at a directory that mirrors a host's filesystem (e.g. ./collected/srv01).")
    root = _ask_existing_path("Root directory", want_dir=True)
    if not root:
        return
    kw = {"root": root}
    rep = _without_accepted(_run_with_spinner(**kw))
    if not any(s["status"] == "ok" for s in rep["sources"]):
        err("Nothing to audit: no NFS configuration found.")
        return
    _remember(rep, **kw)
    render_report(rep)
    _after(rep, Path(root).name or "tree")

def module_files() -> None:
    print_header("Audit Specific Files")
    hint("Leave a prompt empty to skip that file.")
    ex = _ask_existing_path("exports file", default="")
    nc = _ask_existing_path("nfs.conf file", default="")
    im = _ask_existing_path("idmapd.conf file", default="")
    fs = _ask_existing_path("fstab file", default="")
    if not any((ex, nc, im, fs)):
        err("No files selected."); return
    for path in filter(None, (ex, nc, im, fs)):
        why = why_unknown(path)
        if why:
            err(f"Not graded: {path} ({why})")
            return
    tmp_empty = None
    kw: Dict[str, Any] = {"exports_file": ex, "nfsconf_file": nc, "idmapd_file": im, "fstab_file": fs}
    if not ex or not fs or not nc or not im:
        tmp_empty = tempfile.NamedTemporaryFile("w", delete=False, prefix="onfs-empty-")
        tmp_empty.close()
        for k in ("exports_file", "nfsconf_file", "idmapd_file", "fstab_file"):
            if not kw[k]:
                kw[k] = tmp_empty.name
    try:
        rep = _run_with_spinner(**kw)
    finally:
        if tmp_empty:
            try:
                os.unlink(tmp_empty.name)
            except OSError:
                pass
    rep["sources"] = [s for s in rep["sources"] if not s["path"].startswith(tempfile.gettempdir() + "/onfs-empty-")]
    rep = _without_accepted(rep)
    _remember(rep, **{"exports_file": ex} if ex else {})
    render_report(rep)
    _after(rep, "files")

def analyze_line(line: str) -> Dict[str, Any]:
    parsed = parse_exports(line, "<input>")
    fnd = audit_exports(parsed, ["/"])
    return {"parsed": parsed, "findings": fnd}

def module_line() -> None:
    print_header("Analyse a Single Export Line")
    info("Example: /srv/data 10.1.0.0/16(rw,no_root_squash,insecure)")
    line = ask("Export line")
    if not line:
        return
    res = analyze_line(line)
    p = res["parsed"]
    if p["entries"]:
        e = p["entries"][0]
        section("Parsed")
        print("  │ path: " + color(e["path"], C.CYAN) + "   class: " + path_class(e["path"]))
        for c in e["clients"]:
            eff = c["effective"]
            print("  │ client " + color(c["host"], C.CYAN) + " [" + client_breadth_label(c["info"]) + "]"
                  + ("  " + color("SPACE-BUG → WORLD", C.RED + C.BOLD) if c["space_bug"] else ""))
            print("  │     effective: " + ("rw" if eff["rw"] else "ro") + ", "
                  + ("root_squash" if eff["root_squash"] else "no_root_squash") + ", "
                  + ("all_squash" if eff["all_squash"] else "no_all_squash") + ", "
                  + ("secure" if eff["secure"] else "insecure") + ", "
                  + ("sync" if eff["sync"] else "async") + ", sec=" + ":".join(eff["sec"]))
    render_findings(res["findings"], "info", True)
    sc = compute_score(res["findings"])
    print("  │ line score: " + score_bar(sc["score"]) + " " + str(sc["score"]) + "/100  grade " + sc["grade"])
    if p["entries"]:
        section("Hardened version")
        print("  " + color(generate_hardened_exports(p).strip().splitlines()[-1], C.GREEN))

def module_inventory() -> None:
    print_header("Export & Mount Inventory")
    rep = _LAST.get("report")
    if not rep:
        info("No previous audit — running live audit first.")
        rep = _run_with_spinner()
        _remember(rep)
    render_exports_table(rep)
    render_fstab_table(rep)
    render_daemon(rep)

def module_harden() -> None:
    print_header("Hardened Exports Generator")
    parsed = _LAST.get("parsed")
    if not parsed:
        src = ask("exports file to harden", "/etc/exports")
        text, status = read_text(Path(src).expanduser())
        if text is None:
            err("Cannot read " + src + ": " + status); return
        parsed = parse_exports(text, src)
    out = generate_hardened_exports(parsed)
    section("Proposed /etc/exports")
    for ln in out.splitlines():
        print("  " + (color(ln, C.DIM) if ln.startswith("#") else color(ln, C.GREEN)))
    section("Recommended /etc/nfs.conf baseline")
    for ln in recommended_nfs_conf().splitlines():
        print("  " + color(ln, C.CYAN))
    hint("Proposals only — ONfsAudit never writes to system files.")
    offer_save(out + "\n" + recommended_nfs_conf(), "exports.hardened")
    offer_clipboard(out)

def list_rules_text() -> str:
    L = []
    for rid, r in RULES.items():
        L.append(rid.ljust(9) + " " + r["severity"].ljust(8) + " " + r["category"].ljust(8) + " "
                 + r["cwe"].ljust(9) + " " + r["mitre"].ljust(10) + " " + r["title"])
    return "\n".join(L)

def explain_rule(rid: str) -> Optional[str]:
    r = RULES.get(rid.upper())
    if not r:
        return None
    return "\n".join([
        r["id"] + " — " + r["title"],
        "Severity : " + r["severity"] + "   Category: " + r["category"],
        "CWE      : " + r["cwe"] + " " + CWE.get(r["cwe"], ""),
        "MITRE    : " + r["mitre"] + " " + MITRE.get(r["mitre"], ""),
        "", "Why:", textwrap.fill(r["rationale"], 76), "", "Fix:", textwrap.fill(r["remediation"], 76),
    ])

def module_rules() -> None:
    print_header("Rule Catalogue (" + str(len(RULES)) + " rules)")
    rows = []
    for rid, r in RULES.items():
        rows.append([rid, sev_label(r["severity"]), r["category"], r["cwe"], r["mitre"], r["title"]])
    table(["Rule", "Severity", "Area", "CWE", "MITRE", "Title"], rows, max_col=52)
    print()
    rid = ask("Explain a rule (ID, Enter to skip)").strip()
    if rid:
        t = explain_rule(rid)
        if t:
            print()
            for ln in t.splitlines():
                print("  " + ln)
        else:
            err("Unknown rule " + rid)

def module_options() -> None:
    print_header("exports(5) Option Reference")
    risky = {"no_root_squash", "insecure", "insecure_locks", "async", "crossmnt", "nohide",
             "no_all_squash", "rw", "subtree_check"}
    rows = []
    for k in sorted(OPTION_HELP):
        rows.append([color(k, C.ORANGE if k in risky else C.CYAN),
                     str(EXPORT_DEFAULTS.get(_BOOL_OPTS.get(k, (k, None))[0], "")), OPTION_HELP[k]])
    table(["Option", "Default", "Meaning"], rows, max_col=80)

def module_demo() -> None:
    rc = run_demo(True)
    if rc == 0:
        ok("Self-test passed.")
    else:
        err("Self-test failed (exit code 3 in CLI mode).")

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of ONfsAudit; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "onfsaudit-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 32:
                        raise ValueError("prefix must be 1–32")
                elif k == "min_severity":
                    if v.lower() not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v.lower()
                elif k == "default_format":
                    if v.lower() not in _FORMATS:
                        raise ValueError("one of " + ", ".join(_FORMATS))
                    nv = v.lower()
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About ONfsAudit")
    print()
    info(f"Version : {__version__}  — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Coverage")
    cats: Dict[str, int] = {}
    for r in RULES.values():
        cats[r["category"]] = cats.get(r["category"], 0) + 1
    for cat, n in cats.items():
        print(f"  │ {CATEGORY_NAMES.get(cat, cat):<32} {color('■' * n, C.CYAN)} {n}")
    print()
    hint("Offline & read-only: parses configuration text, never mounts or probes hosts.")
    hint("Primary ATT&CK mapping: T1135 Network Share Discovery / T1039 share data abuse.")
    hint("Audit only systems you own or are authorized to assess.")
