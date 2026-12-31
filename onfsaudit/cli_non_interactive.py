from __future__ import annotations

from .recognise import why_unknown
from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
from .colour_design_system import _strip_ansi
import io
import contextlib
from pathlib import Path
from typing import List, Optional
import argparse
import json
import sys

from .identity_constants import __version__
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .demo_selftest import run_demo
from .exports_parser import load_exports
from .file_access import Context
from .finding_model import SEVERITIES, sev_at_least
from .hardened_exports import generate_hardened_exports, recommended_nfs_conf
from .interactive_modules import analyze_line, explain_rule, list_rules_text
from .orchestration import run_audit
from .rendering import render_findings, render_report
from .report_formats import _FORMATS, render_format
from .scoring import filter_findings

# ═══════════════════════════════════════════════════════════════
# CLI mode
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  ONfsAudit --scan                              audit live /etc (read-only)
  ONfsAudit --root ./collected/nas01 --scan     audit a collected filesystem tree
  ONfsAudit --exports exports.txt               audit a single exports file
  ONfsAudit --scan --format sarif -o nfs.sarif  SARIF for CI / code scanning
  ONfsAudit --scan --min-severity medium --fail-on high
  ONfsAudit --check-line '/srv *(rw,no_root_squash)'
  ONfsAudit --exports /etc/exports --harden     print hardened exports proposal
  ONfsAudit --list-rules | --explain NFS-E010
  ONfsAudit --root ./collected -o report.html --accept accepted.json
  ONfsAudit --root ./collected --baseline old.json
  ONfsAudit --demo                              built-in self-test (exit 3 on miss)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _set_no_color() -> None:
    set_no_color(True)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ONfsAudit", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="ONfsAudit — offline NFS export / share configuration auditor (read-only)")
    parser.add_argument("--root", metavar="DIR", help="collected filesystem tree to audit instead of /")
    parser.add_argument("--exports", metavar="FILE", help="exports file (default <root>/etc/exports + exports.d)")
    parser.add_argument("--nfs-conf", metavar="FILE", help="nfs.conf file (default <root>/etc/nfs.conf)")
    parser.add_argument("--idmapd", metavar="FILE", help="idmapd.conf file (default <root>/etc/idmapd.conf)")
    parser.add_argument("--fstab", metavar="FILE", help="fstab file (default <root>/etc/fstab)")
    parser.add_argument("--scan", action="store_true", help="run the full audit")
    parser.add_argument("--check-line", metavar="LINE", help="analyse a single exports line")
    parser.add_argument("--harden", action="store_true", help="print a hardened exports proposal")
    parser.add_argument("--min-severity", choices=SEVERITIES[:-1], help="hide findings below this severity")
    parser.add_argument("--fail-on", choices=SEVERITIES[:-1], help="exit 2 if any finding ≥ this severity")
    parser.add_argument("--format", choices=list(_FORMATS), help="output format (txt|md|json|csv|sarif)")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    parser.add_argument("--list-rules", action="store_true", help="list all rules")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="terse console output")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version=f"ONfsAudit {__version__} — Professional Edition")
    args = parser.parse_args(argv)

    if args.no_color:
        _set_no_color()
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    if min_sev not in SEVERITIES:
        min_sev = "info"
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = "json" if args.json else ("sarif" if args.sarif else args.format or (by_name if by_name in _FORMATS else None))
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt or "txt", args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)

    if args.list_rules:
        return _emit(list_rules_text(), args.output)
    if args.explain:
        t = explain_rule(args.explain)
        if not t:
            print("[ERROR] unknown rule: " + args.explain, file=sys.stderr); return 1
        return _emit(t, args.output)
    if args.demo:
        if not args.output:
            return run_demo(verbose=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(verbose=True)
        return _emit(_strip_ansi(buf.getvalue()), args.output) or rc

    if args.check_line:
        res = analyze_line(args.check_line)
        if fmt == "json":
            rc = _emit(json.dumps({"line": args.check_line, "findings": filter_findings(res["findings"], min_sev)},
                                  indent=2), args.output)
        else:
            render_findings(res["findings"], min_sev, not args.quiet)
            rc = 0
        if args.fail_on and any(sev_at_least(f["severity"], args.fail_on) for f in res["findings"]):
            return 2
        return rc

    if args.root and not Path(args.root).expanduser().is_dir():
        print("[ERROR] --root is not a directory: " + args.root, file=sys.stderr); return 1
    for label, val in (("--exports", args.exports), ("--nfs-conf", args.nfs_conf),
                       ("--idmapd", args.idmapd), ("--fstab", args.fstab)):
        if val and not Path(val).expanduser().exists():
            print("[ERROR] " + label + " file not found: " + val, file=sys.stderr); return 1

    if args.harden:
        parsed, _ = load_exports(Context(args.root), args.exports)
        return _emit(generate_hardened_exports(parsed) + "\n" + recommended_nfs_conf(), args.output)

    if not (args.scan or args.root or args.exports or args.nfs_conf or args.fstab or args.idmapd):
        parser.print_help()
        return 0

    skipped = []
    for name in ("exports", "nfs_conf", "idmapd", "fstab"):
        why = why_unknown(Path(getattr(args, name)).expanduser()) if getattr(args, name) else ""
        if why:
            print(f"[ERROR] not graded: {getattr(args, name)} ({why})", file=sys.stderr)
            skipped.append(name)
    if skipped and (args.root or args.scan or len(skipped) == sum(
            1 for name in ("exports", "nfs_conf", "idmapd", "fstab") if getattr(args, name))):
        return 1
    for name in skipped:
        setattr(args, name, None)
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    rep = run_audit(root=args.root, exports_file=args.exports, nfsconf_file=args.nfs_conf,
                    idmapd_file=args.idmapd, fstab_file=args.fstab,
                    progress=sys.stdout.isatty() and not fmt and not args.output)
    if not any(s["status"] == "ok" for s in rep["sources"]):
        print("[ERROR] nothing to audit: no NFS configuration found", file=sys.stderr)
        return 1
    if accepted:
        rep = apply_accepted(rep, accepted)
    rep["min_severity"] = min_sev
    if args.baseline:
        try:
            diff = compare_reports(read_report(args.baseline), rep)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt or "txt", args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    rc = 1 if skipped else 0
    if fmt or args.output:
        rc = _emit(render_format(rep, fmt or CONFIG.get("default_format", "txt"), min_sev), args.output) or rc
    elif args.quiet:
        sc = rep["score"]
        print("ONfsAudit grade " + sc["grade"] + " score " + str(sc["score"]) + " findings "
              + ", ".join(s + "=" + str(sc["counts"].get(s, 0)) for s in SEVERITIES[:-1]))
        for f in filter_findings(rep["findings"], min_sev):
            print("  [" + f["severity"].upper() + "] " + f["rule"] + " " + f["title"]
                  + ((" — " + f["target"]) if f["target"] else ""))
    else:
        render_report(rep, min_sev, verbose=True)
    if args.fail_on and any(sev_at_least(f["severity"], args.fail_on) for f in rep["findings"]):
        print("[FAIL] findings at or above '" + args.fail_on + "' present", file=sys.stderr)
        return 2
    return rc
