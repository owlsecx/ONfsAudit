from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import subprocess
import sys

from .identity_constants import __version__
from .colour_design_system import C, color
from .config import CONFIG, _APP_DIR
from .export_options import _BOOL_OPTS, _VALUE_OPTS
from .export_rules import is_broad, path_class
from .report_formats import _FORMATS, render_format
from .ui_primitives import err, info, ok, stamp, warn

# ═══════════════════════════════════════════════════════════════
# Hardened exports generator
# ═══════════════════════════════════════════════════════════════


_DROP_OPTS = {"no_root_squash", "insecure", "insecure_locks", "no_auth_nlm", "async",
              "crossmnt", "nohide", "subtree_check", "no_all_squash"}

def harden_client(host: str, info_: Dict[str, Any], opts: List[Tuple[str, Optional[str]]],
                  path: str) -> Tuple[str, List[str]]:
    notes: List[str] = []
    h = host
    if info_["world"] or info_["kind"] == "wildcard" or (info_["kind"] == "cidr" and is_broad(info_)):
        notes.append("client '" + host + "' replaced with placeholder network — EDIT ME")
        h = "192.0.2.0/24"
    kept: List[str] = []
    rw = False
    sec_set = False
    for k, v in opts:
        if k in _DROP_OPTS:
            notes.append("removed " + k)
            continue
        if k not in _BOOL_OPTS and k not in _VALUE_OPTS:
            notes.append("dropped unknown option '" + k + "'")
            continue
        if k in ("rw", "ro"):
            rw = k == "rw"
            continue
        if k in ("root_squash", "sync", "secure", "no_subtree_check", "all_squash"):
            continue
        if k in ("anonuid", "anongid") and v is not None and v.strip() == "0":
            notes.append(k + "=0 → 65534")
            v = "65534"
        if k == "sec":
            fl = [x for x in (v or "").split(":") if x and x not in ("sys", "none", "unix", "null")]
            if not fl or "krb5p" not in fl:
                fl = ["krb5p"] + [x for x in fl if x != "krb5p"]
            v = ":".join(fl)
            sec_set = True
        kept.append(k if v is None else k + "=" + v)
    if path_class(path) in ("root", "system") and rw:
        notes.append("system path forced read-only")
        rw = False
    final = ["rw" if rw else "ro", "sync", "secure", "root_squash", "no_subtree_check"]
    if not sec_set:
        final.append("sec=krb5p")
        notes.append("added sec=krb5p (requires Kerberos)")
    final += kept
    return h + "(" + ",".join(final) + ")", notes

def generate_hardened_exports(rep_entries: Dict[str, Any]) -> str:
    """Rewrite parsed exports (from parse_exports) into a hardened exports file."""
    L = ["# /etc/exports — hardened by ONfsAudit " + __version__ + " (" + stamp() + ")",
         "# Review every line before deploying; apply with: exportfs -ra",
         "# Placeholders: 192.0.2.0/24 = replace with your trusted client network.", ""]
    for e in rep_entries["entries"]:
        pc = path_class(e["path"])
        L.append("# original (" + e["file"] + ":" + str(e["line"]) + "): " + e["raw"])
        if pc == "root":
            L.append("# REMOVED: exporting '/' is never safe.")
            L.append("")
            continue
        parts = []
        all_notes: List[str] = []
        for c in e["clients"]:
            if c["info"]["kind"] == "invalid":
                all_notes.append("dropped invalid client '" + c["host"] + "'")
                continue
            spec, notes = harden_client(c["host"], c["info"], list(e["default_opts"]) + list(c["options"]), e["path"])
            if spec not in parts:
                parts.append(spec)
            all_notes += notes
        for n in sorted(set(all_notes)):
            L.append("#   - " + n)
        if not parts:
            L.append("# REMOVED: " + e["path"] + " has no valid clients")
            L.append("")
            continue
        p = e["path"]
        if " " in p or "\t" in p:
            p = '"' + p + '"'
        L.append(p + "  " + "  ".join(parts))
        L.append("")
    if not rep_entries["entries"]:
        L.append("# (no exports found)")
    return "\n".join(L) + "\n"

def recommended_nfs_conf() -> str:
    return "\n".join([
        "# /etc/nfs.conf — hardened baseline (ONfsAudit)",
        "[nfsd]",
        "vers2=n", "vers3=n", "vers4=y", "vers4.0=n", "vers4.1=y", "vers4.2=y",
        "udp=n", "tcp=y", "rdma=n",
        "# host=10.0.0.10",
        "",
        "[mountd]", "port=20048", "manage-gids=y", "",
        "[statd]", "port=32765", "outgoing-port=32766", "",
        "[lockd]", "port=32803", "udp-port=32769", "",
        "[nfsidmap]", "# Domain = nfs.example.internal", "",
    ]) + "\n"

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_export(rep: Dict[str, Any], label: str = "") -> None:
    """Format picker → save chooser."""
    if not rep:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  Markdown")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    print(f"  {color('[4]', C.GREEN)}  CSV")
    print(f"  {color('[5]', C.GREEN)}  SARIF 2.1.0")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    key = {"1": "txt", "2": "md", "3": "json", "4": "csv", "5": "sarif"}.get(fmt, "txt")
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "onfsaudit-" + (label or "report") + "-" + ts
    data = render_format(rep, key, CONFIG.get("min_severity", "info"))
    offer_save(data, base + _FORMATS[key][1], ask_first=False)

def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")
