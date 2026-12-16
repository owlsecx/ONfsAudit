from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import re

from .client_classification import classify_client
from .export_options import EXPORT_DEFAULTS, apply_options, parse_option_string
from .file_access import Context, _logical_lines, _strip_comment, _unescape_octal, read_text

# ═══════════════════════════════════════════════════════════════
# /etc/exports parser
# ═══════════════════════════════════════════════════════════════


_CLIENT_RE = re.compile(r"^(?P<host>[^()\s]*)(?:\((?P<opts>[^()]*)\))?$")

def _split_clients(rest: str) -> List[Tuple[str, Optional[str], bool, str]]:
    """Split the client part into (host, opts|None, space_before_paren, raw) tuples.

    Handles the classic 'host (rw)' bug: a '(' token preceded by whitespace becomes a
    world client.  Never raises; malformed fragments come back with host='\x00bad'.
    """
    out: List[Tuple[str, Optional[str], bool, str]] = []
    i, n = 0, len(rest)
    while i < n:
        if rest[i].isspace():
            i += 1; continue
        j = i
        host = ""
        while j < n and not rest[j].isspace() and rest[j] != "(":
            host += rest[j]; j += 1
        opts: Optional[str] = None
        space_bug = False
        if j < n and rest[j] == "(":
            k = rest.find(")", j)
            if k == -1:
                # unbalanced '(' — recover by assuming ')' at end of line, flag it
                out.append(("\x00bad", None, False, rest[i:] + "  [missing ')']"))
                out.append((_unescape_octal(host), rest[j + 1:], host == "", rest[i:]))
                break
            opts = rest[j + 1:k]
            j = k + 1
            if j < n and not rest[j].isspace():
                # junk glued after ')'
                m = j
                while m < n and not rest[m].isspace():
                    m += 1
                out.append(("\x00bad", None, False, rest[i:m]))
                i = m
                continue
        if host == "" and opts is not None:
            space_bug = True
        out.append((_unescape_octal(host), opts, space_bug, rest[i:j]))
        i = j
    return out

def _read_path_token(line: str) -> Tuple[str, str]:
    """Return (path, remainder) supporting "quoted paths" and octal escapes."""
    s = line.lstrip()
    if s.startswith('"'):
        end = s.find('"', 1)
        if end == -1:
            return s[1:], ""
        return s[1:end], s[end + 1:]
    m = re.match(r"(\S+)(.*)$", s)
    if not m:
        return "", ""
    p = m.group(1)
    rest = m.group(2)
    if "(" in p:  # '/srv(rw)' — path glued to options: world export
        k = p.index("(")
        rest = p[k:] + rest
        p = p[:k]
    return _unescape_octal(p), rest

def parse_exports(text: str, src: str = "/etc/exports") -> Dict[str, Any]:
    """Parse exports(5) text tolerant of malformed lines. Never raises."""
    entries: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    for lno, raw in _logical_lines(text or ""):
        try:
            line = _strip_comment(raw).strip()
            if not line:
                continue
            path, rest = _read_path_token(line)
            if not path or not (path.startswith("/") or path.startswith("gss/")):
                errors.append({"file": src, "line": lno, "raw": raw.strip(),
                               "error": "export path must be absolute"})
                continue
            rest = rest.strip()
            default_opts: List[Tuple[str, Optional[str]]] = []
            problems: List[str] = []
            if rest.startswith("-"):
                m = re.match(r"-(\S*)(.*)$", rest)
                if m:
                    default_opts, pr = parse_option_string(m.group(1))
                    problems += pr
                    rest = m.group(2).strip()
            entry: Dict[str, Any] = {"path": path.rstrip("/") or "/", "file": src, "line": lno,
                                     "raw": raw.strip(), "clients": [], "problems": problems,
                                     "default_opts": default_opts, "no_clients": False}
            base, unk_d, con_d, _ = apply_options(EXPORT_DEFAULTS, default_opts)
            parts = _split_clients(rest) if rest else []
            if not parts:
                entry["no_clients"] = True
                parts = [("", None, False, "")]
            for host, ostr, space_bug, craw in parts:
                if host == "\x00bad":
                    problems.append("unparseable client fragment: " + craw)
                    continue
                popts, pr = parse_option_string(ostr or "")
                problems += pr
                eff, unk, con, explicit = apply_options(base, popts)
                cinfo = classify_client(host)
                if cinfo["kind"] == "invalid":
                    problems.append("invalid client specification: " + host)
                entry["clients"].append({
                    "host": host or "*", "raw": craw, "options": popts, "effective": eff,
                    "unknown": unk + unk_d, "contradictions": con + con_d,
                    "explicit": sorted(explicit | {k for k, _ in default_opts}),
                    "space_bug": space_bug, "info": cinfo,
                })
            entries.append(entry)
        except Exception as e:  # defensive: tolerate anything
            errors.append({"file": src, "line": lno, "raw": raw.strip(),
                           "error": "parser exception: " + str(e)})
    return {"entries": entries, "errors": errors}

def load_exports(ctx: Context, explicit: Optional[str] = None) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Load /etc/exports (+ exports.d) or an explicit file. Returns (parsed, sources)."""
    sources: List[Dict[str, Any]] = []
    merged: Dict[str, Any] = {"entries": [], "errors": []}
    paths: List[Path] = []
    if explicit:
        paths.append(Path(explicit).expanduser())
    else:
        paths.append(ctx.path("/etc/exports"))
        d = ctx.path("/etc/exports.d")
        try:
            if d.is_dir():
                paths += sorted(p for p in d.iterdir() if p.name.endswith(".exports"))
        except OSError:
            pass
    for p in paths:
        text, status = read_text(p)
        disp = str(p) if explicit else ctx.display(p)
        sources.append({"kind": "exports", "path": disp, "status": status,
                        "lines": len(text.splitlines()) if text else 0})
        if text is None:
            continue
        r = parse_exports(text, disp)
        merged["entries"] += r["entries"]
        merged["errors"] += r["errors"]
    return merged, sources
