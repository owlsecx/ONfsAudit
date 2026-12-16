from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import glob
import re

from .config import CONFIG
from .file_access import Context, read_text

# ═══════════════════════════════════════════════════════════════
# INI-style parser (nfs.conf, idmapd.conf)
# ═══════════════════════════════════════════════════════════════


_TRUE = {"y", "yes", "true", "1", "on", "t"}
_FALSE = {"n", "no", "false", "0", "off", "f"}

def to_bool(v: Optional[str]) -> Optional[bool]:
    if v is None:
        return None
    s = str(v).strip().strip('"').lower()
    if s in _TRUE:
        return True
    if s in _FALSE:
        return False
    return None

def parse_ini(text: str, src: str, ctx: Optional[Context] = None, depth: int = 0,
              case_keys: bool = False) -> Dict[str, Any]:
    """Parse nfs.conf-style INI. Sections lower-cased; supports 'include = [-]file'."""
    data: Dict[str, Dict[str, Tuple[str, str, int]]] = {}
    errors: List[Dict[str, Any]] = []
    includes: List[str] = []
    section_ = "general"
    for lno, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        m = re.match(r"^\[\s*([^\]]+?)\s*\]\s*(?:[#;].*)?$", line)
        if m:
            section_ = m.group(1).lower()
            data.setdefault(section_, {})
            continue
        if "=" not in line:
            errors.append({"file": src, "line": lno, "raw": line, "error": "no '=' in line"})
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = re.split(r"\s+[#;]", v.strip(), maxsplit=1)[0].strip().strip('"')
        if not k:
            errors.append({"file": src, "line": lno, "raw": line, "error": "empty key"})
            continue
        key = k if case_keys else k.lower()
        if key.lower() == "include" and ctx is not None and depth < 4 and CONFIG.get("follow_includes", True):
            optional = v.startswith("-")
            target = v.lstrip("-").strip()
            includes.append(target)
            for inc in sorted(glob.glob(str(ctx.path(target)))) or []:
                t2, st = read_text(Path(inc))
                if t2 is not None:
                    sub = parse_ini(t2, ctx.display(Path(inc)), ctx, depth + 1, case_keys)
                    for s2, kv in sub["data"].items():
                        data.setdefault(s2, {}).update(kv)
                    errors += sub["errors"]
            if not glob.glob(str(ctx.path(target))) and not optional:
                errors.append({"file": src, "line": lno, "raw": line,
                               "error": "include target not found: " + target})
            continue
        data.setdefault(section_, {})[key] = (v, src, lno)
    return {"data": data, "errors": errors, "includes": includes}

def ini_get(ini: Dict[str, Any], section_: str, key: str) -> Optional[Tuple[str, str, int]]:
    sec = ini.get("data", {}).get(section_.lower(), {})
    if key in sec:
        return sec[key]
    for k, v in sec.items():
        if k.lower() == key.lower():
            return v
    return None

def load_ini(ctx: Context, default_path: str, explicit: Optional[str], kind: str,
             case_keys: bool = False) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    p = Path(explicit).expanduser() if explicit else ctx.path(default_path)
    disp = str(p) if explicit else ctx.display(p)
    text, status = read_text(p)
    src = {"kind": kind, "path": disp, "status": status,
           "lines": len(text.splitlines()) if text else 0}
    if text is None:
        return None, src
    return parse_ini(text, disp, ctx, 0, case_keys), src
