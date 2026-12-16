from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .file_access import Context, read_text

# ═══════════════════════════════════════════════════════════════
# Legacy daemon option files
# ═══════════════════════════════════════════════════════════════


_LEGACY_FILES = ["/etc/default/nfs-kernel-server", "/etc/sysconfig/nfs", "/etc/default/nfs-common"]

def parse_shell_vars(text: str) -> Dict[str, Tuple[str, int]]:
    out: Dict[str, Tuple[str, int]] = {}
    for lno, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line)
        if not m:
            continue
        v = m.group(2).strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        out[m.group(1)] = (v, lno)
    return out

def load_legacy(ctx: Context) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    docs: List[Dict[str, Any]] = []
    sources: List[Dict[str, Any]] = []
    for lp in _LEGACY_FILES:
        p = ctx.path(lp)
        text, status = read_text(p)
        if text is None:
            continue
        sources.append({"kind": "legacy", "path": ctx.display(p), "status": status,
                        "lines": len(text.splitlines())})
        docs.append({"file": ctx.display(p), "vars": parse_shell_vars(text)})
    return docs, sources
