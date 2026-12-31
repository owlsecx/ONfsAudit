from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# File access (read-only, root-tree aware)
# ═══════════════════════════════════════════════════════════════


_MAX_FILE_BYTES = 4 * 1024 * 1024

class Context:
    """Where to read configuration from: the live system or a collected tree."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def path(self, sys_path: str) -> Path:
        if self.root is None:
            return Path(sys_path)
        return self.root / sys_path.lstrip("/")

    def display(self, p: Path) -> str:
        if self.root is not None:
            try:
                return "/" + str(p.resolve().relative_to(self.root))
            except (ValueError, OSError):
                pass
        return str(p)

    @property
    def is_tree(self) -> bool:
        return self.root is not None

def read_text(path: Path) -> Tuple[Optional[str], str]:
    """Return (text, status). status ∈ ok | missing | denied | error | too-large | not-a-file."""
    try:
        if not path.exists():
            return None, "missing"
        if not path.is_file():
            return None, "not-a-file"
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None, "too-large"
        with open(path, "rb") as f:
            raw = f.read(_MAX_FILE_BYTES)
        return raw.decode("utf-8", errors="replace"), "ok"
    except PermissionError:
        return None, "denied"
    except OSError as e:
        return None, "error: " + str(e)

def _logical_lines(text: str) -> List[Tuple[int, str]]:
    """Join backslash-continued lines; return (first_line_no, joined_text)."""
    out: List[Tuple[int, str]] = []
    buf = ""
    start = 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        if not buf:
            start = i
        if line.endswith("\\") and not line.endswith("\\\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        out.append((start, buf))
        buf = ""
    if buf:
        out.append((start, buf))
    return out

def _strip_comment(line: str) -> str:
    """Remove a '#' comment that is not inside double quotes."""
    in_q = False
    for i, ch in enumerate(line):
        if ch == '"':
            in_q = not in_q
        elif ch == "#" and not in_q:
            return line[:i]
    return line

_OCTAL_RE = re.compile(r"\\([0-7]{3})")

def _unescape_octal(s: str) -> str:
    return _OCTAL_RE.sub(lambda m: chr(int(m.group(1), 8)), s)
