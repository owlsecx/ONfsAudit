from __future__ import annotations

import re
from pathlib import Path

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*(?:"[^"]+"|/\S*)\s+(?:[^\s(]*\(|[\w*@.\-/:]+(?:\s|$)) | ^\s*\[(?:general|exportfs|gssd|lockd|mountd|nfsd|nfsdcld|nfsdcltrack|sm-notify|statd|svcgssd|nfsrahead|exportd|pipefs|gss|mapping|translation|static|umich_schema|nfsmount\w*)\b | ^\s*\S+\s+\S+\s+(?:nfs4?|ext[234]|xfs|btrfs|vfat|swap|tmpfs|auto|iso9660|udf|udf,iso9660|cifs|zfs|f2fs|none)\s+\S""", re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    path = Path(path)
    try:
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "not found"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no NFS setting in it"
