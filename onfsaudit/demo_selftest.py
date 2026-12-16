from __future__ import annotations

from pathlib import Path
from typing import List, Tuple
import shutil
import tempfile

from .colour_design_system import C, color
from .finding_model import sev_at_least
from .orchestration import run_audit
from .rendering import render_exports_table, render_score
from .ui_primitives import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# Self-test (--demo)
# ═══════════════════════════════════════════════════════════════


_DEMO_EXPORTS = """# ONfsAudit demo exports — deliberately vulnerable + one clean share
/srv/public     *(rw,no_root_squash,insecure,async)
/home           10.0.0.0/8(rw,insecure,no_subtree_check)
/srv/secure     192.168.10.0/24(rw,sync,secure,root_squash,no_subtree_check,sec=krb5p)
/srv/typo       backup.lan (rw)
/broken/line    host(rw,
"""

_DEMO_NFSCONF = """[nfsd]
vers2=n
vers3=y
vers4=y
udp=n
host=192.168.10.5

[mountd]
port=20048
manage-gids=y

[statd]
port=32765

[lockd]
port=32803
"""

_DEMO_IDMAPD = """[General]
Domain = nfs.owlsec.internal

[Mapping]
Nobody-User = nobody
Nobody-Group = nogroup
"""

_DEMO_FSTAB = """UUID=1234-ABCD  /       ext4  defaults  0 1
nas.lan:/data    /mnt/data  nfs   rw,soft,nolock  0 0
nas.lan:/media   /mnt/media nfs4  ro,hard,nosuid,nodev,sec=krb5p  0 0
"""

# (rule, target-substring) pairs that MUST be detected
_DEMO_EXPECT: List[Tuple[str, str, str]] = [
    ("NFS-E002", "/srv/public", "world-writable * share"),
    ("NFS-E010", "/srv/public", "no_root_squash"),
    ("NFS-E030", "/srv/public", "insecure ports on public share"),
    ("NFS-E011", "/srv/public", "rw without all_squash"),
    ("NFS-E030", "/home", "insecure home export"),
    ("NFS-E052", "/home", "home directories exported"),
    ("NFS-E004", "/home", "overly broad /8 CIDR"),
    ("NFS-E020", "/home", "plain sys auth"),
    ("NFS-E003", "/srv/typo", "space-before-paren world bug"),
    ("NFS-E060", "", "malformed line tolerated"),
    ("NFS-F001", "/mnt/data", "soft mount without timeo"),
    ("NFS-F003", "/mnt/data", "nolock mount"),
    ("NFS-F007", "/mnt/data", "missing nosuid"),
]

def _write_demo_tree(root: Path) -> None:
    (root / "etc").mkdir(parents=True, exist_ok=True)
    (root / "etc" / "exports").write_text(_DEMO_EXPORTS, encoding="utf-8")
    (root / "etc" / "nfs.conf").write_text(_DEMO_NFSCONF, encoding="utf-8")
    (root / "etc" / "idmapd.conf").write_text(_DEMO_IDMAPD, encoding="utf-8")
    (root / "etc" / "fstab").write_text(_DEMO_FSTAB, encoding="utf-8")
    (root / "etc" / "krb5.keytab").write_bytes(b"\x05\x02")
    (root / "etc" / "hosts.deny").write_text("rpcbind mountd : ALL\n", encoding="utf-8")
    for d in ("srv/public", "srv/secure", "srv/typo", "home"):
        (root / d).mkdir(parents=True, exist_ok=True)

def run_demo(verbose: bool = True) -> int:
    """Build a temp tree, audit it, verify detections. Returns 0 ok / 3 missed."""
    tmp = Path(tempfile.mkdtemp(prefix="onfsaudit-demo-"))
    missed: List[str] = []
    try:
        _write_demo_tree(tmp)
        rep = run_audit(root=str(tmp))
        fnd = rep["findings"]
        if verbose:
            print_header("ONfsAudit Self-Test (--demo)")
            info("Temporary tree: " + str(tmp))
            render_exports_table(rep)
            section("Expected detections")
        for rule, tgt, label in _DEMO_EXPECT:
            hit = any(f["rule"] == rule and tgt in (f["target"] + " " + f["file"]) for f in fnd)
            if verbose:
                print("  │ " + (color("[✔] HIT ", C.GREEN) if hit else color("[✘] MISS", C.RED + C.BOLD))
                      + "  " + rule.ljust(9) + " " + label)
            if not hit:
                missed.append(rule + " (" + label + ")")
        # negative control: the kerberos-secured export must stay clean
        noisy = [f for f in fnd if f["target"].startswith("/srv/secure")
                 and sev_at_least(f["severity"], "medium")]
        if verbose:
            print("  │ " + (color("[✔] CLEAN", C.GREEN) if not noisy else color("[✘] NOISY", C.RED + C.BOLD))
                  + " /srv/secure (krb5p, root_squash, /24) has no medium+ findings")
        for f in noisy:
            missed.append("false positive " + f["rule"] + " on /srv/secure")
        if verbose:
            render_score(rep)
            print()
            if missed:
                err(str(len(missed)) + " expectation(s) failed: " + "; ".join(missed))
            else:
                ok("All " + str(len(_DEMO_EXPECT)) + " expected detections confirmed, clean share clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if verbose:
            info("Temporary tree removed.")
    return 3 if missed else 0
