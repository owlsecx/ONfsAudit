from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# Rule catalogue (CWE + MITRE ATT&CK)
# ═══════════════════════════════════════════════════════════════


def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          why: str, fix: str) -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "rationale": why, "remediation": fix}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── exports: client scope ──
    _rule("NFS-E001", "exports", "high", "Share exported to the world (*)", "CWE-284", "T1135",
          "A '*' (or empty) client specification lets any host that can reach mountd/nfsd "
          "mount the share. Combined with AUTH_SYS, clients choose their own UID.",
          "Replace '*' with explicit hosts, a narrow CIDR or an @netgroup, and firewall 2049/111."),
    _rule("NFS-E002", "exports", "critical", "World-writable share (* with rw)", "CWE-732", "T1080",
          "Any reachable host can create, modify and delete files — tainting shared content, "
          "planting binaries or ransomware-encrypting data.",
          "Export read-only to the world, or restrict rw to specific trusted clients."),
    _rule("NFS-E003", "exports", "critical", "Space before '(' — options apply to the WORLD",
          "CWE-1286", "T1135",
          "'/srv host (rw)' exports to 'host' with default (ro) options AND to every host "
          "with (rw). This classic typo silently publishes the share globally.",
          "Remove the whitespace: '/srv host(rw)'."),
    _rule("NFS-E004", "exports", "high", "Overly broad CIDR / netmask", "CWE-284", "T1135",
          "Very large networks (e.g. /8 or /16) include untrusted segments, VPN pools or "
          "guest Wi-Fi; any host in range can mount.",
          "Narrow the network to the hosts that need the share (/24 or smaller, or host list)."),
    _rule("NFS-E005", "exports", "medium", "Wildcard hostname client", "CWE-350", "T1135",
          "Patterns such as '*.corp.example' trust reverse DNS. Anyone controlling a PTR record "
          "or poisoning DNS can satisfy the pattern.",
          "Use IP addresses / CIDRs, or Kerberos (sec=krb5p) so identity is not DNS-based."),
    _rule("NFS-E006", "exports", "low", "Hostname-based client (DNS trust)", "CWE-350", "T1557",
          "Single hostnames are resolved by mountd; spoofed or stale DNS entries can grant access.",
          "Prefer IP addresses or Kerberos authentication for write access."),
    _rule("NFS-E007", "exports", "info", "Netgroup client (@group)", "CWE-706", "T1135",
          "Access depends on NIS/LDAP netgroup membership; a compromised directory widens access.",
          "Audit the netgroup definition and protect the directory service."),
    # ── exports: squashing ──
    _rule("NFS-E010", "exports", "critical", "no_root_squash enabled", "CWE-269", "T1548.001",
          "Remote root keeps UID 0 on the share: an attacker with root on any allowed client "
          "can drop a setuid-root binary and escalate on every host that runs it.",
          "Remove no_root_squash (root_squash is the default); use a dedicated admin path if needed."),
    _rule("NFS-E011", "exports", "medium", "rw export without all_squash", "CWE-282", "T1078",
          "With AUTH_SYS the client asserts any UID/GID. Without all_squash a client can "
          "impersonate any non-root user and edit their files (e.g. ~/.ssh/authorized_keys).",
          "Add all_squash,anonuid=<svc>,anongid=<svc> for shared data, or require sec=krb5p."),
    _rule("NFS-E012", "exports", "high", "anonuid/anongid mapped to root (0)", "CWE-269", "T1548.001",
          "Squashed users are mapped to UID/GID 0, which defeats root_squash/all_squash entirely.",
          "Set anonuid/anongid to an unprivileged account such as 65534 (nobody)."),
    _rule("NFS-E013", "exports", "low", "anonuid/anongid mapped to a system account", "CWE-269", "T1078",
          "Anonymous users become a privileged system account (UID < 1000) that may own "
          "sensitive files on the server.",
          "Map anonymous users to a dedicated unprivileged service account."),
    _rule("NFS-E014", "exports", "low", "root_squash not stated explicitly on rw export", "CWE-1188", "T1548.001",
          "root_squash is the exports(5) default, but stating it protects against copy/paste "
          "drift and makes the intent auditable.",
          "Add root_squash explicitly to every writable export."),
    # ── exports: authentication ──
    _rule("NFS-E020", "exports", "medium", "AUTH_SYS only (no sec=krb5/krb5i/krb5p)", "CWE-287", "T1557",
          "sec=sys trusts the UID/GID the client sends; there is no user authentication, no "
          "integrity and no encryption on the wire.",
          "Deploy Kerberos and use sec=krb5p (privacy) or at least krb5i for writable data."),
    _rule("NFS-E021", "exports", "medium", "Kerberos export also allows sec=sys (downgrade)", "CWE-693", "T1557",
          "Listing sys next to krb5* lets any client choose the weak flavour, nullifying Kerberos.",
          "Remove 'sys' from the sec= list."),
    _rule("NFS-E022", "exports", "low", "Kerberos without privacy (krb5 / krb5i only)", "CWE-319", "T1040",
          "krb5 authenticates only, krb5i adds integrity; file contents still cross the network "
          "in clear text.",
          "Use sec=krb5p where data confidentiality matters."),
    # ── exports: transport / locking ──
    _rule("NFS-E030", "exports", "medium", "insecure — accepts requests from ports > 1024", "CWE-290", "T1557",
          "Unprivileged users on a client (or userspace tools such as libnfs) can talk to the "
          "server directly and forge AUTH_SYS credentials.",
          "Remove 'insecure' (secure is default) unless a specific client truly requires it."),
    _rule("NFS-E031", "exports", "medium", "insecure_locks / no_auth_nlm", "CWE-287", "T1499",
          "Lock requests are not authenticated: any host can set or break NLM locks, causing "
          "corruption or denial of service of lock-dependent applications.",
          "Remove insecure_locks/no_auth_nlm; fix the client that needed it instead."),
    _rule("NFS-E032", "exports", "low", "async — server acknowledges unwritten data", "CWE-755", "T1565.001",
          "On a server crash, writes acknowledged to clients may be lost, silently corrupting data.",
          "Use 'sync' (default) for anything other than scratch data."),
    # ── exports: tree handling ──
    _rule("NFS-E040", "exports", "low", "subtree_check enabled", "CWE-755", "T1499",
          "subtree_check causes stale file handles on rename and is discouraged for writable "
          "trees such as home directories.",
          "Prefer no_subtree_check and export whole filesystems (mount points)."),
    _rule("NFS-E041", "exports", "medium", "no_subtree_check on a sub-directory export", "CWE-552", "T1039",
          "When a subdirectory (not a mount point) is exported with no_subtree_check, a client "
          "that guesses file handles can reach files elsewhere on the same filesystem.",
          "Export a dedicated filesystem / bind-mount, or keep subtree_check for read-only data."),
    _rule("NFS-E042", "exports", "medium", "crossmnt / nohide exposes nested filesystems", "CWE-668", "T1039",
          "Child filesystems mounted below the export become visible to clients without being "
          "explicitly exported or reviewed.",
          "Drop crossmnt/nohide and export each child filesystem explicitly with its own options."),
    _rule("NFS-E043", "exports", "high", "Duplicate fsid across exports", "CWE-706", "T1565.001",
          "Two exports sharing an fsid make the server hand out file handles that resolve to the "
          "wrong filesystem — clients may read or overwrite unrelated data.",
          "Give every export a unique fsid (or a UUID)."),
    _rule("NFS-E044", "exports", "medium", "fsid=0 / fsid=root pseudo-root is broadly exported", "CWE-668", "T1135",
          "The NFSv4 pseudo-root defines the namespace visible to clients; exporting it rw or to "
          "the world reveals every export beneath it.",
          "Export the pseudo-root read-only, to the same restricted clients as its children."),
    _rule("NFS-E045", "exports", "low", "Multiple pseudo-roots (fsid=0) defined", "CWE-16", "T1135",
          "Only one fsid=0 export is meaningful; extras cause unpredictable NFSv4 namespaces.",
          "Keep a single fsid=0 export."),
    _rule("NFS-E046", "exports", "low", "Export path not present in collected tree", "CWE-16", "T1135",
          "The exported directory does not exist in the supplied root tree (stale export or typo).",
          "Remove stale exports or fix the path."),
    # ── exports: sensitive locations ──
    _rule("NFS-E050", "exports", "critical", "Root filesystem (/) exported", "CWE-552", "T1039",
          "The entire operating system — shadow file, SSH host keys, cron, binaries — is exposed.",
          "Never export '/'. Export only dedicated data directories."),
    _rule("NFS-E051", "exports", "high", "System directory exported (/etc, /root, /boot, /usr ...)", "CWE-552", "T1039",
          "System configuration, credentials or binaries become remotely readable (and possibly "
          "writable), enabling credential theft or persistent backdoors.",
          "Stop exporting system directories."),
    _rule("NFS-E052", "exports", "medium", "Home directories exported", "CWE-552", "T1098.004",
          "Home exports expose SSH keys, shell rc files and browser profiles; with AUTH_SYS a "
          "client can impersonate users and plant authorized_keys.",
          "Restrict to managed clients, use sec=krb5p, root_squash, and never 'insecure'."),
    _rule("NFS-E053", "exports", "medium", "/var or /tmp exported", "CWE-552", "T1039",
          "/var holds logs, spools, databases and package caches; /tmp is shared scratch space "
          "prone to symlink and planting attacks.",
          "Export a dedicated subdirectory with only the required data."),
    _rule("NFS-E054", "exports", "critical", "Sensitive system path exported read-write", "CWE-732", "T1080",
          "Write access to /, /etc, /root, /usr, /boot or /var gives clients direct control over "
          "the server's configuration and binaries.",
          "Remove the export or make it read-only to a single management host."),
    # ── exports: syntax / hygiene ──
    _rule("NFS-E060", "exports", "low", "Malformed exports line", "CWE-1286", "T1135",
          "exportfs may reject or misinterpret the line, leaving the export missing or with "
          "unexpected options.",
          "Fix the syntax: '/path client(opt,opt) client2(opt)'."),
    _rule("NFS-E061", "exports", "low", "Unknown / misspelled export option", "CWE-1286", "T1135",
          "Unknown options are rejected by exportfs or ignored; a misspelt 'root_sqaush' means "
          "the protection you expected is not in place.",
          "Correct the option name (see --explain / exports(5))."),
    _rule("NFS-E062", "exports", "low", "Contradictory options on the same client", "CWE-1286", "T1135",
          "Both an option and its inverse are present (e.g. ro,rw); the last one silently wins.",
          "Keep only the intended option."),
    _rule("NFS-E063", "exports", "low", "Same path exported more than once", "CWE-16", "T1135",
          "Duplicate export lines are merged by exportfs; later options may override earlier ones.",
          "Consolidate into one line per path."),
    _rule("NFS-E064", "exports", "info", "Export without client list", "CWE-1188", "T1135",
          "A path with no clients is exported to the world with default options.",
          "Add explicit clients."),
    _rule("NFS-E065", "exports", "high", "Exported directory is world-writable on disk", "CWE-732", "T1222.002",
          "The exported directory itself is mode o+w without the sticky bit; any squashed client "
          "(nobody) can still create or replace files.",
          "chmod o-w (or 1777 with sticky bit only for scratch shares)."),
    # ── nfs.conf / server daemon ──
    _rule("NFS-C001", "nfs.conf", "high", "NFSv2 enabled", "CWE-477", "T1557",
          "NFSv2 is obsolete: 32-bit sizes, no strong security flavours in practice, and weaker "
          "file-handle semantics.",
          "Set vers2=n in [nfsd] (and remove '-V 2' from legacy daemon arguments)."),
    _rule("NFS-C002", "nfs.conf", "low", "NFSv3 enabled", "CWE-287", "T1046",
          "NFSv3 needs rpcbind, mountd, statd and lockd on dynamic ports and offers only AUTH_SYS "
          "in most deployments — a much larger attack surface than NFSv4.",
          "Prefer NFSv4.2 only: vers3=n (once clients are migrated)."),
    _rule("NFS-C003", "nfs.conf", "medium", "NFS over UDP enabled", "CWE-319", "T1557",
          "UDP transports make source-address spoofing trivial and are prone to data corruption "
          "from IP fragment reassembly.",
          "Set udp=n in [nfsd]."),
    _rule("NFS-C004", "nfs.conf", "low", "mountd port not pinned", "CWE-16", "T1046",
          "A dynamic mountd port is hard to firewall, so admins often open broad ranges.",
          "Set port=20048 in [mountd] and allow only that port."),
    _rule("NFS-C005", "nfs.conf", "low", "statd / lockd ports not pinned (NFSv3)", "CWE-16", "T1046",
          "Dynamic statd/lockd ports encourage wide firewall openings.",
          "Pin [statd] port / outgoing-port and [lockd] port / udp-port."),
    _rule("NFS-C006", "nfs.conf", "info", "nfsd listens on all interfaces", "CWE-668", "T1046",
          "No [nfsd] host= restriction: nfsd binds every address including public ones.",
          "Set host=<internal address> or firewall 2049 to internal networks."),
    _rule("NFS-C007", "nfs.conf", "low", "NFSv4.0 minor version enabled", "CWE-477", "T1557",
          "NFSv4.0 lacks sessions (exactly-once semantics) and is superseded by 4.1/4.2.",
          "Set vers4.0=n and keep vers4.1/vers4.2."),
    _rule("NFS-C008", "nfs.conf", "low", "RDMA transport enabled", "CWE-668", "T1046",
          "RDMA listeners add a transport that bypasses usual host firewalling.",
          "Disable rdma unless an RDMA fabric is required and isolated."),
    _rule("NFS-C009", "nfs.conf", "info", "nfs.conf not found", "CWE-16", "T1135",
          "Daemon defaults depend on the distribution and nfs-utils version.",
          "Create /etc/nfs.conf with explicit vers*/udp settings."),
    _rule("NFS-C010", "nfs.conf", "low", "mountd manage-gids disabled with AUTH_SYS", "CWE-282", "T1078",
          "AUTH_SYS carries only 16 groups; without manage-gids the server trusts the client's "
          "group list instead of resolving it server-side.",
          "Set manage-gids=y in [mountd] when using sec=sys."),
    _rule("NFS-C011", "nfs.conf", "low", "Malformed nfs.conf / legacy config line", "CWE-1286", "T1135",
          "The line could not be parsed and will be ignored by nfs-utils.",
          "Fix or remove the line."),
    # ── idmapd ──
    _rule("NFS-I001", "idmapd", "low", "idmapd Domain not set", "CWE-706", "T1078",
          "NFSv4 falls back to the DNS domain; client/server mismatch maps every owner to "
          "nobody — admins then 'fix' it with chmod 777.",
          "Set Domain = <your.nfs.domain> identically on server and clients."),
    _rule("NFS-I002", "idmapd", "medium", "idmapd Domain is a placeholder", "CWE-706", "T1078",
          "Domain is localdomain / example.com / similar — almost certainly not matching clients.",
          "Set the real NFSv4 ID-mapping domain."),
    _rule("NFS-I003", "idmapd", "high", "Nobody-User / Nobody-Group mapped to root", "CWE-269", "T1548.001",
          "Unmappable identities become root, turning every mapping failure into privilege.",
          "Use Nobody-User = nobody, Nobody-Group = nogroup (or nobody)."),
    _rule("NFS-I004", "idmapd", "medium", "Static idmap maps a principal to root", "CWE-269", "T1078",
          "[Static] translation maps a Kerberos principal directly to root.",
          "Map principals to unprivileged accounts; administer via sudo."),
    _rule("NFS-I005", "idmapd", "info", "idmapd.conf not found", "CWE-16", "T1078",
          "ID mapping uses compiled-in defaults.",
          "Create /etc/idmapd.conf with an explicit Domain."),
    _rule("NFS-I006", "idmapd", "low", "Domain mismatch between nfs.conf and idmapd.conf", "CWE-706", "T1078",
          "Two different ID-mapping domains are configured; one side will map users to nobody.",
          "Use the same Domain in both files."),
    # ── fstab client mounts ──
    _rule("NFS-F001", "fstab", "medium", "soft mount without timeo/retrans", "CWE-755", "T1565.001",
          "Soft mounts return EIO after a short timeout; applications may treat a partial write "
          "as success, silently corrupting data.",
          "Use 'hard' for writable data; if soft is required set explicit timeo= and retrans=."),
    _rule("NFS-F002", "fstab", "medium", "soft mount used read-write", "CWE-755", "T1565.001",
          "Write errors on soft mounts are a well-known source of data corruption.",
          "Use 'hard' (default) for rw mounts."),
    _rule("NFS-F003", "fstab", "medium", "nolock — NLM file locking disabled", "CWE-362", "T1565.001",
          "Locks become local only: concurrent clients can corrupt mailboxes, databases and "
          "package managers.",
          "Remove nolock (or use NFSv4, which has integrated locking)."),
    _rule("NFS-F004", "fstab", "info", "soft mount without intr", "CWE-755", "T1499",
          "Without intr (ignored on kernels >= 2.6.25 but still expected by older systems) hung "
          "operations cannot be interrupted.",
          "Prefer hard mounts; on legacy kernels add intr."),
    _rule("NFS-F005", "fstab", "low", "Client mount uses AUTH_SYS (no sec=krb5*)", "CWE-287", "T1557",
          "The mount trusts local UIDs and sends data unencrypted.",
          "Mount with sec=krb5p."),
    _rule("NFS-F006", "fstab", "high", "Client mount forces NFSv2", "CWE-477", "T1557",
          "vers=2 / nfsvers=2 uses the obsolete protocol.",
          "Use vers=4.2."),
    _rule("NFS-F007", "fstab", "medium", "NFS mount without nosuid", "CWE-250", "T1548.001",
          "A compromised or spoofed server can deliver setuid-root binaries that run with root "
          "privileges on this client.",
          "Add nosuid (and nodev) to every NFS mount."),
    _rule("NFS-F008", "fstab", "low", "NFS mount without nodev", "CWE-250", "T1548.001",
          "Device nodes on the share are honoured — a malicious server can expose raw devices.",
          "Add nodev."),
    _rule("NFS-F009", "fstab", "low", "Client mount over UDP", "CWE-319", "T1557",
          "proto=udp / udp is spoofable and fragile.",
          "Use proto=tcp."),
    _rule("NFS-F010", "fstab", "low", "User-mountable NFS share (user/users)", "CWE-250", "T1078",
          "Unprivileged users may mount the share.",
          "Remove user/users unless required; keep nosuid,nodev enforced."),
    _rule("NFS-F011", "fstab", "medium", "NFS mounted over a system directory", "CWE-668", "T1080",
          "Mounting NFS on /, /usr, /etc, /bin or /sbin makes the client run code served by the "
          "NFS server.",
          "Mount NFS shares under /mnt, /srv or /data."),
    _rule("NFS-F012", "fstab", "low", "Malformed fstab NFS line", "CWE-1286", "T1135",
          "The line has fewer than three fields or an invalid server:path.",
          "Fix the fstab entry."),
    _rule("NFS-F013", "fstab", "info", "Client mount uses NFSv3", "CWE-287", "T1046",
          "NFSv3 requires rpcbind/statd/lockd on the client.",
          "Prefer vers=4.2."),
    # ── cross-file / tree ──
    _rule("NFS-X001", "tree", "medium", "Kerberos exports but no /etc/krb5.keytab", "CWE-16", "T1078",
          "sec=krb5* exports need an nfs/<host> key in the keytab; without it mounts fail and "
          "admins tend to fall back to sec=sys.",
          "Create the nfs/ service principal and keytab, enable rpc-gssd/rpc-svcgssd."),
    _rule("NFS-X002", "tree", "low", "rpcbind / mountd not restricted by TCP wrappers", "CWE-284", "T1046",
          "hosts.allow/hosts.deny contain no rpcbind/mountd rules (defence in depth for NFSv3).",
          "Add 'rpcbind mountd : ALL' to hosts.deny and allow trusted nets in hosts.allow, plus firewalling."),
    _rule("NFS-X003", "tree", "medium", "Runtime etab differs from /etc/exports", "CWE-16", "T1135",
          "/var/lib/nfs/etab shows exports not present in configuration (exportfs -o / stale state).",
          "Run 'exportfs -ra' after review and remove ad-hoc exports."),
    _rule("NFS-X004", "tree", "info", "No exports configured", "CWE-16", "T1135",
          "No server-side exports were found; only client-side checks apply.",
          "Nothing to do if this host is not an NFS server."),
    _rule("NFS-X005", "tree", "low", "Legacy daemon option file enables weak settings", "CWE-477", "T1557",
          "Debian /etc/default/nfs-kernel-server or RHEL /etc/sysconfig/nfs passes options "
          "(e.g. --no-nfs-version 4, -U) that weaken the server.",
          "Move configuration into /etc/nfs.conf and remove legacy arguments."),
])

CATEGORY_NAMES: Dict[str, str] = {
    "exports": "Exports (/etc/exports)", "nfs.conf": "Server daemon (nfs.conf)",
    "idmapd": "ID mapping (idmapd.conf)", "fstab": "Client mounts (fstab)",
    "tree": "Cross-file / collected tree",
}

def finding(rule: str, file: str = "", line: int = 0, target: str = "",
            evidence: str = "", detail: str = "", severity: Optional[str] = None) -> Dict[str, Any]:
    """Build a finding dict from a catalogue rule (severity may be escalated / lowered)."""
    r = RULES.get(rule, {"title": rule, "severity": "info", "category": "misc", "cwe": "",
                         "mitre": "", "remediation": "", "rationale": ""})
    return {
        "rule": rule, "severity": severity or r["severity"], "title": r["title"],
        "category": r["category"], "file": file, "line": int(line or 0),
        "target": target, "evidence": evidence.strip()[:300], "detail": detail or r["rationale"],
        "remediation": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
    }

def pass_finding(category: str, title: str, file: str = "", target: str = "") -> Dict[str, Any]:
    return {"rule": "PASS", "severity": "pass", "title": title, "category": category,
            "file": file, "line": 0, "target": target, "evidence": "", "detail": "",
            "remediation": "", "cwe": "", "mitre": ""}
