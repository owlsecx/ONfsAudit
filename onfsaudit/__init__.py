# ONfsAudit — Offline NFS Export Configuration Auditor
# Read-only auditor for NFS server and client configuration: a tolerant
# /etc/exports (+ exports.d) parser, an effective-option engine mirroring
# exports(5) defaults, a client classifier (world *, space-before-paren bug, CIDR
# breadth, IPv6, wildcards, @netgroups, hostnames), and rulesets for no_root_squash,
# rw without all_squash, sec=sys downgrade, insecure ports/locks, subtree_check,
# crossmnt/nohide, fsid issues, anonuid=0 and sensitive paths. Also analyses
# /etc/nfs.conf (NFSv2/UDP, unpinned mountd/statd/lockd ports, RDMA), legacy
# nfs-kernel-server / sysconfig args, /etc/idmapd.conf and /etc/fstab client mounts,
# with collected-tree (--root) cross checks. Maps CWE + MITRE ATT&CK, scores A+…F,
# generates hardened exports, and exports TXT/MD/JSON/CSV/SARIF. Strictly read-only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
