<h1 align="center">🦉 ONfsAudit</h1>

<p align="center"><b>Offline NFS Export Configuration Auditor</b><br/>
Exports · Squash · Kerberos · Ports · CIDR · NFSv2/UDP · fstab · idmapd · Hardened Exports · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-Audit-0a0a0a?style=flat-square&labelColor=b30000" alt="Category Audit"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ONfsAudit/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Strictly read-only — ONfsAudit never mounts, never writes. Audit only systems you own or are authorised to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · standard library only — no dependencies.

ONfsAudit is an **offline, read-only** security auditor for NFS server and client
configuration. It ships a tolerant **/etc/exports** (+ `exports.d/*.exports`)
parser (line continuation, quoted paths, octal escapes, `-` default options,
malformed recovery) and an **effective-option engine** that mirrors `exports(5)`
defaults (`ro`, `sync`, `root_squash`, `secure`, `sec=sys`). It **classifies
clients** (world `*`, the space-before-paren world bug, CIDR / netmask breadth,
IPv6, wildcards, `@netgroups`, DNS-trust hostnames) and applies a ruleset for
`no_root_squash`, `rw` without `all_squash`, `sec=sys` / sys downgrade, insecure
ports, `insecure_locks`, `subtree_check`, `crossmnt` / `nohide`, duplicate / zero
`fsid`, `anonuid=0` and sensitive paths. It also analyses **/etc/nfs.conf**
(NFSv2, UDP, unpinned mountd / statd / lockd ports, RDMA), legacy
`nfs-kernel-server` / `sysconfig` args, **/etc/idmapd.conf** and **/etc/fstab**
client mounts, with collected-tree (`--root`) cross checks (keytab, world-writable
export dirs, etab drift). Findings map **CWE + MITRE ATT&CK**, are scored and
graded **A+…F**, and export to **TXT / MD / JSON / CSV / SARIF 2.1.0** — plus a
**hardened exports** generator.

## 💭 Why I built this

One stray `no_root_squash` or a share exported to `*` hands a remote client root
on your files, and the classic "space before the paren" bug silently exports to
the whole world while looking correct. These live across `/etc/exports`,
`nfs.conf`, `idmapd.conf` and `fstab`, with defaults that aren't written down
anywhere. I wanted one dependency-free, read-only tool that parses all of them,
applies the real `exports(5)` defaults, and produces CI-friendly SARIF — without
ever mounting or touching the server.

## ✨ Features

- Tolerant **/etc/exports** (+ `exports.d`) parser and `exports(5)` effective-option engine
- **Client classifier** — world `*`, space-before-paren bug, CIDR breadth, IPv6, wildcards, netgroups, hostnames
- Export ruleset — `no_root_squash`, `rw`/`all_squash`, `sec=sys`, insecure ports/locks, `subtree_check`, `crossmnt`, fsid, `anonuid=0`
- **nfs.conf** (NFSv2 / UDP / unpinned ports / RDMA), legacy daemon args, **idmapd**, **fstab** client mounts
- Collected-tree (`--root`) cross checks — keytab, world-writable dirs, etab drift
- **CWE + MITRE ATT&CK**; weighted **A+…F** score; **hardened exports** generator
- Export **TXT / MD / JSON / CSV / SARIF**; `--fail-on` / `--min-severity` CI gates
- `--demo` self-test; interactive menu TUI and a non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/ONfsAudit.git
cd ONfsAudit
pip install .        # stdlib only, no dependencies
# or: python3 -m onfsaudit
```

## 🚀 Usage

```bash
ONfsAudit                                   # interactive menu
ONfsAudit --exports /etc/exports            # audit an exports file
ONfsAudit --root /mnt/case --sarif -o onfsaudit.sarif --fail-on high
ONfsAudit --scan                            # audit this host (read-only)
ONfsAudit --list-rules --format md
ONfsAudit --explain NFS-E010
ONfsAudit --harden /etc/exports             # print a hardened exports file
ONfsAudit --demo                            # self-test
```

## 🗂️ Project layout

A Python package (`onfsaudit/`): `identity_constants`, `colour_design_system`,
`ui_primitives`, `config`, `finding_model`, `rule_catalogue`, `file_access`,
`export_options`, `client_classification`, `exports_parser`, `ini_parser`,
`legacy_daemon`, `fstab_mounts`, the rule modules (`export_rules`,
`nfsconf_rules`, `idmapd_rules`, `fstab_rules`, `crossfile_rules`),
`orchestration`, `scoring`, `rendering`, `report_formats`, `hardened_exports`,
`demo_selftest`, `interactive_modules`, `menu`, `cli_non_interactive` and
`entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ONfsAudit/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
