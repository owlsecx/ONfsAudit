from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# Finding model
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 30, "high": 15, "medium": 6, "low": 2, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

def sev_label(sev: str) -> str:
    tag = "[" + sev.upper() + "]"
    return color(f"{tag:<10}", _SEV_COLOR.get(sev, C.WHITE))

def sev_rank(sev: str) -> int:
    return _SEV_RANK.get(str(sev).lower(), 0)

def sev_at_least(sev: str, floor: str) -> bool:
    return sev_rank(sev) >= sev_rank(floor)

MITRE: Dict[str, str] = {
    "T1135":     "Network Share Discovery",
    "T1039":     "Data from Network Shared Drive",
    "T1080":     "Taint Shared Content",
    "T1548.001": "Abuse Elevation Control Mechanism: Setuid and Setgid",
    "T1557":     "Adversary-in-the-Middle",
    "T1040":     "Network Sniffing",
    "T1565.001": "Data Manipulation: Stored Data Manipulation",
    "T1078":     "Valid Accounts",
    "T1098.004": "Account Manipulation: SSH Authorized Keys",
    "T1499":     "Endpoint Denial of Service",
    "T1046":     "Network Service Discovery",
    "T1222.002": "File and Directory Permissions Modification: Linux",
}

CWE: Dict[str, str] = {
    "CWE-284":  "Improper Access Control",
    "CWE-732":  "Incorrect Permission Assignment for Critical Resource",
    "CWE-269":  "Improper Privilege Management",
    "CWE-287":  "Improper Authentication",
    "CWE-290":  "Authentication Bypass by Spoofing",
    "CWE-319":  "Cleartext Transmission of Sensitive Information",
    "CWE-350":  "Reliance on Reverse DNS Resolution for a Security-Critical Action",
    "CWE-362":  "Concurrent Execution using Shared Resource (Race Condition)",
    "CWE-477":  "Use of Obsolete Function",
    "CWE-552":  "Files or Directories Accessible to External Parties",
    "CWE-668":  "Exposure of Resource to Wrong Sphere",
    "CWE-706":  "Use of Incorrectly-Resolved Name or Reference",
    "CWE-282":  "Improper Ownership Management",
    "CWE-250":  "Execution with Unnecessary Privileges",
    "CWE-755":  "Improper Handling of Exceptional Conditions",
    "CWE-1188": "Initialization of a Resource with an Insecure Default",
    "CWE-1286": "Improper Validation of Syntactic Correctness of Input",
    "CWE-693":  "Protection Mechanism Failure",
    "CWE-327":  "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-16":   "Configuration",
}
