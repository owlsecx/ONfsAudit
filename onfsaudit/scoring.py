from __future__ import annotations

from typing import Any, Dict, List

from .colour_design_system import C, color
from .finding_model import SEVERITIES, _SEV_PENALTY, sev_at_least

# ═══════════════════════════════════════════════════════════════
# Scoring
# ═══════════════════════════════════════════════════════════════


def compute_score(findings_: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts = {s: 0 for s in SEVERITIES}
    penalty = 0.0
    per_rule: Dict[str, int] = {}
    for f in findings_:
        s = f["severity"]
        counts[s] = counts.get(s, 0) + 1
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        # diminishing returns for repeated hits of the same rule
        penalty += _SEV_PENALTY.get(s, 0) / (1 + 0.5 * n)
    score = max(0.0, 100.0 - penalty)
    grade = score_to_grade(score)
    if counts["critical"] and grade in ("A", "B", "C"):
        grade = "D"
    if counts["critical"] >= 3:
        grade = "F"
    return {"score": round(score, 1), "grade": grade, "counts": counts,
            "total": sum(counts[s] for s in SEVERITIES if s != "pass")}

def score_to_grade(s: float) -> str:
    for g, lim in (("A", 90), ("B", 80), ("C", 70), ("D", 55), ("E", 40)):
        if s >= lim:
            return g
    return "F"

_GRADE_COLOR = {"A": C.GREEN, "B": C.GREEN, "C": C.YELLOW, "D": C.ORANGE, "E": C.RED,
                "F": C.RED + C.BOLD}

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * score / 100))
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def filter_findings(fnd: List[Dict[str, Any]], min_sev: str) -> List[Dict[str, Any]]:
    return [f for f in fnd if sev_at_least(f["severity"], min_sev)]
