from __future__ import annotations

from .orchestration import derive_passes
from typing import Any, Callable, Dict, List

from .scoring import compute_score

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    return {"rule": f["rule"], "severity": f["severity"], "title": f["title"], "file": str(f.get("file") or ""),
            "line": int(f.get("line") or 0), "target": str(f.get("target") or ""), "evidence": str(f.get("evidence") or ""),
            "detail": str(f.get("detail") or ""), "fix": str(f.get("remediation") or ""),
            "refs": " / ".join(x for x in (f.get("cwe"), f.get("mitre")) if x and x != "-")}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for f in rep["findings"] if f["severity"] != "pass"]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    kept = [f for f in rep["findings"] if f["severity"] == "pass" or keep(_plain(f))]
    rep = dict(rep, findings=kept)
    return dict(rep, passes=derive_passes(rep), score=compute_score(kept))


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    return {"generated": rep["generated"], "root": rep.get("root") or "", "score": rep["score"]["score"], "grade": rep["score"]["grade"],
            "targets": [[s["kind"], s["path"], s["status"]] for s in rep["sources"]], "notes": [f"{e}" for e in rep["parse_errors"]]}
