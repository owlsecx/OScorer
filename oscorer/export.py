

from __future__ import annotations
from .deps import Any, Dict, datetime
from .constants import APP_NAME, DEVELOPER, VERSION, WEBSITE
from .files import atomic_append_line, atomic_write_json
from .ui import err, ok, warn

# ═══════════════════════════════════════════════════════════════
#   REPORT EXPORT
# ═══════════════════════════════════════════════════════════════

def save_report(
    source_name: str,
    result: Dict[str, Any],
    report_path: str,
    alert_path: str,
) -> bool:
    good = True
    score      = result["score"]
    risk_level = result["risk_level"]

    report = {
        "analysis_time":   datetime.now().isoformat(),
        "tool":            APP_NAME,
        "version":         VERSION,
        "developer":       DEVELOPER,
        "website":         WEBSITE,
        "source":          source_name,
        "sha256":          result.get("sha256", ""),
        "script_lines":    result["line_count"],
        "char_count":      result["char_count"],
        "risk_score":      score,
        "risk_level":      risk_level,
        "indicator_count": len(result["indicators"]),
        "by_category":     result["by_category"],
        "indicators":      result["indicators"],
        "enc_payloads":    result["enc_payloads"],
        "b64_samples":     result["b64_samples"],
    }

    try:
        atomic_write_json(report_path, report)
        ok(f"Report saved  →  {report_path}")
    except OSError as exc:
        err(f"Could not save report: {exc}")
        good = False

    if score >= 70:
        line = (f"[{datetime.now().isoformat()}] "
                f"source={source_name} | score={score} | level={risk_level} | "
                f"sha256={result.get('sha256', '')[:16]}")
        try:
            atomic_append_line(alert_path, line)
            warn(f"Alert logged  →  {alert_path}")
        except OSError as exc:
            err(f"Could not write alert log: {exc}")
            good = False
    return good


def save_page(path: str, page: str) -> bool:
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(page)
    except OSError as exc:
        err(f"Could not save page: {exc}")
        return False
    ok(f"Page saved    →  {path}")
    return True
