

from __future__ import annotations
from .deps import Any, Dict, Optional
from .constants import ALERT_LOG, REPORT_FILE
from .engine import score_powershell
from .export import save_page, save_report
from .page import result_page
from .files import abs_path
from .report import print_report
from .ui import err, nfo, section

# ═══════════════════════════════════════════════════════════════
#   SESSION STATE  (interactive mode only)
# ═══════════════════════════════════════════════════════════════

LAST: Dict[str, Any] = {"source": "", "result": {}}


def _do_analysis(
    source_name: str,
    content: str,
    save: bool = True,
    output_dir: Optional[str] = None,
    sha256: str = "",
    min_score: int = 0,
    html_file: str = "",
) -> bool:
    """Analyse, show and save; False when something of that failed."""
    nfo(f"Analyzing: {source_name}  ({len(content.splitlines())} lines, "
        f"{len(content)} chars)")
    print()

    if not content.strip():
        err("There is no text in it: nothing to score.")
        return False
    try:
        result = score_powershell(content)
    except (ValueError, TypeError) as exc:
        err(f"Analysis failed: {exc}")
        return False
    if sha256:
        result["sha256"] = sha256               # of the file, as sha256sum shows it

    print_report(source_name, result)
    LAST.update(source=source_name, result=result)

    good = True
    if save or html_file:
        print()
        section("Output Files")
    if save and result["score"] < min_score:
        nfo(f"Score below {min_score}: no report saved.")
    elif save:
        good = save_report(source_name, result, abs_path(REPORT_FILE, output_dir), abs_path(ALERT_LOG, output_dir))
    if html_file:
        good = save_page(html_file, result_page(source_name, result)) and good
    return good
