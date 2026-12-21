

from __future__ import annotations
from .deps import Any, Dict, Optional
from .constants import ALERT_LOG, REPORT_FILE
from .engine import score_powershell
from .export import save_report
from .files import abs_path
from .report import print_report
from .ui import err, nfo, section

# ═══════════════════════════════════════════════════════════════
#   SESSION STATE  (interactive mode only)
# ═══════════════════════════════════════════════════════════════

_last_result:      Dict[str, Any] = {}
_last_source_name: str            = ""
_last_content:     str            = ""


def _do_analysis(
    source_name: str,
    content: str,
    save: bool = True,
    output_dir: Optional[str] = None,
) -> None:
    global _last_result, _last_source_name, _last_content

    nfo(f"Analyzing: {source_name}  ({len(content.splitlines())} lines, "
        f"{len(content)} chars)")
    print()

    try:
        result = score_powershell(content)
    except (ValueError, TypeError) as exc:
        err(f"Analysis failed: {exc}")
        return

    print_report(source_name, result)
    _last_result      = result
    _last_source_name = source_name
    _last_content     = content

    if save:
        print()
        section("Output Files")
        save_report(
            source_name, content, result,
            abs_path(REPORT_FILE, output_dir),
            abs_path(ALERT_LOG,   output_dir),
        )
