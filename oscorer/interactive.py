

from __future__ import annotations
from .deps import List, Optional, os
from .batch import batch_scan
from .constants import ALERT_LOG, REPORT_FILE
from .export import save_report
from .files import abs_path, read_script
from .menu import clear
from .report import print_report
from .session import _do_analysis, _last_content, _last_result, _last_source_name
from .ui import C, banner, color, err, nfo, print_header, risk_color, row, section, warn

# ═══════════════════════════════════════════════════════════════
#   INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

def _prompt(msg: str) -> str:
    """Input with consistent styling; handles EOF gracefully."""
    try:
        return input(color("  [»] ", C.YELLOW) + color(msg, C.WHITE)).strip()
    except EOFError:
        return ""


def module_scan_file(output_dir: Optional[str] = None) -> None:
    clear(); banner()
    print_header("Analyze Script File")
    warn("For authorized script review and threat hunting only.")
    print()

    path = _prompt("Path to .ps1 file: ")
    if not path:
        err("No path entered.")
        return
    if not os.path.isfile(path):
        err(f"File not found or not a regular file: {path}")
        return

    content     = read_script(path)
    source_name = os.path.basename(path)
    _do_analysis(source_name, content, output_dir=output_dir)


def module_scan_command(output_dir: Optional[str] = None) -> None:
    clear(); banner()
    print_header("Analyze Direct Command")
    warn("Paste or type the PowerShell command to analyze.")
    print()
    nfo("Enter the command below (single line or multi-line).")
    nfo("Type END on a new line to finish.")
    print()

    lines: List[str] = []
    while True:
        try:
            line = input(color("  [»] ", C.YELLOW))
        except EOFError:
            break
        if line.strip().upper() == "END":
            break
        lines.append(line)

    content = "\n".join(lines).strip()
    if not content:
        err("No command entered.")
        return

    _do_analysis("Direct Command", content, output_dir=output_dir)


def module_batch_scan_menu(output_dir: Optional[str] = None) -> None:
    clear(); banner()
    print_header("Batch Scan — Directory")
    warn("For authorized script review and threat hunting only.")
    print()

    directory = _prompt("Directory path: ")
    if not directory:
        err("No directory entered.")
        return
    if not os.path.isdir(directory):
        err(f"Directory not found: {directory}")
        return

    save_raw  = _prompt("Save reports for high-risk files? [Y/n]: ").lower()
    no_report = (save_raw == "n")

    min_raw = _prompt("Minimum score to report (0–100, default 70): ")
    try:
        min_score = int(min_raw) if min_raw else 70
        min_score = max(0, min(min_score, 100))
    except ValueError:
        min_score = 70

    print()
    batch_scan(directory, no_report=no_report,
               output_dir=output_dir, min_score=min_score)


def module_last_results() -> None:
    clear(); banner()
    print_header("Last Analysis Results")
    if not _last_source_name:
        warn("No analysis has been run yet in this session.")
        return
    print_report(_last_source_name, _last_result)


def module_export(output_dir: Optional[str] = None) -> None:
    clear(); banner()
    print_header("Export Last Results")
    if not _last_source_name:
        warn("No results to export. Run an analysis first.")
        return
    section("Exporting")
    row("Source", _last_source_name, val_color=C.MAGENTA)
    row("Score",  _last_result.get("score", "—"))
    row("Level",  _last_result.get("risk_level", "—"),
        val_color=risk_color(_last_result.get("risk_level", "Low")))
    print()
    save_report(
        _last_source_name, _last_content, _last_result,
        abs_path(REPORT_FILE, output_dir),
        abs_path(ALERT_LOG,   output_dir),
    )
