

from __future__ import annotations
from .deps import List, Optional, os
from .batch import batch_scan
from .constants import ALERT_LOG, BATCH_REPORT, REPORT_FILE
from .export import save_page, save_report
from .files import abs_path, read_script
from .page import result_page
from .report import print_report
from .session import LAST, _do_analysis
from .ui import C, banner, clear, color, err, nfo, print_header, risk_color, row, section, warn

# ═══════════════════════════════════════════════════════════════
#   INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

def _prompt(msg: str) -> str:
    """Input with consistent styling; Ctrl+D ends the program."""
    return input(color("  [»] ", C.YELLOW) + color(msg, C.WHITE)).strip()


def module_scan_file(output_dir: Optional[str] = None) -> None:
    clear(); banner()
    print_header("Analyze Script File")
    warn("For authorized script review and threat hunting only.")
    print()

    path = _prompt("Path to .ps1 file: ").strip("'\"")
    path = os.path.expanduser(path)
    if not path:
        err("No path entered.")
        return
    if not os.path.isfile(path):
        err(f"File not found or not a regular file: {path}")
        return

    try:
        content, sha = read_script(path)
    except (OSError, ValueError) as exc:
        err(str(exc))
        return
    _do_analysis(os.path.basename(path), content, output_dir=output_dir, sha256=sha)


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

    directory = _prompt("Directory path: ").strip("'\"")
    directory = os.path.expanduser(directory)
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
    batch_scan(directory, no_report=no_report, output_dir=output_dir, min_score=min_score,
               html_file="" if no_report else abs_path(BATCH_REPORT.replace(".json", ".html"), output_dir))


def module_last_results() -> None:
    clear(); banner()
    print_header("Last Analysis Results")
    if not LAST["source"]:
        warn("No analysis has been run yet in this session.")
        return
    print_report(LAST["source"], LAST["result"])


def module_export(output_dir: Optional[str] = None) -> None:
    clear(); banner()
    print_header("Export Last Results")
    if not LAST["source"]:
        warn("No results to export. Run an analysis first.")
        return
    section("Exporting")
    row("Source", LAST["source"], val_color=C.MAGENTA)
    row("Score",  LAST["result"].get("score", "—"))
    row("Level",  LAST["result"].get("risk_level", "—"),
        val_color=risk_color(LAST["result"].get("risk_level", "Low")))
    print()
    save_report(
        LAST["source"], LAST["result"],
        abs_path(REPORT_FILE, output_dir),
        abs_path(ALERT_LOG,   output_dir),
    )
    save_page(abs_path(REPORT_FILE.replace(".json", ".html"), output_dir), result_page(LAST["source"], LAST["result"]))
