

from __future__ import annotations
from .deps import Any, Dict, Generator, List, Optional, Path, Tuple, datetime
from .constants import ALERT_LOG, APP_NAME, BATCH_REPORT, MAX_BATCH_FILES, REPORT_FILE, VERSION
from .engine import score_powershell
from .export import save_page, save_report
from .files import abs_path, atomic_write_json, read_script
from .page import batch_page
from .ui import C, color, err, ok, print_header, risk_color, row, section, warn

# ═══════════════════════════════════════════════════════════════
#   BATCH SCANNER
# ═══════════════════════════════════════════════════════════════

def _iter_ps1_files(directory: str) -> Generator[Path, None, None]:
    """Yield up to MAX_BATCH_FILES PowerShell files under directory."""
    count = 0
    for p in sorted(Path(directory).rglob("*")):
        if p.suffix.lower() not in (".ps1", ".psm1", ".psd1") or not p.is_file():
            continue
        if count >= MAX_BATCH_FILES:
            warn(f"Batch cap reached ({MAX_BATCH_FILES} files). Skipping remainder.")
            break
        yield p
        count += 1


def batch_scan(
    directory: str,
    no_report: bool = False,
    output_dir: Optional[str] = None,
    min_score: int = 70,
    html_file: str = "",
) -> Tuple[List[Dict[str, Any]], bool]:
    """(one entry per script, whether everything could be read and saved)"""
    problems: List[str] = []
    good = True
    ps1_files = list(_iter_ps1_files(directory))

    if not ps1_files:
        warn(f"No .ps1, .psm1 or .psd1 files found in: {directory}")
        return [], False

    print_header(f"Batch Scan — {len(ps1_files)} scripts")
    section("Scanning")

    batch_results: List[Dict[str, Any]] = []
    alert_path    = abs_path(ALERT_LOG,   output_dir)

    for i, fpath in enumerate(ps1_files, 1):
        try:
            content, sha = read_script(str(fpath))
            if not content.strip():
                raise ValueError("no text in it")
            result = score_powershell(content)
            result["sha256"] = sha
        except (OSError, ValueError) as exc:
            problems.append(f"{fpath}: {exc}")
            warn(f"Not scored: {fpath.name} — {exc}")
            continue

        score = result["score"]
        level = result["risk_level"]
        rclr  = risk_color(level)

        print("  " + color("│", C.YELLOW) + "  " +
              color(f"[{i:>4}]", C.DIM) + "  " +
              color(fpath.name[:35].ljust(35), C.WHITE) +
              color(f"{score:>3}/100", rclr) + "  " +
              color(f"[{level}]", rclr))

        entry: Dict[str, Any] = {
            "file":       str(fpath),
            "sha256":     result.get("sha256", ""),
            "score":      score,
            "risk_level": level,
            "indicators": len(result["indicators"]),
            "found":      sorted(result["indicators"], key=lambda x: -x["points"]),
        }
        batch_results.append(entry)

        if not no_report and score >= min_score:
            # one report per script; a second one would replace the first
            name = REPORT_FILE.replace(".json", f"_{fpath.stem}_{sha[:8]}.json")
            good = save_report(str(fpath), result, abs_path(name, output_dir), alert_path) and good

    # ── Batch summary ─────────────────────────────────────────
    section("Batch Summary")
    critical = sum(1 for r in batch_results if r["risk_level"] == "Critical")
    high     = sum(1 for r in batch_results if r["risk_level"] == "High")
    medium   = sum(1 for r in batch_results if r["risk_level"] == "Medium")
    low      = sum(1 for r in batch_results if r["risk_level"] == "Low")

    row("Total files", len(batch_results))
    row("Critical",    critical, val_color=C.RED + C.BOLD if critical else C.DIM)
    row("High",        high,     val_color=C.RED          if high     else C.DIM)
    row("Medium",      medium,   val_color=C.ORANGE       if medium   else C.DIM)
    row("Low",         low,      val_color=C.GREEN)
    if problems:
        row("Not scored", len(problems), val_color=C.ORANGE)

    if not no_report:
        batch_report_path = abs_path(BATCH_REPORT, output_dir)
        try:
            atomic_write_json(batch_report_path, {
                "meta": {
                    "tool":       APP_NAME,
                    "version":    VERSION,
                    "directory":  directory,
                    "scanned_at": datetime.now().isoformat(),
                    "total":      len(batch_results),
                    "not_scored": problems,
                },
                "results": batch_results,
            })
            ok(f"Batch report  →  {batch_report_path}")
        except OSError as exc:
            err(f"Could not save batch report: {exc}")
            good = False
    if html_file:
        good = save_page(html_file, batch_page(directory, batch_results, problems)) and good

    return batch_results, good and not problems
