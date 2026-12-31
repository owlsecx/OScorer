

from __future__ import annotations
from .deps import Optional, sys
from .interactive import module_batch_scan_menu, module_export, module_last_results, module_scan_command, module_scan_file
from .ui import C, banner, clear, color, err, now_str, show_help

# ═══════════════════════════════════════════════════════════════
#   MAIN MENU
# ═══════════════════════════════════════════════════════════════

def pause() -> None:
    input(color("\n  [↩] Press Enter to continue...", C.YELLOW))


def main_menu(output_dir: Optional[str] = None) -> None:
    while True:
        clear()
        banner()

        print(color("  " + now_str(), C.DIM))
        print()

        items = [
            ("1", "Scan Script File  ",
             "Analyze a .ps1 file",                       C.GREEN),
            ("2", "Scan Command      ",
             "Paste / type a PowerShell command",          C.GREEN),
            ("3", "Batch Scan        ",
             "Scan all .ps1 files in a directory",         C.CYAN),
            ("4", "Last Results      ",
             "View results from last analysis",            C.CYAN),
            ("5", "Export Results    ",
             "Save last results as JSON and HTML",           C.CYAN),
        ]
        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr) + "  " +
                  color(name, C.WHITE) + " " +
                  color("─ " + desc, C.DIM))

        print()
        print(color("  [H]", C.YELLOW) + color("  Help              ", C.WHITE) +
              color("─ Scoring factors, risk levels, output", C.DIM))
        print(color("  [0]", C.RED)    + color("  Exit", C.WHITE))
        print()
        print(color("─" * 62, C.CYAN))

        try:
            choice = input(color("  [»] ", C.YELLOW) + color("Select option: ", C.WHITE)).strip().upper()
        except EOFError:
            print(color("\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN))
            return

        if choice == "0":
            print(color("\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN))
            sys.exit(0)
        elif choice == "H":
            clear(); banner(); show_help(); pause()
        elif choice == "1":
            module_scan_file(output_dir);         pause()
        elif choice == "2":
            module_scan_command(output_dir);      pause()
        elif choice == "3":
            module_batch_scan_menu(output_dir);   pause()
        elif choice == "4":
            module_last_results();                pause()
        elif choice == "5":
            module_export(output_dir);            pause()
        else:
            err("Invalid option. Type H for help.")
            pause()
