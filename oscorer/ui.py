

from __future__ import annotations
from .constants import VERSION
from .deps import Any, Dict, List, Optional, Tuple, datetime, logging, os, sys

# ─── LOGGING SETUP ───────────────────────────────────────────
logging.basicConfig(
    level=logging.WARNING,
    format="%(levelname)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("OScorer")


# ─── TERMINAL CAPABILITY DETECTION ───────────────────────────
def _supports_color() -> bool:
    """Detect if the terminal supports ANSI color codes."""
    if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():
        return False
    term = os.environ.get("TERM", "")
    if term == "dumb":
        return False
    if os.environ.get("NO_COLOR"):
        return False
    return True


_COLOR_ENABLED = _supports_color()


# ─── COLORS ──────────────────────────────────────────────────
class C:
    RED     = "\033[91m"     if _COLOR_ENABLED else ""
    GREEN   = "\033[92m"     if _COLOR_ENABLED else ""
    YELLOW  = "\033[93m"     if _COLOR_ENABLED else ""
    CYAN    = "\033[96m"     if _COLOR_ENABLED else ""
    WHITE   = "\033[97m"     if _COLOR_ENABLED else ""
    BOLD    = "\033[1m"      if _COLOR_ENABLED else ""
    RESET   = "\033[0m"      if _COLOR_ENABLED else ""
    MAGENTA = "\033[95m"     if _COLOR_ENABLED else ""
    BLUE    = "\033[94m"     if _COLOR_ENABLED else ""
    DIM     = "\033[2m"      if _COLOR_ENABLED else ""
    ORANGE  = "\033[38;5;208m" if _COLOR_ENABLED else ""


def color(text: Any, clr: str) -> str:
    return clr + str(text) + C.RESET


# ─── BANNER ──────────────────────────────────────────────────
def banner() -> None:
    print(color(r"""
  ██████╗ ███████╗ ██████╗ ██████╗ ███████╗██████╗
 ██╔═══██╗██╔════╝██╔════╝██╔═══██╗██╔════╝██╔══██╗
 ██║   ██║███████╗██║     ██║   ██║█████╗  ██████╔╝
 ██║   ██║╚════██║██║     ██║   ██║██╔══╝  ██╔══██╗
 ╚██████╔╝███████║╚██████╗╚██████╔╝███████╗██║  ██║
  ╚═════╝ ╚══════╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝
""", C.CYAN))
    print(color("      PowerShell Obfuscation Scorer  " + VERSION, C.MAGENTA))
    print(color("  Risk Assessment · Threat Hunting · Script Analysis", C.WHITE))
    print()
    print(color("  Developer : ", C.DIM + C.WHITE) + color("khaled.s.haddad", C.CYAN) +
          color("   |   Website : ", C.DIM + C.WHITE) + color("owlsec.org", C.CYAN))
    print(color("─" * 62, C.CYAN))
    print()


# ─── HELP ────────────────────────────────────────────────────
def show_help() -> None:
    print()
    print(color("╔" + "═" * 60 + "╗", C.CYAN))
    print(color("║", C.CYAN) +
          color("         OScorer — Help & Usage                       ", C.BOLD + C.WHITE) +
          color("║", C.CYAN))
    print(color("╠" + "═" * 60 + "╣", C.CYAN))

    sections: List[Tuple[str, List[str]]] = [
        ("DESCRIPTION", [
            "OScorer analyzes PowerShell commands or scripts",
            "for obfuscation and malicious techniques, then",
            "assigns a risk score from 0–100 with breakdown.",
        ]),
        ("CLI USAGE", [
            "OScorer -f script.ps1",
            "OScorer -c 'IEX (New-Object Net.WebClient)...'",
            "OScorer --batch-dir ./scripts/",
            "OScorer -f script.ps1 --no-report",
            "OScorer -f script.ps1 --output-dir /tmp/reports",
            "OScorer --batch-dir ./dir --min-score 60",
            "OScorer -f script.ps1 --html report.html",
            "OScorer --version | --self-test | --no-color | --help",
        ]),
        ("SCORING FACTORS", [
            "Invoke-Expression / IEX usage",
            "EncodedCommand parameter (-enc)",
            "Base64 payloads — long, nested, decoded keywords",
            "Character casting [char] NNN  / backtick escapes",
            "Download cradles — WebClient, Invoke-WebRequest",
            "AMSI/ETW bypass — AmsiUtils, VirtualProtect",
            "Reflection / in-memory assembly loading",
            "Token density — special char ratio analysis",
            "Nested obfuscation depth detection",
            "Entropy analysis of strings",
        ]),
        ("RISK LEVELS", [
            "CRITICAL  score ≥ 80  — Immediate threat",
            "HIGH      score ≥ 60  — Strong indicators",
            "MEDIUM    score ≥ 40  — Suspicious activity",
            "LOW       score  < 40  — Minimal concern",
        ]),
        ("OUTPUT FILES", [
            "oscorer_report.json       — Full report of one script",
            "oscorer_report_NAME.json  — One per script (batch)",
            "oscorer_highrisk.log      — High-risk alert log",
            "oscorer_batch_report.json — Batch scan results",
            "Saved to --output-dir (default: current dir)",
        ]),
    ]

    for title, lines in sections:
        header_line = "  ┌─ " + title
        padding = 60 - len(header_line)
        print(color("║", C.CYAN) +
              color(header_line, C.YELLOW) +
              " " * max(padding, 0) +
              color("║", C.CYAN))
        for line in lines:
            padded = "  │  " + line
            pad = 60 - len(padded)
            print(color("║", C.CYAN) +
                  color(padded, C.WHITE) +
                  " " * max(pad, 0) +
                  color("║", C.CYAN))
        print(color("║", C.CYAN) + " " * 60 + color("║", C.CYAN))

    print(color("╚" + "═" * 60 + "╝", C.CYAN))
    print()


# ─── HELPERS ─────────────────────────────────────────────────
def print_header(title: str) -> None:
    print()
    print(color("─" * 62, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    print(color("─" * 62, C.CYAN))


def section(title: str) -> None:
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))


def row(key: str, val: Any, width: int = 24, val_color: Optional[str] = None) -> None:
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), vc))


def ok(msg: str) -> None:
    print("  " + color("[✔]", C.GREEN) + "  " + color(msg, C.WHITE))


def err(msg: str) -> None:
    print("  " + color("[✘]", C.RED) + "  " + color(msg, C.RED))


def warn(msg: str) -> None:
    print("  " + color("[!]", C.ORANGE) + "  " + color(msg, C.YELLOW))


def nfo(msg: str) -> None:
    print("  " + color("[*]", C.CYAN) + "  " + color(msg, C.DIM + C.WHITE))


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ─── RISK COLORS ─────────────────────────────────────────────
RISK_COLOR: Dict[str, str] = {
    "Critical": C.RED   + C.BOLD,
    "High":     C.RED,
    "Medium":   C.ORANGE,
    "Low":      C.GREEN,
}


def risk_color(level: str) -> str:
    return RISK_COLOR.get(level, C.WHITE)


def score_bar(score: int, width: int = 30) -> str:
    score  = max(0, min(score, 100))
    filled = int((score / 100) * width)
    empty  = width - filled
    clr    = (C.RED + C.BOLD if score >= 80 else
              C.RED          if score >= 60 else
              C.ORANGE       if score >= 40 else C.GREEN)
    return color("█" * filled, clr) + color("░" * empty, C.DIM)


def clear() -> None:
    if sys.stdout.isatty():
        print("\033[H\033[2J\033[3J", end="", flush=True)
