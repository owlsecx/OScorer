

from __future__ import annotations
from .deps import Any, Dict
from .ui import C, color, print_header, risk_color, row, score_bar, section, warn

# ═══════════════════════════════════════════════════════════════
#   REPORT PRINTER
# ═══════════════════════════════════════════════════════════════

def print_report(source_name: str, result: Dict[str, Any]) -> None:
    score      = result["score"]
    risk_level = result["risk_level"]
    rclr       = risk_color(risk_level)
    indicators = result["indicators"]
    by_cat     = result["by_category"]

    print_header(f"Analysis Report — {source_name}")

    section("Risk Assessment")
    row("Source",      source_name,              val_color=C.MAGENTA)
    row("SHA-256",     result["sha256"][:16] + "…", val_color=C.DIM + C.WHITE)
    row("Lines",       result["line_count"])
    row("Characters",  result["char_count"])
    row("Risk Score",  f"{score}/100",            val_color=rclr)
    row("Risk Level",  risk_level,                val_color=rclr)
    row("Indicators",  len(indicators))

    # Score bar
    bar = score_bar(score)
    print()
    print("  " + color("│", C.YELLOW) + "  " +
          color("Score  ", C.CYAN) + bar +
          color(f"  {score}/100", rclr))

    if result.get("short_discount"):
        warn("Short script — overall score reduced by 25%")

    # Category breakdown
    if by_cat:
        section("Score by Category")
        for cat, pts in sorted(by_cat.items(), key=lambda x: -x[1]):
            cat_bar = score_bar(min(pts, 100), width=20)
            print("  " + color("│", C.YELLOW) + "  " +
                  color(cat.ljust(14), C.CYAN) +
                  cat_bar +
                  color(f"  +{pts}", C.WHITE))

    # Indicators detail
    if indicators:
        section(f"Detected Indicators  ({len(indicators)})")
        print("  " + color("│", C.YELLOW) + "  " +
              color("Category".ljust(14), C.DIM) +
              color("Points".ljust(8), C.DIM) +
              color("Occurrences".ljust(14), C.DIM) +
              color("Description", C.DIM))
        print("  " + color("│", C.YELLOW) + color("  " + "─" * 56, C.DIM))

        for ind in sorted(indicators, key=lambda x: -x["points"]):
            pts_clr = (C.RED + C.BOLD if ind["points"] >= 40 else
                       C.RED          if ind["points"] >= 25 else
                       C.ORANGE       if ind["points"] >= 15 else C.YELLOW)
            print("  " + color("│", C.YELLOW) + "  " +
                  color(ind["category"].ljust(14), C.CYAN) +
                  color(f"+{ind['points']}".ljust(8), pts_clr) +
                  color(str(ind["occurrences"]).ljust(14), C.WHITE) +
                  color(ind["description"][:45], C.WHITE))
            if ind.get("sample"):
                sample = ind["sample"].replace("\n", " ")[:60]
                print("  " + color("│", C.YELLOW) + "  " +
                      color(" " * 14 + "→ ", C.DIM) +
                      color(sample, C.DIM))

    # Decoded payloads
    if result.get("enc_payloads"):
        section("Decoded EncodedCommand Payloads")
        for i, p in enumerate(result["enc_payloads"], 1):
            print("  " + color("│", C.YELLOW) + "  " +
                  color(f"[{i}] b64: ", C.DIM) +
                  color(p["b64_prefix"] + "…", C.DIM))
            preview = p["decoded_preview"].replace("\n", " ")[:100]
            print("  " + color("│", C.YELLOW) + "  " +
                  color("    →  ", C.ORANGE) + color(preview, C.WHITE))

    if result.get("b64_samples"):
        section("Suspicious Base64 Decoded Samples")
        for i, p in enumerate(result["b64_samples"], 1):
            preview = p["decoded_preview"].replace("\n", " ")[:100]
            print("  " + color("│", C.YELLOW) + "  " +
                  color(f"[{i}] →  ", C.ORANGE) + color(preview, C.WHITE))

    # Final verdict
    print()
    print(color("─" * 62, C.CYAN))
    if score >= 80:
        print("  " + color("[!]", C.RED + C.BOLD) + "  " +
              color("CRITICAL — Highly obfuscated / malicious script detected!",
                    C.RED + C.BOLD))
    elif score >= 60:
        print("  " + color("[!]", C.RED) + "  " +
              color("HIGH RISK — Strong obfuscation indicators present.", C.RED))
    elif score >= 40:
        print("  " + color("[!]", C.ORANGE) + "  " +
              color("MEDIUM RISK — Suspicious patterns detected.", C.ORANGE))
    else:
        print("  " + color("[✔]", C.GREEN) + "  " +
              color("LOW RISK — Minimal obfuscation detected.", C.GREEN))
    print(color("─" * 62, C.CYAN))
