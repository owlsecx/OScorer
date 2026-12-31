from __future__ import annotations
from .deps import Any, Dict, List, datetime
from .constants import APP_NAME, DEVELOPER, VERSION, WEBSITE
from .htmlkit import html_bars, html_chip, html_page, html_search, html_table, html_tiles

# ════════════════════════════════════════════════════════
#   HTML REPORT
# ════════════════════════════════════════════════════════

_TONE = {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low"}


def _page(title: str, meta: List[Any], body: str) -> str:
    return html_page(APP_NAME, VERSION, f"{DEVELOPER} · {WEBSITE}", title,
                     [*meta, ("Time", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))], body,
                     "a score is a hint for a person to look, not a verdict")


def result_page(source_name: str, result: Dict[str, Any]) -> str:
    """One analysed script as a self-contained page; every text is escaped."""
    found = sorted(result["indicators"], key=lambda i: -i["points"])
    body = html_tiles([("Score", f"{result['score']}/100", result["risk_level"]), ("Indicators", str(len(found)), ""),
                       ("Lines", str(result["line_count"]), ""), ("Characters", str(result["char_count"]), "")])
    if result["by_category"]:
        body += html_bars("Points by category", sorted(result["by_category"].items(), key=lambda x: -x[1]))
    if found:
        body += "<h2>Indicators</h2>" + html_search("Filter…") + html_table(
            ["Category", "Points", "Times", "What", "Found text"],
            [[i["category"], i["points"], i["occurrences"], i["description"], i.get("sample", "")] for i in found], True)
    hidden = result["enc_payloads"] + result["b64_samples"]
    if hidden:
        body += "<h2>Decoded text</h2>" + html_table(["Encoded", "Decoded"],
                                                     [[p["b64_prefix"] + "…", p["decoded_preview"]] for p in hidden])
    return _page("Script analysis", [("Source", source_name), ("SHA-256", result["sha256"]), ("Risk", result["risk_level"])], body)


def batch_page(directory: str, results: List[Dict[str, Any]], problems: List[str]) -> str:
    count = {level: sum(r["risk_level"] == level for r in results) for level in _TONE}
    rows = [[(html_chip(r["risk_level"], _TONE[r["risk_level"]]), ""), r["score"], r["file"],
             "; ".join(i["description"] for i in r["found"][:6]), r["sha256"]]
            for r in sorted(results, key=lambda r: -r["score"])]
    body = (html_tiles([("Scripts", str(len(results)), ""), *((k, str(v), "") for k, v in count.items()),
                        ("Not read", str(len(problems)), "")])
            + "<h2>Scripts</h2>" + html_search("Filter by file or indicator…")
            + html_table(["Risk", "Score", "File", "Strongest indicators", "SHA-256"], rows, True))
    if problems:
        body += "<h2>Not read</h2>" + html_table(["File and reason"], [[p] for p in problems])
    return _page("Batch scan", [("Directory", directory)], body)
