

from __future__ import annotations
from .deps import Any, Dict, List
from .base64_helpers import detect_nested_obfuscation, extract_encodedcommand_payloads, find_suspicious_b64
from .constants import MAX_CONTENT_SIZE
from .files import sha256_of
from .normalize import normalize_text, plain_text
from .patterns import PATTERNS, WEAK, WEAK_ALONE, WEAK_NEXT, entropy_score, token_density_score

# ═══════════════════════════════════════════════════════════════
#   MAIN SCORING ENGINE
# ═══════════════════════════════════════════════════════════════

def score_powershell(content: str) -> Dict[str, Any]:
    """Analyze PowerShell content and return a structured result dict."""
    if not isinstance(content, str):
        raise TypeError("content must be a str")
    if len(content) > MAX_CONTENT_SIZE:
        raise ValueError(f"Content exceeds {MAX_CONTENT_SIZE // 1024 // 1024} MB limit")

    normalized   = normalize_text(content)
    plain        = plain_text(normalized)
    line_count   = len(content.splitlines())
    points       = {"strong": 0, "weak": 0}
    indicators:  List[Dict[str, Any]] = []
    by_category: Dict[str, int]       = {}

    def _add(cat: str, pts: int, desc: str, occ: int, sample: str = "") -> None:
        points["weak" if desc in WEAK or cat == "Density" else "strong"] += pts
        by_category[cat] = by_category.get(cat, 0) + pts
        indicators.append({
            "category":    cat,
            "description": desc,
            "points":      pts,
            "occurrences": occ,
            "sample":      sample,
        })

    # ── Pattern matching ──────────────────────────────────────
    for worth, pattern, desc, cat in PATTERNS:
        matches = list(pattern.finditer(plain)) or list(pattern.finditer(normalized))
        if matches:
            # the second and third time add a quarter each
            add = worth + worth * min(len(matches) - 1, 2) // 4
            _add(cat, add, desc, len(matches), matches[0].group(0)[:80])

    # ── EncodedCommand decoding ───────────────────────────────
    enc_payloads = extract_encodedcommand_payloads(plain)
    if enc_payloads:
        _add("Encoding", 30, "Decoded EncodedCommand payload detected",
             len(enc_payloads), enc_payloads[0][1][:80])

    # ── Suspicious Base64 blobs ───────────────────────────────
    b64_samples = find_suspicious_b64(plain)
    if b64_samples:
        _add("Encoding", 25, "Base64 payload decodes to suspicious keywords",
             len(b64_samples), b64_samples[0][1][:80])

    # ── Token density ─────────────────────────────────────────
    td_pts, td_reason = token_density_score(normalized)
    if td_pts:
        _add("Density", td_pts, td_reason or "High token density", 1)

    # ── Entropy analysis ──────────────────────────────────────
    ent_pts, ent_reason = entropy_score(normalized)
    if ent_pts:
        _add("Encoding", ent_pts, ent_reason or "High entropy string", 1)

    # ── Nested obfuscation ────────────────────────────────────
    nest_pts = detect_nested_obfuscation(plain)
    if nest_pts:
        _add("Encoding", nest_pts, "Nested obfuscation layers detected", 1)

    score = points["strong"] + min(points["weak"], WEAK_NEXT if points["strong"] else WEAK_ALONE)

    # ── Short-script discount ─────────────────────────────────
    short_discount = False
    if line_count < 3 and points["strong"] < 40:   # an attack is often one line
        score = int(score * 0.75)
        short_discount = True

    score = max(0, min(score, 100))

    # ── Risk level ────────────────────────────────────────────
    if   score >= 80: risk_level = "Critical"
    elif score >= 60: risk_level = "High"
    elif score >= 40: risk_level = "Medium"
    else:             risk_level = "Low"

    return {
        "score":          score,
        "risk_level":     risk_level,
        "line_count":     line_count,
        "char_count":     len(content),
        "sha256":         sha256_of(content),
        "indicators":     indicators,
        "by_category":    by_category,
        "short_discount": short_discount,
        "enc_payloads":   [
            {"b64_prefix": b, "decoded_preview": d[:400]}
            for b, d in enc_payloads[:3]
        ],
        "b64_samples":    [
            {"b64_prefix": b, "decoded_preview": d[:400]}
            for b, d in b64_samples[:3]
        ],
    }
