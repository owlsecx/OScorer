

from __future__ import annotations
from .patterns import ENC_OPTION
from .deps import List, Optional, Tuple, base64, re

# ═══════════════════════════════════════════════════════════════
#   BASE64 HELPERS
# ═══════════════════════════════════════════════════════════════

B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")

_PS_KEYWORDS = frozenset([
    "powershell", "iex", "invoke", "download", "webclient",
    "http", "amsi", "etw", "reflection", "bypass", "shellcode",
    "assembly", "marshal", "virtualalloc", "createthread",
])


def safe_b64decode(s: str) -> Optional[bytes]:
    """Decode base64 with automatic padding, returns None on failure."""
    try:
        s2  = s.strip()
        pad = (-len(s2)) % 4
        return base64.b64decode(s2 + "=" * pad, validate=False)
    except Exception:
        return None


def decode_ps_encodedcommand(raw: bytes) -> str:
    """Try common encodings for a decoded -EncodedCommand payload."""
    for enc in ("utf-16-le", "utf-8", "latin-1"):
        try:
            txt = raw.decode(enc, errors="ignore")
            if txt and any(k in txt.lower() for k in _PS_KEYWORDS):
                return txt
        except Exception:
            continue
    # Final fallback
    try:
        return raw.decode("utf-16-le", errors="ignore")
    except Exception:
        return ""


def extract_encodedcommand_payloads(content: str) -> List[Tuple[str, str]]:
    payloads: List[Tuple[str, str]] = []
    pat = re.compile(ENC_OPTION + r"\s+['\"]?([A-Za-z0-9+/=]{16,})")
    for m in pat.finditer(content):
        raw = safe_b64decode(m.group(1))
        if raw:
            decoded = decode_ps_encodedcommand(raw)
            if decoded.strip():
                payloads.append((m.group(1)[:60], decoded))
    return payloads


def find_suspicious_b64(content: str, max_samples: int = 3) -> List[Tuple[str, str]]:
    """Find base64 strings that decode to suspicious PowerShell keywords."""
    samples: List[Tuple[str, str]] = []
    for m in B64_RE.finditer(content):
        raw = safe_b64decode(m.group(0))
        if not raw:
            continue
        for enc in ("utf-8", "utf-16-le", "latin-1"):
            try:
                decoded = raw.decode(enc, errors="ignore")
                if any(k in decoded.lower() for k in _PS_KEYWORDS):
                    samples.append((m.group(0)[:60], decoded[:400]))
                    break
            except Exception:
                continue
        if len(samples) >= max_samples:
            break
    return samples


def detect_nested_obfuscation(content: str) -> int:
    """
    Detect layered obfuscation: e.g. IEX inside a decoded base64 payload.
    Returns an additional point value (0 if nothing detected).
    """
    enc_payloads = extract_encodedcommand_payloads(content)
    nested_score = 0
    for _, decoded in enc_payloads:
        # If the decoded payload itself contains -enc or IEX, it's nested
        if re.search(r"(?i)-enc\b|\biex\b|invoke-expression|frombase64string", decoded):
            nested_score += 20
    return min(nested_score, 40)
