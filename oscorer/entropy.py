

from __future__ import annotations
from .deps import Dict, List, re

# ═══════════════════════════════════════════════════════════════
#   ENTROPY ANALYSIS
# ═══════════════════════════════════════════════════════════════

def shannon_entropy(data: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not data:
        return 0.0
    import math
    freq: Dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def high_entropy_strings(content: str, threshold: float = 4.5,
                          min_len: int = 30, max_samples: int = 3) -> List[str]:
    """Find substrings with suspiciously high entropy (possible encoded payloads)."""
    samples: List[str] = []
    # Look at whitespace-delimited tokens
    for token in re.split(r"[\s\"'`,;(){}\[\]]+", content):
        if len(token) >= min_len and shannon_entropy(token) >= threshold:
            samples.append(token[:80])
            if len(samples) >= max_samples:
                break
    return samples
