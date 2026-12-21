

from __future__ import annotations
from .deps import re

# ═══════════════════════════════════════════════════════════════
#   NORMALIZATION
# ═══════════════════════════════════════════════════════════════

def normalize_text(content: str) -> str:
    """Strip comments, normalize whitespace, unify line endings."""
    s = content
    s = re.sub(r"<#.*?#>", " ", s, flags=re.DOTALL)   # block comments
    s = re.sub(r"(?m)^\s*#.*?$", " ", s)               # line comments
    s = re.sub(r"\r\n|\r", "\n", s)
    s = re.sub(r"[ \t]+", " ", s)
    return s.strip()
