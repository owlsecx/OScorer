

from __future__ import annotations
from .deps import Any, Optional, Path, Tuple, hashlib, json, os, tempfile
from .constants import MAX_CONTENT_SIZE

# ═══════════════════════════════════════════════════════════════
#   FILE UTILITIES
# ═══════════════════════════════════════════════════════════════

def abs_path(name: str, output_dir: Optional[str] = None) -> str:
    """In the chosen directory, else in the current one."""
    return os.path.join(output_dir or os.getcwd(), name)


def atomic_write_json(path: str, obj: Any) -> None:
    """Write JSON atomically via a temp file then os.replace()."""
    d = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def atomic_append_line(path: str, line: str) -> None:
    d = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(d, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def decode_script(raw: bytes) -> str:
    """Text of a script. Windows PowerShell writes UTF-16 by default, old
    scripts are Windows-1252."""
    for mark, enc in ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if raw.startswith(mark):
            return raw.decode(enc, errors="replace")
    head = raw[:4096]
    if len(head) > 3 and head.count(0) > len(head) // 4:       # UTF-16 without a mark
        return raw.decode("utf-16-le" if head[1::2].count(0) >= head[0::2].count(0) else "utf-16-be", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def read_script(filepath: str) -> Tuple[str, str]:
    """(text, SHA-256 of the file). Raises OSError or ValueError with the reason."""
    p = Path(filepath)
    if not p.is_file():
        raise ValueError(f"Not a regular file: {filepath}" if p.exists() else f"File not found: {filepath}")
    size = p.stat().st_size
    if size > MAX_CONTENT_SIZE:
        raise ValueError(f"File too large ({size / 1024 / 1024:.1f} MB). Limit is {MAX_CONTENT_SIZE // 1024 // 1024} MB.")
    raw = p.read_bytes()
    return decode_script(raw), hashlib.sha256(raw).hexdigest()


def sha256_of(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
