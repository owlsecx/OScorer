

from __future__ import annotations
from .deps import Any, Optional, Path, hashlib, json, os, sys, tempfile
from .constants import MAX_CONTENT_SIZE
from .ui import err

# ═══════════════════════════════════════════════════════════════
#   FILE UTILITIES
# ═══════════════════════════════════════════════════════════════

def is_frozen() -> bool:
    return getattr(sys, "frozen", False)


def base_dir() -> str:
    if is_frozen():
        return os.path.dirname(sys.executable)
    # package dir -> project dir (was the script dir in the single-file version)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def abs_path(name: str, output_dir: Optional[str] = None) -> str:
    root = output_dir if output_dir else base_dir()
    return os.path.join(root, name)


def atomic_write_json(path: str, obj: Any) -> None:
    """Write JSON atomically via a temp file then os.replace()."""
    d = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False)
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


def read_script(filepath: str) -> str:
    """Read a script file with size guard and encoding fallbacks."""
    p = Path(filepath)
    if not p.exists():
        err(f"File not found: {filepath}")
        sys.exit(1)
    if not p.is_file():
        err(f"Not a regular file: {filepath}")
        sys.exit(1)
    size = p.stat().st_size
    if size > MAX_CONTENT_SIZE:
        err(f"File too large ({size / 1024 / 1024:.1f} MB). Limit is 10 MB.")
        sys.exit(1)
    for enc in ("utf-8-sig", "utf-16", "latin-1"):
        try:
            return p.read_text(encoding=enc, errors="strict")
        except (UnicodeDecodeError, LookupError):
            continue
    return p.read_text(encoding="utf-8", errors="ignore")


def sha256_of(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
