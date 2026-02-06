from pathlib import Path
from typing import Iterable

def read_lines(path: str | Path) -> Iterable[str]:
    """Read a text file safely and yield non-empty lines.

    Why:
      Logs can contain odd characters. We don't want the program to crash.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Input file not found: {p}")

    text = p.read_text(encoding="utf-8", errors="ignore")
    for line in text.splitlines():
        if line.strip():
            yield line
