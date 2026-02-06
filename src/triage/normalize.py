import hashlib
from dataclasses import dataclass, asdict
from typing import Optional


def make_event_id(source: str, timestamp: str, raw: str, line_number: int | None = None) -> str:
    """Build a deterministic ID for one log event.

    Why include line_number:
    - Same raw line can appear multiple times in one file.
    - Adding line number keeps IDs stable for the same input file and ordering.
    """
    base = f"{source}|{timestamp}|{raw.strip()}"
    if line_number is not None:
        base = f"{line_number}|{base}"
    return hashlib.sha1(base.encode("utf-8")).hexdigest()

@dataclass
class Event:
    """Normalized event.

    Normalization = same fields for every log source,
    so detection and reporting code stays simple.
    """
    event_id: str           # deterministic ID for linking alerts back to events
    timestamp: str          # keep as string for now; we'll parse to datetime later
    source: str             # e.g., "linux_auth"
    event_type: str         # e.g., "auth_failed"
    user: str = ""
    ip: Optional[str] = None
    host: str = ""
    raw: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
