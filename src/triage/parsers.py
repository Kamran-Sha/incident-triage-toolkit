import re
from typing import Optional
from .normalize import Event, make_event_id

SSH_FAILED_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+Failed password for (invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)
SSH_ACCEPTED_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+Accepted password for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)
SUDO_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+sudo:\s+(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.+)$"
)

def parse_linux_auth_line(line: str, line_number: int | None = None) -> Optional[Event]:
    """Parse one Linux auth-style line into an Event (or None)."""
    m = SSH_FAILED_RE.match(line)
    if m:
        source = "linux_auth"
        timestamp = m.group("ts")
        return Event(
            event_id=make_event_id(source=source, timestamp=timestamp, raw=line, line_number=line_number),
            timestamp=timestamp,
            host=m.group("host"),
            source=source,
            event_type="auth_failed",
            user=m.group("user"),
            ip=m.group("ip"),
            raw=line,
        )

    m = SSH_ACCEPTED_RE.match(line)
    if m:
        source = "linux_auth"
        timestamp = m.group("ts")
        return Event(
            event_id=make_event_id(source=source, timestamp=timestamp, raw=line, line_number=line_number),
            timestamp=timestamp,
            host=m.group("host"),
            source=source,
            event_type="auth_success",
            user=m.group("user"),
            ip=m.group("ip"),
            raw=line,
        )

    m = SUDO_RE.match(line)
    if m:
        source = "linux_auth"
        timestamp = m.group("ts")
        return Event(
            event_id=make_event_id(source=source, timestamp=timestamp, raw=line, line_number=line_number),
            timestamp=timestamp,
            host=m.group("host"),
            source=source,
            event_type="sudo_command",
            user=m.group("user"),
            ip=None,
            raw=line,
        )

    return None
