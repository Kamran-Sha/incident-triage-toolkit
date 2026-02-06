from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta, time
from typing import Iterable


def parse_log_timestamp(timestamp_text: str, year: int | None = None) -> datetime:
    """Convert syslog-style timestamp text into a datetime.

    Linux auth logs often look like ``Jan 27 08:03:55`` and do not include year.
    We default to the current year, then apply a small rollover guard:
    if a parsed value lands far in the future, treat it as last year.
    """
    assumed_year = year if year is not None else datetime.now().year
    normalized_text = " ".join(timestamp_text.split())
    parsed = datetime.strptime(f"{assumed_year} {normalized_text}", "%Y %b %d %H:%M:%S")

    # Syslog files near New Year can contain last year's December entries.
    if year is None:
        now = datetime.now()
        if parsed - now > timedelta(days=2):
            parsed = parsed.replace(year=assumed_year - 1)

    return parsed


def sort_events(events: Iterable[dict]) -> list[dict]:
    """Return events sorted by parsed timestamp."""
    return sorted(events, key=lambda event: parse_log_timestamp(event["timestamp"]))


def detect_alerts(events: list[dict]) -> list[dict]:
    """Run triage rules and return alert objects.

    Alert rules:
    - Bruteforce: same IP has >= 3 auth_failed events inside 2 minutes.
    - Off-hours success: auth_success between 00:00 and 05:00.
    - Sudo command: any sudo command is interesting during triage.
    """
    ordered = sort_events(events)

    alerts: list[dict] = []
    alerts.extend(_detect_bruteforce(ordered))
    alerts.extend(_detect_off_hours_success(ordered))
    alerts.extend(_detect_sudo_commands(ordered))
    return alerts


def _detect_bruteforce(events: list[dict]) -> list[dict]:
    """Rule A: detect many failed logins from one IP in a short time window."""
    window_seconds = 120
    threshold = 3
    failures_by_ip: dict[str, deque[tuple[str, datetime, dict]]] = defaultdict(deque)
    alerts: list[dict] = []
    used_event_ids: set[str] = set()

    for event in events:
        if event["event_type"] != "auth_failed":
            continue

        ip = event.get("ip")
        if not ip:
            continue

        event_time = parse_log_timestamp(event["timestamp"])
        event_id = str(event["event_id"])
        bucket = failures_by_ip[ip]
        bucket.append((event_id, event_time, event))

        while bucket and (event_time - bucket[0][1]).total_seconds() > window_seconds:
            bucket.popleft()

        if len(bucket) >= threshold:
            related_ids = [item[0] for item in bucket]
            if any(item_id in used_event_ids for item_id in related_ids):
                continue

            first_seen = bucket[0][1]
            last_seen = bucket[-1][1]
            evidence = [item[2]["raw"] for item in bucket]
            alert = {
                "alert_type": "bruteforce_auth_failures",
                "severity": "high",
                "summary": f"Possible bruteforce: {len(bucket)} failed logins from {ip} within 2 minutes.",
                "ip": ip,
                "user": _most_common_user([item[2] for item in bucket]),
                "first_seen": first_seen.isoformat(),
                "last_seen": last_seen.isoformat(),
                "count": len(bucket),
                "related_event_ids": related_ids,
                "evidence": evidence,
            }
            alerts.append(alert)
            used_event_ids.update(related_ids)

    return alerts


def _detect_off_hours_success(events: list[dict]) -> list[dict]:
    """Rule B: detect successful logins during off-hours (00:00-05:00)."""
    off_hours_start = time(0, 0, 0)
    off_hours_end = time(5, 0, 0)
    alerts: list[dict] = []
    for event in events:
        if event["event_type"] != "auth_success":
            continue

        when = parse_log_timestamp(event["timestamp"])
        if off_hours_start <= when.time() <= off_hours_end:
            alerts.append(
                {
                    "alert_type": "off_hours_auth_success",
                    "severity": "medium",
                    "summary": f"Successful login during off-hours by user '{event.get('user', '')}'.",
                    "ip": event.get("ip") or None,
                    "user": event.get("user", ""),
                    "first_seen": when.isoformat(),
                    "last_seen": when.isoformat(),
                    "count": 1,
                    "related_event_ids": [event["event_id"]],
                    "evidence": [event.get("raw", "")],
                }
            )
    return alerts


def _detect_sudo_commands(events: list[dict]) -> list[dict]:
    """Rule C: flag sudo commands as activity worth triage review."""
    alerts: list[dict] = []
    for event in events:
        if event["event_type"] != "sudo_command":
            continue

        user = event.get("user", "")
        severity = "medium" if user in {"root", "admin"} else "low"
        when = parse_log_timestamp(event["timestamp"])
        alerts.append(
            {
                "alert_type": "sudo_command",
                "severity": severity,
                "summary": f"Sudo command executed by user '{user}'.",
                "ip": event.get("ip") or None,
                "user": user,
                "first_seen": when.isoformat(),
                "last_seen": when.isoformat(),
                "count": 1,
                "related_event_ids": [event["event_id"]],
                "evidence": [event.get("raw", "")],
            }
        )
    return alerts


def _most_common_user(events: list[dict]) -> str:
    """Return the most frequent user in a small event list."""
    counts: dict[str, int] = defaultdict(int)
    for event in events:
        user = event.get("user", "")
        if user:
            counts[user] += 1

    if not counts:
        return ""
    return max(counts, key=counts.get)
