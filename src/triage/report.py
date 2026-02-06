from __future__ import annotations

from datetime import datetime
from pathlib import Path

from .detect import parse_log_timestamp, sort_events


def write_markdown_report(
    output_path: str | Path,
    input_file: str,
    events: list[dict],
    alerts: list[dict],
) -> None:
    """Create a Markdown incident report.

    Report terms:
    - Timeline: ordered list of what happened and when.
    - Triage: quick prioritization to decide what needs investigation first.
    """
    ordered_events = sort_events(events)
    now_text = datetime.now().isoformat(timespec="seconds")

    lines: list[str] = []
    lines.append("# Incident Triage Report")
    lines.append("")
    lines.append(f"- Analysis time: {now_text}")
    lines.append(f"- Input file: `{input_file}`")
    lines.append(f"- Total normalized events: {len(events)}")
    lines.append(f"- Total alerts: {len(alerts)}")
    lines.append("")

    lines.append("## Executive Summary")
    lines.append("")
    lines.append(_build_executive_summary(alerts))
    lines.append("")

    lines.append("## Timeline")
    lines.append("")
    if ordered_events:
        for event in ordered_events:
            lines.append(_timeline_line(event))
    else:
        lines.append("- No events were parsed from the input log.")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if alerts:
        for index, alert in enumerate(alerts, start=1):
            lines.extend(_finding_block(index, alert))
    else:
        lines.append("- No alerts were triggered by the configured rules.")
    lines.append("")

    lines.append("## Recommended Next Steps")
    lines.append("")
    lines.extend(_recommended_next_steps(alerts))
    lines.append("")

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines), encoding="utf-8")


def _build_executive_summary(alerts: list[dict]) -> str:
    if not alerts:
        return "No suspicious activity was detected by the current rule set."

    by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    for alert in alerts:
        level = str(alert.get("severity", "low")).lower()
        if level not in by_severity:
            by_severity[level] = 0
        by_severity[level] += 1

    return (
        "The log contains suspicious authentication and privilege activity. "
        f"Alerts by severity: high={by_severity.get('high', 0)}, "
        f"medium={by_severity.get('medium', 0)}, low={by_severity.get('low', 0)}."
    )


def _timeline_line(event: dict) -> str:
    when = parse_log_timestamp(event["timestamp"]).isoformat(sep=" ", timespec="seconds")
    event_type = event.get("event_type", "")
    user = event.get("user", "") or "-"
    ip = event.get("ip", "") or "-"
    return f"- {when} | {event_type} | user={user} | ip={ip}"


def _finding_block(index: int, alert: dict) -> list[str]:
    alert_type = alert.get("alert_type", "unknown")
    severity = str(alert.get("severity", "low")).upper()
    summary = alert.get("summary", "")
    first_seen = alert.get("first_seen", "")
    last_seen = alert.get("last_seen", "")
    count = alert.get("count", 0)
    related = alert.get("related_event_ids", [])
    evidence = alert.get("evidence", [])

    block: list[str] = [
        f"### {index}. {alert_type} ({severity})",
        f"- Summary: {summary}",
        f"- First seen: {first_seen}",
        f"- Last seen: {last_seen}",
        f"- Event count: {count}",
        f"- Related event IDs: {related}",
        "- Evidence:",
    ]

    if evidence:
        for line in evidence[:3]:
            block.append(f"  - `{line}`")
    else:
        block.append("  - No raw evidence captured.")
    block.append("")
    return block


def _recommended_next_steps(alerts: list[dict]) -> list[str]:
    """Build practical next steps based on which alerts actually fired."""
    if not alerts:
        return [
            "- No urgent findings from current rules. Keep monitoring and tune thresholds as needed.",
        ]

    alert_types = {str(alert.get("alert_type", "")) for alert in alerts}
    steps: list[str] = []

    if "bruteforce_auth_failures" in alert_types:
        steps.append("- Block or rate-limit source IPs involved in repeated auth failures.")
        steps.append("- Review SSH/authentication hardening (MFA, password policy, lockout settings).")
        steps.append("- Check whether any successful logins occurred after those failure bursts.")

    if "sudo_command" in alert_types:
        steps.append("- Validate each sudo command and confirm the user's operational intent.")
        steps.append("- Review privileged activity for least-privilege and unusual command patterns.")

    if "off_hours_auth_success" in alert_types:
        steps.append("- Review off-hours login context with system owners for expected vs unusual access.")

    steps.append("- Add these rules to scheduled monitoring and keep alert evidence for investigations.")
    return steps
