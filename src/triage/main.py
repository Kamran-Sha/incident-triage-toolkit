import argparse
import json
from pathlib import Path

from .detect import detect_alerts
from .ingest import read_lines
from .parsers import parse_linux_auth_line
from .report import write_markdown_report


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as file_obj:
        for row in rows:
            file_obj.write(json.dumps(row, ensure_ascii=False) + "\n")


def write_json(path: Path, payload: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _severity_breakdown(alerts: list[dict]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for alert in alerts:
        level = str(alert.get("severity", "low")).lower()
        if level in counts:
            counts[level] += 1
    return counts


def _print_event_head(events: list[dict], head: int) -> None:
    preview = events[: max(head, 0)]
    print(f"First {len(preview)} normalized events:")
    for event in preview:
        print(json.dumps(event, ensure_ascii=False))


def run(input_path: str, out_dir: str, verbose: bool = False, head: int = 3) -> int:
    out = Path(out_dir)
    events: list[dict] = []
    skipped_lines = 0

    if verbose:
        print("[1] Reading log lines...")
    for line_number, line in enumerate(read_lines(input_path), start=1):
        event = parse_linux_auth_line(line, line_number=line_number)
        if event is None:
            skipped_lines += 1
            continue
        events.append(event.to_dict())

    if verbose:
        print(f"[2] Parsed events: {len(events)}")
        print(f"Skipped unparsed lines: {skipped_lines}")

    _print_event_head(events, head=head)

    events_path = out / "events.jsonl"
    alerts = detect_alerts(events)
    breakdown = _severity_breakdown(alerts)
    if verbose:
        print(
            "[3] Generated alerts: "
            f"{len(alerts)} (high={breakdown['high']}, med={breakdown['medium']}, low={breakdown['low']})"
        )

    if verbose:
        print("[4] Writing outputs: events.jsonl, alerts.json, report.md")
    write_jsonl(events_path, events)
    write_json(out / "alerts.json", alerts)

    write_markdown_report(
        output_path=out / "report.md",
        input_file=input_path,
        events=events,
        alerts=alerts,
    )

    if verbose:
        try:
            print("[5] Done \u2705")
        except UnicodeEncodeError:
            # Some Windows terminals use cp1252 and cannot print this symbol.
            print("[5] Done")
    return 0


def main() -> None:
    """CLI entrypoint for the incident triage pipeline."""
    parser = argparse.ArgumentParser(description="Incident Triage Toolkit (phases 1-3)")
    parser.add_argument(
        "--input",
        required=True,
        help="Path to a log file (e.g., data/sample/linux_auth.log)",
    )
    parser.add_argument("--out", default="outputs", help="Output folder")
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print step-by-step pipeline progress and alert breakdown.",
    )
    parser.add_argument(
        "--head",
        type=int,
        default=3,
        help="Print first N normalized events after parsing (default: 3).",
    )
    args = parser.parse_args()
    raise SystemExit(run(args.input, args.out, verbose=args.verbose, head=args.head))


if __name__ == "__main__":
    main()
