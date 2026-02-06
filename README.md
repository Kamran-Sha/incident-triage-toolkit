# Incident Triage Toolkit (Python)

Portfolio-grade mini SOC pipeline for Linux auth logs.

This project shows how to move from raw text logs to:
- normalized events (`events.jsonl`)
- rule-based alerts (`alerts.json`)
- a manager-friendly incident report (`report.md`)

## Why This Project Exists
- Logs are messy raw text. You cannot analyze them reliably without structure.
- Parsing extracts key fields (timestamp, user, IP, event type).
- Normalization makes all events follow one schema so rules stay simple.
- Detection rules highlight suspicious behavior quickly.
- Reporting turns technical output into an investigation summary.

## Project Structure
- `src/triage/ingest.py`: reads lines safely from a log file.
- `src/triage/parsers.py`: regex parsing for:
  - `auth_failed`
  - `auth_success`
  - `sudo_command`
- `src/triage/normalize.py`: `Event` dataclass and conversion to dictionary.
- `src/triage/detect.py`: detection rules and timestamp handling.
- `src/triage/report.py`: Markdown incident report generator.
- `src/triage/main.py`: CLI orchestration for phases 1-3.
- `data/sample/linux_auth.log`: sample Linux auth-style input.
- `outputs/`: generated artifacts (`events.jsonl`, `alerts.json`, `report.md`).

## How To Run (Windows PowerShell)
From the project root:

```powershell
$env:PYTHONPATH="src"
py -m triage.main --input data/sample/linux_auth.log --out outputs
```

Debug-friendly run (step logs + first 5 normalized events):

```powershell
$env:PYTHONPATH="src"
py -m triage.main --input data/sample/linux_auth.log --out outputs --verbose --head 5
```

If `py` is unavailable but `python` is available:

```powershell
$env:PYTHONPATH="src"
python -m triage.main --input data/sample/linux_auth.log --out outputs
```

If both `python` and `py` are missing, install Python 3.11+ and reopen your terminal.

## VS Code Run/Debug
Use `.vscode/launch.json` (already included):
- Module: `triage.main`
- `PYTHONPATH=src`
- Args: sample log input + `outputs` folder

Run the configuration named:
- `Incident Triage Toolkit (Sample Log)`

## Pipeline Phases
### Phase 1: Events (`outputs/events.jsonl`)
- Read log lines safely.
- Parse only known auth patterns.
- Skip unknown lines without crashing.
- Normalize each parsed event.
- Add a deterministic `event_id` to every event (stable for the same input/order).
- Write JSON Lines output.

Why this step exists:
- Raw logs are hard to query.
- JSON Lines gives one clean event per line so later steps are simple.

Console messages:
- With `--verbose`, the CLI prints:
  - `[1] Reading log lines...`
  - `[2] Parsed events: N`
  - `[3] Generated alerts: N (high/med/low breakdown)`
  - `[4] Writing outputs: events.jsonl, alerts.json, report.md`
  - `[5] Done `
- `--head N` prints the first N normalized events after parsing (default `3`).

### Phase 2: Alerts (`outputs/alerts.json`)
Rules:
1. Bruteforce:
   Same IP with 3+ `auth_failed` within 2 minutes.
2. Off-hours success:
   Any `auth_success` between `00:00` and `05:00`.
3. Sudo command:
   Any `sudo_command` event.

Each alert contains:
- `alert_type`
- `severity`
- `summary`
- `ip`
- `user`
- `first_seen`
- `last_seen`
- `count`
- `related_event_ids`
- `evidence`

Notes:
- Missing IP is stored as `null` in JSON outputs.
- Report prints `-` when IP is missing.
- Alerts reference events by deterministic `event_id`, not list indexes.

Timestamp note:
- Syslog sample times are like `Jan 27 08:03:55` (no year).
- The toolkit assumes the current year and parses to `datetime` for sorting and window checks.

### Phase 3: Report (`outputs/report.md`)
Report sections:
- Title and metadata (analysis time, input file)
- Executive summary
- Timeline (sorted events)
- Findings (alerts + severity + evidence)
- Recommended next steps

## How I Usually Explain This Project in an Interview

When I talk about this project, I usually explain it like this:

- I wanted to build a full security triage pipeline, not just parse logs, because that reflects how SOC work actually happens.
- I split ingestion, parsing, normalization, detection, and reporting into small modules to keep the logic easy to reason about and extend.
- I normalized all log data early so detection rules stay simple and reusable.
- I implemented time-window based detection to identify brute-force behaviour by source IP, which is a common real-world SOC scenario.
- I handled syslog timestamps without a year by applying a simple default-year strategy so events can still be sorted and correlated.
- I focused on producing both machine-friendly outputs (JSON/JSONL) and a human-readable incident report in Markdown.
- I made the tool easy to run on Windows and in VS Code, since that’s the environment I actually use day-to-day.


## What I Learned (Template)
- Parsing:
  - I learned that regex needs to be specific enough to avoid false matches.
- Normalization:
  - I learned why a stable event schema makes later stages easier.
- Detection:
  - I learned how sliding windows can detect patterns over time.
- Reporting:
  - I learned how to present technical evidence for non-engineers.
- Tooling:
  - I learned how `PYTHONPATH` and module execution (`python -m ...`) reduce import issues.

## Output Files After Run
- `outputs/events.jsonl`
- `outputs/alerts.json`
- `outputs/report.md`
