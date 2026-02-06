import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from triage.main import run  # noqa: E402


def test_sample_pipeline_outputs(tmp_path: Path) -> None:
    input_file = ROOT / "data" / "sample" / "linux_auth.log"
    exit_code = run(str(input_file), str(tmp_path), verbose=False, head=0)
    assert exit_code == 0

    events_path = tmp_path / "events.jsonl"
    alerts_path = tmp_path / "alerts.json"
    report_path = tmp_path / "report.md"

    assert events_path.exists()
    assert alerts_path.exists()
    assert report_path.exists()

    events = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(events) == 8
    event_ids = {event["event_id"] for event in events}
    assert all(event_ids)

    alerts = json.loads(alerts_path.read_text(encoding="utf-8"))
    assert len(alerts) == 3
    for alert in alerts:
        assert "related_event_ids" in alert
        assert "related_event_indexes" not in alert
        for related_id in alert["related_event_ids"]:
            assert related_id in event_ids

    report_text = report_path.read_text(encoding="utf-8")
    assert "Total normalized events: 8" in report_text
    assert "Total alerts: 3" in report_text


def test_verbose_and_head_output(tmp_path: Path, capsys) -> None:
    input_file = ROOT / "data" / "sample" / "linux_auth.log"
    exit_code = run(str(input_file), str(tmp_path), verbose=True, head=2)
    assert exit_code == 0

    output = capsys.readouterr().out
    assert "[1] Reading log lines..." in output
    assert "[2] Parsed events: 8" in output
    assert "[3] Generated alerts: 3" in output
    assert "[4] Writing outputs: events.jsonl, alerts.json, report.md" in output
    assert "[5] Done" in output
    assert "First 2 normalized events:" in output
