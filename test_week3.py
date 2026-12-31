import csv
import json
from datetime import datetime, timedelta

import pytest

from logsentry import detect, export_alerts, main, parse_linux_logs


def linux_line(message, timestamp="Dec 31 10:15:20"):
    return f"{timestamp} ubuntu sshd[1234]: {message}"


def test_linux_failed_login_parsing():
    records, skipped = parse_linux_logs([
        linux_line("Failed password for vijay from 192.168.1.105 port 51234 ssh2")
    ], year=2026)
    assert skipped == 0
    assert records == [{"user": "vijay", "ip": "192.168.1.105", "status": "FAILED",
                        "timestamp": datetime(2026, 12, 31, 10, 15, 20)}]


def test_linux_successful_login_parsing():
    records, skipped = parse_linux_logs([
        linux_line("Accepted password for admin from 192.168.1.110 port 51235 ssh2")
    ], year=2026)
    assert skipped == 0
    assert records[0]["user"] == "admin"
    assert records[0]["ip"] == "192.168.1.110"
    assert records[0]["status"] == "SUCCESS"
    assert isinstance(records[0]["timestamp"], datetime)


def test_linux_invalid_user_parsing():
    records, skipped = parse_linux_logs([
        linux_line("Invalid user guest from 192.168.1.120 port 51240")
    ], year=2026)
    assert skipped == 0
    assert records[0]["user"] == "guest"
    assert records[0]["status"] == "FAILED"


def test_csv_and_json_exports_match(tmp_path):
    start = datetime(2026, 12, 31, 10, 15)
    alerts = {("IP", "192.168.1.105"): (start, start + timedelta(seconds=60), 5),
              ("User", "vijay"): (start, start + timedelta(seconds=60), 5)}
    csv_path, json_path = tmp_path / "alerts.csv", tmp_path / "alerts.json"
    rows = export_alerts(alerts, csv_path, json_path)
    with csv_path.open(newline="", encoding="utf-8") as source:
        csv_rows = list(csv.DictReader(source))
    json_rows = json.loads(json_path.read_text(encoding="utf-8"))
    assert csv_rows == [{key: str(value) for key, value in row.items()} for row in rows]
    assert json_rows == rows
    assert set(rows[0]) == {"time", "IP", "user", "count", "rule_name"}


def test_empty_alert_exports_are_valid(tmp_path):
    csv_path, json_path = tmp_path / "alerts.csv", tmp_path / "alerts.json"
    export_alerts({}, csv_path, json_path)
    assert list(csv.DictReader(csv_path.open(encoding="utf-8"))) == []
    assert json.loads(json_path.read_text(encoding="utf-8")) == []


def test_missing_input_has_helpful_error(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as error:
        main([str(tmp_path / "missing.log")])
    assert error.value.code == 2
    assert "Input file not found" in capsys.readouterr().err


def test_empty_input_writes_empty_reports(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "empty.log").write_text("", encoding="utf-8")
    main(["empty.log"])
    output = capsys.readouterr().out
    assert "Total lines: 0" in output
    assert "Parsed records: 0" in output
    assert json.loads((tmp_path / "alerts.json").read_text(encoding="utf-8")) == []


def test_malformed_linux_lines_and_invalid_fields_are_skipped():
    lines = ["not an sshd line",
             linux_line("Failed password for guest from 999.1.1.1 port 22 ssh2"),
             linux_line("Failed password for guest from 192.168.1.2 port 22 ssh2",
                        "Feb 30 10:15:20")]
    records, skipped = parse_linux_logs(lines, year=2026)
    assert records == []
    assert skipped == 3


def test_linux_records_use_existing_brute_force_detection():
    lines = [linux_line(f"Failed password for vijay from 192.168.1.105 port {51000 + n} ssh2",
                        f"Dec 31 10:15:{20 + n:02d}") for n in range(5)]
    records, skipped = parse_linux_logs(lines, year=2026)
    _, alerts = detect(records)
    assert skipped == 0
    assert ("IP", "192.168.1.105") in alerts
    assert ("User", "vijay") in alerts
