from logsentry import analyze, parse_logs
from datetime import datetime, timedelta
from pathlib import Path

IP = "192.0.2.10"


def event(second, user="admin", ip=IP, status="FAILED"):
    time = datetime(2026, 12, 23, 9) + timedelta(seconds=second)
    return f"{time} user={user} ip={ip} status={status}"


def test_unsorted_burst():
    counts, alerts = analyze([event(t) for t in [80, 0, 40, 20, 60]])
    assert counts["IP"][IP] == counts["User"]["admin"] == 5
    assert set(alerts) == {("IP", IP), ("User", "admin")}


def test_hour():
    counts, alerts = analyze([event(t) for t in [0, 900, 1800, 2700, 3600]])
    assert counts["IP"][IP] == 5
    assert not alerts


def test_four_and_success():
    rows = [event(t) for t in range(4)] + [event(4, status="SUCCESS")]
    counts, alerts = analyze(rows)
    assert counts["IP"][IP] == 4 and not alerts


def test_boundary():
    assert ("IP", IP) in analyze([event(t) for t in [0, 10, 20, 30, 120]])[1]
    assert not analyze([event(t) for t in [0, 10, 20, 30, 121]])[1]


def test_window_moves():
    _, alerts = analyze([event(t) for t in [0, 119, 120, 121, 122, 123]])
    assert alerts["IP", IP][0] == datetime(2026, 12, 23, 9, 1, 59)


def test_settings():
    rows = [event(0), event(30)]
    assert analyze(rows, threshold=2, seconds=30)[1]
    assert not analyze(rows, threshold=2, seconds=29)[1]


def test_user_across_ips():
    rows = [event(t, ip=f"192.0.2.{t}") for t in range(1, 6)]
    assert set(analyze(rows)[1]) == {("User", "admin")}


def test_spray():
    rows = [event(t, user=name) for t, name in enumerate("abcde")]
    assert set(analyze(rows)[1]) == {("IP", IP), ("Possible spray", IP)}


def test_expired_user():
    rows = [event(0, "old")] + [event(200, name) for name in "aabcd"]
    assert ("Possible spray", IP) not in analyze(rows)[1]


def test_invalid_lines():
    records, skipped = parse_logs([event(1), "invalid", event(2, ip="999.1.1.1"),
                                   event(3).replace("2026-12", "2026-13"), event(4)])
    assert skipped == 3 and len(records) == 2
    assert records[0]["user"] == "admin"


def sample():
    return Path(__file__).with_name("sample_auth.log").read_text().splitlines()


def test_week_one_summary():
    records, skipped = parse_logs(sample()[:53])
    assert (len(records), skipped) == (50, 3)
    assert sum(r["status"] == "SUCCESS" for r in records) == 20
    assert sum(r["status"] == "FAILED" for r in records) == 30


def test_sample():
    lines = sample()
    assert len(lines) == 63
    counts, alerts = analyze(lines)
    assert sum(counts["IP"].values()) == 40
    assert counts["IP"]["192.168.1.110"] == counts["IP"]["192.168.1.120"] == 5
    assert ("IP", "192.168.1.120") not in alerts
    assert ("IP", "192.168.1.110") in alerts
    assert ("Possible spray", "192.168.1.90") in alerts
