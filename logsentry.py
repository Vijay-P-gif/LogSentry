"""LogSentry: parse authentication logs and report suspicious bursts."""
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path
import argparse
import csv
import json
import re
from ipaddress import IPv4Address

THRESHOLD = 5
WINDOW_SECONDS = 120
SPRAY_USERS = 5


PATTERN = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"user=(?P<user>\w+) ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"status=(?P<status>SUCCESS|FAILED)"
)
LINUX_FAILED = re.compile(
    r"(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
    r"\S+ sshd\[\d+\]: Failed password for (?:invalid user )?"
    r"(?P<user>[^\s]+) from (?P<ip>[^\s]+) port \d+ ssh2"
)
LINUX_ACCEPTED = re.compile(
    r"(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
    r"\S+ sshd\[\d+\]: Accepted password for (?P<user>[^\s]+) "
    r"from (?P<ip>[^\s]+) port \d+ ssh2"
)
LINUX_INVALID_USER = re.compile(
    r"(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
    r"\S+ sshd\[\d+\]: Invalid user (?P<user>[^\s]+) from (?P<ip>[^\s]+)"
    r"(?: port \d+)?(?: ssh2)?"
)


def parse_logs(lines, verbose=False):
    records = []
    skipped = 0
    for line in lines:
        if verbose:
            print("Raw Log:", line.strip())
        match = PATTERN.fullmatch(line.strip())
        if not match:
            if verbose:
                print("Warning: Malformed log skipped")
            skipped += 1
            continue
        record = match.groupdict()
        try:
            IPv4Address(record["ip"])
            record["timestamp"] = datetime.strptime(record["timestamp"], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            if verbose:
                print("Warning: Malformed log skipped")
            skipped += 1
            continue
        if verbose:
            for key, value in record.items():
                print(key, value)
        records.append(record)
    return records, skipped


def parse_linux_logs(lines, verbose=False, year=None):
    """Parse generated-style Linux sshd auth.log records into the shared schema.

    Traditional syslog timestamps omit the year, so the current year is used
    unless a year is supplied by the caller (useful for archived logs/tests).
    """
    year = datetime.now().year if year is None else year
    records = []
    skipped = 0
    patterns = ((LINUX_FAILED, "FAILED"), (LINUX_ACCEPTED, "SUCCESS"),
                (LINUX_INVALID_USER, "FAILED"))
    for line in lines:
        raw = line.strip()
        if verbose:
            print("Raw Log:", raw)
        parsed = False
        for pattern, status in patterns:
            match = pattern.fullmatch(raw)
            if match:
                fields = match.groupdict()
                try:
                    ip = str(IPv4Address(fields["ip"]))
                    timestamp = datetime.strptime(
                        f"{year} {fields['timestamp']}", "%Y %b %d %H:%M:%S"
                    )
                except ValueError:
                    break
                records.append({"user": fields["user"], "ip": ip,
                                "status": status, "timestamp": timestamp})
                if verbose:
                    print("user", fields["user"])
                    print("ip", ip)
                    print("status", status)
                    print("timestamp", timestamp)
                parsed = True
                break
        if not parsed:
            skipped += 1
            if verbose:
                print("Warning: Malformed log skipped")
    return records, skipped


def alert_rows(alerts):
    """Convert the existing Week 2 alert mapping to exportable rows."""
    rows = []
    for (kind, value), (start, end, count) in alerts.items():
        rule_name = ("Possible password spraying" if kind == "Possible spray"
                     else f"Failed login threshold ({kind})")
        rows.append({"time": end.isoformat(sep=" "),
                     "IP": value if kind in ("IP", "Possible spray") else "",
                     "user": value if kind == "User" else "",
                     "count": count, "rule_name": rule_name})
    return rows


def export_alerts(alerts, csv_path="alerts.csv", json_path="alerts.json"):
    """Write the same alert rows to CSV and JSON files."""
    rows = alert_rows(alerts)
    with Path(csv_path).open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=["time", "IP", "user", "count", "rule_name"])
        writer.writeheader()
        writer.writerows(rows)
    with Path(json_path).open("w", encoding="utf-8") as output:
        json.dump(rows, output, indent=2)
        output.write("\n")
    return rows


def analyze(lines, threshold=THRESHOLD, seconds=WINDOW_SECONDS, spray=SPRAY_USERS):
    records, _ = parse_logs(lines)
    return detect(records, threshold, seconds, spray)


def detect(records, threshold=THRESHOLD, seconds=WINDOW_SECONDS, spray=SPRAY_USERS):
    if min(threshold, seconds, spray) < 1:
        raise ValueError("Settings must be positive")
    window = timedelta(seconds=seconds)
    totals = {"IP": Counter(), "User": Counter()}
    recent = defaultdict(deque)
    names = defaultdict(Counter)
    alerts = {}

    for record in sorted(records, key=lambda row: row["timestamp"]):
        if record["status"] != "FAILED":
            continue
        when, ip, user = record["timestamp"], record["ip"], record["user"]
        # Each IP and username has its own sliding window.
        for kind, value in (("IP", ip), ("User", user)):
            totals[kind][value] += 1
            queue = recent[kind, value]
            queue.append((when, user))
            if kind == "IP":
                names[ip][user] += 1

            # Keep events exactly on the boundary.
            while when - queue[0][0] > window:
                _, old_user = queue.popleft()
                if kind == "IP":
                    names[ip][old_user] -= 1
                    if names[ip][old_user] == 0:
                        del names[ip][old_user]

            # Keep only the first matching window per rule and identity.
            if len(queue) >= threshold:
                alerts.setdefault((kind, value), (queue[0][0], when, len(queue)))
        if len(names[ip]) >= spray:
            start = recent["IP", ip][0][0]
            alerts.setdefault(("Possible spray", ip), (start, when, len(names[ip])))
    return totals, alerts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", type=Path,
                        default=Path(__file__).with_name("sample_auth.log"))
    parser.add_argument("--verbose", action="store_true", help="Show Week 1 parsing details")
    parser.add_argument("--format", choices=("custom", "linux"), default="custom",
                        help="Input log format (default: custom)")
    args = parser.parse_args(argv)
    try:
        with args.file.open(encoding="utf-8-sig") as log:
            parse = parse_linux_logs if args.format == "linux" else parse_logs
            records, skipped = parse(log, args.verbose)
            totals, alerts = detect(records)
    except FileNotFoundError:
        parser.error(f"Input file not found: {args.file}")
    except PermissionError:
        parser.error(f"Input file is not readable: {args.file}")
    except UnicodeError as error:
        parser.error(f"Input file is not valid text: {error}")
    except OSError as error:
        parser.error(f"Could not read input file {args.file}: {error}")

    try:
        export_alerts(alerts)
    except PermissionError as error:
        parser.error(f"Cannot write alert reports: {error}")
    except OSError as error:
        parser.error(f"Could not write alert reports: {error}")

    print(f"LogSentry | Week 3 | Format: {args.format}")
    failed = sum(totals["IP"].values())
    print(f"Total lines: {len(records)+skipped}")
    print(f"Parsed records: {len(records)}")
    print(f"Failed logins: {failed}")
    print(f"Successful logins: {len(records)-failed}")
    print(f"Skipped lines: {skipped}")
    print(f"Alerts: {len(alerts)}")
    print("Top suspicious IP addresses:")
    for value, count in totals["IP"].most_common(5):
        print(f"  {value:<20} {count} failed logins")
    print(f"Reports: alerts.csv, alerts.json")
    for (kind, value), (start, end, count) in alerts.items():
        unit = "distinct users" if kind == "Possible spray" else "failures"
        print(f"[ALERT] {kind} {value} | {count} {unit} in {int((end-start).total_seconds())}s | {end}")
    if not alerts:
        print("No alerts")


if __name__ == "__main__":
    main()
