"""LogSentry Week 2. Read synthetic login records and report suspicious bursts."""
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path
import argparse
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", type=Path,
                        default=Path(__file__).with_name("sample_auth.log"))
    parser.add_argument("--verbose", action="store_true", help="Show Week 1 parsing details")
    args = parser.parse_args()
    try:
        with args.file.open(encoding="utf-8-sig") as log:
            records, skipped = parse_logs(log, args.verbose)
            totals, alerts = detect(records)
    except (OSError, ValueError) as error:
        parser.error(str(error))

    print("LogSentry | Week 2")
    failed = sum(totals["IP"].values())
    print(f"Total lines {len(records)+skipped} | Valid {len(records)} | Success {len(records)-failed} | Failed {failed} | Malformed {skipped}")
    for kind, counts in totals.items():
        print(f"\nTop 5 by {kind} (whole file)")
        for value, count in counts.most_common(5):
            print(f"  {value:<20} {count}")
    print(f"\nRules | {THRESHOLD}+ failures per IP or user, {SPRAY_USERS}+ distinct users per IP "
          f"| window {WINDOW_SECONDS}s")
    for (kind, value), (start, end, count) in alerts.items():
        unit = "distinct users" if kind == "Possible spray" else "failures"
        print(f"[ALERT] {kind} {value} | {count} {unit} in {int((end-start).total_seconds())}s | {end}")
    if not alerts:
        print("No alerts")


if __name__ == "__main__":
    main()
