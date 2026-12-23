import re
from pathlib import Path

# Sample authentication log file
log_file = Path(__file__).parent / "sample_auth.log"

# Regular expression for extracting login details
pattern = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"user=(?P<user>\w+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"status=(?P<status>SUCCESS|FAILED)"
)

records = []

total = 0
success = 0
failed = 0
malformed = 0

print("=" * 60)
print("       LogSentry - Brute-force Login Detector")
print("       Week 1 - Authentication Log Parser")
print("=" * 60)

try:
    with open(log_file, "r", encoding="utf-8") as f:
        for line in f:
            total += 1
            line = line.strip()

            print("\nRaw Log:", line)

            match = pattern.fullmatch(line)

            if match:
                record = match.groupdict()
                records.append(record)

                print("Timestamp :", record["timestamp"])
                print("Username  :", record["user"])
                print("IP Address:", record["ip"])
                print("Status    :", record["status"])

                if record["status"] == "SUCCESS":
                    success += 1
                else:
                    failed += 1

            else:
                malformed += 1
                print("Warning: Malformed log skipped")

    print("\n" + "=" * 60)
    print("                 LOGIN LOG SUMMARY")
    print("=" * 60)

    print("Total lines       :", total)
    print("Valid records     :", len(records))
    print("Successful logins :", success)
    print("Failed logins     :", failed)
    print("Malformed lines   :", malformed)

    print("=" * 60)
    print("Log analysis completed successfully.")

except FileNotFoundError:
    print("Error: Log file not found.")

except OSError as e:
    print("Error reading log file:", e)