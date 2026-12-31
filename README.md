# LogSentry | Authentication log detector

SkillMe cybersecurity internship · Vijay P · Weeks 1–3

LogSentry parses authentication logs, counts failed logins, and flags rapid failures by IP and username. It also identifies IPs trying multiple usernames. Alerts are leads for investigation and do not prove intent or password reuse. The included log data is generated with fictional usernames and private IP addresses.

## Installation and execution

Use Python 3.10 or newer. Runtime uses only the Python standard library; pytest is needed for tests.

```powershell
python -m pip install pytest
python -m pytest -v
python logsentry.py
python logsentry.py --verbose
```

The default input is `sample_auth.log` in the custom format. Existing usage with a positional path remains supported:

```powershell
python logsentry.py another.log
python logsentry.py sample_auth.log --format custom
python logsentry.py sample_linux_auth.log --format linux
```

`--format` accepts `custom` (the default) or `linux`. Use `--verbose` to print raw lines and parsing details.

## Supported log formats

The custom format is:

```text
2026-12-23 09:00:01 user=admin ip=192.168.1.10 status=SUCCESS
```

The Linux format supports common SSH password records from `auth.log`:

```text
Dec 31 10:15:20 ubuntu sshd[1234]: Failed password for vijay from 192.168.1.105 port 51234 ssh2
Dec 31 10:16:20 ubuntu sshd[1235]: Accepted password for admin from 192.168.1.110 port 51235 ssh2
Dec 31 10:17:00 ubuntu sshd[1236]: Invalid user guest from 192.168.1.120 port 51240
```

Both parsers return records with `user`, `ip`, `status`, and a Python `datetime` timestamp. Traditional syslog timestamps do not include a year, so the Linux parser uses the current year. IPv4 addresses are supported. Unrecognized lines, invalid timestamps, and invalid IP addresses are skipped and counted.

## Detection and reports

The existing Week 2 detector is shared by both formats. Defaults are five failures per IP or username within a 120-second sliding window, plus five distinct usernames per IP for a possible password spray. Events exactly 120 seconds apart remain in the same window. Change `THRESHOLD`, `WINDOW_SECONDS`, or `SPRAY_USERS` at the top of `logsentry.py`; the detection functions also accept settings directly.

Each run writes `alerts.csv` and `alerts.json` in the current directory. Both contain the same alert rows with `time`, `IP`, `user`, `count`, and `rule_name` fields. Empty alert runs still produce valid reports with a CSV header and an empty JSON array.

The terminal summary reports selected format, line and record counts, successful and failed logins, skipped lines, number of alerts, and the top five IPs by failed-login count. Missing or unreadable files produce a concise command-line error. An empty file is processed normally and produces empty reports.

## Week 1 and Week 2 sample reference

| Sample | Lines | Valid | Success | Failed | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: |
| `sample_auth.log`, first 53 lines | 53 | 50 | 20 | 30 | 3 |
| `sample_auth.log`, full file | 63 | 60 | 20 | 40 | 3 |

## Legal and ethical note

Scanning or attacking systems without ownership or written authorization is illegal. Only analyse logs from systems you own or have written permission to access. The sample logs contain generated events, fictional usernames, and private IP addresses; do not commit real authentication logs.
