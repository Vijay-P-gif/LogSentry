# LogSentry | Brute-force login detector

SkillMe cybersecurity internship · Vijay P · Weeks 1 and 2

LogSentry reads synthetic authentication logs, counts failed logins and flags rapid failures by IP and username. It also highlights IPs trying multiple usernames. Alerts are leads for investigation and cannot prove intent or password reuse.

## Run from the repository root

Use Python 3.10 or newer. Only the tests require pytest.

```powershell
python logsentry.py
python logsentry.py --verbose
python -m pip install pytest
python -m pytest test_logsentry.py -v
```

Pass a path with `python logsentry.py another.log`. Each line uses one common time zone and the Week 1 format.

```text
2026-12-23 09:00:01 user=admin ip=192.168.1.10 status=SUCCESS
```

## Week 1 | Parsing

Named regex groups extract fields into dictionaries. Invalid entries are skipped and counted. Use --verbose for raw lines, extracted fields and warnings.

[Parsing](parsing.png) · [Malformed lines](malformed.png) · [Original summary](summary.png)

| Sample | Lines | Valid | Success | Failed | Malformed |
| --- | ---: | ---: | ---: | ---: | ---: |
| Week 1, first 53 lines | 53 | 50 | 20 | 30 | 3 |
| Week 2, full file | 63 | 60 | 20 | 40 | 3 |

## Week 2 | Detection

Change THRESHOLD (5 failures), WINDOW_SECONDS (120 seconds) and SPRAY_USERS (5 distinct usernames) at the top of logsentry.py. Tests use the default settings.

1. Sort records by timestamp. Count failures with Counter for the top five IPs and users. Ties use first appearance.
2. Keep separate queues for each IP and username. Remove events older than 120 seconds. Exactly 120 seconds counts.
3. Report the first matching interval per rule and identity. Track distinct usernames in each IP queue for possible password spraying.

| IP | What to look for | Result |
| --- | --- | --- |
| 192.168.1.90 | Five different usernames in four seconds | IP alert and possible spray |
| 192.168.1.110 | Five failures in 80 seconds | IP and demo_fast alerts |
| 192.168.1.120 | Five failures over one hour | No alert |

Eight IPs tie at five failures. The alert rules check every IP, including those outside the top five.

## Legal and ethical note

Scanning or attacking systems without ownership or written authorization is illegal. Only analyse logs from systems you own or have written permission to access. This project uses generated logs, fictional usernames and private IP addresses for education.
