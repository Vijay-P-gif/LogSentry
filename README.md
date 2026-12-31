# LogSentry | Authentication Log Detector

**SkillMe Cybersecurity Internship · Vijay P · Weeks 1–4**

LogSentry is a Python-based authentication log analyser that detects suspicious login activity. It identifies repeated failed logins, possible brute-force attempts, and password-spray patterns.

It supports custom authentication logs and Linux SSH `auth.log` files. The project also includes a Streamlit dashboard for visualising login activity, security alerts, and flagged IP addresses.

The included log data uses fictional usernames and private IP addresses.

## Features

### Week 1 – Log Parsing
- Read and parse authentication log files.
- Extract usernames, IP addresses, timestamps, and login status.
- Count successful and failed login attempts.

### Week 2 – Brute-Force Detection
- Detect repeated failed login attempts.
- Identify suspicious IP addresses and usernames.
- Detect possible password-spray activity.
- Generate CSV and JSON security reports.

### Week 3 – Linux Log Support
- Support Linux SSH `auth.log` files.
- Reuse the existing detection engine.
- Handle malformed and unsupported log entries.
- Export security alerts in CSV and JSON formats.

### Week 4 – Security Dashboard
- Upload custom or Linux authentication log files.
- Display total logins, failed logins, successful logins, and alerts.
- Visualise failed login activity over time.
- Display flagged IP addresses.
- View detailed security alerts.
- Download dashboard alerts as a CSV report.
- Includes an incident summary in `INCIDENT.md`.

## Technologies Used

- Python
- Streamlit
- Pandas
- Pytest
- Git and GitHub
- VS Code

## Installation

Use Python 3.10 or newer.

Clone the repository:

```powershell
git clone https://github.com/Vijay-P-gif/LogSentry.git
cd LogSentry
```

Install dependencies:

```powershell
python -m pip install streamlit pandas pytest
```

## Running the Command-Line Detector

```powershell
python logsentry.py
```

Run with verbose output:

```powershell
python logsentry.py --verbose
```

Analyse a specific log file:

```powershell
python logsentry.py sample_auth.log --format custom
python logsentry.py sample_linux_auth.log --format linux
```

The `--format` option accepts `custom` or `linux`.

## Running the Streamlit Dashboard

Start the dashboard:

```powershell
python -m streamlit run app.py
```

Open the local dashboard:

```text
http://localhost:8501
```

1. Select the log format in the sidebar.
2. Upload a `.log` or `.txt` authentication log file.
3. View login activity summary numbers.
4. Analyse failed login activity through the chart.
5. Review flagged IP addresses and security alerts.
6. Download the alerts as a CSV file.

## Detection Rules

Default detection settings:

- Five failed login attempts per IP or username.
- A 120-second sliding time window.
- Five distinct usernames from one IP for possible password-spray detection.

These alerts indicate suspicious behaviour and require further investigation. They do not prove malicious intent or account compromise.

## Supported Log Formats

### Custom format

```text
2026-12-23 09:00:01 user=admin ip=192.168.1.10 status=SUCCESS
```

### Linux SSH auth.log

```text
Dec 31 10:15:20 ubuntu sshd[1234]: Failed password for vijay from 192.168.1.105 port 51234 ssh2
Dec 31 10:16:20 ubuntu sshd[1235]: Accepted password for admin from 192.168.1.110 port 51235 ssh2
```

Both parsers extract usernames, IP addresses, timestamps, and login status. Unsupported or malformed entries are skipped and counted.

## Sample Log Reference

| Sample | Lines | Valid | Success | Failed | Skipped |
|---|---:|---:|---:|---:|---:|
| `sample_auth.log` (first 53 lines) | 53 | 50 | 20 | 30 | 3 |
| `sample_auth.log` (full file) | 63 | 60 | 20 | 40 | 3 |

## Incident Report

See [INCIDENT.md](INCIDENT.md) for the sample security incident analysis, activity summary, and recommended defensive measures.

## Testing

Run the complete test suite:

```powershell
python -m pytest -v
```

The existing Week 1–3 test suite currently passes **21 tests**.

## Screenshots

Add your Week 4 dashboard screenshots in a `screenshots` folder.

Suggested screenshots:

- Dashboard with `sample_auth.log` uploaded.
- Dashboard with `sample_linux_auth.log` uploaded.
- Failed-login chart and security alerts.

## Legal and Ethical Note

Only analyse authentication logs from systems you own or have written permission to monitor.

The included sample logs contain generated events, fictional usernames, and private IP addresses. Do not upload or commit real authentication logs containing sensitive information.