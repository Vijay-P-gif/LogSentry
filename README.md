# LogSentry - Brute-force Login Detector

## Project Overview

LogSentry is a Python-based authentication log analysis tool developed as part of Week 1 of the SkillMe Cybersecurity Internship.

The Week 1 implementation focuses on reading and parsing authentication logs, extracting login information, and identifying successful, failed, and malformed log entries.

## Features

- Reads authentication logs line by line
- Extracts timestamp, username, IP address and login status
- Uses regular expressions for log parsing
- Stores parsed records as dictionaries in a list
- Counts successful and failed login attempts
- Detects and skips malformed log entries
- Handles missing and unreadable log files
- Displays a summary of login activity

## Technologies Used

- Python 3
- Regular Expressions (re)
- pathlib
- Visual Studio Code

## Project Structure

- logsentry.py - Main Python program
- sample_auth.log - Generated authentication logs
- README.md - Project documentation

## How to Run

Open the project folder in a terminal and execute:

```bash
python logsentry.py
```

## Testing Results

The program was tested using 53 generated log entries, including 50 valid records and 3 malformed records.

| Description | Count |
| --- | --- |
| Total lines | 53 |
| Valid records | 50 |
| Successful logins | 20 |
| Failed logins | 30 |
| Malformed lines | 3 |

All summary counts matched the expected results.

## Legal and Ethical Note

Scanning or attacking systems without ownership or written authorization is illegal.

Authentication logs should only be analysed from systems that you own or have written permission to access.

This project uses only generated sample logs, fictional usernames and private IP addresses for educational purposes.

## Learning Outcomes

- Understanding authentication logs
- Reading files using Python
- Extracting information using regular expressions
- Converting raw logs into structured data
- Handling malformed log entries
- Understanding basic security log analysis

## Future Improvements

- Brute-force attack detection
- Failed login threshold monitoring
- Suspicious IP address identification
- Automated security alerts

## Project Status

Week 1 - Reading and Parsing Log Files: Completed.
