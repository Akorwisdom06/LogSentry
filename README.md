# LogSentry — Brute-force Login Detector

## Project Overview

LogSentry is a Python-based cybersecurity tool developed to read and analyse authentication logs. Its purpose is to process login records, extract important authentication details, and generate a summary of login activities.

This project is being developed as part of the SkillMe Cybersecurity Internship.

## Features

- Reads authentication log files.
- Processes records line by line.
- Extracts timestamps, usernames, IP addresses, and login statuses.
- Stores parsed records as Python dictionaries.
- Counts total login attempts.
- Identifies successful and failed login attempts.
- Detects and skips malformed log entries.
- Validates timestamps, usernames, IP addresses, and login statuses.

## Project Structure

```text
LogSentry/
│
├── sample_auth.log
├── logsentry.py
└── README.md
```

## Technologies Used

- Python 3
- Visual Studio Code
- PowerShell

## How to Run

1. Clone or download this repository.
2. Open the project folder in Visual Studio Code.
3. Ensure Python 3 is installed.
4. Open the terminal in the project directory.
5. Run:

```bash
python logsentry.py
```

## Sample Log Format

```text
2026-11-26 08:00:12 username=admin ip=192.168.1.10 status=SUCCESS
2026-11-26 08:02:15 username=john ip=192.168.1.11 status=FAILED
```

## Sample Output

```text
========================================
LOGSENTRY AUTHENTICATION REPORT
========================================
Total attempts: 50
Successful logins: 26
Failed logins: 24
Malformed lines skipped: 0
========================================
```

## Testing

The parser was tested using 50 generated authentication records.

A malformed log entry was deliberately introduced to test error handling. LogSentry successfully skipped the invalid entry and continued processing the remaining records without crashing.

## Legal and Ethical Considerations

LogSentry is intended for educational and defensive cybersecurity purposes.

Only analyse authentication logs from systems you own or have explicit permission to monitor.

The sample authentication records included in this project were generated for testing and do not represent real user activity.

## Project Status

Week 1 — Reading and Parsing Log Files: Core implementation completed.

Further development will introduce brute-force detection, additional log formats, alert exports, and a security monitoring dashboard.

---

**Developed by:** Wisdom Akor  
**Project:** LogSentry  
**Programme:** SkillMe Cybersecurity Internship

## Project Screenshots

### Screenshot 1
![Screenshot 1](screenshots/1.png)

### Screenshot 2
![Screenshot 2](screenshots/2.png)

### Screenshot 3
![Screenshot 3](screenshots/3.png)

### Screenshot 4
![Screenshot 4](screenshots/4.png)

### Screenshot 5
![Screenshot 5](screenshots/5.png)

### Screenshot 6
![Screenshot 6](screenshots/6.png)