# LogSentry – Brute-Force Login Detector

LogSentry is a Python-based cybersecurity project designed to analyze authentication log files, identify failed login attempts, and detect suspicious login patterns that may indicate brute-force attacks.

The project is being developed as part of the SkillMe Cybersecurity Virtual Internship.

## Project Overview

LogSentry reads authentication logs, extracts relevant login information, and generates reports showing successful and failed login attempts.

It identifies suspicious login activity by monitoring repeated failed login attempts from the same IP address within a configured time window.

The tool supports two authentication log formats: a custom sample format and Linux SSH authentication logs.

## Features

### Week 1 – Reading and Parsing Log Files
- Reads authentication log files.
- Extracts timestamps, usernames, IP addresses, and login statuses.
- Counts successful and failed login attempts.
- Detects and skips malformed log entries.

### Week 2 – Detecting Repeated Failed Logins
- Tracks failed login attempts by IP address.
- Tracks failed login attempts by username.
- Displays the top five IP addresses and usernames with failed login attempts.
- Detects potential brute-force attacks using a sliding time window.
- Generates alerts when an IP address records five or more failed login attempts within two minutes.
- Allows detection thresholds and time windows to be configured.
- Includes automated tests using pytest.

### Week 3 – Multiple Log Formats and Alert Exporting
- Supports custom authentication log files.
- Supports Linux SSH authentication logs (`auth.log`).
- Uses separate parsing functions for each supported format.
- Allows users to specify the log format and file through command-line arguments.
- Detects brute-force activity across supported log formats.
- Automatically exports detected alerts to CSV and JSON files.
- Includes alert details such as detection time, IP address, username, attempt count, and detection rule.
- Handles missing files, empty files, and malformed log entries.
- Displays appropriate warnings and error messages when necessary.

## Supported Log Formats

| Format | Description |
|---|---|
| Custom | Parses the project's custom sample authentication logs. |
| Linux | Parses Linux SSH authentication logs, including failed and successful login events. |

### Running Custom Log Analysis

```bash
python logsentry.py --format custom
```

### Running Linux Log Analysis

```bash
python logsentry.py --format linux --file sample_auth_linux.log
```

### Specifying a Log File

```bash
python logsentry.py --file sample_auth.log
```

## Brute-Force Detection Configuration

The detection settings can be modified at the top of `logsentry.py`.

```python
FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2
```

- `FAILURE_THRESHOLD`: Number of failed login attempts required to trigger an alert.
- `TIME_WINDOW_MINUTES`: Time period within which the failed attempts must occur.

For example, five failed login attempts from the same IP address within two minutes will trigger a brute-force alert.

## Alert Exporting

LogSentry automatically generates two alert reports after analyzing a log file.

### CSV Export

Alerts are saved in `alerts.csv`.

The CSV report contains:
- Detection time
- IP address
- Username
- Number of failed attempts
- Detection rule

### JSON Export

Alerts are also saved in `alerts.json`, making the results suitable for further processing or integration with other security tools.

Both files are regenerated whenever LogSentry runs.

## Error Handling

LogSentry includes basic error handling to improve reliability.

It handles:
- Missing log files.
- Empty log files.
- Malformed log entries.
- File access and other operating-system errors.

Malformed entries are skipped and counted rather than stopping the entire analysis.

When no valid authentication records are found, LogSentry displays a warning.

## Project Structure

```text
LogSentry/
│
├── logsentry.py
├── sample_auth.log
├── sample_auth_linux.log
├── test_logsentry.py
├── alerts.csv
├── alerts.json
├── README.md
│
└── screenshots/
    ├── Screenshot 1.png.png
    ├── Screenshot 2.png.png
    ├── Screenshot 3.png.png
    ├── Screenshot 4.png.png
    ├── Screenshot 5.png.png
    ├── Screenshot 6.png.png
    ├── Screenshot 7.png.png
    ├── Screenshot 8.png.png
    ├── Screenshot 9.png.png
    ├── Screenshot 10.png.png
    ├── Screenshot 11.png.png
    ├── Screenshot 12.png.png
    ├── Screenshot 13.png.png
    ├── Screenshot 14.png.png
    ├── Screenshot 15.png.png
    ├── Screenshot 16.png.png
    ├── Screenshot 17.png.png
    ├── Screenshot 18.png.png
    ├── Screenshot 19.png.png
    ├── Screenshot 20.png.png
    ├── Screenshot 21.png.png
    ├── Screenshot 22.png.png
    ├── Screenshot 23.png.png
    ├── Screenshot 24.png.png
    ├── Screenshot 25.png.png
    ├── Screenshot 26.png.png
    ├── Screenshot 27.png.png
    ├── Screenshot 28.png.png
    ├── Screenshot 29.png.png
    └── Screenshot 30.png.png
```

## Technologies Used

- Python
- Regular Expressions
- Datetime
- Collections
- CSV
- JSON
- Argparse
- Pytest
- Git and GitHub

## How to Run the Project

### 1. Clone the repository

```bash
git clone https://github.com/Akorwisdom06/LogSentry.git
```

### 2. Navigate into the project folder

```bash
cd LogSentry
```

### 3. Run custom log analysis

```bash
python logsentry.py --format custom
```

### 4. Run Linux log analysis

```bash
python logsentry.py --format linux --file sample_auth_linux.log
```

## Running the Tests

LogSentry includes automated tests to verify its brute-force detection logic.

Run the tests with:

```bash
python -m pytest test_logsentry.py -v
```

### Test Cases

The project currently includes five automated tests:

1. Detects five failed login attempts within two minutes.
2. Does not trigger an alert for four failed attempts.
3. Does not trigger an alert when five attempts are spread over one hour.
4. Detects six failed attempts within two minutes.
5. Confirms that a custom detection threshold works.

**Test Result: 5 passed**

## Sample Detection Output

```text
BRUTE-FORCE DETECTION
---------------------------------------------
[ALERT] Suspicious login activity detected!
IP address: 192.168.1.99
Username(s): admin
Failed attempts: 5
Window starts: 2026-11-26 09:40:00
Window ends: 2026-11-26 09:41:30
Rule: BRUTE_FORCE_DETECTED
---------------------------------------------
```

This alert indicates that five failed login attempts were detected from the same IP address within the configured two-minute window.

## Project Screenshots

The following screenshots document the development, implementation, and testing of LogSentry.

### Development and Implementation – Weeks 1 and 2

![Screenshot 1](screenshots/Screenshot%201.png.png)

![Screenshot 2](screenshots/Screenshot%202.png.png)

![Screenshot 3](screenshots/Screenshot%203.png.png)

![Screenshot 4](screenshots/Screenshot%204.png.png)

![Screenshot 5](screenshots/Screenshot%205.png.png)

![Screenshot 6](screenshots/Screenshot%206.png.png)

![Screenshot 7](screenshots/Screenshot%207.png.png)

![Screenshot 8](screenshots/Screenshot%208.png.png)

![Screenshot 9](screenshots/Screenshot%209.png.png)

![Screenshot 10](screenshots/Screenshot%2010.png.png)

![Screenshot 11](screenshots/Screenshot%2011.png.png)

![Screenshot 12](screenshots/Screenshot%2012.png.png)

![Screenshot 13](screenshots/Screenshot%2013.png.png)

![Screenshot 14](screenshots/Screenshot%2014.png.png)

![Screenshot 15](screenshots/Screenshot%2015.png.png)

![Screenshot 16](screenshots/Screenshot%2016.png.png)

![Screenshot 17](screenshots/Screenshot%2017.png.png)

### Week 3 – Multiple Log Formats and Alert Exporting

![Screenshot 18](screenshots/Screenshot%2018.png.png)

![Screenshot 19](screenshots/Screenshot%2019.png.png)

![Screenshot 20](screenshots/Screenshot%2020.png.png)

![Screenshot 21](screenshots/Screenshot%2021.png.png)

![Screenshot 22](screenshots/Screenshot%2022.png.png)

![Screenshot 23](screenshots/Screenshot%2023.png.png)

![Screenshot 24](screenshots/Screenshot%2024.png.png)

![Screenshot 25](screenshots/Screenshot%2025.png.png)

![Screenshot 26](screenshots/Screenshot%2026.png.png)

![Screenshot 27](screenshots/Screenshot%2027.png.png)

![Screenshot 28](screenshots/Screenshot%2028.png.png)

![Screenshot 29](screenshots/Screenshot%2029.png.png)

![Screenshot 30](screenshots/Screenshot%2030.png.png)

## Ethical Use

LogSentry is an educational defensive cybersecurity project intended for analyzing authentication logs and identifying suspicious login activity.

All testing should be performed using authorized systems and sample log data.

## Project Status

- [x] Week 1 – Reading and Parsing Log Files
- [x] Week 2 – Detecting Repeated Failed Logins
- [x] Automated testing with pytest
- [x] Week 3 – Multiple Log Formats
- [x] CSV and JSON Alert Exporting
- [x] Error Handling
- [x] GitHub repository updated (previous weeks)

## Author

**Wisdom Akor**

Cybersecurity Student | SOC Analyst in Training

GitHub: https://github.com/Akorwisdom06