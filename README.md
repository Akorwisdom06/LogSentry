# LogSentry – Brute-Force Login Detector

LogSentry is a Python-based cybersecurity project designed to analyze authentication log files, identify failed login attempts, and detect suspicious login patterns that may indicate brute-force attacks.

The project is being developed as part of the SkillMe Cybersecurity Virtual Internship.

## Project Overview

LogSentry reads authentication logs, extracts relevant login information, and generates a report showing successful and failed login attempts.

It also identifies suspicious login activity by monitoring repeated failed login attempts from the same IP address within a configurable time window.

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

## Project Structure

```text
LogSentry/
│
├── logsentry.py
├── sample_auth.log
├── test_logsentry.py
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
    └── Screenshot 17.png.png
```

## Technologies Used

- Python
- Regular Expressions
- Datetime
- Collections
- Pytest
- Git and GitHub

## Configuration

The detection settings can be modified at the top of `logsentry.py`.

```python
FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2
```

- `FAILURE_THRESHOLD`: Number of failed login attempts required to trigger an alert.
- `TIME_WINDOW_MINUTES`: Time period within which the failed attempts must occur.

For example, five failed login attempts from the same IP address within two minutes will trigger a brute-force alert.

## How to Run the Project

### 1. Clone the repository

```bash
git clone https://github.com/Akorwisdom06/LogSentry.git
```

### 2. Navigate into the project folder

```bash
cd LogSentry
```

### 3. Run LogSentry

```bash
python logsentry.py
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
Failed attempts: 5
Window starts: 2026-11-26 09:40:00
Window ends: 2026-11-26 09:41:30
---------------------------------------------
```

This alert indicates that five failed login attempts were detected from the same IP address within the configured two-minute window.

## Project Screenshots

The following screenshots document the development, implementation, and testing of LogSentry.

### Development and Implementation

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

## Ethical Use

LogSentry is an educational defensive cybersecurity project intended for analyzing authentication logs and identifying suspicious login activity.

All testing should be performed using authorized systems and sample log data.

## Project Status

- [x] Week 1 – Reading and Parsing Log Files
- [x] Week 2 – Detecting Repeated Failed Logins
- [x] Automated testing with pytest
- [x] GitHub repository updated

## Author

**Wisdom Akor**

Cybersecurity Student | SOC Analyst in Training

GitHub: https://github.com/Akorwisdom06