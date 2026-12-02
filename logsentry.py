
import argparse
import re
import csv
import json
from datetime import datetime, timedelta
from collections import defaultdict, Counter


# ==========================================
# LOGSENTRY CONFIGURATION
# ==========================================

FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2

CSV_REPORT = "alerts.csv"
JSON_REPORT = "alerts.json"


# ==========================================
# BRUTE-FORCE DETECTION
# ==========================================


def detect_brute_force(
    failed_attempts,
    records=None,
    threshold=FAILURE_THRESHOLD,
    window_minutes=TIME_WINDOW_MINUTES
):
    alerts = []
    window = timedelta(minutes=window_minutes)

    if records is None:
        records = []

    for ip, times in failed_attempts.items():
        times = sorted(times)
        left = 0

        for right in range(len(times)):
            while times[right] - times[left] > window:
                left += 1

            attempts = right - left + 1

            if attempts >= threshold:
                start_time = times[left]
                end_time = times[right]

                usernames = sorted({
                    record["username"]
                    for record in records
                    if (
                        record["status"] == "FAILED"
                        and record["ip"] == ip
                        and start_time <= record["login_time"] <= end_time
                    )
                })

                alerts.append({
                    "ip": ip,
                    "username": ", ".join(usernames) if usernames else "Unknown",
                    "attempts": attempts,
                    "start": start_time,
                    "end": end_time,
                    "detection_time": end_time,
                    "rule_name": "BRUTE_FORCE_DETECTED"
                })
                break

    return alerts


# ==========================================
# CSV AND JSON ALERT EXPORTS
# ==========================================

def export_alerts(alerts):

    fields = [
        "detection_time",
        "ip",
        "username",
        "count",
        "rule_name"
    ]

    export_records = []

    for alert in alerts:
        export_records.append({
            "detection_time": alert["detection_time"].strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "ip": alert["ip"],
            "username": alert["username"],
            "count": alert["attempts"],
            "rule_name": alert["rule_name"]
        })

    # Export CSV
    with open(CSV_REPORT, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(export_records)

    # Export JSON
    with open(JSON_REPORT, "w", encoding="utf-8") as file:
        json.dump(export_records, file, indent=4)

    print("\nALERT EXPORTS")
    print("-" * 45)
    print(f"CSV report saved: {CSV_REPORT}")
    print(f"JSON report saved: {JSON_REPORT}")


# ==========================================
# CUSTOM LOG FORMAT PARSER
# ==========================================

def parse_custom_line(line):
    parts = line.strip().split()

    if len(parts) != 5:
        raise ValueError("Incorrect number of fields")

    timestamp = parts[0] + " " + parts[1]

    login_time = datetime.strptime(
        timestamp,
        "%Y-%m-%d %H:%M:%S"
    )

    username = parts[2].split("=", 1)[1]
    ip = parts[3].split("=", 1)[1]
    status = parts[4].split("=", 1)[1]

    if not username or not ip:
        raise ValueError("Missing username or IP")

    if status not in ("SUCCESS", "FAILED"):
        raise ValueError("Invalid login status")

    return {
        "timestamp": timestamp,
        "login_time": login_time,
        "username": username,
        "ip": ip,
        "status": status
    }


# ==========================================
# LINUX AUTHENTICATION LOG PARSER
# ==========================================

def parse_linux_line(line):
    pattern = (
        r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"\S+\s+sshd\[\d+\]:\s+(.*)$"
    )

    match = re.match(pattern, line.strip())

    if not match:
        raise ValueError("Invalid Linux authentication log format")

    timestamp_text = match.group(1)
    message = match.group(2)

    current_year = datetime.now().year

    login_time = datetime.strptime(
        f"{current_year} {timestamp_text}",
        "%Y %b %d %H:%M:%S"
    )

    failed_match = re.search(
        r"Failed password for (?:invalid user )?(\S+) from (\S+)",
        message
    )

    accepted_match = re.search(
        r"Accepted (?:password|publickey) for (\S+) from (\S+)",
        message
    )

    invalid_user_match = re.search(
        r"Invalid user (\S+) from (\S+)",
        message
    )

    if failed_match:
        username = failed_match.group(1)
        ip = failed_match.group(2)
        status = "FAILED"

    elif accepted_match:
        username = accepted_match.group(1)
        ip = accepted_match.group(2)
        status = "SUCCESS"

    elif invalid_user_match:
        username = invalid_user_match.group(1)
        ip = invalid_user_match.group(2)
        status = "FAILED"

    else:
        raise ValueError("Unsupported authentication event")

    return {
        "timestamp": timestamp_text,
        "login_time": login_time,
        "username": username,
        "ip": ip,
        "status": status
    }


# ==========================================
# LOG FILE PROCESSING
# ==========================================

def load_logs(log_file="sample_auth.log", log_format="custom"):

    records = []
    failed_attempts_by_ip = defaultdict(list)
    failed_attempts_by_user = defaultdict(list)

    malformed_lines = 0

    parser = (
        parse_custom_line
        if log_format == "custom"
        else parse_linux_line
    )

    with open(log_file, "r", encoding="utf-8") as file:

        for line in file:
            if not line.strip():
                continue

            try:
                record = parser(line)
                records.append(record)

                if record["status"] == "FAILED":
                    failed_attempts_by_ip[record["ip"]].append(
                        record["login_time"]
                    )

                    failed_attempts_by_user[record["username"]].append(
                        record["login_time"]
                    )

            except (ValueError, IndexError):
                malformed_lines += 1

    return (
        records,
        failed_attempts_by_ip,
        failed_attempts_by_user,
        malformed_lines
    )


# ==========================================
# MAIN PROGRAM
# ==========================================

def main():

    argument_parser = argparse.ArgumentParser(
        description="LogSentry Authentication Log Analyzer"
    )

    argument_parser.add_argument(
        "--format",
        choices=["custom", "linux"],
        default="custom",
        help="Log format to analyse"
    )

    argument_parser.add_argument(
        "--file",
        help="Path to the authentication log file"
    )

    args = argument_parser.parse_args()

    if args.file:
        log_file = args.file
    elif args.format == "linux":
        log_file = "sample_auth_linux.log"
    else:
        log_file = "sample_auth.log"

    try:
        (
            records,
            failed_attempts_by_ip,
            failed_attempts_by_user,
            malformed_lines
        ) = load_logs(log_file, args.format)

    except FileNotFoundError:
        print(f"\nERROR: Log file not found: {log_file}")
        return

    except PermissionError:
        print(f"\nERROR: Permission denied when reading: {log_file}")
        return

    except OSError as error:
        print(f"\nERROR: Could not read log file: {error}")
        return

    successful_logins = sum(
        1 for record in records
        if record["status"] == "SUCCESS"
    )

    failed_logins = sum(
        1 for record in records
        if record["status"] == "FAILED"
    )

    print("=" * 45)
    print("LOGSENTRY AUTHENTICATION REPORT")
    print("=" * 45)

    print("Log format:", args.format.upper())
    print("File analysed:", log_file)
    print("Total attempts:", len(records))
    print("Successful logins:", successful_logins)
    print("Failed logins:", failed_logins)
    print("Malformed lines skipped:", malformed_lines)

    # Failed login counts by IP
    print("\nFAILED LOGIN ATTEMPTS BY IP")
    print("-" * 45)

    ip_counts = Counter({
        ip: len(times)
        for ip, times in failed_attempts_by_ip.items()
    })

    for ip, count in ip_counts.most_common(5):
        print(f"{ip}: {count} failed attempts")

    # Failed login counts by username
    print("\nFAILED LOGIN ATTEMPTS BY USER")
    print("-" * 45)

    user_counts = Counter({
        user: len(times)
        for user, times in failed_attempts_by_user.items()
    })

    for user, count in user_counts.most_common(5):
        print(f"{user}: {count} failed attempts")

    # Brute-force detection
    print("\nBRUTE-FORCE DETECTION")
    print("-" * 45)

    alerts = detect_brute_force(
        failed_attempts_by_ip,
        records
    )

    if alerts:
        for alert in alerts:
            print("[ALERT] Suspicious login activity detected!")
            print("IP address:", alert["ip"])
            print("Username(s):", alert["username"])
            print("Failed attempts:", alert["attempts"])
            print("Window starts:", alert["start"])
            print("Window ends:", alert["end"])
            print("Rule:", alert["rule_name"])
            print("-" * 45)
    else:
        print("No brute-force activity detected.")

    # Export alerts even when there are no detections.
    try:
        export_alerts(alerts)
    except OSError as error:
        print(f"\nERROR: Could not export alert reports: {error}")

    if not records:
        print("\nWARNING: No valid authentication records were found.")

    print("=" * 45)


if __name__ == "__main__":
    main()
