
from datetime import datetime, timedelta
from collections import defaultdict, Counter

# ==========================================
# LOGSENTRY CONFIGURATION
# ==========================================

FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2


# ==========================================
# BRUTE-FORCE DETECTION FUNCTION
# ==========================================

def detect_brute_force(
    failed_attempts,
    threshold=FAILURE_THRESHOLD,
    window_minutes=TIME_WINDOW_MINUTES
):
    alerts = []
    window = timedelta(minutes=window_minutes)

    for ip, times in failed_attempts.items():

        times = sorted(times)
        left = 0

        for right in range(len(times)):

            while times[right] - times[left] > window:
                left += 1

            attempts = right - left + 1

            if attempts >= threshold:
                alerts.append({
                    "ip": ip,
                    "attempts": attempts,
                    "start": times[left],
                    "end": times[right]
                })
                break

    return alerts


# ==========================================
# LOG FILE PROCESSING
# ==========================================

def load_logs():

    records = []
    failed_attempts_by_ip = defaultdict(list)
    failed_attempts_by_user = defaultdict(list)

    malformed_lines = 0

    with open("sample_auth.log", "r") as file:

        for line in file:
            parts = line.strip().split()

            try:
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

                record = {
                    "timestamp": timestamp,
                    "username": username,
                    "ip": ip,
                    "status": status
                }

                records.append(record)

                if status == "FAILED":
                    failed_attempts_by_ip[ip].append(login_time)
                    failed_attempts_by_user[username].append(login_time)

            except (ValueError, IndexError):
                malformed_lines += 1
                continue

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

    (
        records,
        failed_attempts_by_ip,
        failed_attempts_by_user,
        malformed_lines
    ) = load_logs()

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

    alerts = detect_brute_force(failed_attempts_by_ip)

    if alerts:
        for alert in alerts:
            print("[ALERT] Suspicious login activity detected!")
            print("IP address:", alert["ip"])
            print("Failed attempts:", alert["attempts"])
            print("Window starts:", alert["start"])
            print("Window ends:", alert["end"])
            print("-" * 45)
    else:
        print("No brute-force activity detected.")

    print("=" * 45)


if __name__ == "__main__":
    main()
