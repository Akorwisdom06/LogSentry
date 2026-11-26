
from datetime import datetime

records = []
successful_logins = 0
failed_logins = 0
malformed_lines = 0

with open("sample_auth.log", "r") as file:
    for line in file:
        parts = line.strip().split()

        try:
            if len(parts) != 5:
                raise ValueError("Incorrect number of fields")

            timestamp = parts[0] + " " + parts[1]
            datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")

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

        except (ValueError, IndexError):
            malformed_lines += 1
            continue

for record in records:
    if record["status"] == "SUCCESS":
        successful_logins += 1
    else:
        failed_logins += 1

print("=" * 40)
print("LOGSENTRY AUTHENTICATION REPORT")
print("=" * 40)
print("Total attempts:", len(records))
print("Successful logins:", successful_logins)
print("Failed logins:", failed_logins)
print("Malformed lines skipped:", malformed_lines)
print("=" * 40)
