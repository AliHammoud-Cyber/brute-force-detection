
import re
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

# Configuration
LOG_FILE = Path(__file__).parent / "logs/authentication.log"
THRESHOLD = 5
TIME_WINDOW = 60

failed_attempts = defaultdict(deque)
alerted = set()
total_failures = 0
parsed_failures = 0
peak_attempts = defaultdict(int)

print("=== Brute Force Detection Tool ===")
print("Analysing authentication logs...")
print(f"Detection threshold: {THRESHOLD} attempts")
print(f"Time window: {TIME_WINDOW} seconds\n")

if not LOG_FILE.exists():
    print("[ERROR] Authentication log file not found.")
    raise SystemExit(1)

with open(LOG_FILE, "r") as file:
    for line in file:
        if "Failed password" not in line:
            continue

        total_failures += 1

        ip_match = re.search(r"from (\S+) port", line)

        time_match = re.match(
            r"(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})",
            line
        )

        if not ip_match or not time_match:
            print("[WARNING] Unable to parse log entry.")
            continue

        ip = ip_match.group(1)

        # Parse timestamp with an explicit year
        try:
            timestamp = datetime.strptime(
                f"{datetime.now().year} {time_match.group(1)}",
                "%Y %b %d %H:%M:%S"
            )
        except ValueError:
            print("[WARNING] Invalid timestamp.")
            continue

        parsed_failures += 1

        attempts = failed_attempts[ip]
        attempts.append(timestamp)

        # Remove attempts outside the detection window
        while attempts and (
            timestamp - attempts[0]
        ).total_seconds() > TIME_WINDOW:
            attempts.popleft()

        peak_attempts[ip] = max(
            peak_attempts[ip], len(attempts)
        )

        print(f"[LOG] Failed login from {ip}")
        print(f"      Time: {timestamp}")
        print(f"      Attempts in window: {len(attempts)}\n")

        # Generate security alert
        if len(attempts) >= THRESHOLD and ip not in alerted:
            print("=" * 45)
            print("[ALERT] Potential brute-force attack!")
            print(f"Source IP: {ip}")
            print(f"Failed attempts: {len(attempts)}")
            print(f"Time window: {TIME_WINDOW} seconds")
            print(f"Detection time: {timestamp}")
            print("Severity: HIGH")
            print("MITRE ATT&CK: T1110.001")
            print("=" * 45 + "\n")

            alerted.add(ip)

# Investigation summary
print("\n=== Investigation Summary ===")
print(f"Total failed logins: {total_failures}")
print(f"Successfully parsed: {parsed_failures}")
print(f"Unparsed entries: {total_failures - parsed_failures}")
print(f"Unique source IPs: {len(failed_attempts)}")
print(f"Security alerts: {len(alerted)}")

for ip, peak in peak_attempts.items():
    print(f"Peak attempts from {ip}: {peak}")

if not alerted:
    print("\nNo brute-force activity detected.")
    print("The detection threshold was not reached")
    print("in the successfully parsed logs.")

print("\nAnalysis completed.")

