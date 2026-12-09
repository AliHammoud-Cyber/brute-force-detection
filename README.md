# SSH Brute Force Attack Detection

## Project Overview

This project demonstrates the detection and investigation of simulated SSH brute-force activity using Kali Linux and Python.

I developed an automated detection tool that analyses authentication logs, identifies suspicious login patterns and generates security alerts based on a configurable detection threshold.

## Project Objectives

- Simulate failed SSH authentication attempts in a controlled environment.
- Collect and analyse Linux authentication logs.
- Develop a Python-based threat detection tool.
- Identify potential brute-force activity.
- Document findings in a professional incident investigation report.

## Tools and Technologies

- Kali Linux
- Python 3
- OpenSSH
- Journalctl
- Linux Command Line
- MITRE ATT&CK

## Detection Logic

The Python script generates a security alert when five or more failed login attempts originate from the same IP address within 60 seconds.

## Investigation Results

| Metric | Result |
|---|---|
| Total failed login attempts | 18 |
| Successfully parsed logs | 18 |
| Parsing success rate | 100% |
| Unique source IP addresses | 1 |
| Peak attempts within 60 seconds | 6 |
| Security alerts generated | 1 |
| Source IP | 127.0.0.1 |
| Assigned severity | High |

## MITRE ATT&CK Mapping

- Tactic: Credential Access
- Technique: T1110 — Brute Force
- Sub-technique: T1110.001 — Password Guessing

## Evidence and Screenshots

- [Failed authentication attempts](screenshots/failed-login-attempts.png)
- [Detection alert](screenshots/detection-alert.png)
- [Detection results](reports/detection-results.txt)
- [Incident investigation report](reports/incident-report.md)

## How to Run

Run the following command from the project directory:

`python3 detector.py`

The script reads the authentication log file and displays detection alerts and an investigation summary.

## Skills Demonstrated

- Security operations
- Threat detection
- Authentication log analysis
- Python automation
- Linux administration
- Incident investigation
- Technical documentation
- MITRE ATT&CK mapping

## Limitations and Future Improvements

The tool currently analyses saved logs and generates one alert per source IP per execution.

Future improvements include real-time monitoring, SIEM integration, configurable thresholds and automated alert notifications.

## Ethical Disclaimer

All activities were conducted within an authorised local virtual machine environment for educational purposes. No external systems were targeted.

## Author

Ali Hammoud

Bachelor of Cybersecurity — La Trobe University
