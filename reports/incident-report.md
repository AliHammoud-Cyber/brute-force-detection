# Brute Force Attack — Incident Investigation Report

**Analyst:** Ali Hammoud  
**Date:** 9 December 2026  
**Incident ID:** INC-001  
**Environment:** Kali Linux Virtual Machine  
**Incident type:** Simulated SSH brute-force activity  
**Assigned severity:** High  
**Status:** Investigation completed

## 1. Executive Summary

A controlled cybersecurity investigation was conducted to simulate and detect SSH brute-force activity within an isolated local environment.

A Python-based detection tool was developed to analyse authentication logs and identify repeated failed login attempts originating from the same IP address.

The investigation successfully identified suspicious authentication activity and generated a security alert.

## 2. Tools Used

- Kali Linux
- OpenSSH
- Python 3
- Journalctl
- Linux Terminal
- MITRE ATT&CK Framework

## 3. Detection Methodology

The detection tool was configured to generate an alert when five or more failed authentication attempts originated from the same IP address within a 60-second window.

Authentication logs were collected, parsed and analysed using Python.

## 4. Investigation Findings

| Indicator | Result |
|---|---|
| Source IP address | 127.0.0.1 |
| Target username | kali |
| Target port | 2222 |
| Protocol | SSH |
| Total failed login attempts | 18 |
| Successfully parsed entries | 18 |
| Peak attempts within 60 seconds | 6 |
| Security alerts generated | 1 |
| Detection time | 02:56:04 |
| Observed activity duration | 25 seconds |

## 5. Incident Timeline

- 02:55:42 — First failed authentication attempt in the detected activity period.
- 02:55:46 — Second failed authentication attempt.
- 02:55:52 — Third failed authentication attempt.
- 02:56:00 — Fourth failed authentication attempt.
- 02:56:04 — Detection threshold reached and alert generated.
- 02:56:07 — Sixth failed authentication attempt.

## 6. MITRE ATT&CK Mapping

- Tactic: Credential Access
- Technique: T1110 — Brute Force
- Sub-technique: T1110.001 — Password Guessing

## 7. Security Recommendations

- Implement SSH key-based authentication.
- Disable password-based SSH authentication where appropriate.
- Restrict SSH access to authorised IP addresses.
- Implement authentication rate limiting.
- Monitor authentication logs continuously.
- Integrate detection rules into a SIEM platform.
- Apply least-privilege access controls.

## 8. Limitations

The detection tool analyses saved authentication logs rather than monitoring live events. It generates one alert per source IP address per execution.

The detection threshold and severity were selected for this laboratory exercise and may require adjustment in production environments.

## 9. Conclusion

The project successfully demonstrated the ability to collect authentication logs, analyse suspicious login behaviour and develop an automated brute-force detection mechanism.

All activity was conducted within an authorised local laboratory environment. No external systems were targeted, and no successful unauthorised authentication was demonstrated.
