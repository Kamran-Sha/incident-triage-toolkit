# Incident Triage Report

- Analysis time: 2026-02-06T16:18:00
- Input file: `data/sample/linux_auth.log`
- Total normalized events: 8
- Total alerts: 3

## Executive Summary

The log contains suspicious authentication and privilege activity. Alerts by severity: high=2, medium=0, low=1.

## Timeline

- 2026-01-27 00:14:02 | auth_failed | user=admin | ip=185.12.10.7
- 2026-01-27 00:14:08 | auth_failed | user=admin | ip=185.12.10.7
- 2026-01-27 00:14:15 | auth_failed | user=admin | ip=185.12.10.7
- 2026-01-27 08:03:55 | auth_success | user=kamran | ip=10.0.0.21
- 2026-01-27 08:04:10 | auth_failed | user=root | ip=203.0.113.9
- 2026-01-27 08:04:18 | auth_failed | user=root | ip=203.0.113.9
- 2026-01-27 08:04:45 | auth_failed | user=root | ip=203.0.113.9
- 2026-01-27 12:20:01 | sudo_command | user=kamran | ip=-

## Findings

### 1. bruteforce_auth_failures (HIGH)
- Summary: Possible bruteforce: 3 failed logins from 185.12.10.7 within 2 minutes.
- First seen: 2026-01-27T00:14:02
- Last seen: 2026-01-27T00:14:15
- Event count: 3
- Related event IDs: ['fa546d8c41be5b738d44dd5edfb22a2097eccbc5', 'd7a236dc71708c262c6df6521edd6f29700e5aec', '8c86628ff9136cc00d48eaeb726721e383ade09e']
- Evidence:
  - `Jan 27 00:14:02 host sshd[101]: Failed password for invalid user admin from 185.12.10.7 port 51122 ssh2`
  - `Jan 27 00:14:08 host sshd[101]: Failed password for invalid user admin from 185.12.10.7 port 51130 ssh2`
  - `Jan 27 00:14:15 host sshd[101]: Failed password for invalid user admin from 185.12.10.7 port 51144 ssh2`

### 2. bruteforce_auth_failures (HIGH)
- Summary: Possible bruteforce: 3 failed logins from 203.0.113.9 within 2 minutes.
- First seen: 2026-01-27T08:04:10
- Last seen: 2026-01-27T08:04:45
- Event count: 3
- Related event IDs: ['2324d0efb46590799b3292ae0608ce694e269bf3', '49b30df71b434407c51c73003fdabde50017ee4a', '18078a383778652dbfdc73bd9ddc507fa185de5f']
- Evidence:
  - `Jan 27 08:04:10 host sshd[221]: Failed password for root from 203.0.113.9 port 60110 ssh2`
  - `Jan 27 08:04:18 host sshd[221]: Failed password for root from 203.0.113.9 port 60122 ssh2`
  - `Jan 27 08:04:45 host sshd[221]: Failed password for root from 203.0.113.9 port 60155 ssh2`

### 3. sudo_command (LOW)
- Summary: Sudo command executed by user 'kamran'.
- First seen: 2026-01-27T12:20:01
- Last seen: 2026-01-27T12:20:01
- Event count: 1
- Related event IDs: ['8865df3f9dc33e3a84a6952732558399a5e9b12f']
- Evidence:
  - `Jan 27 12:20:01 host sudo:   kamran : TTY=pts/0 ; PWD=/home/kamran ; USER=root ; COMMAND=/usr/bin/apt update`


## Recommended Next Steps

- Block or rate-limit source IPs involved in repeated auth failures.
- Review SSH/authentication hardening (MFA, password policy, lockout settings).
- Check whether any successful logins occurred after those failure bursts.
- Validate each sudo command and confirm the user's operational intent.
- Review privileged activity for least-privilege and unusual command patterns.
- Add these rules to scheduled monitoring and keep alert evidence for investigations.
