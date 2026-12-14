# SOC Weekly Report - 06 Dec to 13 Dec 2026

## Headline metrics
| Metric | Value |
|---|---|
| Alerts | 600 (-29% vs previous period) |
| Critical / High alerts | 11 / 60 |
| Incidents raised | 12 (+33% vs previous period) |
| Open incidents | 4 |
| MTTD (mean / median) | 28 min / 26 min |
| MTTR (mean / median) | 3.0 h / 2.5 h |
| Resolved within SLA | 100.0% |
| False-positive rate | 0.0% |

## Top detection rules
| Rule | Description | Alerts |
|---|---|---:|
| 5710 | sshd: Attempt to login using a non-existent user | 128 |
| 31101 | Web server 400 error code | 110 |
| 5715 | sshd: authentication success | 75 |
| 60122 | Logon failure - Unknown user or bad password | 70 |
| 5402 | Successful sudo to ROOT executed | 45 |

## MITRE ATT&CK tactics observed
- Credential Access: 227
- Reconnaissance: 123
- Initial Access: 95
- Privilege Escalation: 45
- Persistence: 44
- Defense Evasion: 40
- Discovery: 18
- Execution: 8

## Most active hosts
- ubuntu-web01: 197 alerts
- metasploitable2: 154 alerts
- ubuntu-db01: 122 alerts
- win10-client01: 79 alerts
- win-dc01: 48 alerts

