# Azure SOC Lab – SSH Brute Force Detection

## Overview
Built an end-to-end SOC monitoring lab in Azure to detect SSH brute-force attacks on a Linux server.

## Architecture
Linux VM (Azure Arc) → Syslog → Log Analytics → KQL Detection → Alert → Email → Workbook Dashboard

## What I Did
- Onboarded Ubuntu server using Azure Arc
- Collected authentication logs (auth, authpriv) via Data Collection Rule
- Simulated SSH brute-force attacks
- Wrote KQL detections for failed login patterns
- Configured Azure Monitor alerts with email notifications
- Built a monitoring dashboard (Azure Workbook)

## Detection Logic
- Multiple failed SSH login attempts in a short window
- Threshold: >5 attempts in 5 minutes
- MITRE ATT&CK: T1110 (Brute Force)

## KQL Sample
```kql
Syslog
| where SyslogMessage contains "Failed password"
| extend SrcIP = extract(@"from ([0-9\.]+)", 1, SyslogMessage)
| summarize Attempts = count() by SrcIP, bin(TimeGenerated, 5m)
| where Attempts > 5

## Screenshots

### Alert Triggered
![Alert](./screenshots/alert.png)

### SOC Dashboard
![Dashboard](./screenshots/dashboard.png)

### Log Analysis (KQL)
![Logs](./screenshots/logs.png)
