# Security model

## Scope

Sentinel is a defensive, read-only monitor for the Linux host on which it runs. It parses selected local authentication log messages, stores minimised event records in a local SQLite database, and raises transparent rule-based alerts.

## What it does

- Reads /var/log/auth.log and /var/log/secure when the current user has permission.
- Queries recent entries from journalctl when available.
- Recognises SSH authentication failures, unknown SSH account names, accepted SSH logins, PAM authentication failures, and sudo activity.
- Raises a high-severity alert after five failed authentication events from the same source address within five minutes.
- Displays read-only host health metrics from /proc, disk usage and the thermal zone when available.

## What it does not do

- It does not scan other machines or networks.
- It does not capture packets or inspect payloads.
- It does not attempt passwords, exploit vulnerabilities, or interact with remote hosts.
- It does not block addresses, alter firewall rules, change accounts or modify system configuration.
- It does not send telemetry to a cloud service.
- It does not retain complete raw log lines or sudo command arguments.

## Local data and privacy

Event timestamps, account names, source IP addresses, alert descriptions and source offsets are stored in data/sentinel.db. The database is excluded from Git by .gitignore. Keep it private; do not upload it to a public repository or attach it to bug reports. The dashboard is bound to 127.0.0.1 only. The demo database uses synthetic documentation-only IP ranges and is separate from live data.

## Permissions

Sentinel runs as the current user and does not require root. Some distributions restrict access to authentication logs or the system journal. In that case the dashboard will show the source as unavailable or not readable. Do not run the web dashboard as root simply to gain log access. Review your distribution's journal/log group permissions first.

## Detection limitations

This is a learning and visibility project, not a production SIEM or an intrusion-prevention system. Logs may be incomplete, rotated, disabled or inaccessible. The five-attempt threshold is a simple heuristic and can create false positives or miss slow attempts. An alert is a prompt for human investigation, not proof of compromise.

## Safe operation

Keep the service on loopback. Do not expose port 8765 to the internet. Use a trusted local browser or an SSH local port-forward when accessing the dashboard remotely.