# Sentinel — Raspberry Pi Security Operations Centre

**A lightweight, local-first Linux host security dashboard.** Sentinel monitors authentication events on its own machine, applies transparent detection rules, stores a local audit trail and provides a clean web dashboard. It is designed for learning defensive security on a Raspberry Pi 5 or Linux host.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/runtime%20dependencies-none-2ea44f)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Raspberry%20Pi-cc7a28)
![License](https://img.shields.io/badge/license-MIT-blue)

## Features

- **Authentication event monitoring:** SSH failures, unknown account attempts, successful SSH logins, PAM failures and sudo activity.
- **Rule-based detection:** raises an alert after five failed authentication events from one source address within five minutes.
- **Local dashboard:** events, open alerts, system health and CSV export.
- **SQLite storage:** deduplicated event records and alert acknowledgement.
- **Privacy minimisation:** stores structured fields and short summaries, not full raw log lines or sudo command arguments.
- **Loopback-only web server:** binds to 127.0.0.1 by default and rejects non-loopback bind addresses.
- **No cloud dependency:** no API keys, paid services or third-party Python packages.

## Requirements

- Linux (tested on Raspberry Pi OS / Debian family)
- Python 3.10+
- journalctl (optional, for systemd journal collection)
- Read access to the authentication log source you want to monitor

## Run on a Raspberry Pi

Clone the repository, then run these commands:

    git clone https://github.com/twizzler8001/sentinel-pi-soc.git
    cd sentinel-pi-soc
    python3 sentinel.py

Open http://127.0.0.1:8765 in a browser on the Pi. Stop with Ctrl+C.

Sentinel creates its SQLite database under data/sentinel.db. The first run begins watching log files from their current end to avoid replaying an entire historical log. The journal query reads a short recent window and deduplicates repeated lines.

### Check source permissions

The dashboard reports whether journald and the standard authentication log files are readable. Sentinel intentionally does not run as root. If a source is restricted, consult your distribution's documentation for safe read-only journal/log access. Monitoring may be partial until access is granted.

### Run one collection cycle

    python3 sentinel.py --once

### Demo mode

Use a separate synthetic database and sample events to preview the dashboard without reading live authentication logs:

    python3 sentinel.py --demo

Demo records use documentation-only IP ranges and are labelled demo. They do not mix with the live database.

## Detection logic

The initial rule is intentionally transparent:

| Rule | Condition | Severity | Response |
|---|---|---|---|
| Repeated SSH authentication failures | At least 5 failed/invalid authentication events from one IP in 5 minutes | High | Review the account, source and surrounding events |

Sentinel never automatically blocks or takes action against a source address.

## API

- GET /api/summary — event and alert totals
- GET /api/events?limit=50 — recent structured events
- GET /api/alerts?limit=50 — recent alerts
- GET /api/health — read-only host telemetry and collector status
- GET /api/export/events.csv — export the latest 250 events
- POST /api/alerts/{id}/ack — acknowledge an alert
- POST /api/collect — request a collection cycle

## Tests

    python3 -m compileall -q sentinel.py sentinel tests
    python3 -m unittest discover -v

The test suite covers authentication-log parsing, data minimisation, deduplication, alert acknowledgement and source-offset persistence. GitHub Actions runs the same tests across Python 3.10–3.13.

## Security and privacy

Read docs/SECURITY_MODEL.md before enabling monitoring. The live database, local logs and personal network details are not part of this repository. data/ and SQLite files are ignored by Git.

**Keep the dashboard on loopback. Do not expose port 8765 to the internet.** For remote access, use an SSH local port forward rather than opening the port publicly.

## Project status

Version 1.0.0 — working prototype for defensive learning and local host visibility. It is not a production SIEM, intrusion-prevention product or proof that a system is uncompromised. Detection rules can produce false positives and depend on the availability of local logs.

## Acknowledgements

Built and tested on a Raspberry Pi 5. This repository was developed with AI assistance; the project owner should review the implementation and be able to explain its behaviour before presenting or extending it.


## Continuous integration

GitHub Actions compiles the application and runs the test suite on Python 3.10, 3.11, 3.12 and 3.13 for pushes and pull requests. The initial published workflow run completed successfully across all four versions.

![Tests](https://github.com/twizzler8001/sentinel-pi-soc/actions/workflows/tests.yml/badge.svg)