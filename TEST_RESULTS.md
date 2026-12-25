# Sentinel build and verification report

Date: 2026-12-25  
Build target: Raspberry Pi 5, 64-bit Linux (aarch64)  
Python runtime: 3.13.5

## Results

| Check | Result |
|---|---|
| Python compile check | PASS |
| Unit/integration tests | PASS — 14 tests |
| Authentication parser cases | PASS |
| Repeated-failure detection threshold | PASS — alert triggered at five events and event count refreshed at six |
| SQLite event deduplication | PASS |
| Alert acknowledgement | PASS |
| Source offset persistence | PASS |
| Dashboard HTTP response | PASS — HTTP 200 |
| Summary, alerts, events, health and CSV API | PASS — HTTP 200 |
| Manual collection API | PASS |
| Non-loopback bind protection | PASS — 0.0.0.0 rejected |
| Live collector smoke test | PASS — systemd journal source queried |
| Local database permissions | PASS — data directory 0700; database 0600 |

## Test breakdown

- 6 parser tests
- 3 database/store tests
- 1 detection-engine test
- 4 dashboard/API integration tests

Command executed on the Raspberry Pi:

    python3 -m compileall -q sentinel.py sentinel tests
    python3 -m unittest discover -v

Result: 14 tests ran, all passed, no failures or errors.

## Live host smoke test

The collector successfully queried journald on the Raspberry Pi. The standard /var/log/auth.log and /var/log/secure files are not present on this installation, so journald is the active source. A first scan ingested one recent structured event; a subsequent scan added zero duplicate events.

The local event database is stored under data/ and is excluded from Git. No real host log lines, account names, source addresses or database files are included in this repository.

## Demo dashboard check

Demo mode uses a separate synthetic database. The dashboard page, summary endpoint, alerts endpoint, events endpoint, health endpoint and CSV export all returned HTTP 200. The demo dataset contains five synthetic events and one sample alert using documentation-only IP ranges.

## Safety checks

- Server binds only to loopback addresses.
- An attempted 0.0.0.0 bind was rejected.
- No port scanning, packet capture, password attempts, firewall edits, account changes or automatic blocking are performed.
- Local database directory and file permissions were verified as 0700 and 0600 respectively.

## Remaining limitations

Log visibility depends on the host's journald and authentication-log permissions. This prototype detects only a small set of authentication patterns and its threshold is heuristic. It is a learning and local visibility tool, not a production SIEM or intrusion-prevention product.

AI assistance was used during development. The project owner should review and understand the implementation before presenting or extending it.


## Hosted GitHub Actions

Workflow run: https://github.com/twizzler8001/sentinel-pi-soc/actions/runs/51812486345

Result: SUCCESS. Compile and unit-test steps passed on all four matrix versions: Python 3.10, 3.11, 3.12 and 3.13.