"""Read-only authentication log collector and transparent rule-based detector."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import os
import shutil
import subprocess
import threading
import time
from typing import Any

from .core import FAILURE_TYPES, parse_auth_line
from .store import EventStore


class Collector:
    def __init__(self, store: EventStore, poll_seconds: int = 20):
        self.store = store
        self.poll_seconds = max(5, int(poll_seconds))
        self._lock = threading.Lock()
        self.last_scan: str | None = None
        self.last_error: str | None = None
        self.events_added = 0
        self.sources: dict[str, Any] = {"journald": "not checked", "files": {}}

    def _ingest(self, line: str, source: str) -> int:
        event = parse_auth_line(line, source)
        if not event or not self.store.add_event(event):
            return 0
        if event["event_type"] in FAILURE_TYPES and event.get("remote_ip"):
            since = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(timespec="seconds")
            count = self.store.count_failures(event["remote_ip"], since)
            if count >= 5:
                bucket = int(time.time() // 600)
                self.store.create_alert({
                    "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "last_seen": event["timestamp"],
                    "severity": "high",
                    "title": "Repeated SSH authentication failures",
                    "description": f"{count} failed authentication events from {event['remote_ip']} were recorded within five minutes. Review the account and source before taking action.",
                    "remote_ip": event["remote_ip"],
                    "event_count": count,
                    "dedupe_key": f"ssh-bruteforce:{event['remote_ip']}:{bucket}",
                })
        return 1

    def _collect_file(self, path: str) -> tuple[int, str]:
        try:
            stat = os.stat(path)
            if not os.access(path, os.R_OK):
                return 0, "present but not readable by this user"
            state = self.store.get_offset(path)
            if state is None:
                offset = stat.st_size
                self.store.set_offset(path, stat.st_ino, offset)
                return 0, "readable; waiting for new entries"
            old_inode, offset = state
            if old_inode != stat.st_ino or offset > stat.st_size:
                offset = 0
            added = 0
            with open(path, "rb") as handle:
                handle.seek(offset)
                payload = handle.read(1024 * 1024)
            consumed = 0
            for part in payload.splitlines(keepends=True):
                if not part.endswith(b"\n"):
                    break
                consumed += len(part)
                line = part.decode("utf-8", "replace").strip()
                added += self._ingest(line, path)
            self.store.set_offset(path, stat.st_ino, offset + consumed)
            return added, "watching"
        except FileNotFoundError:
            return 0, "not present"
        except PermissionError:
            return 0, "permission denied"
        except OSError as exc:
            return 0, f"read error: {exc.__class__.__name__}"

    def collect_once(self) -> dict[str, Any]:
        with self._lock:
            added = 0
            files = {}
            for path in ("/var/log/auth.log", "/var/log/secure"):
                count, status = self._collect_file(path)
                added += count
                files[path] = status

            journalctl = shutil.which("journalctl")
            if not journalctl:
                journal_status = "journalctl unavailable"
            else:
                try:
                    result = subprocess.run(
                        [journalctl, "--since", "2 minutes ago", "--no-pager", "--output=short-iso"],
                        capture_output=True, text=True, timeout=8, check=False,
                    )
                    if result.returncode == 0:
                        for line in result.stdout.splitlines():
                            added += self._ingest(line, "journald")
                        journal_status = "watching recent journal entries"
                    else:
                        journal_status = "journal unavailable or permission denied"
                except subprocess.TimeoutExpired:
                    journal_status = "journal query timed out"
                except OSError:
                    journal_status = "could not run journalctl"

            self.events_added = added
            self.last_scan = datetime.now(timezone.utc).isoformat(timespec="seconds")
            self.sources = {"journald": journal_status, "files": files}
            self.last_error = None
            return {"events_added": added, "last_scan": self.last_scan, "sources": self.sources}

    def status(self) -> dict[str, Any]:
        return {
            "last_scan": self.last_scan,
            "last_error": self.last_error,
            "events_added_last_scan": self.events_added,
            "sources": self.sources,
            "poll_seconds": self.poll_seconds,
        }

    def run_forever(self, stop_event: threading.Event) -> None:
        while not stop_event.is_set():
            try:
                self.collect_once()
            except Exception as exc:  # Keep the monitor alive and expose a safe error summary.
                self.last_error = exc.__class__.__name__
            stop_event.wait(self.poll_seconds)