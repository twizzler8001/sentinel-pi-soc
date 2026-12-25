"""Parsing and classification for Linux authentication log events."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import re
from typing import Any

_ISO_PREFIX = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(.*)$")
_FAILED = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+)", re.I)
_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+)", re.I)
_ACCEPTED = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+)", re.I)
_AUTH_FAILURE = re.compile(r"authentication failure.*?rhost=(?P<ip>[0-9A-Fa-f:.]+).*?user=(?P<user>\S*)", re.I)
_SUDO = re.compile(r"sudo:\s*(?P<user>[^ :]+)\s*:", re.I)


def _safe_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _timestamp(line: str) -> tuple[str, str]:
    match = _ISO_PREFIX.match(line)
    if match:
        raw, body = match.groups()
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).isoformat(timespec="seconds"), body
        except ValueError:
            pass
    return datetime.now(timezone.utc).isoformat(timespec="seconds"), line


def parse_auth_line(line: str, source: str = "unknown") -> dict[str, Any] | None:
    """Return a privacy-minimised event; raw log text is never persisted."""
    cleaned = line.strip()
    if not cleaned:
        return None
    timestamp, body = _timestamp(cleaned)
    if not re.search(r"\bsshd\b|\bpam_unix\b|\bsudo:", body, re.I):
        return None
    event_type = severity = message = None
    username = remote_ip = None

    match = _FAILED.search(body)
    if match:
        event_type, severity = "ssh_failed", "warning"
        username, remote_ip = match.group("user"), _safe_ip(match.group("ip"))
        message = f"SSH authentication failed for {username}"
    else:
        match = _INVALID.search(body)
        if match:
            event_type, severity = "ssh_invalid_user", "warning"
            username, remote_ip = match.group("user"), _safe_ip(match.group("ip"))
            message = f"SSH attempt used an unknown account name: {username}"
        else:
            match = _AUTH_FAILURE.search(body)
            if match:
                event_type, severity = "auth_failure", "warning"
                username, remote_ip = match.group("user") or None, _safe_ip(match.group("ip"))
                message = "PAM authentication failure"
            else:
                match = _ACCEPTED.search(body)
                if match:
                    event_type, severity = "ssh_accepted", "info"
                    username, remote_ip = match.group("user"), _safe_ip(match.group("ip"))
                    message = f"SSH login accepted for {username}"
                else:
                    match = _SUDO.search(body)
                    if match:
                        event_type, severity = "sudo_activity", "info"
                        username = match.group("user")
                        message = f"Privileged command activity recorded for {username}"

    if not event_type:
        return None

    digest = hashlib.sha256((source + "\0" + cleaned).encode("utf-8", "replace")).hexdigest()
    return {
        "timestamp": timestamp,
        "event_type": event_type,
        "severity": severity,
        "source": source,
        "message": message,
        "remote_ip": remote_ip,
        "username": username,
        "fingerprint": digest,
    }


FAILURE_TYPES = ("ssh_failed", "ssh_invalid_user", "auth_failure")