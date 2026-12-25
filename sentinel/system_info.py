"""Read-only, privacy-minimised host health metrics."""
from __future__ import annotations

import os
import shutil
from pathlib import Path


def get_system_health() -> dict:
    result = {"load_1m": None, "memory_total_mb": None, "memory_available_mb": None,
              "disk_free_gb": None, "disk_total_gb": None, "uptime_hours": None,
              "cpu_temp_c": None}
    try:
        result["load_1m"] = round(os.getloadavg()[0], 2)
    except (OSError, AttributeError):
        pass
    try:
        mem = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, value = line.split(":", 1)
            mem[key] = int(value.strip().split()[0])
        result["memory_total_mb"] = round(mem["MemTotal"] / 1024)
        result["memory_available_mb"] = round(mem.get("MemAvailable", mem["MemFree"]) / 1024)
    except (OSError, KeyError, ValueError):
        pass
    try:
        usage = shutil.disk_usage("/")
        result["disk_free_gb"] = round(usage.free / (1024 ** 3), 2)
        result["disk_total_gb"] = round(usage.total / (1024 ** 3), 2)
    except OSError:
        pass
    try:
        uptime_seconds = float(Path("/proc/uptime").read_text().split()[0])
        result["uptime_hours"] = round(uptime_seconds / 3600, 1)
    except (OSError, ValueError, IndexError):
        pass
    for path in ("/sys/class/thermal/thermal_zone0/temp",):
        try:
            result["cpu_temp_c"] = round(int(Path(path).read_text().strip()) / 1000, 1)
            break
        except (OSError, ValueError):
            continue
    return result