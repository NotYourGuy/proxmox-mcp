"""Turn raw Proxmox API values into small, readable results."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote


def gib(value: Any) -> float | None:
    return round(value / 2**30, 1) if isinstance(value, (int, float)) else None


def percent(used: Any, total: Any) -> float | None:
    if isinstance(used, (int, float)) and isinstance(total, (int, float)) and total > 0:
        return round(used / total * 100, 1)
    return None


def hours(seconds: Any) -> float | None:
    return round(seconds / 3600, 1) if isinstance(seconds, (int, float)) else None


def when(epoch: Any) -> str | None:
    if not isinstance(epoch, (int, float)):
        return None
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%d %H:%M UTC")


def compact(mapping: dict[str, Any]) -> dict[str, Any]:
    """Drop empty values so results stay small."""
    return {key: value for key, value in mapping.items() if value not in (None, "", [], {})}


def summarize_ssh_keys(encoded: str) -> str:
    """Replace cloud-init's URL-encoded public keys with their count, types and comments."""
    labels = []
    for line in unquote(encoded).splitlines():
        fields = line.split()
        if fields:
            labels.append(f"{fields[0]} ({' '.join(fields[2:])})" if len(fields) > 2 else fields[0])
    return f"{len(labels)} public keys: " + ", ".join(labels)


def guest_row(item: dict[str, Any]) -> dict[str, Any]:
    return compact(
        {
            "vmid": item.get("vmid"),
            "name": item.get("name"),
            "kind": item.get("type"),
            "node": item.get("node"),
            "status": item.get("status"),
            "template": bool(item.get("template")) or None,
            "cpus": item.get("maxcpu"),
            "cpu_pct": percent(item.get("cpu"), 1),
            "mem_gib": gib(item.get("mem")),
            "maxmem_gib": gib(item.get("maxmem")),
            "disk_gib": gib(item.get("maxdisk")),
            "uptime_h": hours(item.get("uptime")) if item.get("status") == "running" else None,
            "tags": item.get("tags"),
            "lock": item.get("lock"),
        }
    )


def task_row(task: dict[str, Any], *, type_key: str = "type", id_key: str = "id") -> dict[str, Any]:
    return compact(
        {
            "upid": task.get("upid"),
            "node": task.get("node"),
            "type": task.get(type_key),
            "id": task.get(id_key),
            "user": task.get("user"),
            "started": when(task.get("starttime")),
            "ended": when(task.get("endtime")),
            "status": task.get("status") or ("running" if not task.get("endtime") else None),
        }
    )


def task_failed(task: dict[str, Any]) -> bool:
    return bool(task.get("endtime")) and task.get("status") != "OK"
