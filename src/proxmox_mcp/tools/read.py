"""Read-only tools for the Proxmox VE cluster."""

from __future__ import annotations

from typing import Any, Literal

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..client import ApiError
from ..cluster import GUEST_KINDS, Cluster
from ..formatting import compact, gib, guest_row, hours, percent, summarize_ssh_keys, task_failed, task_row, when
from .common import (
    DENIED_PVE_SEGMENTS,
    DENIED_PVE_SEQUENCES,
    MAX_CONFIG_VALUE_CHARS,
    MAX_LOG_LINES,
    READ_ONLY,
    UPID_RE,
    check_generic_get,
    check_limit,
    check_node,
    check_storage,
    guarded,
    raw_result,
)


def register_read_tools(mcp: MCPServer, cluster: Cluster) -> None:
    pve = cluster.pve

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def cluster_overview() -> dict[str, Any]:
        """Cluster health at a glance: quorum, each node's load and memory, and guest counts."""
        status = pve.get("/cluster/status")
        resources = pve.get("/cluster/resources")
        version = pve.get("/version")

        cluster_entry = next((entry for entry in status if entry.get("type") == "cluster"), None)
        membership = {entry.get("name"): entry for entry in status if entry.get("type") == "node"}
        nodes = []
        for item in sorted((r for r in resources if r.get("type") == "node"), key=lambda r: str(r.get("node"))):
            member = membership.get(item.get("node"), {})
            nodes.append(
                compact(
                    {
                        "node": item.get("node"),
                        "status": item.get("status"),
                        "ip": member.get("ip"),
                        "cpus": item.get("maxcpu"),
                        "cpu_pct": percent(item.get("cpu"), 1),
                        "mem_used_gib": gib(item.get("mem")),
                        "mem_total_gib": gib(item.get("maxmem")),
                        "mem_pct": percent(item.get("mem"), item.get("maxmem")),
                        "rootfs_pct": percent(item.get("disk"), item.get("maxdisk")),
                        "uptime_h": hours(item.get("uptime")),
                    }
                )
            )

        guests: dict[str, dict[str, int]] = {}
        for item in resources:
            if item.get("type") in GUEST_KINDS and not item.get("template"):
                counts = guests.setdefault(item["type"], {})
                state = str(item.get("status"))
                counts[state] = counts.get(state, 0) + 1

        return compact(
            {
                "pve_version": version.get("version"),
                "cluster": compact(
                    {
                        "name": cluster_entry.get("name"),
                        "quorate": bool(cluster_entry.get("quorate")),
                        "expected_nodes": cluster_entry.get("nodes"),
                    }
                )
                if cluster_entry
                else "standalone node (no cluster configured)",
                "nodes": nodes,
                "guests": guests,
            }
        )

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def node_details(node: str) -> dict[str, Any]:
        """Hardware, versions, load and memory of one node."""
        status = pve.get(f"/nodes/{check_node(node)}/status")
        cpu = status.get("cpuinfo") or {}
        memory = status.get("memory") or {}
        swap = status.get("swap") or {}
        rootfs = status.get("rootfs") or {}
        return compact(
            {
                "node": node,
                "pve_version": status.get("pveversion"),
                "kernel": status.get("kversion"),
                "uptime_h": hours(status.get("uptime")),
                "cpu_model": cpu.get("model"),
                "cpu_sockets": cpu.get("sockets"),
                "cpu_threads": cpu.get("cpus"),
                "cpu_pct": percent(status.get("cpu"), 1),
                "load_average": status.get("loadavg"),
                "mem_used_gib": gib(memory.get("used")),
                "mem_total_gib": gib(memory.get("total")),
                "swap_used_gib": gib(swap.get("used")),
                "swap_total_gib": gib(swap.get("total")),
                "rootfs_used_gib": gib(rootfs.get("used")),
                "rootfs_total_gib": gib(rootfs.get("total")),
            }
        )

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def list_guests(
        node: str | None = None,
        kind: Literal["qemu", "lxc"] | None = None,
        status: Literal["running", "stopped", "paused"] | None = None,
        name_contains: str | None = None,
        include_templates: bool = False,
    ) -> dict[str, Any]:
        """List VMs (qemu) and containers (lxc) across the cluster, optionally filtered."""
        if node is not None:
            check_node(node)
        rows = []
        for item in cluster.resources("vm"):
            if node and item.get("node") != node:
                continue
            if kind and item.get("type") != kind:
                continue
            if status and item.get("status") != status:
                continue
            if name_contains and name_contains.lower() not in str(item.get("name", "")).lower():
                continue
            if item.get("template") and not include_templates:
                continue
            rows.append(guest_row(item))
        rows.sort(key=lambda row: row.get("vmid", 0))
        return {"count": len(rows), "guests": rows}

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def guest_details(vmid: int) -> dict[str, Any]:
        """Current state and full configuration of one VM or container, found by its ID."""
        guest = cluster.find_guest(vmid)
        base = cluster.guest_path(guest)
        current = pve.get(f"{base}/status/current")
        config = pve.get(f"{base}/config")
        config.pop("digest", None)
        # The cluster-wide guest list lags a few seconds behind; prefer the live figures.
        live = {key: current[key] for key in ("status", "cpu", "mem", "maxmem", "uptime") if key in current}
        guest = guest | live
        if isinstance(config.get("sshkeys"), str):
            config["sshkeys"] = summarize_ssh_keys(config["sshkeys"])
        for key, value in config.items():
            if isinstance(value, str) and len(value) > MAX_CONFIG_VALUE_CHARS:
                config[key] = value[:MAX_CONFIG_VALUE_CHARS] + "... (truncated)"
        return {
            "summary": guest_row(guest),
            "state": compact(
                {
                    "status": current.get("status"),
                    "qmp_status": current.get("qmpstatus"),
                    "guest_agent": current.get("agent"),
                    "ha": current.get("ha"),
                    "lock": current.get("lock"),
                    "pid": current.get("pid"),
                }
            ),
            "config": config,
        }

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def list_snapshots(vmid: int) -> dict[str, Any]:
        """Snapshots of one VM or container."""
        guest = cluster.find_guest(vmid)
        rows = []
        for snapshot in pve.get(f"{cluster.guest_path(guest)}/snapshot"):
            if snapshot.get("name") == "current":
                continue
            rows.append(
                compact(
                    {
                        "name": snapshot.get("name"),
                        "created": when(snapshot.get("snaptime")),
                        "parent": snapshot.get("parent"),
                        "description": snapshot.get("description"),
                        "includes_ram": bool(snapshot.get("vmstate")) or None,
                    }
                )
            )
        return {"vmid": vmid, "node": guest.get("node"), "count": len(rows), "snapshots": rows}

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def list_storage(node: str | None = None) -> dict[str, Any]:
        """Storage pools with usage. Shared storage is listed once with the nodes that see it."""
        if node is not None:
            check_node(node)
        grouped: dict[tuple[str, str], dict[str, Any]] = {}
        for item in cluster.resources("storage"):
            if node and item.get("node") != node:
                continue
            shared = bool(item.get("shared"))
            key = (str(item.get("storage")), "" if shared else str(item.get("node")))
            row = grouped.get(key)
            if row is None:
                row = compact(
                    {
                        "storage": item.get("storage"),
                        "type": item.get("plugintype"),
                        "shared": shared,
                        "status": item.get("status"),
                        "content": item.get("content"),
                        "used_gib": gib(item.get("disk")),
                        "total_gib": gib(item.get("maxdisk")),
                        "used_pct": percent(item.get("disk"), item.get("maxdisk")),
                    }
                )
                row["nodes"] = []
                grouped[key] = row
            row["nodes"].append(item.get("node"))
            if item.get("status") != "available":
                row["status"] = item.get("status")
        rows = sorted(grouped.values(), key=lambda row: (row["storage"], row["nodes"]))
        return {"count": len(rows), "storage": rows}

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def list_backups(
        vmid: int | None = None,
        storage: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Backup archives visible to the cluster, newest first. Filter by guest ID or storage.

        For "when was each guest last backed up?", use backup_summary instead.
        """
        check_limit(limit)
        if storage is not None:
            check_storage(storage)
        items, errors, storages_read = cluster.backups(vmid, storage)
        if storage and not storages_read and not errors:
            raise ToolError(f"no enabled backup storage named {storage!r} on any online node")
        items.sort(key=lambda item: item.get("ctime") or 0, reverse=True)
        rows = [
            compact(
                {
                    "volid": item.get("volid"),
                    "vmid": item.get("vmid"),
                    "storage": item.get("storage"),
                    "node": item.get("node"),
                    "created": when(item.get("ctime")),
                    "size_gib": gib(item.get("size")),
                    "format": item.get("format"),
                    "notes": item.get("notes"),
                    "protected": bool(item.get("protected")) or None,
                    "encrypted": bool(item.get("encrypted")) or None,
                    "verified": (item.get("verification") or {}).get("state"),
                }
            )
            for item in items[:limit]
        ]
        result: dict[str, Any] = {"total": len(items), "shown": len(rows), "backups": rows}
        if errors:
            result["errors"] = errors
        return result

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def backup_coverage() -> dict[str, Any]:
        """Scheduled backup jobs, and which guests are not covered by any job."""
        jobs = []
        for job in pve.get("/cluster/backup"):
            jobs.append(
                compact(
                    {
                        "id": job.get("id"),
                        "enabled": bool(job.get("enabled", 1)),
                        "schedule": job.get("schedule"),
                        "storage": job.get("storage"),
                        "mode": job.get("mode"),
                        "guests": "all" if job.get("all") else job.get("vmid"),
                        "excluded": job.get("exclude"),
                        "pool": job.get("pool"),
                        "node": job.get("node"),
                        "retention": job.get("prune-backups"),
                        "next_run": when(job.get("next-run")),
                        "comment": job.get("comment"),
                    }
                )
            )
        result: dict[str, Any] = {"jobs": jobs}
        try:
            uncovered = pve.get("/cluster/backup-info/not-backed-up")
            result["not_backed_up"] = [
                compact({"vmid": g.get("vmid"), "name": g.get("name"), "kind": g.get("type")}) for g in uncovered
            ]
        except ApiError as exc:
            result["not_backed_up_error"] = str(exc)
        return result

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def list_tasks(
        node: str | None = None,
        vmid: int | None = None,
        errors_only: bool = False,
        limit: int = 25,
    ) -> dict[str, Any]:
        """Recent cluster tasks (backups, migrations, starts...), newest first."""
        check_limit(limit)
        if node is not None:
            check_node(node)
        rows = []
        for task in pve.get("/cluster/tasks"):
            if node and task.get("node") != node:
                continue
            if vmid is not None and str(task.get("id")) != str(vmid):
                continue
            if errors_only and not task_failed(task):
                continue
            rows.append(task)
        rows.sort(key=lambda task: task.get("starttime") or 0, reverse=True)
        return {"count": min(len(rows), limit), "tasks": [task_row(task) for task in rows[:limit]]}

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def task_log(upid: str, tail: int = 60) -> dict[str, Any]:
        """Status and the last lines of the log of one task, identified by its UPID."""
        if not UPID_RE.match(upid):
            raise ToolError("invalid UPID; copy it from list_tasks")
        check_limit(tail, MAX_LOG_LINES)
        base = f"/nodes/{upid.split(':')[1]}/tasks/{upid}"
        status = pve.get(f"{base}/status")
        lines = [str(entry.get("t", "")) for entry in pve.get(f"{base}/log", {"start": 0, "limit": MAX_LOG_LINES})]
        return compact(
            {
                "status": status.get("status"),
                "exit_status": status.get("exitstatus"),
                "type": status.get("type"),
                "id": status.get("id"),
                "user": status.get("user"),
                "started": when(status.get("starttime")),
                "log_truncated": len(lines) >= MAX_LOG_LINES or None,
                "log": lines[-tail:],
            }
        )

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def api_get(path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        """GET any Proxmox VE API path, e.g. /cluster/firewall/rules or /nodes/NODE/network.

        Give the path without /api2/json and without a query string; pass query values in params.
        """
        return raw_result(pve.get(check_generic_get(path, params, DENIED_PVE_SEGMENTS, DENIED_PVE_SEQUENCES), params))
