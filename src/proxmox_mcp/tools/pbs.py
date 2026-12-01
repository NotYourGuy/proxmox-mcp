"""Read-only tools for Proxmox Backup Server. Registered only when PBS is configured."""

from __future__ import annotations

import re
from typing import Any, Literal

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..client import ApiClient
from ..formatting import compact, gib, percent, task_row, when
from .common import (
    DENIED_PBS_SEGMENTS,
    DENIED_PBS_SEQUENCES,
    MAX_LOG_LINES,
    READ_ONLY,
    check_generic_get,
    check_limit,
    check_storage,
    guarded,
    raw_result,
)

PBS_UPID_RE = re.compile(r"^UPID:[A-Za-z0-9-]+:(?:[0-9A-Fa-f]+:){4}[^:\s]+:[^:\s]*:[^:\s]+:$")


def register_pbs_tools(mcp: MCPServer, pbs: ApiClient) -> None:
    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def pbs_datastores() -> dict[str, Any]:
        """Proxmox Backup Server datastores with usage and estimated time until full."""
        rows = []
        for store in pbs.get("/status/datastore-usage"):
            rows.append(
                compact(
                    {
                        "datastore": store.get("store"),
                        "used_gib": gib(store.get("used")),
                        "total_gib": gib(store.get("total")),
                        "used_pct": percent(store.get("used"), store.get("total")),
                        "estimated_full": when(store.get("estimated-full-date")),
                        "error": store.get("error"),
                    }
                )
            )
        return {"count": len(rows), "datastores": rows}

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def pbs_snapshots(
        datastore: str,
        backup_type: Literal["vm", "ct", "host"] | None = None,
        backup_id: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Backup snapshots in a PBS datastore, newest first, with verification state."""
        check_limit(limit)
        path = f"/admin/datastore/{check_storage(datastore, 'datastore')}/snapshots"
        snapshots = pbs.get(path, {"backup-type": backup_type, "backup-id": backup_id})
        snapshots.sort(key=lambda snap: snap.get("backup-time") or 0, reverse=True)
        rows = []
        for snap in snapshots[:limit]:
            rows.append(
                compact(
                    {
                        "type": snap.get("backup-type"),
                        "id": snap.get("backup-id"),
                        "time": when(snap.get("backup-time")),
                        "size_gib": gib(snap.get("size")),
                        "verified": (snap.get("verification") or {}).get("state"),
                        "protected": bool(snap.get("protected")) or None,
                        "owner": snap.get("owner"),
                        "comment": snap.get("comment"),
                    }
                )
            )
        return {"datastore": datastore, "total": len(snapshots), "shown": len(rows), "snapshots": rows}

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def pbs_tasks(errors_only: bool = False, limit: int = 25) -> dict[str, Any]:
        """Recent Proxmox Backup Server tasks (backup, verify, prune, garbage collection, sync)."""
        check_limit(limit)
        tasks = pbs.get("/nodes/localhost/tasks", {"limit": limit, "errors": errors_only})
        if errors_only:
            # PBS's own filter only drops successful tasks, so running ones still come back.
            tasks = [task for task in tasks if task.get("endtime")]
        rows = [task_row(task, type_key="worker_type", id_key="worker_id") for task in tasks]
        return {"count": len(rows), "tasks": rows}

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def pbs_task_log(upid: str, tail: int = 60, only_matching: str | None = None) -> dict[str, Any]:
        """The log of one Proxmox Backup Server task, identified by its UPID from pbs_tasks.

        only_matching keeps just the lines containing that text (case-insensitive), which helps
        with long verification logs: try "failed" or "error".
        """
        if not PBS_UPID_RE.match(upid):
            raise ToolError("invalid UPID; copy it from pbs_tasks")
        check_limit(tail, MAX_LOG_LINES)
        base = f"/nodes/localhost/tasks/{upid}"
        status = pbs.get(f"{base}/status")
        lines = [str(entry.get("t", "")) for entry in pbs.get(f"{base}/log", {"start": 0, "limit": 50_000})]
        total = len(lines)
        if only_matching:
            needle = only_matching.lower()
            lines = [line for line in lines if needle in line.lower()]
        return compact(
            {
                "status": status.get("status"),
                "exit_status": status.get("exitstatus"),
                "type": status.get("worker_type") or status.get("type"),
                "id": status.get("worker_id") or status.get("id"),
                "started": when(status.get("starttime")),
                "log_lines": total,
                "matching_lines": len(lines) if only_matching else None,
                "log": lines[-tail:],
            }
        )

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def pbs_api_get(path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        """GET any Proxmox Backup Server API path, e.g. /admin/datastore or /admin/verify.

        Give the path without /api2/json and without a query string; pass query values in params.
        """
        return raw_result(pbs.get(check_generic_get(path, params, DENIED_PBS_SEGMENTS, DENIED_PBS_SEQUENCES), params))
