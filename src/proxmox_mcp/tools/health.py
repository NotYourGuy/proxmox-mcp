"""Tools that judge the cluster's state instead of just reporting it."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..client import ApiClient
from ..cluster import Cluster
from ..health import backup_summary as summarize_backups
from ..health import run_health_check
from .common import READ_ONLY, guarded


def register_health_tools(mcp: MCPServer, cluster: Cluster, pbs: ApiClient | None) -> None:
    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def health_check(backup_max_age_hours: int = 36) -> dict[str, Any]:
        """Check the whole cluster for problems and list what needs attention, worst first.

        Covers quorum and offline nodes, node memory and disk, storage, stale guest locks, backup
        age and verification, failed tasks in the last 24 hours, certificate expiry, and Proxmox
        Backup Server when configured. A guest's backup is a warning once older than
        backup_max_age_hours and critical at twice that.
        """
        if not 1 <= backup_max_age_hours <= 24 * 90:
            raise ToolError("backup_max_age_hours must be between 1 and 2160")
        return run_health_check(cluster, pbs, backup_max_age_hours=backup_max_age_hours)

    @mcp.tool(annotations=READ_ONLY)
    @guarded
    def backup_summary(include_orphaned: bool = True) -> dict[str, Any]:
        """Backup state of every guest: number of backups, newest backup's age, size and verification.

        Also lists backups that belong to guests which no longer exist; their listed size counts
        every backup in full, so the space they really use is smaller where the storage deduplicates.
        """
        result = summarize_backups(cluster)
        if not include_orphaned:
            result.pop("orphaned", None)
        return result
