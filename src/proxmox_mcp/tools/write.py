"""Tools that change the cluster. Registered only when writes are enabled."""

from __future__ import annotations

import re
import time
from typing import Any, Literal

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..cluster import Cluster
from .common import DESTRUCTIVE, MAX_LOG_LINES, UPID_RE, WRITE, check_node, check_storage, guarded

SNAPSHOT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,39}$")
MAX_WAIT_SECONDS = 300

_sleep = time.sleep


def register_write_tools(mcp: MCPServer, cluster: Cluster) -> None:
    pve = cluster.pve
    describe = cluster.describe

    def finish(node: str, upid: Any, wait_seconds: int, what: str) -> dict[str, Any]:
        """Wait for the task behind a write, then report its outcome or raise if it failed."""
        if not 0 <= wait_seconds <= MAX_WAIT_SECONDS:
            raise ToolError(f"wait_seconds must be between 0 and {MAX_WAIT_SECONDS}")
        if not isinstance(upid, str) or not UPID_RE.match(upid):
            return {"action": what, "status": "finished"}
        base = f"/nodes/{node}/tasks/{upid}"
        waited = 0
        while True:
            status = pve.get(f"{base}/status")
            if status.get("status") == "stopped" or waited >= wait_seconds:
                break
            _sleep(1)
            waited += 1
        if status.get("status") != "stopped":
            return {"action": what, "status": "running", "upid": upid, "note": "still running; follow it with task_log"}
        exit_status = str(status.get("exitstatus"))
        if exit_status == "OK" or exit_status.startswith("WARNINGS"):
            return {"action": what, "status": "finished", "exit_status": exit_status, "upid": upid}
        log = pve.get(f"{base}/log", {"start": 0, "limit": MAX_LOG_LINES})
        tail = "\n".join(str(entry.get("t", "")) for entry in log[-8:])
        raise ToolError(f"{what} failed: {exit_status}\n{tail}")

    def check_snapshot_name(name: str) -> str:
        if not SNAPSHOT_RE.match(name):
            raise ToolError("snapshot name must start with a letter and use only letters, digits, '-' and '_' (2-40 chars)")
        return name

    def existing_snapshot(guest: dict[str, Any], name: str) -> str:
        check_snapshot_name(name)
        names = [snap.get("name") for snap in pve.get(f"{cluster.guest_path(guest)}/snapshot")]
        if name not in names or name == "current":
            raise ToolError(f"{describe(guest)} has no snapshot named {name!r}")
        return name

    @mcp.tool(annotations=DESTRUCTIVE)
    @guarded
    def guest_power(
        vmid: int,
        action: Literal["start", "shutdown", "reboot", "stop"],
        wait_seconds: int = 60,
    ) -> dict[str, Any]:
        """Start, shut down, reboot or stop a VM or container.

        shutdown and reboot ask the guest to do it cleanly. stop cuts the power immediately and
        can lose data inside the guest; use it only when the user explicitly asks for a hard stop.
        """
        guest = cluster.find_guest(vmid)
        if guest.get("template"):
            raise ToolError(f"{describe(guest)} is a template")
        status = cluster.live_status(guest)
        if action == "start" and status == "running":
            raise ToolError(f"{describe(guest)} is already running")
        if action != "start" and status != "running":
            raise ToolError(f"{describe(guest)} is not running (status: {status})")
        upid = pve.write("POST", f"{cluster.guest_path(guest)}/status/{action}")
        return finish(guest["node"], upid, wait_seconds, f"{action} {describe(guest)}")

    @mcp.tool(annotations=WRITE)
    @guarded
    def create_snapshot(
        vmid: int,
        name: str,
        description: str | None = None,
        include_ram: bool = False,
        wait_seconds: int = 60,
    ) -> dict[str, Any]:
        """Take a snapshot of a VM or container. include_ram also saves a running VM's memory."""
        guest = cluster.find_guest(vmid)
        check_snapshot_name(name)
        if include_ram and guest.get("type") != "qemu":
            raise ToolError("include_ram is only available for VMs, not containers")
        params = {"snapname": name, "description": description, "vmstate": True if include_ram else None}
        upid = pve.write("POST", f"{cluster.guest_path(guest)}/snapshot", params)
        return finish(guest["node"], upid, wait_seconds, f"snapshot {name!r} of {describe(guest)}")

    @mcp.tool(annotations=DESTRUCTIVE)
    @guarded
    def rollback_snapshot(vmid: int, name: str, wait_seconds: int = 120) -> dict[str, Any]:
        """Roll a VM or container back to a snapshot. Everything changed since the snapshot is lost.

        Unless the snapshot included RAM, the guest is left stopped afterwards; start it with guest_power.
        """
        guest = cluster.find_guest(vmid)
        existing_snapshot(guest, name)
        upid = pve.write("POST", f"{cluster.guest_path(guest)}/snapshot/{name}/rollback")
        return finish(guest["node"], upid, wait_seconds, f"rollback of {describe(guest)} to {name!r}")

    @mcp.tool(annotations=DESTRUCTIVE)
    @guarded
    def delete_snapshot(vmid: int, name: str, wait_seconds: int = 60) -> dict[str, Any]:
        """Delete one snapshot of a VM or container. The guest itself is not affected."""
        guest = cluster.find_guest(vmid)
        existing_snapshot(guest, name)
        upid = pve.write("DELETE", f"{cluster.guest_path(guest)}/snapshot/{name}")
        return finish(guest["node"], upid, wait_seconds, f"deletion of snapshot {name!r} of {describe(guest)}")

    @mcp.tool(annotations=WRITE)
    @guarded
    def backup_guest(
        vmid: int,
        storage: str = "pbs",
        mode: Literal["snapshot", "suspend", "stop"] = "snapshot",
        wait_seconds: int = 30,
    ) -> dict[str, Any]:
        """Back up one VM or container now. snapshot mode keeps it running; stop mode shuts it down first.

        Backups can take a long time, so this usually returns while the task is still running.
        """
        guest = cluster.find_guest(vmid)
        params = {"vmid": vmid, "storage": check_storage(storage), "mode": mode, "notes-template": "{{guestname}}"}
        upid = pve.write("POST", f"/nodes/{guest['node']}/vzdump", params)
        return finish(guest["node"], upid, wait_seconds, f"backup of {describe(guest)} to {storage}")

    @mcp.tool(annotations=DESTRUCTIVE)
    @guarded
    def migrate_guest(vmid: int, target_node: str, wait_seconds: int = 60) -> dict[str, Any]:
        """Move a VM or container to another node, including its local disks.

        A running VM is migrated live. A running container is shut down, moved and started again,
        so it is briefly offline. Moving a disk takes minutes, so this often returns while running.
        """
        guest = cluster.find_guest(vmid)
        check_node(target_node)
        if target_node == guest.get("node"):
            raise ToolError(f"{describe(guest)} is already on {target_node}")
        online = cluster.online_nodes()
        if target_node not in online:
            raise ToolError(f"{target_node} is not an online node of this cluster (online: {', '.join(online)})")
        running = cluster.live_status(guest) == "running"
        if guest.get("type") == "qemu":
            params: dict[str, Any] = {"target": target_node, "online": running, "with-local-disks": True if running else None}
        else:
            params = {"target": target_node, "restart": running}
        upid = pve.write("POST", f"{cluster.guest_path(guest)}/migrate", params)
        return finish(guest["node"], upid, wait_seconds, f"migration of {describe(guest)} to {target_node}")
