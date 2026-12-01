"""Assemble the MCP server from the tool groups and run it over stdio."""

from __future__ import annotations

import sys

from mcp.server import MCPServer

from . import __version__
from .client import ApiClient
from .cluster import Cluster
from .config import ConfigError, load_config
from .tools.health import register_health_tools
from .tools.pbs import register_pbs_tools
from .tools.read import register_read_tools
from .tools.write import register_write_tools

INSTRUCTIONS = """\
Read-only access to a Proxmox VE cluster (and Proxmox Backup Server when configured).
Use health_check to find problems, cluster_overview for the current state and backup_summary
for backups. Use the specific tools where one fits; api_get and pbs_api_get
reach any other GET endpoint of the Proxmox API. Nothing here can change the cluster."""

WRITE_INSTRUCTIONS = """\
Access to a Proxmox VE cluster (and Proxmox Backup Server when configured).
Use health_check to find problems, cluster_overview for the current state and backup_summary
for backups. Most tools only read. These change the cluster: guest_power,
create_snapshot, rollback_snapshot, delete_snapshot, backup_guest, migrate_guest. Use them only
when the user asked for that change, on the guest they named, and check the guest first with
guest_details. They return when the task finishes or after wait_seconds; follow up with task_log."""


def build_server(pve: ApiClient, pbs: ApiClient | None = None) -> MCPServer:
    """Create the MCP server. Write tools need a client that allows writes; PBS tools need a PBS client."""
    instructions = WRITE_INSTRUCTIONS if pve.allow_writes else INSTRUCTIONS
    mcp = MCPServer("proxmox", instructions=instructions, version=__version__)
    cluster = Cluster(pve)
    register_health_tools(mcp, cluster, pbs)
    register_read_tools(mcp, cluster)
    if pve.allow_writes:
        register_write_tools(mcp, cluster)
    if pbs is not None:
        register_pbs_tools(mcp, pbs)
    return mcp


def main() -> None:
    try:
        config = load_config()
    except ConfigError as exc:
        print(f"proxmox-mcp: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    pbs = ApiClient(config.pbs) if config.pbs else None
    build_server(ApiClient(config.pve, allow_writes=config.allow_writes), pbs).run()


if __name__ == "__main__":
    main()
