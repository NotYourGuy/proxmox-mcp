"""Questions about the cluster that several tools and the health check share."""

from __future__ import annotations

from typing import Any

from .client import ApiClient, ApiError

GUEST_KINDS = ("qemu", "lxc")


class NotFound(Exception):
    """The guest or storage asked for does not exist."""


class Cluster:
    """A Proxmox VE cluster, reached through one API client."""

    def __init__(self, pve: ApiClient):
        self.pve = pve

    def resources(self, kind: str) -> list[dict[str, Any]]:
        """Cluster resources of one kind: "node", "storage" or "vm" (VMs and containers)."""
        wanted = GUEST_KINDS if kind == "vm" else (kind,)
        return [item for item in self.pve.get("/cluster/resources", {"type": kind}) if item.get("type") in wanted]

    def online_nodes(self) -> list[str]:
        return sorted(str(item["node"]) for item in self.resources("node") if item.get("status") == "online")

    def find_guest(self, vmid: int) -> dict[str, Any]:
        for item in self.resources("vm"):
            if item.get("vmid") == vmid:
                return item
        raise NotFound(f"no VM or container with ID {vmid} in this cluster")

    @staticmethod
    def guest_path(guest: dict[str, Any]) -> str:
        return f"/nodes/{guest['node']}/{guest['type']}/{guest['vmid']}"

    @staticmethod
    def describe(guest: dict[str, Any]) -> str:
        return f"{guest.get('type')} {guest.get('vmid')} ({guest.get('name')}) on {guest.get('node')}"

    def live_status(self, guest: dict[str, Any]) -> str:
        """Ask the node directly: the cluster-wide guest list lags a few seconds behind."""
        return str(self.pve.get(f"{self.guest_path(guest)}/status/current").get("status"))

    def backups(
        self, vmid: int | None = None, storage: str | None = None
    ) -> tuple[list[dict[str, Any]], list[str], int]:
        """Backup archives on every backup storage the online nodes can see.

        Returns the archives (each with "storage" and, for unshared storage, "node" added), the
        errors from storages that could not be read, and how many storages were looked at.
        """
        items: list[dict[str, Any]] = []
        errors: list[str] = []
        seen: set[tuple[str, str]] = set()
        for node in self.online_nodes():
            try:
                stores = self.pve.get(f"/nodes/{node}/storage", {"content": "backup", "enabled": True})
            except ApiError as exc:
                errors.append(str(exc))
                continue
            for store in stores:
                name = str(store.get("storage"))
                if storage and name != storage:
                    continue
                shared = bool(store.get("shared"))
                key = (name, "" if shared else node)
                if key in seen:
                    continue
                seen.add(key)
                try:
                    contents = self.pve.get(f"/nodes/{node}/storage/{name}/content", {"content": "backup", "vmid": vmid})
                except ApiError as exc:
                    errors.append(str(exc))
                    continue
                for item in contents:
                    items.append(item | {"storage": name, "node": None if shared else node})
        return items, errors, len(seen)
