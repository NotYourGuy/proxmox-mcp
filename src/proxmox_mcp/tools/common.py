"""What every group of tools shares: annotations, input checks and error handling."""

from __future__ import annotations

import functools
import json
import re
from collections.abc import Callable
from typing import Any, TypeVar

from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from ..client import ApiError
from ..cluster import NotFound
from ..config import ConfigError

NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,99}$")
UPID_RE = re.compile(r"^UPID:[A-Za-z0-9-]+:[0-9A-Fa-f]+:[0-9A-Fa-f]+:[0-9A-Fa-f]+:[^:\s]+:[^:\s]*:[^:\s]+:$")
MAX_RAW_CHARS = 100_000
MAX_LOG_LINES = 5000
MAX_CONFIG_VALUE_CHARS = 300

READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=False)
WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)
DESTRUCTIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=False)

F = TypeVar("F", bound=Callable[..., Any])


def guarded(func: F) -> F:
    """Turn API, lookup and configuration failures into tool errors the model can read."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return func(*args, **kwargs)
        except (ApiError, ConfigError, NotFound) as exc:
            raise ToolError(str(exc)) from exc

    return wrapper  # type: ignore[return-value]


# GET endpoints the generic api_get / pbs_api_get tools refuse, whatever the token allows:
# they return data from inside guests or backups, secrets, or open a console or tunnel, which is
# more than "read-only cluster information" should mean. Matched on path segments anywhere in the
# path (case-insensitive), so sub-paths and odd casing are refused too.
DENIED_PVE_SEGMENTS = frozenset({
    "file-read", "exec-status",  # files and command output inside a VM (guest agent)
    "file-restore",  # browse and download files from backups
    "tfa",  # second-factor configuration, cluster-wide or per user
    "vncwebsocket", "mtunnelwebsocket", "vncproxy", "termproxy", "spiceproxy",  # consoles, tunnels
    "scan",  # storage scans make the node contact another server (query-* is refused separately)
    "extractconfig",  # guest configuration pulled out of a backup
})
DENIED_PVE_SEQUENCES = (
    ("cloudinit", "dump"),  # rendered cloud-init user-data (passwords, keys)
    ("acme", "meta"), ("acme", "tos"),  # fetch a caller-supplied ACME directory URL
)
DENIED_PBS_SEGMENTS = frozenset({
    "download", "download-decoded", "pxar-file-download", "catalog", "files",  # backup contents
    "tfa", "vncwebsocket", "termproxy",
})
DENIED_PBS_SEQUENCES: tuple[tuple[str, ...], ...] = ()


def check_generic_get(
    path: str,
    params: dict[str, str] | None,
    segments: frozenset[str],
    sequences: tuple[tuple[str, ...], ...],
) -> str:
    """Refuse GET paths that expose guest or backup contents or secrets, open a console, or make
    the server contact another host. Any `query-*` endpoint and any parameter value containing a
    URL is refused too, so endpoints that fetch remote resources are covered without listing each."""
    parts = [part.lower() for part in path.split("/") if part]
    blocked = (
        any(part in segments or part.startswith("query-") for part in parts)
        or any(tuple(parts[i : i + len(seq)]) == seq for seq in sequences for i in range(len(parts)))
        or any("://" in str(value) for value in (params or {}).values())
    )
    if blocked:
        raise ToolError(
            f"{path!r} is not available through the generic GET tool: it returns data from inside "
            "guests or backups or secrets, opens a console, or makes the server contact another host"
        )
    return path


def check_node(node: str) -> str:
    if not NODE_RE.match(node):
        raise ToolError(f"invalid node name {node!r}")
    return node


def check_storage(storage: str, what: str = "storage") -> str:
    if not STORAGE_RE.match(storage):
        raise ToolError(f"invalid {what} name {storage!r}")
    return storage


def check_limit(limit: int, maximum: int = 500) -> int:
    if not 1 <= limit <= maximum:
        raise ToolError(f"limit must be between 1 and {maximum}")
    return limit


def raw_result(data: Any) -> dict[str, Any]:
    size = len(json.dumps(data, default=str))
    if size > MAX_RAW_CHARS:
        raise ToolError(f"response is too large ({size} characters); use a narrower path or add filter parameters")
    return {"data": data}
