from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

import pytest

from proxmox_mcp.client import API_PREFIX, ApiClient
from proxmox_mcp.config import Endpoint


class FakeApi:
    """Stands in for the HTTPS transport and records every request."""

    def __init__(self, routes: dict[str, Any]):
        self.routes = routes
        self.requests: list[tuple[str, str, dict[str, str], dict[str, str]]] = []

    def __call__(
        self, method: str, target: str, headers: dict[str, str], body: bytes | None = None
    ) -> tuple[int, str, bytes]:
        parts = urlsplit(target)
        assert parts.path.startswith(API_PREFIX)
        path = unquote(parts.path[len(API_PREFIX) :])
        params = dict(parse_qsl(parts.query)) | dict(parse_qsl((body or b"").decode()))
        self.requests.append((method, path, params, headers))
        # GET routes are keyed by path, writes by "METHOD path".
        key = path if method == "GET" else f"{method} {path}"
        if key not in self.routes:
            return 501, f"no route for {key}", b""
        route = self.routes[key]
        if callable(route):
            route = route()
        if isinstance(route, tuple):
            status, reason, body = route
            return status, reason, body
        return 200, "OK", json.dumps({"data": route}).encode()


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def token_file(tmp_path: Path) -> Path:
    path = tmp_path / "token"
    path.write_text("11111111-2222-3333-4444-555555555555\n")
    path.chmod(0o600)
    return path


@pytest.fixture
def make_client(token_file: Path):
    def make(routes: dict[str, Any], kind: str = "pve", **overrides: Any) -> tuple[ApiClient, FakeApi]:
        allow_writes = overrides.pop("allow_writes", False)
        endpoint = Endpoint(
            kind=kind,
            host="proxmox.test",
            port=8006 if kind == "pve" else 8007,
            token_id="claude@pve!mcp",
            token_file=token_file,
            **overrides,
        )
        fake = FakeApi(routes)
        return ApiClient(endpoint, send=fake, allow_writes=allow_writes), fake

    return make
