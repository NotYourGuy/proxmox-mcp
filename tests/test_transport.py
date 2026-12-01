"""The real network path: HTTPS to a local server, TLS verification, pinning, and the MCP server over stdio.

Everything else in the test suite replaces the transport with a fake. These tests do not.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

import pytest
import trustme

from proxmox_mcp import client as client_module
from proxmox_mcp.check import send_http
from proxmox_mcp.client import ApiClient, ApiError
from proxmox_mcp.config import Endpoint

SECRET = "11111111-2222-3333-4444-555555555555"


class RecordingServer(HTTPServer):
    """A local HTTP(S) server that answers from a route table and records what it was sent."""

    def __init__(self, routes: dict[str, Any], tls: ssl.SSLContext | None):
        super().__init__(("127.0.0.1", 0), Handler)
        self.routes = routes
        self.requests: list[dict[str, Any]] = []
        self.handled = threading.Event()
        if tls is not None:
            self.socket = tls.wrap_socket(self.socket, server_side=True)

    @property
    def port(self) -> int:
        return self.server_address[1]

    def finish_request(self, request: Any, client_address: Any) -> None:
        try:
            super().finish_request(request, client_address)
        finally:
            self.handled.set()

    def wait_until_connection_handled(self) -> bool:
        """Block until the server has finished with a connection, so "nothing was sent" is not a race."""
        return self.handled.wait(5)

    def handle_error(self, request: Any, client_address: Any) -> None:
        pass  # failed TLS handshakes are expected in these tests; keep the output clean


class Handler(BaseHTTPRequestHandler):
    def respond(self) -> None:
        parts = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.requests.append(
            {
                "method": self.command,
                "path": unquote(parts.path),
                "raw_path": parts.path,
                "query": dict(parse_qsl(parts.query)),
                "form": dict(parse_qsl(body.decode())),
                "body": body,
                "headers": dict(self.headers),
            }
        )
        route = self.server.routes.get(f"{self.command} {unquote(parts.path)}")
        if route is None:
            status, reason, payload = 501, "not implemented", b""
        elif callable(route):
            status, reason, payload = route()
        elif isinstance(route, tuple):
            status, reason, payload = route
        else:
            status, reason, payload = 200, "OK", json.dumps({"data": route}).encode()
        self.send_response(status, reason)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_DELETE = respond

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture(scope="session")
def ca() -> trustme.CA:
    return trustme.CA()


@pytest.fixture(scope="session")
def ca_file(ca: trustme.CA, tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("ca") / "ca.pem"
    ca.cert_pem.write_to_path(path)
    return path


@pytest.fixture
def serve():
    """Start local servers for the test and stop them afterwards."""
    servers: list[RecordingServer] = []

    def start(routes: dict[str, Any], certificate: trustme.LeafCert | None = None) -> RecordingServer:
        tls = None
        if certificate is not None:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            certificate.configure_cert(tls)
        server = RecordingServer(routes, tls)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture
def localhost_cert(ca: trustme.CA) -> trustme.LeafCert:
    return ca.issue_cert("localhost")


def fingerprint(certificate: trustme.LeafCert) -> str:
    der = ssl.PEM_cert_to_DER_cert(certificate.cert_chain_pems[0].bytes().decode())
    return hashlib.sha256(der).hexdigest()


def endpoint(server: RecordingServer, token_file: Path, **overrides: Any) -> Endpoint:
    settings = {"kind": "pve", "host": "localhost", "port": server.port, "token_id": "claude@pve!mcp",
                "token_file": token_file, "timeout": 5.0}
    return Endpoint(**(settings | overrides))


def test_get_over_verified_tls(serve, localhost_cert, ca_file, token_file):
    server = serve({"GET /api2/json/cluster/resources": [{"vmid": 100}]}, localhost_cert)
    client = ApiClient(endpoint(server, token_file, ca_file=ca_file))
    assert client.get("/cluster/resources", {"type": "vm", "enabled": True}) == [{"vmid": 100}]
    request = server.requests[0]
    assert request["method"] == "GET" and request["query"] == {"type": "vm", "enabled": "1"}
    assert request["headers"]["Authorization"] == f"PVEAPIToken=claude@pve!mcp={SECRET}"
    assert request["headers"]["Accept"] == "application/json"


def test_pbs_token_format_and_escaped_task_ids_on_the_wire(serve, localhost_cert, ca_file, token_file):
    upid = "UPID:pbs:000002A1:0000033B:00000002:66F00000:verificationjob:backups\\x3av\\x2d1a2b:root@pam:"
    server = serve({f"GET /api2/json/nodes/localhost/tasks/{upid}/status": {"status": "stopped"}}, localhost_cert)
    client = ApiClient(endpoint(server, token_file, kind="pbs", ca_file=ca_file))
    assert client.get(f"/nodes/localhost/tasks/{upid}/status") == {"status": "stopped"}
    request = server.requests[0]
    assert request["headers"]["Authorization"] == f"PBSAPIToken=claude@pve!mcp:{SECRET}"
    assert "%5Cx3a" in request["raw_path"] and "\\" not in request["raw_path"] and "%3A" in request["raw_path"]


def test_untrusted_certificate_is_refused_and_the_token_is_not_sent(serve, localhost_cert, token_file):
    server = serve({"GET /api2/json/version": {"version": "9.1"}}, localhost_cert)
    client = ApiClient(endpoint(server, token_file))  # no CA file: the test CA is not trusted
    with pytest.raises(ApiError) as caught:
        client.get("/version")
    assert "failed verification" in str(caught.value) and "PROXMOX_TLS_FINGERPRINT" in str(caught.value)
    assert server.requests == []


def test_hostname_mismatch_is_refused(serve, localhost_cert, ca_file, token_file):
    server = serve({"GET /api2/json/version": {"version": "9.1"}}, localhost_cert)
    client = ApiClient(endpoint(server, token_file, host="127.0.0.1", ca_file=ca_file))  # cert is for "localhost"
    with pytest.raises(ApiError, match="failed verification"):
        client.get("/version")
    assert server.requests == []


def test_expired_certificate_is_refused_unless_pinned(serve, ca, ca_file, token_file):
    expired = ca.issue_cert("localhost", not_before=_days_ago(100), not_after=_days_ago(10))
    server = serve({"GET /api2/json/version": {"version": "9.1"}}, expired)
    with pytest.raises(ApiError, match="failed verification.*expired"):
        ApiClient(endpoint(server, token_file, ca_file=ca_file)).get("/version")
    assert server.requests == []

    pinned = ApiClient(endpoint(server, token_file, fingerprint=fingerprint(expired)))
    assert pinned.get("/version") == {"version": "9.1"}


def test_pinned_certificate_works_without_a_trusted_ca_and_by_ip(serve, localhost_cert, token_file):
    server = serve({"GET /api2/json/version": {"version": "9.1"}}, localhost_cert)
    client = ApiClient(endpoint(server, token_file, host="127.0.0.1", fingerprint=fingerprint(localhost_cert)))
    assert client.get("/version") == {"version": "9.1"}


def test_wrong_pin_is_refused_before_the_token_is_sent(serve, localhost_cert, ca_file, token_file):
    server = serve({"GET /api2/json/version": {"version": "9.1"}}, localhost_cert)
    # Even with a certificate the CA would accept, a pin that does not match wins.
    client = ApiClient(endpoint(server, token_file, ca_file=ca_file, fingerprint="0" * 64))
    with pytest.raises(ApiError) as caught:
        client.get("/version")
    assert "does not match the pinned fingerprint" in str(caught.value)
    assert fingerprint(localhost_cert) in str(caught.value)
    # The TLS handshake completed, so the server would have seen a request had one been sent.
    assert server.wait_until_connection_handled()
    assert server.requests == []


def test_writes_send_a_form_body_for_post_and_a_query_for_delete(serve, localhost_cert, ca_file, token_file):
    server = serve(
        {"POST /api2/json/nodes/pve1/vzdump": "UPID:a", "DELETE /api2/json/nodes/pve1/lxc/200/snapshot/old": "UPID:b"},
        localhost_cert,
    )
    client = ApiClient(endpoint(server, token_file, ca_file=ca_file), allow_writes=True)
    assert client.write("POST", "/nodes/pve1/vzdump", {"vmid": 101, "notes-template": "{{guestname}}"}) == "UPID:a"
    assert client.write("DELETE", "/nodes/pve1/lxc/200/snapshot/old", {"force": True}) == "UPID:b"
    post, delete = server.requests
    assert post["form"] == {"vmid": "101", "notes-template": "{{guestname}}"} and post["query"] == {}
    assert post["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert delete["query"] == {"force": "1"} and delete["body"] == b""


def test_read_only_client_sends_nothing_for_a_write(serve, localhost_cert, ca_file, token_file):
    server = serve({"POST /api2/json/nodes/pve1/vzdump": "UPID:a"}, localhost_cert)
    with pytest.raises(ApiError, match="read-only"):
        ApiClient(endpoint(server, token_file, ca_file=ca_file)).write("POST", "/nodes/pve1/vzdump")
    assert server.requests == []


def test_http_errors_carry_the_servers_reason(serve, localhost_cert, ca_file, token_file):
    server = serve(
        {
            "GET /api2/json/denied": (403, "Permission check failed (/, Sys.Audit)", b""),
            "GET /api2/json/unauth": (401, "authentication failure", b""),
            "GET /api2/json/detail": (400, "Parameter verification failed.", b'{"data":null,"message":"bad vmid"}'),
            "GET /api2/json/html": (200, "OK", b"<html>proxy login page</html>"),
        },
        localhost_cert,
    )
    client = ApiClient(endpoint(server, token_file, ca_file=ca_file))
    for path, expected in [
        ("/denied", "403 for /denied: Permission check failed (/, Sys.Audit) (the API token lacks permission"),
        ("/unauth", "401 for /unauth: authentication failure (check PVE token ID and secret)"),
        ("/detail", "400 for /detail: bad vmid"),
        ("/html", "not a Proxmox API JSON document"),
        ("/missing", "501 for /missing"),
    ]:
        with pytest.raises(ApiError) as caught:
            client.get(path)
        assert expected in str(caught.value) and SECRET not in str(caught.value)


def test_oversized_response_is_refused(serve, localhost_cert, ca_file, token_file, monkeypatch):
    monkeypatch.setattr(client_module, "MAX_BODY_BYTES", 1024)
    server = serve({"GET /api2/json/big": ["x" * 100] * 50}, localhost_cert)
    with pytest.raises(ApiError, match="larger than"):
        ApiClient(endpoint(server, token_file, ca_file=ca_file)).get("/big")


def test_slow_server_times_out(serve, localhost_cert, ca_file, token_file):
    def slow():
        time.sleep(1.5)
        return 200, "OK", b'{"data": 1}'

    server = serve({"GET /api2/json/slow": slow}, localhost_cert)
    started = time.monotonic()
    with pytest.raises(ApiError, match="cannot reach localhost.*timed out"):
        ApiClient(endpoint(server, token_file, ca_file=ca_file, timeout=0.3)).get("/slow")
    assert time.monotonic() - started < 1.4


def test_nothing_listening_is_reported_as_unreachable(token_file):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
    client = ApiClient(Endpoint("pve", "127.0.0.1", free_port, "claude@pve!mcp", token_file, timeout=2.0))
    with pytest.raises(ApiError, match=f"cannot reach 127.0.0.1:{free_port}"):
        client.get("/version")


def test_plain_http_server_is_reported_not_trusted(serve, token_file):
    server = serve({"GET /api2/json/version": {"version": "9.1"}})  # no TLS at all
    with pytest.raises(ApiError, match="cannot reach localhost"):
        ApiClient(endpoint(server, token_file)).get("/version")
    assert not any("Authorization" in request["headers"] for request in server.requests)


def test_notification_is_posted_with_its_headers(serve):
    server = serve({"POST /proxmox": (200, "OK", b"{}")})
    send_http(
        f"http://127.0.0.1:{server.port}/proxmox",
        "[CRITICAL] pve2: node is offline".encode(),
        {"Title": "Proxmox: 1 critical", "Priority": "high", "Tags": "rotating_light"},
    )
    request = server.requests[0]
    assert request["method"] == "POST" and request["body"] == b"[CRITICAL] pve2: node is offline"
    assert request["headers"]["Title"] == "Proxmox: 1 critical" and request["headers"]["Priority"] == "high"


def test_notification_failure_raises(serve):
    server = serve({})  # answers 501 to everything
    with pytest.raises(OSError):
        send_http(f"http://127.0.0.1:{server.port}/proxmox", b"x", {"Title": "t", "Priority": "default", "Tags": "warning"})


def _days_ago(days: int):
    from datetime import UTC, datetime, timedelta

    return datetime.now(UTC) - timedelta(days=days)


class StdioServer:
    """The real `proxmox-mcp` process, spoken to over stdin and stdout like an MCP host does."""

    def __init__(self, env: dict[str, str]):
        self.process = subprocess.Popen(
            [sys.executable, "-m", "proxmox_mcp.server"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
        )
        # A hung server must fail the test, not hang the suite.
        self.watchdog = threading.Timer(30, self.process.kill)
        self.watchdog.start()
        self.next_id = 0

    def send(self, message: dict[str, Any]) -> None:
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}})
        while True:
            line = self.process.stdout.readline()
            assert line, f"server exited: {self.process.stderr.read()}"
            reply = json.loads(line)
            if reply.get("id") == self.next_id:
                assert "error" not in reply, reply
                return reply["result"]

    def close(self) -> int:
        self.process.stdin.close()
        code = self.process.wait(timeout=10)
        self.watchdog.cancel()
        self.process.stdout.close()
        self.process.stderr.close()
        return code


@pytest.fixture
def stdio_env(ca_file, token_file):
    def make(server: RecordingServer, **extra: str) -> dict[str, str]:
        keep = {key: os.environ[key] for key in ("PATH", "HOME", "SYSTEMROOT") if key in os.environ}
        return keep | {
            "PROXMOX_URL": f"https://localhost:{server.port}",
            "PROXMOX_TOKEN_ID": "claude@pve!mcp",
            "PROXMOX_TOKEN_FILE": str(token_file),
            "PROXMOX_CA_FILE": str(ca_file),
        } | extra

    return make


INITIALIZE = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}
RESOURCES = [
    {"type": "node", "node": "pve1", "status": "online"},
    {"type": "qemu", "vmid": 101, "name": "web", "node": "pve1", "status": "stopped"},
]


def test_server_process_end_to_end_read_only(serve, localhost_cert, stdio_env):
    api = serve({"GET /api2/json/cluster/resources": RESOURCES}, localhost_cert)
    server = StdioServer(stdio_env(api))
    try:
        info = server.call("initialize", INITIALIZE)
        assert info["serverInfo"]["name"] == "proxmox" and "Nothing here can change the cluster" in info["instructions"]
        server.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        tools = {tool["name"]: tool for tool in server.call("tools/list")["tools"]}
        assert {"health_check", "backup_summary", "list_guests", "api_get"} <= set(tools)
        assert "guest_power" not in tools and "pbs_datastores" not in tools
        assert all(tool["annotations"]["readOnlyHint"] for tool in tools.values())

        result = server.call("tools/call", {"name": "list_guests", "arguments": {"include_templates": True}})
        assert result["structuredContent"] == {
            "count": 1,
            "guests": [{"vmid": 101, "name": "web", "kind": "qemu", "node": "pve1", "status": "stopped"}],
        }

        failed = server.call("tools/call", {"name": "api_get", "arguments": {"path": "/cluster/../access"}})
        assert failed["isError"] and "invalid API path" in failed["content"][0]["text"]
    finally:
        assert server.close() == 0
    assert {request["method"] for request in api.requests} == {"GET"}
    assert all(request["headers"]["Authorization"].startswith("PVEAPIToken=") for request in api.requests)


def test_server_process_end_to_end_with_writes_enabled(serve, localhost_cert, stdio_env):
    upid = "UPID:pve1:0003F2A1:01A2B3C4:66F00000:qmstart:101:claude@pve!mcp:"
    api = serve(
        {
            "GET /api2/json/cluster/resources": RESOURCES,
            "GET /api2/json/nodes/pve1/qemu/101/status/current": {"status": "stopped"},
            "POST /api2/json/nodes/pve1/qemu/101/status/start": upid,
            f"GET /api2/json/nodes/pve1/tasks/{upid}/status": {"status": "stopped", "exitstatus": "OK"},
        },
        localhost_cert,
    )
    server = StdioServer(stdio_env(api, PROXMOX_ALLOW_WRITES="true"))
    try:
        assert "These change the cluster" in server.call("initialize", INITIALIZE)["instructions"]
        server.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = {tool["name"]: tool for tool in server.call("tools/list")["tools"]}
        assert tools["guest_power"]["annotations"] == {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False}

        result = server.call("tools/call", {"name": "guest_power", "arguments": {"vmid": 101, "action": "start"}})
        assert not result.get("isError"), result
        assert result["structuredContent"]["status"] == "finished" and result["structuredContent"]["upid"] == upid
    finally:
        assert server.close() == 0
    assert [request["method"] for request in api.requests].count("POST") == 1


def test_server_process_refuses_to_start_without_configuration():
    keep = {key: os.environ[key] for key in ("PATH", "HOME", "SYSTEMROOT") if key in os.environ}
    result = subprocess.run(
        [sys.executable, "-m", "proxmox_mcp.server"], env=keep, input="", capture_output=True, text=True, timeout=20
    )
    assert result.returncode == 2 and result.stdout == ""
    assert "PROXMOX_URL is not set" in result.stderr
