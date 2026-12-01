"""Minimal HTTPS client for the Proxmox VE and Proxmox Backup Server APIs.

A client is read-only unless it is created with allow_writes=True: without that flag
every POST, PUT and DELETE is refused before anything is sent.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import re
import ssl
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import quote, urlencode

from .config import Endpoint

API_PREFIX = "/api2/json"
MAX_BODY_BYTES = 5 * 1024 * 1024
# The backslash is allowed because PBS task IDs contain escapes such as \x3a; it is sent percent-encoded.
PATH_RE = re.compile(r"^/[A-Za-z0-9._~:@!+=,/\\-]*$")

# (method, request target, headers, request body) -> (status, reason, body)
Send = Callable[[str, str, dict[str, str], bytes | None], tuple[int, str, bytes]]
WRITE_METHODS = ("POST", "PUT", "DELETE")
Params = Mapping[str, str | int | float | bool | None]


class ApiError(Exception):
    """A request failed; the message is safe to show and never contains the token."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def clean_path(path: str) -> str:
    """Validate an API path such as /nodes/pve1/status and return it URL-encoded."""
    if not PATH_RE.match(path):
        raise ApiError(f"invalid API path {path!r}: use a path like /cluster/resources, without a query string")
    parts = path.split("/")[1:]
    if path != "/" and any(part in ("", ".", "..") for part in parts):
        raise ApiError(f"invalid API path {path!r}: empty or relative path segments are not allowed")
    if parts[:2] == ["api2", "json"]:
        raise ApiError(f"invalid API path {path!r}: leave out the {API_PREFIX} prefix")
    return quote(path, safe="/")


def encode_params(params: Params | None) -> str:
    pairs: list[tuple[str, str]] = []
    for key, value in (params or {}).items():
        if value is None:
            continue
        if isinstance(value, bool):
            value = int(value)
        pairs.append((str(key), str(value)))
    return urlencode(pairs)


class ApiClient:
    """Client for one endpoint, authenticated with an API token. Read-only by default."""

    def __init__(self, endpoint: Endpoint, send: Send | None = None, allow_writes: bool = False):
        self.endpoint = endpoint
        self.allow_writes = allow_writes
        self._send = send or self._send_https

    def get(self, path: str, params: Params | None = None) -> Any:
        """GET an API path and return the contents of its "data" field."""
        target = API_PREFIX + clean_path(path)
        query = encode_params(params)
        if query:
            target += "?" + query
        headers = {"Authorization": self._authorization(), "Accept": "application/json"}
        status, reason, body = self._send("GET", target, headers, None)
        return self._parse(path, status, reason, body)

    def write(self, method: str, path: str, params: Params | None = None) -> Any:
        """POST, PUT or DELETE an API path. Refused unless the client allows writes."""
        if method not in WRITE_METHODS:
            raise ApiError(f"unsupported method {method!r}")
        if not self.allow_writes:
            raise ApiError("this server is read-only: writes are disabled (set PROXMOX_ALLOW_WRITES=true to enable)")
        target = API_PREFIX + clean_path(path)
        headers = {"Authorization": self._authorization(), "Accept": "application/json"}
        encoded = encode_params(params)
        request_body = None
        if method == "DELETE":
            if encoded:
                target += "?" + encoded
        else:
            request_body = encoded.encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        status, reason, body = self._send(method, target, headers, request_body)
        return self._parse(path, status, reason, body)

    def _authorization(self) -> str:
        secret = self.endpoint.read_secret()
        if self.endpoint.kind == "pbs":
            return f"PBSAPIToken={self.endpoint.token_id}:{secret}"
        return f"PVEAPIToken={self.endpoint.token_id}={secret}"

    def _parse(self, path: str, status: int, reason: str, body: bytes) -> Any:
        if len(body) > MAX_BODY_BYTES:
            raise ApiError(f"response for {path} is larger than {MAX_BODY_BYTES // 2**20} MB; narrow the query")
        payload: Any = None
        if body:
            try:
                payload = json.loads(body)
            except ValueError:
                payload = None
        if 200 <= status < 300:
            if not isinstance(payload, dict) or "data" not in payload:
                raise ApiError(f"unexpected response for {path}: not a Proxmox API JSON document", status)
            return payload["data"]

        detail = reason.strip()
        if isinstance(payload, dict):
            detail = str(payload.get("message") or payload.get("errors") or detail).strip()
        elif body and not detail:
            detail = body[:200].decode("utf-8", "replace").strip()
        name = self.endpoint.kind.upper()
        if status == 401:
            detail = f"{detail} (check {name} token ID and secret)"
        elif status == 403:
            detail = f"{detail} (the API token lacks permission for this path)"
        raise ApiError(f"{name} API returned {status} for {path}: {detail}", status)

    def _ssl_context(self) -> ssl.SSLContext:
        endpoint = self.endpoint
        if endpoint.fingerprint:
            # The certificate is checked against the pinned fingerprint instead of the CA store.
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            return context
        return ssl.create_default_context(cafile=str(endpoint.ca_file) if endpoint.ca_file else None)

    def _check_pin(self, der_certificate: bytes | None) -> None:
        expected = self.endpoint.fingerprint
        if not expected:
            return
        actual = hashlib.sha256(der_certificate or b"").hexdigest()
        if not hmac.compare_digest(actual, expected):
            raise ApiError(
                f"TLS certificate of {self.endpoint.host}:{self.endpoint.port} does not match the pinned "
                f"fingerprint (server presented {actual}); nothing was sent"
            )

    def _send_https(
        self, method: str, target: str, headers: dict[str, str], body: bytes | None
    ) -> tuple[int, str, bytes]:
        endpoint = self.endpoint
        where = f"{endpoint.host}:{endpoint.port}"
        connection = http.client.HTTPSConnection(
            endpoint.host, endpoint.port, timeout=endpoint.timeout, context=self._ssl_context()
        )
        try:
            # Connect first so the certificate pin is checked before the token is sent.
            connection.connect()
            self._check_pin(connection.sock.getpeercert(binary_form=True))
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.reason or "", response.read(MAX_BODY_BYTES + 1)
        except ssl.SSLCertVerificationError as exc:
            prefix = "PBS" if endpoint.kind == "pbs" else "PROXMOX"
            raise ApiError(
                f"TLS certificate of {where} failed verification ({exc.verify_message}). Fix the certificate, "
                f"or pin it by setting {prefix}_TLS_FINGERPRINT to its SHA-256 fingerprint."
            ) from exc
        except (OSError, http.client.HTTPException) as exc:
            raise ApiError(f"cannot reach {where}: {exc}") from exc
        finally:
            connection.close()
