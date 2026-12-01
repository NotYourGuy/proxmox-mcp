"""Configuration, read from environment variables."""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

TOKEN_ID_RE = re.compile(r"^[^@\s]+@[^!\s]+![^\s=:]+$")
FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")


class ConfigError(Exception):
    """The server is misconfigured; the message says which setting to fix."""


@dataclass(frozen=True)
class Endpoint:
    """One Proxmox API endpoint (PVE or PBS) and how to authenticate to it."""

    kind: str  # "pve" or "pbs"
    host: str
    port: int
    token_id: str
    token_file: Path
    fingerprint: str | None = None  # lowercase hex SHA-256 of the server certificate
    ca_file: Path | None = None
    timeout: float = 30.0

    def read_secret(self) -> str:
        """Read the token secret, refusing files other users can read."""
        try:
            mode = self.token_file.stat().st_mode
        except OSError as exc:
            raise ConfigError(f"cannot read token file {self.token_file}: {exc.strerror}") from exc
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ConfigError(
                f"token file {self.token_file} is readable by other users; run: chmod 600 {self.token_file}"
            )
        secret = self.token_file.read_text().strip()
        if not secret or any(c.isspace() for c in secret):
            raise ConfigError(f"token file {self.token_file} must contain only the token secret")
        return secret


def normalize_fingerprint(value: str) -> str:
    fingerprint = value.replace(":", "").strip().lower()
    if not FINGERPRINT_RE.match(fingerprint):
        raise ConfigError("TLS fingerprint must be a SHA-256 fingerprint (64 hex digits, colons optional)")
    return fingerprint


def _endpoint(kind: str, prefix: str, default_port: int, env: dict[str, str]) -> Endpoint | None:
    url = env.get(f"{prefix}_URL", "").strip()
    if not url:
        return None
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ConfigError(f"{prefix}_URL must look like https://host:{default_port}")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ConfigError(f"{prefix}_URL must not contain a path; use https://host:{default_port}")

    token_id = env.get(f"{prefix}_TOKEN_ID", "").strip()
    if not TOKEN_ID_RE.match(token_id):
        raise ConfigError(f"{prefix}_TOKEN_ID must look like user@realm!tokenname")
    token_file = env.get(f"{prefix}_TOKEN_FILE", "").strip()
    if not token_file:
        raise ConfigError(f"{prefix}_TOKEN_FILE must point to a file containing the token secret")

    timeout = env.get(f"{prefix}_TIMEOUT", "").strip() or "30"
    try:
        timeout_seconds = float(timeout)
    except ValueError:
        timeout_seconds = 0
    if not 1 <= timeout_seconds <= 300:
        raise ConfigError(f"{prefix}_TIMEOUT must be a number of seconds between 1 and 300")

    fingerprint = env.get(f"{prefix}_TLS_FINGERPRINT", "").strip()
    ca_file = env.get(f"{prefix}_CA_FILE", "").strip()
    return Endpoint(
        kind=kind,
        host=parts.hostname,
        port=parts.port or default_port,
        token_id=token_id,
        token_file=Path(token_file).expanduser(),
        fingerprint=normalize_fingerprint(fingerprint) if fingerprint else None,
        ca_file=Path(ca_file).expanduser() if ca_file else None,
        timeout=timeout_seconds,
    )


@dataclass(frozen=True)
class Config:
    pve: Endpoint
    pbs: Endpoint | None = None
    allow_writes: bool = False


def load_config(env: dict[str, str] | None = None) -> Config:
    env = dict(os.environ) if env is None else env
    pve = _endpoint("pve", "PROXMOX", 8006, env)
    if pve is None:
        raise ConfigError("PROXMOX_URL is not set (for example https://proxmox.example.com:8006)")
    writes = env.get("PROXMOX_ALLOW_WRITES", "").strip().lower()
    if writes not in ("", "0", "false", "no", "1", "true", "yes"):
        raise ConfigError("PROXMOX_ALLOW_WRITES must be true or false")
    return Config(pve=pve, pbs=_endpoint("pbs", "PBS", 8007, env), allow_writes=writes in ("1", "true", "yes"))
