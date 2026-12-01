"""Command-line health check, meant to run on a schedule and notify when something changes.

    proxmox-mcp-check                 print the report
    proxmox-mcp-check --notify        also send a notification when problems appear, change or clear

Exit status: 0 healthy, 1 warnings, 2 critical, 3 the check itself could not run or notify.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .client import ApiClient
from .cluster import Cluster
from .config import Config, ConfigError, load_config
from .health import CRITICAL, INFO, WARNING, run_health_check

EXIT_CODES = {"ok": 0, WARNING: 1, CRITICAL: 2}
EXIT_ERROR = 3
MAX_BODY_CHARS = 3500
STATE_FILE = "health-state.json"

# (url, body, headers) -> None, raising OSError on failure
Send = Callable[[str, bytes, dict[str, str]], None]


def read_env_file(path: Path) -> dict[str, str]:
    """Read KEY=VALUE lines, so a scheduler does not need the settings in its own environment."""
    values = {}
    for number, line in enumerate(path.read_text().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or not key.strip():
            raise ConfigError(f"{path}:{number}: expected KEY=VALUE")
        values[key.strip()] = value.strip().strip("'\"")
    return values


def format_report(report: dict[str, Any]) -> str:
    lines = [f"Proxmox health: {report['status'].upper()} - {report['summary']} (checked {report['checked']})"]
    for severity in (CRITICAL, WARNING, INFO):
        group = [finding for finding in report["findings"] if finding["severity"] == severity]
        if group:
            lines.append("")
            lines.append(severity.upper())
            lines.extend(f"- {finding['subject']}: {finding['message']}" for finding in group)
    return "\n".join(lines)


def notification_for(
    report: dict[str, Any], state: dict[str, Any], now: float, remind_hours: float
) -> dict[str, str] | None:
    """Decide whether this report is worth a notification, and compose it.

    One is sent when the set of problems changes (new, resolved, or all clear) and as a reminder
    when the same problems are still there after remind_hours. Info findings never notify.
    """
    problems = [finding for finding in report["findings"] if finding["severity"] != INFO]
    keys = sorted(finding["key"] for finding in problems)
    previous = list(state.get("keys") or [])
    if not keys and not previous:
        return None
    if not keys:
        body = "Resolved:\n" + "\n".join(f"- {key.split('|', 2)[2]} ({key.split('|', 2)[1]})" for key in previous)
        return {"title": "Proxmox: all clear", "body": body, "priority": "default", "tags": "white_check_mark"}

    changed = set(keys) != set(previous)
    reminder = not changed and now - float(state.get("last_sent") or 0) >= remind_hours * 3600
    if not changed and not reminder:
        return None

    lines = []
    for finding in problems:
        new = " (new)" if previous and finding["key"] not in previous else ""
        lines.append(f"[{finding['severity'].upper()}]{new} {finding['subject']}: {finding['message']}")
    resolved = [key for key in previous if key not in keys]
    if resolved:
        lines.append("")
        lines.append("Resolved: " + ", ".join(key.split("|", 2)[2] for key in resolved))
    body = "\n".join(lines)
    if len(body) > MAX_BODY_CHARS:
        body = body[:MAX_BODY_CHARS] + "\n... (truncated)"
    critical = report["status"] == CRITICAL
    return {
        "title": f"Proxmox: {report['summary']}" + (" (still open)" if reminder else ""),
        "body": body,
        "priority": "high" if critical else "default",
        "tags": "rotating_light" if critical else "warning",
    }


def send_http(url: str, body: bytes, headers: dict[str, str]) -> None:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310 - scheme checked by the caller
        response.read()


def notify(message: dict[str, str], env: dict[str, str], send: Send) -> None:
    """Post to an ntfy topic URL (any service accepting a plain-text POST with these headers works)."""
    url = env.get("PROXMOX_NOTIFY_URL", "").strip()
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError("PROXMOX_NOTIFY_URL must be the http(s) URL of an ntfy topic, e.g. https://ntfy.example.com/proxmox")
    headers = {"Title": message["title"], "Priority": message["priority"], "Tags": message["tags"]}
    token_file = env.get("PROXMOX_NOTIFY_TOKEN_FILE", "").strip()
    if token_file:
        headers["Authorization"] = "Bearer " + Path(token_file).expanduser().read_text().strip()
    send(url, message["body"].encode(), headers)


def state_path(env: dict[str, str]) -> Path:
    directory = env.get("PROXMOX_STATE_DIR", "").strip() or "~/.local/state/proxmox-mcp"
    return Path(directory).expanduser() / STATE_FILE


def load_state(path: Path) -> dict[str, Any]:
    try:
        state = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) else {}


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2) + "\n")


def build_clients(config: Config) -> tuple[Cluster, ApiClient | None]:
    # The checker only reads, whatever PROXMOX_ALLOW_WRITES says.
    return Cluster(ApiClient(config.pve)), ApiClient(config.pbs) if config.pbs else None


def run(
    argv: list[str],
    env: dict[str, str],
    *,
    clients: Callable[[Config], tuple[Cluster, ApiClient | None]] = build_clients,
    send: Send = send_http,
    now: float | None = None,
    out: Any = None,
    err: Any = None,
) -> int:
    out, err = out or sys.stdout, err or sys.stderr
    parser = argparse.ArgumentParser(prog="proxmox-mcp-check", description="Check a Proxmox cluster for problems.")
    parser.add_argument("--env-file", type=Path, help="read settings from a file of KEY=VALUE lines")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--quiet", action="store_true", help="print nothing when the cluster is healthy")
    parser.add_argument("--notify", action="store_true", help="send a notification to PROXMOX_NOTIFY_URL when problems change")
    parser.add_argument("--backup-max-age-hours", type=float, default=36, help="warn when a guest's newest backup is older (default 36)")
    parser.add_argument("--remind-hours", type=float, default=24, help="repeat a notification for unchanged problems after this long (default 24)")
    args = parser.parse_args(argv)
    now = time.time() if now is None else now

    try:
        if args.env_file:
            env = read_env_file(args.env_file) | env
        cluster, pbs = clients(load_config(env))
    except (ConfigError, OSError) as exc:
        print(f"proxmox-mcp-check: {exc}", file=err)
        return EXIT_ERROR

    report = run_health_check(cluster, pbs, now=now, backup_max_age_hours=args.backup_max_age_hours)
    if args.json:
        print(json.dumps(report, indent=2), file=out)
    elif not (args.quiet and report["status"] == "ok"):
        print(format_report(report), file=out)

    if args.notify:
        path = state_path(env)
        state = load_state(path)
        message = notification_for(report, state, now, args.remind_hours)
        keys = sorted(finding["key"] for finding in report["findings"] if finding["severity"] != INFO)
        if message is not None:
            try:
                notify(message, env, send)
            except (ConfigError, OSError, urllib.error.URLError) as exc:
                # The state is left alone so the next run tries again.
                print(f"proxmox-mcp-check: could not send notification: {exc}", file=err)
                return EXIT_ERROR
            state = {"keys": keys, "last_sent": now}
            print(f"notification sent: {message['title']}", file=out)
        else:
            state = state | {"keys": keys}
        try:
            save_state(path, state)
        except OSError as exc:
            print(f"proxmox-mcp-check: could not save state to {path}: {exc}", file=err)
            return EXIT_ERROR

    return EXIT_CODES[report["status"]]


def main() -> None:
    raise SystemExit(run(sys.argv[1:], dict(os.environ)))


if __name__ == "__main__":
    main()
