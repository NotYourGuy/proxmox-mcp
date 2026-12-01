"""Health check and backup summary for the cluster.

Everything here is read-only and independent of MCP, so the same checks back the MCP tools
and the scheduled command-line checker.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

from .client import ApiClient, ApiError
from .cluster import Cluster
from .formatting import compact, gib, percent, when

CRITICAL, WARNING, INFO = "critical", "warning", "info"
SEVERITY_ORDER = {CRITICAL: 0, WARNING: 1, INFO: 2}

DAY = 86400
RECENT_TASK_SECONDS = DAY
MEMORY_WARNING_PCT = 90
DISK_WARNING_PCT, DISK_CRITICAL_PCT = 80, 90
CERT_WARNING_DAYS = 14
UPTIME_INFO_DAYS = 90
DATASTORE_FULL_WARNING_DAYS = 30
MAX_NAMES = 8


@dataclass(frozen=True)
class Finding:
    severity: str
    check: str
    subject: str
    message: str

    @property
    def key(self) -> str:
        """Identifies the problem without its changing details, to tell new findings from repeats."""
        return f"{self.severity}|{self.check}|{self.subject}"


def names(items: list[str]) -> str:
    """A short, readable list: the first few names and a count of the rest."""
    shown = ", ".join(items[:MAX_NAMES])
    return shown if len(items) <= MAX_NAMES else f"{shown} and {len(items) - MAX_NAMES} more"


def guest_label(guest: dict[str, Any]) -> str:
    return f"{guest.get('vmid')} {guest.get('name')}"


def unresolved_failures(tasks: list[dict[str, Any]], now: float, group: Callable[[dict[str, Any]], tuple]) -> list[dict[str, Any]]:
    """Tasks that failed in the last day and were not followed by a success of the same kind.

    Returns the latest failed task of each group, with "failures" set to how many failed.
    """
    latest: dict[tuple, dict[str, Any]] = {}
    failures: dict[tuple, int] = {}
    for task in sorted(tasks, key=lambda task: task.get("starttime") or 0):
        if not task.get("endtime"):
            continue
        key = group(task)
        latest[key] = task
        status = str(task.get("status"))
        failed = status != "OK" and not status.startswith("WARNINGS")
        if failed and now - task["endtime"] <= RECENT_TASK_SECONDS:
            failures[key] = failures.get(key, 0) + 1
    result = []
    for key, task in latest.items():
        status = str(task.get("status"))
        if key in failures and status != "OK" and not status.startswith("WARNINGS"):
            result.append(task | {"failures": failures[key]})
    return result


def check_cluster(cluster: Cluster, now: float) -> list[Finding]:
    findings = []
    status = cluster.pve.get("/cluster/status")
    entry = next((item for item in status if item.get("type") == "cluster"), None)
    if entry and not entry.get("quorate"):
        findings.append(Finding(CRITICAL, "cluster", str(entry.get("name")), "the cluster has lost quorum"))
    for node in status:
        if node.get("type") == "node" and not node.get("online"):
            findings.append(Finding(CRITICAL, "node", str(node.get("name")), "node is offline"))
    return findings


def check_nodes(cluster: Cluster, now: float) -> list[Finding]:
    findings = []
    long_running: list[str] = []
    for node in cluster.resources("node"):
        name = str(node.get("node"))
        if node.get("status") != "online":
            continue  # reported by the cluster check
        memory = percent(node.get("mem"), node.get("maxmem"))
        if memory is not None and memory >= MEMORY_WARNING_PCT:
            findings.append(Finding(WARNING, "node-memory", name, f"memory is {memory}% used"))
        disk = percent(node.get("disk"), node.get("maxdisk"))
        if disk is not None and disk >= DISK_WARNING_PCT:
            severity = CRITICAL if disk >= DISK_CRITICAL_PCT else WARNING
            findings.append(Finding(severity, "node-disk", name, f"root filesystem is {disk}% full"))
        uptime_days = (node.get("uptime") or 0) / DAY
        if uptime_days >= UPTIME_INFO_DAYS:
            long_running.append(f"{name} ({uptime_days:.0f} days)")
    if long_running:
        message = f"not rebooted for a long time, so newer kernels are not in effect: {names(long_running)}"
        findings.append(Finding(INFO, "node-uptime", "nodes", message))
    return findings


def check_storage(cluster: Cluster, now: float) -> list[Finding]:
    findings = []
    seen: set[tuple[str, str]] = set()
    for item in cluster.resources("storage"):
        name = str(item.get("storage"))
        where = name if item.get("shared") else f"{name} on {item.get('node')}"
        if item.get("status") != "available":
            subject = f"{name} on {item.get('node')}"
            findings.append(Finding(CRITICAL, "storage", subject, f"storage is {item.get('status')}, not available"))
            continue
        key = (name, "" if item.get("shared") else str(item.get("node")))
        if key in seen:
            continue
        seen.add(key)
        used = percent(item.get("disk"), item.get("maxdisk"))
        if used is not None and used >= DISK_WARNING_PCT:
            severity = CRITICAL if used >= DISK_CRITICAL_PCT else WARNING
            findings.append(Finding(severity, "storage-space", where, f"{used}% full"))
    return findings


def check_locks(cluster: Cluster, now: float) -> list[Finding]:
    """A lock with no running task behind it blocks backups and other operations."""
    locked = [guest for guest in cluster.resources("vm") if guest.get("lock")]
    if not locked:
        return []
    running = [task for task in cluster.pve.get("/cluster/tasks") if not task.get("endtime")]
    findings = []
    for guest in locked:
        vmid, node, lock = str(guest.get("vmid")), guest.get("node"), guest.get("lock")
        busy = any(
            str(task.get("id")) == vmid
            # A backup job locks each guest in turn while its own task carries no guest ID.
            or (lock == "backup" and task.get("type") == "vzdump" and task.get("node") == node)
            for task in running
        )
        if not busy:
            command = "qm" if guest.get("type") == "qemu" else "pct"
            message = f"locked ({lock}) with no task running; clear it on {node} with: {command} unlock {vmid}"
            findings.append(Finding(WARNING, "guest-lock", guest_label(guest), message))
    return findings


def newest_backups(items: list[dict[str, Any]]) -> dict[Any, dict[str, Any]]:
    """The most recent backup of each guest ID."""
    newest: dict[Any, dict[str, Any]] = {}
    for item in items:
        current = newest.get(item.get("vmid"))
        if current is None or (item.get("ctime") or 0) > (current.get("ctime") or 0):
            newest[item.get("vmid")] = item
    return newest


def check_backups(
    cluster: Cluster, now: float, max_age_hours: float, newest: dict[Any, dict[str, Any]], errors: list[str]
) -> list[Finding]:
    findings = []
    for error in errors:
        findings.append(Finding(CRITICAL, "backup-storage", "backup storage", f"could not be read: {error}"))

    if not errors:  # with a storage unreadable, "no backup" would be a guess
        guests = sorted(cluster.resources("vm"), key=lambda guest: guest.get("vmid") or 0)
        missing = [guest_label(g) for g in guests if g.get("vmid") not in newest]
        stale, very_stale, unverified = [], [], []
        for guest in guests:
            backup = newest.get(guest.get("vmid"))
            if backup is None:
                continue
            age_hours = (now - (backup.get("ctime") or 0)) / 3600
            if age_hours > 2 * max_age_hours:
                very_stale.append(f"{guest_label(guest)} ({age_hours / 24:.0f} days)")
            elif age_hours > max_age_hours:
                stale.append(f"{guest_label(guest)} ({age_hours:.0f} h)")
            if (backup.get("verification") or {}).get("state") == "failed":
                unverified.append(guest_label(guest))
        total = len(guests)
        if missing:
            findings.append(Finding(CRITICAL, "backup-missing", "guests", f"{len(missing)} of {total} have no backup at all: {names(missing)}"))
        if very_stale:
            message = f"{len(very_stale)} of {total} have no backup newer than {2 * max_age_hours:.0f} h: {names(very_stale)}"
            findings.append(Finding(CRITICAL, "backup-age", "guests", message))
        if stale:
            message = f"{len(stale)} of {total} have no backup newer than {max_age_hours:.0f} h: {names(stale)}"
            findings.append(Finding(WARNING, "backup-age-warning", "guests", message))
        if unverified:
            message = f"the newest backup failed verification for: {names(unverified)}"
            findings.append(Finding(CRITICAL, "backup-verify", "guests", message))

    uncovered = cluster.pve.get("/cluster/backup-info/not-backed-up")
    if uncovered:
        labels = [f"{g.get('vmid')} {g.get('name')}" for g in uncovered]
        findings.append(Finding(WARNING, "backup-job", "guests", f"not included in any backup job: {names(labels)}"))
    return findings


def check_tasks(cluster: Cluster, now: float, newest: dict[Any, dict[str, Any]] | None) -> list[Finding]:
    findings = []
    tasks = cluster.pve.get("/cluster/tasks")
    failed = unresolved_failures(tasks, now, lambda task: (task.get("type"), task.get("node"), task.get("id")))
    guests = cluster.resources("vm") if newest is not None else []
    for task in failed:
        kind = str(task.get("type"))
        if kind == "vzdump" and not task.get("id") and newest is not None:
            # A failed backup job is settled once every guest on that node has a backup made
            # since the job started, whether by the job itself or by a later run.
            on_node = [guest for guest in guests if guest.get("node") == task.get("node")]
            since = task.get("starttime") or 0
            if on_node and all((newest.get(g.get("vmid")) or {}).get("ctime", 0) >= since for g in on_node):
                continue
        subject = f"{kind} on {task.get('node')}" + (f" for {task.get('id')}" if task.get("id") else "")
        count = "failed" if task["failures"] == 1 else f"failed {task['failures']} times"
        message = f"{count} in the last 24 h, last at {when(task.get('endtime'))}: {str(task.get('status'))[:160]}"
        findings.append(Finding(CRITICAL if kind == "vzdump" else WARNING, "task", subject, message))
    return findings


def check_certificates(cluster: Cluster, now: float) -> list[Finding]:
    findings = []
    for node in cluster.online_nodes():
        certificates = cluster.pve.get(f"/nodes/{node}/certificates/info")
        by_file = {cert.get("filename"): cert for cert in certificates}
        # A custom certificate, when there is one, is what the web interface and API serve.
        served = by_file.get("pveproxy-ssl.pem") or by_file.get("pve-ssl.pem")
        if not served or not served.get("notafter"):
            continue
        days_left = (served["notafter"] - now) / DAY
        if days_left < 0:
            message = f"certificate expired {-days_left:.0f} days ago ({when(served['notafter'])})"
            findings.append(Finding(CRITICAL, "certificate", node, message))
        elif days_left < CERT_WARNING_DAYS:
            message = f"certificate expires in {days_left:.0f} days ({when(served['notafter'])})"
            findings.append(Finding(WARNING, "certificate", node, message))
    return findings


def check_pbs(pbs: ApiClient, now: float) -> list[Finding]:
    findings = []
    for store in pbs.get("/status/datastore-usage"):
        name = str(store.get("store"))
        if store.get("error"):
            findings.append(Finding(CRITICAL, "pbs-datastore", name, f"datastore error: {store['error']}"))
            continue
        used = percent(store.get("used"), store.get("total"))
        if used is not None and used >= DISK_WARNING_PCT:
            severity = CRITICAL if used >= DISK_CRITICAL_PCT else WARNING
            findings.append(Finding(severity, "pbs-space", name, f"datastore is {used}% full"))
        full_date = store.get("estimated-full-date")
        if isinstance(full_date, (int, float)) and 0 < full_date - now < DATASTORE_FULL_WARNING_DAYS * DAY:
            days = (full_date - now) / DAY
            message = f"at the recent rate of growth, PBS estimates the datastore fills up in {days:.0f} days"
            findings.append(Finding(WARNING, "pbs-growth", name, message))

    tasks = pbs.get("/nodes/localhost/tasks", {"limit": 500})
    failed = unresolved_failures(tasks, now, lambda task: (task.get("worker_type"), task.get("worker_id")))
    by_type: dict[str, list[dict[str, Any]]] = {}
    for task in failed:
        by_type.setdefault(str(task.get("worker_type")), []).append(task)
    for kind, group in sorted(by_type.items()):
        last = max(group, key=lambda task: task.get("endtime") or 0)
        targets = names(sorted(str(task.get("worker_id") or "-") for task in group))
        message = f"{len(group)} failed in the last 24 h ({targets}), last: {str(last.get('status'))[:160]}"
        severity = CRITICAL if kind in ("backup", "verify", "verificationjob", "garbage_collection") else WARNING
        findings.append(Finding(severity, "pbs-task", kind, message))
    return findings


def run_health_check(
    cluster: Cluster,
    pbs: ApiClient | None = None,
    *,
    now: float | None = None,
    backup_max_age_hours: float = 36,
) -> dict[str, Any]:
    """Run every check and return one report. A check that cannot run is reported, not raised."""
    now = time.time() if now is None else now

    # The backup listing is the slowest call, and two checks need it.
    listing: dict[str, Any] = {}

    def backups() -> tuple[dict[Any, dict[str, Any]], list[str]]:
        if not listing:
            items, errors, _ = cluster.backups()
            listing.update(newest=newest_backups(items), errors=errors)
        return listing["newest"], listing["errors"]

    def tasks_check() -> list[Finding]:
        try:
            newest, errors = backups()
        except ApiError:
            return check_tasks(cluster, now, None)
        return check_tasks(cluster, now, None if errors else newest)

    checks: list[tuple[str, Callable[[], list[Finding]]]] = [
        ("cluster", lambda: check_cluster(cluster, now)),
        ("nodes", lambda: check_nodes(cluster, now)),
        ("storage", lambda: check_storage(cluster, now)),
        ("guest locks", lambda: check_locks(cluster, now)),
        ("backups", lambda: check_backups(cluster, now, backup_max_age_hours, *backups())),
        ("tasks", tasks_check),
        ("certificates", lambda: check_certificates(cluster, now)),
    ]
    if pbs is not None:
        checks.append(("backup server", lambda: check_pbs(pbs, now)))

    findings: list[Finding] = []
    for name, check in checks:
        try:
            findings.extend(check())
        except ApiError as exc:
            # Not knowing is itself a problem worth raising.
            severity = CRITICAL if name in ("cluster", "backup server") else WARNING
            findings.append(Finding(severity, "check-failed", name, f"check could not run: {exc}"))

    findings.sort(key=lambda finding: (SEVERITY_ORDER[finding.severity], finding.check, finding.subject))
    counts = {level: sum(1 for f in findings if f.severity == level) for level in (CRITICAL, WARNING, INFO)}
    status = CRITICAL if counts[CRITICAL] else WARNING if counts[WARNING] else "ok"
    return {
        "status": status,
        "checked": when(now),
        "summary": summarize(counts),
        "counts": counts,
        "checks_run": [name for name, _ in checks],
        "findings": [asdict(finding) | {"key": finding.key} for finding in findings],
    }


def summarize(counts: dict[str, int]) -> str:
    parts = []
    if counts[CRITICAL]:
        parts.append(f"{counts[CRITICAL]} critical")
    if counts[WARNING]:
        parts.append(f"{counts[WARNING]} warning{'s' if counts[WARNING] != 1 else ''}")
    return ", ".join(parts) if parts else "no problems found"


def backup_summary(cluster: Cluster, *, now: float | None = None) -> dict[str, Any]:
    """For every guest: how many backups exist and how old the newest is. Also backups of guests that are gone."""
    now = time.time() if now is None else now
    items, errors, _ = cluster.backups()
    by_vmid: dict[Any, list[dict[str, Any]]] = {}
    for item in items:
        by_vmid.setdefault(item.get("vmid"), []).append(item)

    def describe(backups: list[dict[str, Any]]) -> dict[str, Any]:
        newest = max(backups, key=lambda item: item.get("ctime") or 0)
        oldest = min(backups, key=lambda item: item.get("ctime") or 0)
        return compact(
            {
                "backups": len(backups),
                "newest": when(newest.get("ctime")),
                "newest_age_hours": round((now - (newest.get("ctime") or 0)) / 3600, 1),
                "newest_size_gib": gib(newest.get("size")),
                "newest_verified": (newest.get("verification") or {}).get("state"),
                "newest_storage": newest.get("storage"),
                "oldest": when(oldest.get("ctime")),
            }
        )

    guests = sorted(cluster.resources("vm"), key=lambda guest: guest.get("vmid") or 0)
    rows = []
    for guest in guests:
        row = compact(
            {
                "vmid": guest.get("vmid"),
                "name": guest.get("name"),
                "kind": guest.get("type"),
                "node": guest.get("node"),
                "template": bool(guest.get("template")) or None,
            }
        )
        backups = by_vmid.get(guest.get("vmid"))
        rows.append(row | (describe(backups) if backups else {"backups": 0}))

    known = {guest.get("vmid") for guest in guests}
    orphans = []
    for vmid in sorted((v for v in by_vmid if v not in known), key=lambda v: (v is None, v)):
        backups = by_vmid[vmid]
        row = {"vmid": vmid} | describe(backups)
        row["listed_size_gib"] = gib(sum(item.get("size") or 0 for item in backups))
        orphans.append(row)

    ages = [row["newest_age_hours"] for row in rows if "newest_age_hours" in row]
    result: dict[str, Any] = {
        "guests": len(rows),
        "without_backup": sum(1 for row in rows if not row["backups"]),
        "by_guest": rows,
        "orphaned": orphans,
    }
    if ages:
        result["most_overdue_hours"] = max(ages)
    if errors:
        result["errors"] = errors
    return result
