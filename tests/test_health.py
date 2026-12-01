"""Health check and backup summary, against responses shaped like the real cluster's."""

from __future__ import annotations

import pytest
from mcp import Client

from proxmox_mcp.cluster import Cluster
from proxmox_mcp.health import backup_summary, run_health_check
from proxmox_mcp.server import build_server

NOW = 1_790_964_000  # 2026-10-02 18:00 UTC
HOUR, DAY, GIB = 3600, 86400, 2**30


def node(name, **extra):
    base = {"type": "node", "node": name, "status": "online", "mem": 8 * GIB, "maxmem": 32 * GIB,
            "disk": 10 * GIB, "maxdisk": 30 * GIB, "uptime": 10 * DAY}
    return base | extra


def guest(vmid, name, on, kind="qemu", **extra):
    return {"type": kind, "vmid": vmid, "name": name, "node": on, "status": "running"} | extra


def storage(name, on, shared=0, **extra):
    base = {"type": "storage", "storage": name, "node": on, "status": "available", "shared": shared,
            "disk": 20 * GIB, "maxdisk": 100 * GIB}
    return base | extra


def backup(vmid, age_hours, **extra):
    return {"volid": f"pbs:backup/vm/{vmid}/{age_hours}", "vmid": vmid, "ctime": NOW - age_hours * HOUR,
            "size": 16 * GIB, "verification": {"state": "ok"}} | extra


def task(kind, on, ended_hours_ago, status="OK", id="", **extra):
    end = NOW - ended_hours_ago * HOUR
    return {"upid": f"UPID:{on}:1:1:1:{kind}:{id}:root@pam:", "type": kind, "node": on, "id": id,
            "starttime": end - 600, "endtime": end, "status": status} | extra


def cert(filename, days_left):
    return {"filename": filename, "notafter": NOW + days_left * DAY, "subject": "/CN=x"}


GUESTS = [guest(101, "web", "pve1"), guest(102, "db", "pve2"), guest(200, "dns", "pve2", "lxc")]


def healthy(**overrides):
    """A cluster with nothing wrong. Tests override single routes to introduce one problem."""
    routes = {
        "/cluster/status": [
            {"type": "cluster", "name": "lab", "quorate": 1, "nodes": 2},
            {"type": "node", "name": "pve1", "online": 1},
            {"type": "node", "name": "pve2", "online": 1},
        ],
        "/cluster/resources": [node("pve1"), node("pve2"), *GUESTS,
                               storage("local-lvm", "pve1"), storage("local-lvm", "pve2"),
                               storage("pbs", "pve1", shared=1), storage("pbs", "pve2", shared=1)],
        "/cluster/tasks": [task("vzdump", "pve1", 12), task("vzdump", "pve2", 12)],
        "/cluster/backup-info/not-backed-up": [],
        "/nodes/pve1/storage": [{"storage": "pbs", "shared": 1}],
        "/nodes/pve2/storage": [{"storage": "pbs", "shared": 1}],
        "/nodes/pve1/storage/pbs/content": [backup(101, 12), backup(101, 36), backup(102, 12), backup(200, 12)],
        "/nodes/pve1/certificates/info": [cert("pve-root-ca.pem", 3000), cert("pve-ssl.pem", 400), cert("pveproxy-ssl.pem", 80)],
        "/nodes/pve2/certificates/info": [cert("pve-root-ca.pem", 3000), cert("pve-ssl.pem", 400)],
    }
    return routes | overrides


def healthy_pbs(**overrides):
    routes = {
        "/status/datastore-usage": [{"store": "backups", "used": 40 * GIB, "total": 100 * GIB, "estimated-full-date": NOW + 400 * DAY}],
        "/nodes/localhost/tasks": [
            {"upid": "UPID:pbs:1:1:1:1:backup:backups\\x3avm-101:backups@pbs:", "worker_type": "backup",
             "worker_id": "backups:vm/101", "starttime": NOW - 13 * HOUR, "endtime": NOW - 12 * HOUR, "status": "OK"},
        ],
    }
    return routes | overrides


def check(make_client, routes, pbs_routes=None, **options):
    cluster = Cluster(make_client(routes)[0])
    pbs = make_client(pbs_routes, kind="pbs")[0] if pbs_routes is not None else None
    return run_health_check(cluster, pbs, now=NOW, **options)


def problems(report):
    """Findings worth acting on, as (severity, check, subject)."""
    return [(f["severity"], f["check"], f["subject"]) for f in report["findings"] if f["severity"] != "info"]


def message(report, check_name):
    return next(f["message"] for f in report["findings"] if f["check"] == check_name)


def test_healthy_cluster_reports_ok(make_client):
    report = check(make_client, healthy(), healthy_pbs())
    assert report["status"] == "ok" and report["summary"] == "no problems found"
    assert report["findings"] == []
    assert report["checked"] == "2026-10-02 18:00 UTC"
    assert report["checks_run"][-1] == "backup server" and "backups" in report["checks_run"]


def test_pbs_checks_are_skipped_without_pbs(make_client):
    assert "backup server" not in check(make_client, healthy())["checks_run"]


def test_lost_quorum_and_offline_node(make_client):
    routes = healthy(**{"/cluster/status": [
        {"type": "cluster", "name": "lab", "quorate": 0, "nodes": 2},
        {"type": "node", "name": "pve1", "online": 1},
        {"type": "node", "name": "pve2", "online": 0},
    ]})
    report = check(make_client, routes)
    assert report["status"] == "critical"
    assert ("critical", "cluster", "lab") in problems(report) and ("critical", "node", "pve2") in problems(report)


def test_node_memory_disk_and_uptime(make_client):
    resources = [node("pve1", mem=30 * GIB, disk=25 * GIB, uptime=202 * DAY), node("pve2", disk=28 * GIB), *GUESTS]
    report = check(make_client, healthy(**{"/cluster/resources": resources}))
    assert ("warning", "node-memory", "pve1") in problems(report)
    assert ("warning", "node-disk", "pve1") in problems(report)
    assert ("critical", "node-disk", "pve2") in problems(report)
    assert "pve1 (202 days)" in message(report, "node-uptime")


def test_uptime_alone_does_not_change_the_status(make_client):
    resources = [node("pve1", uptime=202 * DAY), node("pve2"), *GUESTS]
    report = check(make_client, healthy(**{"/cluster/resources": resources}))
    assert report["status"] == "ok" and report["counts"] == {"critical": 0, "warning": 0, "info": 1}


def test_storage_unavailable_and_filling_up(make_client):
    resources = [node("pve1"), node("pve2"), *GUESTS,
                 storage("local-lvm", "pve1", disk=85 * GIB), storage("local-lvm", "pve2", disk=95 * GIB),
                 storage("pbs", "pve1", shared=1, status="unknown"), storage("pbs", "pve2", shared=1, status="unknown")]
    found = problems(check(make_client, healthy(**{"/cluster/resources": resources})))
    assert ("warning", "storage-space", "local-lvm on pve1") in found
    assert ("critical", "storage-space", "local-lvm on pve2") in found
    assert ("critical", "storage", "pbs on pve1") in found and ("critical", "storage", "pbs on pve2") in found


def test_stale_lock_is_reported_with_the_fix(make_client):
    resources = [node("pve1"), node("pve2"), guest(101, "web", "pve1", lock="backup"), *GUESTS[1:]]
    report = check(make_client, healthy(**{"/cluster/resources": resources}))
    assert ("warning", "guest-lock", "101 web") in problems(report)
    assert "qm unlock 101" in message(report, "guest-lock")


def test_lock_during_a_running_backup_job_is_not_stale(make_client):
    resources = [node("pve1"), node("pve2"), guest(101, "web", "pve1", lock="backup"), *GUESTS[1:]]
    running_job = {"upid": "UPID:pve1:1:1:1:vzdump::root@pam:", "type": "vzdump", "node": "pve1", "id": "", "starttime": NOW - 60}
    routes = healthy(**{"/cluster/resources": resources, "/cluster/tasks": [running_job]})
    assert check(make_client, routes)["status"] == "ok"


def test_backup_age_missing_and_failed_verification(make_client):
    content = [backup(101, 50), backup(102, 51 * 24, verification={"state": "failed"})]
    report = check(make_client, healthy(**{"/nodes/pve1/storage/pbs/content": content}))
    found = problems(report)
    assert ("critical", "backup-missing", "guests") in found
    assert ("critical", "backup-age", "guests") in found
    assert ("warning", "backup-age-warning", "guests") in found
    assert ("critical", "backup-verify", "guests") in found
    assert message(report, "backup-missing") == "1 of 3 have no backup at all: 200 dns"
    assert message(report, "backup-age") == "1 of 3 have no backup newer than 72 h: 102 db (51 days)"
    assert message(report, "backup-age-warning") == "1 of 3 have no backup newer than 36 h: 101 web (50 h)"


def test_backup_age_threshold_is_adjustable(make_client):
    content = [backup(101, 50), backup(102, 50), backup(200, 50)]
    routes = healthy(**{"/nodes/pve1/storage/pbs/content": content})
    assert check(make_client, routes, backup_max_age_hours=72)["status"] == "ok"
    assert check(make_client, routes)["status"] == "warning"


def test_unreadable_backup_storage_is_critical_without_guessing_per_guest(make_client):
    routes = healthy(**{"/nodes/pve1/storage/pbs/content": (500, "pbs: error fetching datastores - 401 Unauthorized", b"")})
    report = check(make_client, routes)
    assert problems(report) == [("critical", "backup-storage", "backup storage")]
    assert "401 Unauthorized" in message(report, "backup-storage")


def test_guests_without_a_backup_job(make_client):
    routes = healthy(**{"/cluster/backup-info/not-backed-up": [{"vmid": 102, "name": "db", "type": "qemu"}]})
    report = check(make_client, routes)
    assert problems(report) == [("warning", "backup-job", "guests")]
    assert message(report, "backup-job") == "not included in any backup job: 102 db"


def test_failed_tasks_are_grouped_and_old_or_recovered_ones_ignored(make_client):
    tasks = [
        task("acmerenew", "pve1", 20, "command failed: exit code 1"),
        task("acmerenew", "pve1", 2, "command failed: exit code 1"),
        task("qmstart", "pve2", 5, "start failed", id="102"),
        task("qmstart", "pve2", 4, "OK", id="102"),            # recovered since
        task("aptupdate", "pve1", 30, "command 'apt-get update' failed"),  # older than a day
        task("vzdump", "pve1", 12), task("vzdump", "pve2", 12),
    ]
    report = check(make_client, healthy(**{"/cluster/tasks": tasks}))
    assert problems(report) == [("warning", "task", "acmerenew on pve1")]
    assert message(report, "task").startswith("failed 2 times in the last 24 h")


def test_failed_backup_job_is_critical_until_every_guest_on_the_node_is_backed_up(make_client):
    failed_job = task("vzdump", "pve2", 3, "job errors")
    routes = healthy(**{"/cluster/tasks": [failed_job, task("vzdump", "pve1", 12)]})
    assert problems(check(make_client, routes)) == [("critical", "task", "vzdump on pve2")]

    # Both guests on pve2 were backed up after the job started: nothing left to worry about.
    content = [backup(101, 12), backup(102, 2), backup(200, 1)]
    routes = healthy(**{"/cluster/tasks": [failed_job], "/nodes/pve1/storage/pbs/content": content})
    assert check(make_client, routes)["status"] == "ok"


def test_certificate_expiry_looks_at_the_served_certificate(make_client):
    routes = healthy(**{
        "/nodes/pve1/certificates/info": [cert("pve-ssl.pem", 400), cert("pveproxy-ssl.pem", -91)],
        "/nodes/pve2/certificates/info": [cert("pve-root-ca.pem", 3000), cert("pve-ssl.pem", 9)],
    })
    report = check(make_client, routes)
    assert problems(report) == [("critical", "certificate", "pve1"), ("warning", "certificate", "pve2")]
    assert "expired 91 days ago" in report["findings"][0]["message"]
    assert "expires in 9 days" in report["findings"][1]["message"]


def test_a_check_that_cannot_run_is_reported_and_the_rest_still_run(make_client):
    routes = healthy(**{"/nodes/pve1/certificates/info": (403, "Permission check failed (/nodes/pve1, Sys.Audit)", b"")})
    report = check(make_client, routes)
    assert problems(report) == [("warning", "check-failed", "certificates")]
    assert "lacks permission" in message(report, "check-failed")
    assert report["status"] == "warning"


def test_pbs_datastore_and_task_problems(make_client):
    pbs_routes = healthy_pbs(**{
        "/status/datastore-usage": [
            {"store": "backups", "used": 85 * GIB, "total": 100 * GIB, "estimated-full-date": NOW + 17 * DAY},
            {"store": "broken", "error": "unable to open chunk store"},
        ],
        "/nodes/localhost/tasks": [
            {"worker_type": "verificationjob", "worker_id": "backups:v-1", "starttime": NOW - 5 * HOUR,
             "endtime": NOW - 2 * HOUR, "status": "verification failed - please check the log for details"},
            {"worker_type": "backup", "worker_id": "backups:vm/101", "starttime": NOW - 9 * HOUR,
             "endtime": NOW - 9 * HOUR, "status": "connection error"},
            {"worker_type": "backup", "worker_id": "backups:vm/101", "starttime": NOW - 3 * HOUR,
             "endtime": NOW - 3 * HOUR, "status": "OK"},   # the same guest was backed up later
            {"worker_type": "backup", "worker_id": "backups:vm/113", "starttime": NOW - 51 * DAY,
             "endtime": NOW - 51 * DAY, "status": "unknown"},  # long ago
            {"worker_type": "garbage_collection", "worker_id": "backups", "starttime": NOW - HOUR},  # running
            {"worker_type": "prunejob", "worker_id": "backups", "starttime": NOW - HOUR, "endtime": NOW - HOUR,
             "status": "WARNINGS: 1"},
        ],
    })
    report = check(make_client, healthy(), pbs_routes)
    assert problems(report) == [
        ("critical", "pbs-datastore", "broken"),
        ("critical", "pbs-task", "verificationjob"),
        ("warning", "pbs-growth", "backups"),
        ("warning", "pbs-space", "backups"),
    ]
    assert "fills up in 17 days" in message(report, "pbs-growth")


def test_unreachable_pbs_is_critical(make_client):
    report = check(make_client, healthy(), {})
    assert problems(report) == [("critical", "check-failed", "backup server")]


def test_findings_are_sorted_worst_first_and_have_stable_keys(make_client):
    resources = [node("pve1", mem=30 * GIB, uptime=202 * DAY), node("pve2", disk=28 * GIB), *GUESTS]
    report = check(make_client, healthy(**{"/cluster/resources": resources}))
    assert [f["severity"] for f in report["findings"]] == ["critical", "warning", "info"]
    assert report["findings"][0]["key"] == "critical|node-disk|pve2"
    assert report["summary"] == "1 critical, 1 warning"


def test_backup_summary(make_client):
    content = [
        backup(101, 12), backup(101, 36), backup(101, 60, size=15 * GIB),
        backup(102, 50, verification={"state": "failed"}),
        backup(117, 500 * 24, size=20 * GIB), backup(117, 501 * 24, size=20 * GIB),
    ]
    routes = healthy(**{
        "/nodes/pve1/storage": [{"storage": "pbs", "shared": 1}, {"storage": "local", "shared": 0}],
        "/nodes/pve1/storage/pbs/content": content,
        "/nodes/pve1/storage/local/content": [backup(200, 200 * 24, size=GIB, verification=None)],
        "/nodes/pve2/storage": [{"storage": "pbs", "shared": 1}],
    })
    summary = backup_summary(Cluster(make_client(routes)[0]), now=NOW)
    assert summary["guests"] == 3 and summary["without_backup"] == 0 and summary["most_overdue_hours"] == 4800.0
    assert [row["vmid"] for row in summary["by_guest"]] == [101, 102, 200]
    assert summary["by_guest"][0] == {
        "vmid": 101, "name": "web", "kind": "qemu", "node": "pve1", "backups": 3,
        "newest": "2026-10-02 06:00 UTC", "newest_age_hours": 12.0, "newest_size_gib": 16.0,
        "newest_verified": "ok", "newest_storage": "pbs", "oldest": "2026-09-30 06:00 UTC",
    }
    assert summary["by_guest"][1]["newest_verified"] == "failed"
    assert summary["by_guest"][2]["newest_storage"] == "local" and "newest_verified" not in summary["by_guest"][2]
    assert summary["orphaned"] == [{
        "vmid": 117, "backups": 2, "newest": "2025-05-20 18:00 UTC", "newest_age_hours": 12000.0,
        "newest_size_gib": 20.0, "newest_verified": "ok", "newest_storage": "pbs",
        "oldest": "2025-05-19 18:00 UTC", "listed_size_gib": 40.0,
    }]


def test_backup_summary_reports_guests_without_backups_and_storage_errors(make_client):
    routes = healthy(**{"/nodes/pve1/storage/pbs/content": [backup(101, 12)]})
    summary = backup_summary(Cluster(make_client(routes)[0]), now=NOW)
    assert summary["without_backup"] == 2 and summary["by_guest"][1]["backups"] == 0 and summary["orphaned"] == []

    routes = healthy(**{"/nodes/pve1/storage/pbs/content": (500, "storage offline", b"")})
    assert "storage offline" in backup_summary(Cluster(make_client(routes)[0]), now=NOW)["errors"][0]


@pytest.mark.anyio
async def test_health_tools_over_mcp(make_client):
    pve, fake = make_client(healthy())
    pbs, _ = make_client(healthy_pbs(), kind="pbs")
    async with Client(build_server(pve, pbs)) as client:
        report = (await client.call_tool("health_check", {})).structured_content
        assert report["checks_run"][-1] == "backup server" and "status" in report

        summary = (await client.call_tool("backup_summary", {"include_orphaned": False})).structured_content
        assert summary["guests"] == 3 and "orphaned" not in summary

        refused = await client.call_tool("health_check", {"backup_max_age_hours": 0})
        assert refused.is_error and "backup_max_age_hours" in refused.content[0].text
    assert {method for method, *_ in fake.requests} == {"GET"}


@pytest.mark.anyio
async def test_pbs_task_log(make_client):
    upid = "UPID:pbs:000002A1:0000033B:00000002:66F00000:verificationjob:backups\\x3av\\x2d1a2b3c4d\\x2d5e6f:root@pam:"
    log = [{"n": 1, "t": "verify backups:vm/101 (0 errors)"}, {"n": 2, "t": "Failed to verify the following snapshots/groups:"},
           {"n": 3, "t": "\tvm/113/2026-08-12T22:32:29Z"}, {"n": 4, "t": "TASK ERROR: verification failed"}]
    pbs_routes = healthy_pbs(**{
        f"/nodes/localhost/tasks/{upid}/status": {"status": "stopped", "exitstatus": "verification failed", "worker_type": "verificationjob"},
        f"/nodes/localhost/tasks/{upid}/log": log,
    })
    async with Client(build_server(make_client(healthy())[0], make_client(pbs_routes, kind="pbs")[0])) as client:
        full = (await client.call_tool("pbs_task_log", {"upid": upid, "tail": 2})).structured_content
        assert full["log_lines"] == 4 and full["log"] == ["\tvm/113/2026-08-12T22:32:29Z", "TASK ERROR: verification failed"]
        matching = (await client.call_tool("pbs_task_log", {"upid": upid, "only_matching": "FAILED"})).structured_content
        assert matching["matching_lines"] == 2 and matching["exit_status"] == "verification failed"
        bad = await client.call_tool("pbs_task_log", {"upid": "UPID:pbs/../x"})
        assert bad.is_error and "invalid UPID" in bad.content[0].text
