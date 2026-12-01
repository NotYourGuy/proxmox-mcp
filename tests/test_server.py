from __future__ import annotations

import pytest
from mcp import Client

from proxmox_mcp.server import build_server

GIB = 2**30
UPID = "UPID:pve1:0003F2A1:01A2B3C4:66F00000:vzdump:101:root@pam:"

NODES = [
    {"type": "node", "node": "pve1", "status": "online", "cpu": 0.25, "maxcpu": 8, "mem": 16 * GIB, "maxmem": 32 * GIB,
     "disk": 10 * GIB, "maxdisk": 100 * GIB, "uptime": 7200},
    {"type": "node", "node": "pve2", "status": "online", "cpu": 0.5, "maxcpu": 8, "mem": 8 * GIB, "maxmem": 32 * GIB},
    {"type": "node", "node": "pve3", "status": "offline", "maxcpu": 8},
]
GUESTS = [
    {"type": "qemu", "vmid": 101, "name": "web", "node": "pve1", "status": "running", "cpu": 0.1, "maxcpu": 2,
     "mem": GIB, "maxmem": 4 * GIB, "maxdisk": 32 * GIB, "uptime": 3600, "tags": "prod"},
    {"type": "lxc", "vmid": 200, "name": "dns", "node": "pve2", "status": "running", "maxcpu": 1},
    {"type": "qemu", "vmid": 102, "name": "db", "node": "pve2", "status": "stopped", "maxcpu": 4},
    {"type": "qemu", "vmid": 900, "name": "tmpl", "node": "pve1", "status": "stopped", "template": 1},
]
STORAGE = [
    {"type": "storage", "storage": "local", "node": "pve1", "status": "available", "plugintype": "dir", "shared": 0,
     "disk": 10 * GIB, "maxdisk": 100 * GIB},
    {"type": "storage", "storage": "local", "node": "pve2", "status": "available", "plugintype": "dir", "shared": 0},
    {"type": "storage", "storage": "pbs", "node": "pve1", "status": "available", "plugintype": "pbs", "shared": 1},
    {"type": "storage", "storage": "pbs", "node": "pve2", "status": "available", "plugintype": "pbs", "shared": 1},
]

PVE_ROUTES = {
    "/version": {"version": "8.4.1"},
    "/cluster/status": [
        {"type": "cluster", "name": "example-cluster", "quorate": 1, "nodes": 3},
        {"type": "node", "name": "pve1", "ip": "192.0.2.1", "online": 1},
        {"type": "node", "name": "pve2", "ip": "192.0.2.2", "online": 1},
        {"type": "node", "name": "pve3", "ip": "192.0.2.3", "online": 0},
    ],
    "/cluster/resources": NODES + GUESTS + STORAGE,
    "/nodes/pve1/qemu/101/status/current": {"status": "running", "qmpstatus": "running", "agent": 1},
    "/nodes/pve1/qemu/101/config": {"cores": 2, "memory": 4096, "digest": "abc", "net0": "virtio,bridge=vmbr0"},
    "/nodes/pve2/lxc/200/snapshot": [
        {"name": "current", "parent": "before-upgrade"},
        {"name": "before-upgrade", "snaptime": 1750000000, "description": "pre"},
    ],
    "/nodes/pve1/storage": [{"storage": "pbs", "shared": 1}, {"storage": "local", "shared": 0}],
    "/nodes/pve2/storage": [{"storage": "pbs", "shared": 1}, {"storage": "local", "shared": 0}],
    "/nodes/pve1/storage/pbs/content": [
        {"volid": "pbs:backup/vm/101/2026-09-30T01:00:00Z", "vmid": 101, "ctime": 1790730000, "size": 8 * GIB,
         "verification": {"state": "ok"}},
        {"volid": "pbs:backup/vm/101/2026-09-29T01:00:00Z", "vmid": 101, "ctime": 1790643600, "size": 8 * GIB},
    ],
    "/nodes/pve1/storage/local/content": [{"volid": "local:backup/vzdump-lxc-200.tar.zst", "vmid": 200, "ctime": 1}],
    "/nodes/pve2/storage/local/content": (500, "storage 'local' is not online", b""),
    "/cluster/backup": [{"id": "backup-1", "schedule": "01:00", "storage": "pbs", "all": 1, "exclude": "102"}],
    "/cluster/backup-info/not-backed-up": [{"vmid": 102, "name": "db", "type": "qemu"}],
    "/cluster/tasks": [
        {"upid": UPID, "node": "pve1", "type": "vzdump", "id": "101", "user": "root@pam", "starttime": 100,
         "endtime": 200, "status": "OK"},
        {"upid": "UPID:pve2:1:1:1:qmstart:102:root@pam:", "node": "pve2", "type": "qmstart", "id": "102",
         "starttime": 300, "endtime": 301, "status": "start failed"},
        {"upid": "UPID:pve2:2:2:2:vzdump:200:root@pam:", "node": "pve2", "type": "vzdump", "id": "200",
         "starttime": 400},
    ],
    f"/nodes/pve1/tasks/{UPID}/status": {"status": "stopped", "exitstatus": "OK", "type": "vzdump", "id": "101"},
    f"/nodes/pve1/tasks/{UPID}/log": [{"n": i, "t": f"line {i}"} for i in range(1, 11)],
    "/cluster/firewall/rules": [{"pos": 0, "action": "ACCEPT"}],
    "/big": ["x" * 1000] * 200,
}

PBS_ROUTES = {
    "/status/datastore-usage": [{"store": "main", "used": 50 * GIB, "total": 200 * GIB}],
    "/admin/datastore/main/snapshots": [
        {"backup-type": "vm", "backup-id": "101", "backup-time": 100, "size": GIB},
        {"backup-type": "vm", "backup-id": "101", "backup-time": 300, "size": GIB, "verification": {"state": "failed"}},
        {"backup-type": "ct", "backup-id": "200", "backup-time": 200, "size": GIB},
    ],
    "/nodes/localhost/tasks": [
        {"upid": "UPID:pbs:1:1:1:verify:main:root@pam:", "worker_type": "verify", "worker_id": "main",
         "starttime": 10, "endtime": 20, "status": "OK"},
        {"upid": "UPID:pbs:2:2:2:backup:main:root@pam:", "worker_type": "backup", "worker_id": "main:vm/101",
         "starttime": 30},
    ],
}

PVE_TOOLS = {
    "health_check", "backup_summary", "cluster_overview", "node_details", "list_guests", "guest_details", "list_snapshots", "list_storage",
    "list_backups", "backup_coverage", "list_tasks", "task_log", "api_get",
}
PBS_TOOLS = {"pbs_datastores", "pbs_snapshots", "pbs_tasks", "pbs_task_log", "pbs_api_get"}


@pytest.fixture
def apis(make_client):
    pve, pve_fake = make_client(PVE_ROUTES)
    pbs, pbs_fake = make_client(PBS_ROUTES, kind="pbs")
    return pve, pve_fake, pbs, pbs_fake


@pytest.fixture
async def client(apis):
    pve, _, pbs, _ = apis
    async with Client(build_server(pve, pbs)) as connected:
        yield connected


async def call(client: Client, name: str, **arguments):
    result = await client.call_tool(name, arguments)
    assert not result.is_error, result.content
    return result.structured_content


async def call_error(client: Client, name: str, **arguments) -> str:
    result = await client.call_tool(name, arguments)
    assert result.is_error
    return result.content[0].text


@pytest.mark.anyio
async def test_tools_are_all_marked_read_only(client):
    tools = (await client.list_tools()).tools
    assert {tool.name for tool in tools} == PVE_TOOLS | PBS_TOOLS
    assert all(tool.annotations.read_only_hint for tool in tools)


@pytest.mark.anyio
async def test_pbs_tools_absent_without_pbs(apis):
    async with Client(build_server(apis[0])) as connected:
        assert {tool.name for tool in (await connected.list_tools()).tools} == PVE_TOOLS


@pytest.mark.anyio
async def test_every_request_is_a_get(client, apis):
    await call(client, "cluster_overview")
    await call(client, "list_backups")
    await call(client, "pbs_datastores")
    requests = apis[1].requests + apis[3].requests
    assert requests and {method for method, *_ in requests} == {"GET"}


@pytest.mark.anyio
async def test_cluster_overview(client):
    overview = await call(client, "cluster_overview")
    assert overview["pve_version"] == "8.4.1"
    assert overview["cluster"] == {"name": "example-cluster", "quorate": True, "expected_nodes": 3}
    assert [node["node"] for node in overview["nodes"]] == ["pve1", "pve2", "pve3"]
    assert overview["nodes"][0] == {
        "node": "pve1", "status": "online", "ip": "192.0.2.1", "cpus": 8, "cpu_pct": 25.0, "mem_used_gib": 16.0,
        "mem_total_gib": 32.0, "mem_pct": 50.0, "rootfs_pct": 10.0, "uptime_h": 2.0,
    }
    assert overview["nodes"][2]["status"] == "offline"
    assert overview["guests"] == {"qemu": {"running": 1, "stopped": 1}, "lxc": {"running": 1}}


@pytest.mark.anyio
async def test_list_guests_filters(client):
    everything = await call(client, "list_guests")
    assert [guest["vmid"] for guest in everything["guests"]] == [101, 102, 200]
    assert (await call(client, "list_guests", include_templates=True))["count"] == 4
    assert [g["vmid"] for g in (await call(client, "list_guests", node="pve2", status="running"))["guests"]] == [200]
    assert [g["name"] for g in (await call(client, "list_guests", kind="qemu", name_contains="WE"))["guests"]] == ["web"]


@pytest.mark.anyio
async def test_guest_details_and_missing_guest(client):
    details = await call(client, "guest_details", vmid=101)
    assert details["summary"]["node"] == "pve1"
    assert details["state"] == {"status": "running", "qmp_status": "running", "guest_agent": 1}
    assert details["config"] == {"cores": 2, "memory": 4096, "net0": "virtio,bridge=vmbr0"}
    assert "no VM or container with ID 999" in await call_error(client, "guest_details", vmid=999)


@pytest.mark.anyio
async def test_guest_details_summary_uses_live_status(make_client):
    routes = PVE_ROUTES | {"/nodes/pve1/qemu/101/status/current": {"status": "stopped", "uptime": 0}}
    async with Client(build_server(make_client(routes)[0])) as connected:
        details = await call(connected, "guest_details", vmid=101)
    assert details["summary"]["status"] == "stopped" and "uptime_h" not in details["summary"]


@pytest.mark.anyio
async def test_guest_details_truncates_long_descriptions(make_client):
    routes = PVE_ROUTES | {"/nodes/pve1/qemu/101/config": {"cores": 2, "description": "<div>" * 500}}
    async with Client(build_server(make_client(routes)[0])) as connected:
        description = (await call(connected, "guest_details", vmid=101))["config"]["description"]
    assert len(description) < 350 and description.endswith("(truncated)")


@pytest.mark.anyio
async def test_guest_details_summarizes_ssh_keys(make_client):
    keys = "ssh-rsa%20AAAAB3Nza" + "x" * 600 + "%20user%40host%0A%0Assh-ed25519%20AAAAC3Nza%20Generated%20By%20Example%0A"
    routes = PVE_ROUTES | {"/nodes/pve1/qemu/101/config": {"cores": 2, "sshkeys": keys}}
    async with Client(build_server(make_client(routes)[0])) as connected:
        config = (await call(connected, "guest_details", vmid=101))["config"]
    assert config["sshkeys"] == "2 public keys: ssh-rsa (user@host), ssh-ed25519 (Generated By Example)"


@pytest.mark.anyio
async def test_list_snapshots_skips_current(client):
    snapshots = await call(client, "list_snapshots", vmid=200)
    assert snapshots["node"] == "pve2"
    assert [snap["name"] for snap in snapshots["snapshots"]] == ["before-upgrade"]


@pytest.mark.anyio
async def test_list_storage_groups_shared(client):
    storage = (await call(client, "list_storage"))["storage"]
    assert [(row["storage"], row["nodes"]) for row in storage] == [
        ("local", ["pve1"]), ("local", ["pve2"]), ("pbs", ["pve1", "pve2"]),
    ]
    assert storage[0]["used_pct"] == 10.0


@pytest.mark.anyio
async def test_list_backups(client, apis):
    backups = await call(client, "list_backups")
    assert backups["total"] == 3
    assert [b["vmid"] for b in backups["backups"]] == [101, 101, 200]
    assert backups["backups"][0]["verified"] == "ok"
    assert "node" not in backups["backups"][0] and backups["backups"][2]["node"] == "pve1"
    assert len(backups["errors"]) == 1 and "not online" in backups["errors"][0]
    # Shared storage is read once, and the offline node is not queried.
    paths = [path for _, path, _, _ in apis[1].requests]
    assert paths.count("/nodes/pve1/storage/pbs/content") == 1
    assert "/nodes/pve2/storage/pbs/content" not in paths
    assert not any(path.startswith("/nodes/pve3") for path in paths)

    limited = await call(client, "list_backups", storage="pbs", vmid=101, limit=1)
    assert (limited["total"], limited["shown"]) == (2, 1)
    content_queries = [query for _, path, query, _ in apis[1].requests if path == "/nodes/pve1/storage/pbs/content"]
    assert content_queries[-1] == {"content": "backup", "vmid": "101"}
    assert "no enabled backup storage" in await call_error(client, "list_backups", storage="nope")


@pytest.mark.anyio
async def test_backup_coverage(client):
    coverage = await call(client, "backup_coverage")
    assert coverage["jobs"][0] == {
        "id": "backup-1", "enabled": True, "schedule": "01:00", "storage": "pbs", "guests": "all", "excluded": "102",
    }
    assert coverage["not_backed_up"] == [{"vmid": 102, "name": "db", "kind": "qemu"}]


@pytest.mark.anyio
async def test_list_tasks(client):
    tasks = (await call(client, "list_tasks"))["tasks"]
    assert [task["status"] for task in tasks] == ["running", "start failed", "OK"]
    failed = (await call(client, "list_tasks", errors_only=True))["tasks"]
    assert [task["id"] for task in failed] == ["102"]
    assert (await call(client, "list_tasks", vmid=101, node="pve1"))["count"] == 1


@pytest.mark.anyio
async def test_task_log_tail(client):
    log = await call(client, "task_log", upid=UPID, tail=3)
    assert log["exit_status"] == "OK"
    assert log["log"] == ["line 8", "line 9", "line 10"]
    assert "invalid UPID" in await call_error(client, "task_log", upid="UPID:pve1/../../x")


@pytest.mark.anyio
async def test_api_get(client, apis):
    assert await call(client, "api_get", path="/cluster/firewall/rules") == {"data": [{"pos": 0, "action": "ACCEPT"}]}
    await call(client, "api_get", path="/cluster/resources", params={"type": "vm"})
    assert apis[1].requests[-1][2] == {"type": "vm"}
    assert "invalid API path" in await call_error(client, "api_get", path="/cluster/../access")
    assert "too large" in await call_error(client, "api_get", path="/big")
    assert "501" in await call_error(client, "api_get", path="/nope")


@pytest.mark.anyio
async def test_generic_get_refuses_guest_and_backup_contents(client, apis):
    before = (len(apis[1].requests), len(apis[3].requests))
    for path in (
        "/nodes/pve1/qemu/101/agent/file-read",
        "/nodes/pve1/qemu/101/Agent/File-Read",
        "/nodes/pve1/qemu/101/agent/exec-status",
        "/nodes/pve1/storage/pbs/file-restore/download",
        "/nodes/pve1/lxc/200/vncwebsocket",
        "/access/tfa",
        "/access/users/root@pam/tfa",
        "/nodes/pve1/qemu/101/cloudinit/dump",
        "/nodes/pve1/qemu/101/mtunnelwebsocket",
        "/nodes/pve1/query-url-metadata",
        "/nodes/pve1/scan/nfs",
        "/nodes/pve1/vzdump/extractconfig",
        "/nodes/pve1/query-oci-repo-tags",
        "/cluster/acme/meta",
        "/cluster/acme/tos",
    ):
        assert "not available through the generic GET tool" in await call_error(client, "api_get", path=path)
    assert "not available through the generic GET tool" in await call_error(
        client, "api_get", path="/cluster/resources", params={"directory": "https://evil.example/dir"}
    )
    for path in (
        "/admin/datastore/main/download",
        "/admin/datastore/main/pxar-file-download",
        "/admin/datastore/main/catalog",
        "/access/tfa/user@pbs",
        "/admin/datastore/main/files",
    ):
        assert "not available through the generic GET tool" in await call_error(client, "pbs_api_get", path=path)
    assert (len(apis[1].requests), len(apis[3].requests)) == before
    # Ordinary reads that merely contain similar words still work.
    await call(client, "api_get", path="/cluster/resources")


@pytest.mark.anyio
async def test_invalid_names_never_reach_the_api(client, apis):
    before = len(apis[1].requests)
    assert "invalid node name" in await call_error(client, "node_details", node="pve1/../../access")
    assert "invalid storage name" in await call_error(client, "list_backups", storage="a b")
    assert "limit must be" in await call_error(client, "list_tasks", limit=0)
    assert len(apis[1].requests) == before


@pytest.mark.anyio
async def test_pbs_tools(client, apis):
    stores = await call(client, "pbs_datastores")
    assert stores["datastores"] == [{"datastore": "main", "used_gib": 50.0, "total_gib": 200.0, "used_pct": 25.0}]

    snapshots = await call(client, "pbs_snapshots", datastore="main", backup_type="vm", limit=2)
    assert snapshots["total"] == 3 and snapshots["shown"] == 2
    assert snapshots["snapshots"][0]["verified"] == "failed"
    assert apis[3].requests[-1][2] == {"backup-type": "vm"}

    tasks = await call(client, "pbs_tasks", errors_only=True, limit=5)
    assert [task["type"] for task in tasks["tasks"]] == ["verify"]
    assert [task["status"] for task in (await call(client, "pbs_tasks"))["tasks"]] == ["OK", "running"]
    assert apis[3].requests[-2][2] == {"limit": "5", "errors": "1"}
    assert await call(client, "pbs_api_get", path="/status/datastore-usage") == {
        "data": PBS_ROUTES["/status/datastore-usage"]
    }
