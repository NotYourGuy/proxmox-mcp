from __future__ import annotations

import pytest
from mcp import Client

from proxmox_mcp.server import build_server
from proxmox_mcp.tools import write

UPID = "UPID:pve1:0003F2A1:01A2B3C4:66F00000:qmstart:101:claude@pve!mcp:"
TASK = f"/nodes/pve1/tasks/{UPID}"
LXC_UPID = "UPID:pve2:0003F2A1:01A2B3C4:66F00000:vzsnapshot:200:claude@pve!mcp:"
LXC_TASK = f"/nodes/pve2/tasks/{LXC_UPID}"

WRITE_TOOLS = {"guest_power", "create_snapshot", "rollback_snapshot", "delete_snapshot", "backup_guest", "migrate_guest"}
DESTRUCTIVE_TOOLS = {"guest_power", "rollback_snapshot", "delete_snapshot", "migrate_guest"}

RESOURCES = [
    {"type": "node", "node": "pve1", "status": "online"},
    {"type": "node", "node": "pve2", "status": "online"},
    {"type": "node", "node": "pve3", "status": "offline"},
    {"type": "qemu", "vmid": 101, "name": "web", "node": "pve1", "status": "running"},
    {"type": "qemu", "vmid": 102, "name": "db", "node": "pve1", "status": "stopped"},
    {"type": "lxc", "vmid": 200, "name": "dns", "node": "pve2", "status": "running"},
    {"type": "qemu", "vmid": 900, "name": "tmpl", "node": "pve1", "status": "stopped", "template": 1},
]

OK = {"status": "stopped", "exitstatus": "OK"}


def routes(**extra):
    base = {
        "/cluster/resources": RESOURCES,
        f"{TASK}/status": OK,
        f"{LXC_TASK}/status": OK,
        "/nodes/pve2/lxc/200/snapshot": [{"name": "before-upgrade"}, {"name": "current"}],
        "/nodes/pve1/qemu/101/status/current": {"status": "running"},
        "/nodes/pve1/qemu/102/status/current": {"status": "stopped"},
        "/nodes/pve2/lxc/200/status/current": {"status": "running"},
    }
    return base | extra


@pytest.fixture
def no_sleep(monkeypatch):
    naps: list[float] = []
    monkeypatch.setattr(write, "_sleep", naps.append)
    return naps


async def run(make_client, table, tool, /, **arguments):
    pve, fake = make_client(table, allow_writes=True)
    async with Client(build_server(pve)) as client:
        result = await client.call_tool(tool, arguments)
    writes = [(method, path, params) for method, path, params, _ in fake.requests if method != "GET"]
    return result, writes


def text(result) -> str:
    return result.content[0].text


@pytest.mark.anyio
async def test_write_tools_exist_only_when_writes_are_enabled(make_client):
    async with Client(build_server(make_client(routes())[0])) as client:
        names = {tool.name for tool in (await client.list_tools()).tools}
        assert not names & WRITE_TOOLS
        assert "Nothing here can change the cluster" in client.instructions

    async with Client(build_server(make_client(routes(), allow_writes=True)[0])) as client:
        tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        assert WRITE_TOOLS <= set(tools)
        assert "These change the cluster" in client.instructions
        for name in WRITE_TOOLS:
            assert tools[name].annotations.read_only_hint is False
            assert tools[name].annotations.destructive_hint is (name in DESTRUCTIVE_TOOLS)
        assert tools["list_guests"].annotations.read_only_hint is True


@pytest.mark.anyio
async def test_guest_power_start_waits_for_the_task(make_client, no_sleep):
    states = iter([{"status": "running"}, {"status": "running"}, OK])
    table = routes(**{"POST /nodes/pve1/qemu/102/status/start": UPID, f"{TASK}/status": lambda: next(states)})
    result, writes = await run(make_client, table, "guest_power", vmid=102, action="start")
    assert not result.is_error, text(result)
    assert result.structured_content == {
        "action": "start qemu 102 (db) on pve1", "status": "finished", "exit_status": "OK", "upid": UPID,
    }
    assert writes == [("POST", "/nodes/pve1/qemu/102/status/start", {})]
    assert no_sleep == [1, 1]


@pytest.mark.anyio
async def test_guest_power_returns_while_still_running(make_client, no_sleep):
    table = routes(**{"POST /nodes/pve2/lxc/200/status/shutdown": LXC_UPID, f"{LXC_TASK}/status": {"status": "running"}})
    result, _ = await run(make_client, table, "guest_power", vmid=200, action="shutdown", wait_seconds=3)
    assert result.structured_content["status"] == "running"
    assert result.structured_content["upid"] == LXC_UPID
    assert len(no_sleep) == 3


@pytest.mark.anyio
@pytest.mark.parametrize(
    "arguments, message",
    [
        ({"vmid": 101, "action": "start"}, "already running"),
        ({"vmid": 102, "action": "shutdown"}, "is not running"),
        ({"vmid": 900, "action": "start"}, "is a template"),
        ({"vmid": 555, "action": "start"}, "no VM or container with ID 555"),
        ({"vmid": 102, "action": "start", "wait_seconds": 9999}, "wait_seconds must be"),
    ],
)
async def test_guest_power_refusals_send_nothing(make_client, no_sleep, arguments, message):
    table = routes(**{"POST /nodes/pve1/qemu/102/status/start": UPID})
    result, writes = await run(make_client, table, "guest_power", **arguments)
    assert result.is_error and message in text(result)
    if "wait_seconds" not in arguments:
        assert writes == []


@pytest.mark.anyio
async def test_power_checks_use_live_status_not_the_lagging_cluster_list(make_client, no_sleep):
    # The cluster list still says 101 is running, but it was just stopped: start must go through.
    table = routes(
        **{"/nodes/pve1/qemu/101/status/current": {"status": "stopped"}, "POST /nodes/pve1/qemu/101/status/start": UPID}
    )
    result, writes = await run(make_client, table, "guest_power", vmid=101, action="start")
    assert not result.is_error, text(result)
    assert writes == [("POST", "/nodes/pve1/qemu/101/status/start", {})]

    # The cluster list still says 102 is stopped, but it was just started: start must be refused.
    table = routes(**{"/nodes/pve1/qemu/102/status/current": {"status": "running"}})
    result, writes = await run(make_client, table, "guest_power", vmid=102, action="start")
    assert result.is_error and "already running" in text(result) and writes == []

    # Migration picks live or offline mode from the live status as well.
    table = routes(
        **{"/nodes/pve1/qemu/102/status/current": {"status": "running"}, "POST /nodes/pve1/qemu/102/migrate": UPID}
    )
    _, writes = await run(make_client, table, "migrate_guest", vmid=102, target_node="pve2")
    assert writes == [("POST", "/nodes/pve1/qemu/102/migrate", {"target": "pve2", "online": "1", "with-local-disks": "1"})]


@pytest.mark.anyio
async def test_failed_task_is_reported_with_its_log(make_client, no_sleep):
    table = routes(
        **{
            "POST /nodes/pve1/qemu/102/status/start": UPID,
            f"{TASK}/status": {"status": "stopped", "exitstatus": "VM is locked (backup)"},
            f"{TASK}/log": [{"n": 1, "t": "trying to acquire lock"}, {"n": 2, "t": "TASK ERROR: VM is locked (backup)"}],
        }
    )
    result, _ = await run(make_client, table, "guest_power", vmid=102, action="start")
    assert result.is_error
    assert "failed: VM is locked (backup)" in text(result) and "trying to acquire lock" in text(result)


@pytest.mark.anyio
async def test_api_refusal_is_reported(make_client, no_sleep):
    table = routes(**{"POST /nodes/pve1/qemu/102/status/start": (403, "Permission check failed (/vms/102, VM.PowerMgmt)", b"")})
    result, _ = await run(make_client, table, "guest_power", vmid=102, action="start")
    assert result.is_error and "VM.PowerMgmt" in text(result) and "lacks permission" in text(result)


@pytest.mark.anyio
async def test_create_snapshot(make_client, no_sleep):
    table = routes(**{"POST /nodes/pve1/qemu/101/snapshot": UPID, "POST /nodes/pve2/lxc/200/snapshot": LXC_UPID})
    result, writes = await run(
        make_client, table, "create_snapshot", vmid=101, name="before-upgrade", description="pre", include_ram=True
    )
    assert not result.is_error, text(result)
    assert writes == [
        ("POST", "/nodes/pve1/qemu/101/snapshot", {"snapname": "before-upgrade", "description": "pre", "vmstate": "1"})
    ]
    result, writes = await run(make_client, table, "create_snapshot", vmid=200, name="s1")
    assert writes == [("POST", "/nodes/pve2/lxc/200/snapshot", {"snapname": "s1"})]

    result, writes = await run(make_client, table, "create_snapshot", vmid=200, name="s1", include_ram=True)
    assert result.is_error and "only available for VMs" in text(result) and writes == []
    result, writes = await run(make_client, table, "create_snapshot", vmid=200, name="../x")
    assert result.is_error and "snapshot name must" in text(result) and writes == []


@pytest.mark.anyio
async def test_rollback_and_delete_snapshot(make_client, no_sleep):
    table = routes(
        **{
            "POST /nodes/pve2/lxc/200/snapshot/before-upgrade/rollback": LXC_UPID,
            "DELETE /nodes/pve2/lxc/200/snapshot/before-upgrade": LXC_UPID,
        }
    )
    result, writes = await run(make_client, table, "rollback_snapshot", vmid=200, name="before-upgrade")
    assert not result.is_error, text(result)
    assert writes == [("POST", "/nodes/pve2/lxc/200/snapshot/before-upgrade/rollback", {})]

    result, writes = await run(make_client, table, "delete_snapshot", vmid=200, name="before-upgrade")
    assert not result.is_error, text(result)
    assert writes == [("DELETE", "/nodes/pve2/lxc/200/snapshot/before-upgrade", {})]

    for tool in ("rollback_snapshot", "delete_snapshot"):
        for name in ("missing", "current"):
            result, writes = await run(make_client, table, tool, vmid=200, name=name)
            assert result.is_error and "has no snapshot named" in text(result) and writes == []


@pytest.mark.anyio
async def test_backup_guest(make_client, no_sleep):
    table = routes(**{"POST /nodes/pve1/vzdump": UPID, f"{TASK}/status": {"status": "running"}})
    result, writes = await run(make_client, table, "backup_guest", vmid=101, wait_seconds=0)
    assert result.structured_content["status"] == "running"
    assert writes == [
        ("POST", "/nodes/pve1/vzdump", {"vmid": "101", "storage": "pbs", "mode": "snapshot", "notes-template": "{{guestname}}"})
    ]
    result, writes = await run(make_client, table, "backup_guest", vmid=101, storage="bad name")
    assert result.is_error and "invalid storage name" in text(result) and writes == []


@pytest.mark.anyio
async def test_migrate_guest(make_client, no_sleep):
    table = routes(
        **{
            "POST /nodes/pve1/qemu/101/migrate": UPID,
            "POST /nodes/pve1/qemu/102/migrate": UPID,
            "POST /nodes/pve2/lxc/200/migrate": LXC_UPID,
        }
    )
    result, writes = await run(make_client, table, "migrate_guest", vmid=101, target_node="pve2")
    assert not result.is_error, text(result)
    assert writes == [("POST", "/nodes/pve1/qemu/101/migrate", {"target": "pve2", "online": "1", "with-local-disks": "1"})]

    _, writes = await run(make_client, table, "migrate_guest", vmid=102, target_node="pve2")
    assert writes == [("POST", "/nodes/pve1/qemu/102/migrate", {"target": "pve2", "online": "0"})]

    _, writes = await run(make_client, table, "migrate_guest", vmid=200, target_node="pve1")
    assert writes == [("POST", "/nodes/pve2/lxc/200/migrate", {"target": "pve1", "restart": "1"})]

    for target, message in [("pve1", "already on pve1"), ("pve3", "not an online node"), ("nope", "not an online node")]:
        result, writes = await run(make_client, table, "migrate_guest", vmid=101, target_node=target)
        assert result.is_error and message in text(result) and writes == []
