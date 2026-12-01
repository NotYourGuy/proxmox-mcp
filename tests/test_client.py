from __future__ import annotations

import hashlib

import pytest

from proxmox_mcp.client import ApiClient, ApiError, clean_path
from proxmox_mcp.config import ConfigError, Endpoint, load_config

SECRET = "11111111-2222-3333-4444-555555555555"


def test_pve_token_header_and_query(make_client):
    client, fake = make_client({"/cluster/resources": [{"vmid": 100}]})
    assert client.get("/cluster/resources", {"type": "vm", "enabled": True, "skip": None}) == [{"vmid": 100}]
    method, path, query, headers = fake.requests[0]
    assert method == "GET"
    assert path == "/cluster/resources"
    assert query == {"type": "vm", "enabled": "1"}
    assert headers["Authorization"] == f"PVEAPIToken=claude@pve!mcp={SECRET}"


def test_pbs_token_header_uses_colon(make_client):
    client, fake = make_client({"/version": {"version": "3.4"}}, kind="pbs")
    client.get("/version")
    assert fake.requests[0][3]["Authorization"] == f"PBSAPIToken=claude@pve!mcp:{SECRET}"


def test_writes_are_refused_unless_enabled(make_client):
    client, fake = make_client({"POST /nodes/pve1/qemu/101/status/start": "UPID:x"})
    with pytest.raises(ApiError, match="read-only"):
        client.write("POST", "/nodes/pve1/qemu/101/status/start")
    assert fake.requests == []


def test_write_sends_form_body_for_post_and_query_for_delete(make_client):
    client, fake = make_client(
        {"POST /nodes/pve1/vzdump": "UPID:a", "DELETE /nodes/pve1/lxc/200/snapshot/old": "UPID:b"},
        allow_writes=True,
    )
    assert client.write("POST", "/nodes/pve1/vzdump", {"vmid": 101, "storage": "pbs"}) == "UPID:a"
    method, path, params, headers = fake.requests[0]
    assert (method, path, params) == ("POST", "/nodes/pve1/vzdump", {"vmid": "101", "storage": "pbs"})
    assert headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert client.write("DELETE", "/nodes/pve1/lxc/200/snapshot/old", {"force": False}) == "UPID:b"
    assert fake.requests[1][:3] == ("DELETE", "/nodes/pve1/lxc/200/snapshot/old", {"force": "0"})
    with pytest.raises(ApiError, match="unsupported method"):
        client.write("PATCH", "/version")
    with pytest.raises(ApiError, match="invalid API path"):
        client.write("POST", "/nodes/../access/password")


@pytest.mark.parametrize(
    "path",
    [
        "cluster/status",
        "/cluster/../access/users",
        "/cluster//status",
        "/cluster/status?type=node",
        "/cluster/status#x",
        "/nodes/pve 1/status",
        "/nodes/pve1/status\r\nX-Injected: 1",
        "/api2/json/version",
    ],
)
def test_bad_paths_are_rejected_before_any_request(make_client, path):
    client, fake = make_client({})
    with pytest.raises(ApiError):
        client.get(path)
    assert fake.requests == []


def test_upid_path_is_encoded():
    upid = "UPID:pve1:0003F2A1:01A2B3C4:66F00000:vzdump:101:root@pam!tok:"
    assert clean_path(f"/nodes/pve1/tasks/{upid}/log") == (
        "/nodes/pve1/tasks/UPID%3Apve1%3A0003F2A1%3A01A2B3C4%3A66F00000%3Avzdump%3A101%3Aroot%40pam%21tok%3A/log"
    )


def test_error_responses_explain_and_never_leak_the_secret(make_client):
    client, _ = make_client(
        {
            "/denied": (403, "Permission check failed (/, Sys.Audit)", b""),
            "/unauth": (401, "authentication failure", b""),
            "/broken": (200, "OK", b"<html>not json</html>"),
            "/detail": (400, "Parameter verification failed.", b'{"data":null,"message":"bad vmid"}'),
        }
    )
    for path, expected in [
        ("/denied", "lacks permission"),
        ("/unauth", "check PVE token ID and secret"),
        ("/broken", "not a Proxmox API JSON document"),
        ("/detail", "bad vmid"),
    ]:
        with pytest.raises(ApiError) as caught:
            client.get(path)
        assert expected in str(caught.value)
        assert SECRET not in str(caught.value)


def test_fingerprint_pin(make_client):
    certificate = b"fake-der-certificate"
    pinned = hashlib.sha256(certificate).hexdigest()
    client, _ = make_client({}, fingerprint=pinned)
    client._check_pin(certificate)
    with pytest.raises(ApiError, match="does not match the pinned fingerprint"):
        client._check_pin(b"another-certificate")
    with pytest.raises(ApiError):
        client._check_pin(None)


def test_tls_verification_stays_on_without_a_pin(make_client):
    import ssl

    client, _ = make_client({})
    context = client._ssl_context()
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_token_file_readable_by_others_is_refused(token_file):
    token_file.chmod(0o644)
    endpoint = Endpoint(kind="pve", host="h", port=8006, token_id="a@pve!b", token_file=token_file)
    with pytest.raises(ConfigError, match="chmod 600"):
        endpoint.read_secret()


def test_load_config(token_file):
    env = {
        "PROXMOX_URL": "https://proxmox.test:8006",
        "PROXMOX_TOKEN_ID": "claude@pve!mcp",
        "PROXMOX_TOKEN_FILE": str(token_file),
        "PROXMOX_TLS_FINGERPRINT": "AA:" * 31 + "AA",
    }
    config = load_config(env)
    assert (config.pve.host, config.pve.port) == ("proxmox.test", 8006)
    assert config.pve.fingerprint == "aa" * 32
    assert config.pbs is None
    assert config.pve.timeout == 30
    assert config.allow_writes is False
    assert load_config(env | {"PROXMOX_ALLOW_WRITES": "true"}).allow_writes is True
    assert load_config(env | {"PROXMOX_TIMEOUT": "90"}).pve.timeout == 90

    pbs_env = env | {"PBS_URL": "https://pbs.test", "PBS_TOKEN_ID": "claude@pbs!mcp", "PBS_TOKEN_FILE": str(token_file)}
    assert load_config(pbs_env).pbs.port == 8007


@pytest.mark.parametrize(
    "change, message",
    [
        ({"PROXMOX_URL": ""}, "PROXMOX_URL is not set"),
        ({"PROXMOX_URL": "http://proxmox.test:8006"}, "must look like https://"),
        ({"PROXMOX_URL": "https://proxmox.test:8006/api2/json"}, "must not contain a path"),
        ({"PROXMOX_TOKEN_ID": "root@pam"}, "user@realm!tokenname"),
        ({"PROXMOX_TOKEN_FILE": ""}, "PROXMOX_TOKEN_FILE"),
        ({"PROXMOX_TLS_FINGERPRINT": "abc"}, "SHA-256"),
        ({"PROXMOX_TIMEOUT": "soon"}, "PROXMOX_TIMEOUT"),
        ({"PROXMOX_TIMEOUT": "0"}, "PROXMOX_TIMEOUT"),
        ({"PROXMOX_ALLOW_WRITES": "maybe"}, "PROXMOX_ALLOW_WRITES"),
    ],
)
def test_load_config_rejects_bad_settings(token_file, change, message):
    env = {
        "PROXMOX_URL": "https://proxmox.test:8006",
        "PROXMOX_TOKEN_ID": "claude@pve!mcp",
        "PROXMOX_TOKEN_FILE": str(token_file),
    } | change
    with pytest.raises(ConfigError, match=message):
        load_config(env)
