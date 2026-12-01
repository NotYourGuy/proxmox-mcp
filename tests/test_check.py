"""The scheduled command-line checker and its notifications."""

from __future__ import annotations

import io
import json

import pytest
from test_health import DAY, GUESTS, HOUR, NOW, healthy, healthy_pbs, node

from proxmox_mcp.check import format_report, notification_for, read_env_file, run
from proxmox_mcp.cluster import Cluster
from proxmox_mcp.config import ConfigError


def finding(severity, check, subject, message="details"):
    return {"severity": severity, "check": check, "subject": subject, "message": message, "key": f"{severity}|{check}|{subject}"}


def report(*findings):
    critical = sum(1 for f in findings if f["severity"] == "critical")
    warning = sum(1 for f in findings if f["severity"] == "warning")
    status = "critical" if critical else "warning" if warning else "ok"
    summary = ", ".join(part for part in (f"{critical} critical" if critical else "", f"{warning} warnings" if warning else "") if part)
    return {"status": status, "summary": summary or "no problems found", "checked": "2026-10-02 18:00 UTC", "findings": list(findings)}


BACKUPS = finding("critical", "backup-age", "guests", "22 of 22 have no backup newer than 72 h")
CERT = finding("warning", "certificate", "pve1", "certificate expires in 9 days")
UPTIME = finding("info", "node-uptime", "nodes", "not rebooted for a long time")


def test_format_report_groups_by_severity():
    text = format_report(report(BACKUPS, CERT, UPTIME))
    assert text.splitlines() == [
        "Proxmox health: CRITICAL - 1 critical, 1 warnings (checked 2026-10-02 18:00 UTC)",
        "", "CRITICAL", "- guests: 22 of 22 have no backup newer than 72 h",
        "", "WARNING", "- pve1: certificate expires in 9 days",
        "", "INFO", "- nodes: not rebooted for a long time",
    ]
    assert format_report(report()) == "Proxmox health: OK - no problems found (checked 2026-10-02 18:00 UTC)"


def test_no_notification_while_healthy_or_for_info_only():
    assert notification_for(report(), {}, NOW, 24) is None
    assert notification_for(report(UPTIME), {}, NOW, 24) is None


def test_first_problem_notifies_with_high_priority_for_critical():
    message = notification_for(report(BACKUPS, CERT, UPTIME), {}, NOW, 24)
    assert message["title"] == "Proxmox: 1 critical, 1 warnings"
    assert message["priority"] == "high" and message["tags"] == "rotating_light"
    assert message["body"].splitlines() == [
        "[CRITICAL] guests: 22 of 22 have no backup newer than 72 h",
        "[WARNING] pve1: certificate expires in 9 days",
    ]
    warning_only = notification_for(report(CERT), {}, NOW, 24)
    assert warning_only["priority"] == "default" and warning_only["tags"] == "warning"


def test_unchanged_problems_stay_quiet_until_the_reminder_is_due():
    state = {"keys": [BACKUPS["key"], CERT["key"]], "last_sent": NOW - 5 * HOUR}
    assert notification_for(report(BACKUPS, CERT), state, NOW, 24) is None
    reminder = notification_for(report(BACKUPS, CERT), state | {"last_sent": NOW - 25 * HOUR}, NOW, 24)
    assert reminder["title"] == "Proxmox: 1 critical, 1 warnings (still open)"


def test_changed_problems_notify_and_mark_what_is_new_and_resolved():
    state = {"keys": [CERT["key"]], "last_sent": NOW - HOUR}
    message = notification_for(report(BACKUPS), state, NOW, 24)
    assert message["body"].splitlines() == [
        "[CRITICAL] (new) guests: 22 of 22 have no backup newer than 72 h", "", "Resolved: pve1",
    ]


def test_all_clear_is_sent_once():
    state = {"keys": [BACKUPS["key"]], "last_sent": NOW - HOUR}
    message = notification_for(report(UPTIME), state, NOW, 24)
    assert message["title"] == "Proxmox: all clear" and message["body"] == "Resolved:\n- guests (backup-age)"
    assert notification_for(report(), {"keys": [], "last_sent": NOW}, NOW, 24) is None


def test_long_bodies_are_truncated():
    many = [finding("warning", "task", f"job {n}", "x" * 200) for n in range(40)]
    assert len(notification_for(report(*many), {}, NOW, 24)["body"]) < 3600


def test_read_env_file(tmp_path):
    path = tmp_path / "check.env"
    path.write_text("# settings\nPROXMOX_URL=https://pve.test:8006\n\nPROXMOX_TOKEN_ID = 'a@pve!b'\n")
    assert read_env_file(path) == {"PROXMOX_URL": "https://pve.test:8006", "PROXMOX_TOKEN_ID": "a@pve!b"}
    path.write_text("not a setting\n")
    with pytest.raises(ConfigError, match="expected KEY=VALUE"):
        read_env_file(path)


@pytest.fixture
def checker(make_client, token_file, tmp_path):
    """Run the checker against fake clusters, capturing output and notifications."""

    class Checker:
        def __init__(self):
            self.sent = []
            self.env = {
                "PROXMOX_URL": "https://pve.test:8006",
                "PROXMOX_TOKEN_ID": "claude@pve!mcp",
                "PROXMOX_TOKEN_FILE": str(token_file),
                "PROXMOX_NOTIFY_URL": "https://ntfy.test/proxmox",
                "PROXMOX_STATE_DIR": str(tmp_path / "state"),
            }
            self.fail_send = False

        def send(self, url, body, headers):
            if self.fail_send:
                raise OSError("connection refused")
            self.sent.append((url, body.decode(), headers))

        def __call__(self, routes, *argv, now=NOW, pbs_routes=None):
            def clients(config):
                pbs = make_client(pbs_routes, kind="pbs")[0] if pbs_routes is not None else None
                return Cluster(make_client(routes)[0]), pbs

            out, err = io.StringIO(), io.StringIO()
            code = run(list(argv), self.env, clients=clients, send=self.send, now=now, out=out, err=err)
            return code, out.getvalue(), err.getvalue()

        @property
        def state(self):
            return json.loads((tmp_path / "state" / "health-state.json").read_text())

    return Checker()


OFFLINE = healthy(**{"/cluster/status": [
    {"type": "cluster", "name": "lab", "quorate": 1, "nodes": 2},
    {"type": "node", "name": "pve1", "online": 1},
    {"type": "node", "name": "pve2", "online": 0},
]})
MEMORY = healthy(**{"/cluster/resources": [node("pve1", mem=30 * 2**30), node("pve2"), *GUESTS]})


def test_exit_codes_and_output(checker):
    code, out, _ = checker(healthy(), pbs_routes=healthy_pbs())
    assert code == 0 and out.startswith("Proxmox health: OK - no problems found")
    assert checker(healthy(), "--quiet")[:2] == (0, "")

    code, out, _ = checker(MEMORY)
    assert code == 1 and "WARNING\n- pve1: memory is 93.8% used" in out

    code, out, _ = checker(OFFLINE, "--json")
    assert code == 2 and json.loads(out)["findings"][0]["key"] == "critical|node|pve2"
    assert checker.sent == []  # nothing is sent without --notify


def test_bad_configuration_exits_3(checker):
    checker.env.pop("PROXMOX_URL")
    code, out, err = checker(healthy())
    assert (code, out) == (3, "") and "PROXMOX_URL is not set" in err


def test_notify_sends_on_change_then_stays_quiet_then_reminds_then_clears(checker):
    # The fixture's backups have fixed dates, so keep their age out of this test as time moves on.
    NOTIFY = ("--notify", "--backup-max-age-hours", "500")
    # Healthy: nothing to send.
    assert checker(healthy(), *NOTIFY)[0] == 0 and checker.sent == []

    # A node goes offline: one notification.
    code, out, _ = checker(OFFLINE, *NOTIFY)
    assert code == 2 and "notification sent: Proxmox: 1 critical" in out
    url, body, headers = checker.sent[0]
    assert url == "https://ntfy.test/proxmox" and body == "[CRITICAL] pve2: node is offline"
    assert headers == {"Title": "Proxmox: 1 critical", "Priority": "high", "Tags": "rotating_light"}
    assert checker.state == {"keys": ["critical|node|pve2"], "last_sent": NOW}

    # Still offline an hour later: quiet.
    checker(OFFLINE, *NOTIFY, now=NOW + HOUR)
    assert len(checker.sent) == 1

    # Still offline the next day: a reminder.
    checker(OFFLINE, *NOTIFY, now=NOW + DAY + HOUR)
    assert len(checker.sent) == 2 and checker.sent[1][2]["Title"] == "Proxmox: 1 critical (still open)"

    # Back to normal: an all-clear, once.
    checker(healthy(), *NOTIFY, now=NOW + DAY + 2 * HOUR)
    assert checker.sent[2][2]["Title"] == "Proxmox: all clear" and checker.state["keys"] == []
    checker(healthy(), *NOTIFY, now=NOW + DAY + 3 * HOUR)
    assert len(checker.sent) == 3


def test_failed_notification_exits_3_and_is_retried_next_run(checker):
    checker.fail_send = True
    code, _, err = checker(OFFLINE, "--notify")
    assert code == 3 and "could not send notification: connection refused" in err
    checker.fail_send = False
    checker(OFFLINE, "--notify", now=NOW + 60)
    assert len(checker.sent) == 1


def test_notify_needs_a_url_and_can_send_a_token(checker, tmp_path):
    token = tmp_path / "ntfy_token"
    token.write_text("tk_secret\n")
    checker.env["PROXMOX_NOTIFY_TOKEN_FILE"] = str(token)
    checker(OFFLINE, "--notify")
    assert checker.sent[0][2]["Authorization"] == "Bearer tk_secret"

    checker.env["PROXMOX_NOTIFY_URL"] = "ftp://nope"
    code, _, err = checker(MEMORY, "--notify")
    assert code == 3 and "PROXMOX_NOTIFY_URL must be" in err


def test_unreachable_cluster_is_reported_as_critical(checker):
    code, out, _ = checker({}, "--notify")
    assert code == 2 and "check could not run" in out
    assert "cluster: check could not run" in checker.sent[0][1]


def test_env_file_fills_in_missing_settings(checker, tmp_path):
    env_file = tmp_path / "check.env"
    env_file.write_text(f"PROXMOX_URL={checker.env.pop('PROXMOX_URL')}\n")
    assert checker(healthy(), "--env-file", str(env_file))[0] == 0
