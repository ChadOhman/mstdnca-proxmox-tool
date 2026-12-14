"""Every guest update path checks free disk space before it runs apt.

On a full disk ``apt-get update`` fails once per repository and ``dpkg
--configure -a`` then aborts while writing its own state, so the operator got
a wall of errors ending in a bare "Update failed".  The apply paths now look
at ``df`` first and refuse to start with one line naming the guest and the
filesystem; a run that fills the disk part-way ends with a one-line summary.
The check must never be the reason a healthy guest is not updated, so output
it cannot read counts as "has room".
"""
from unittest.mock import MagicMock, patch

import pytest

import routes.api as api_mod
from core.scanner import (
    DISK_FREE_CMD,
    UPDATE_MIN_FREE_MB,
    apply_updates,
    apt_upgrade_command,
    check_guest_disk_space,
    disk_full_summary,
    low_disk_space_message,
    parse_df_output,
)
from models import Credential, Guest, ProxmoxHost, UpdatePackage, db

DF_HEADER = "Filesystem     1024-blocks     Used Available Capacity Mounted on\n"
# Root and /var on one filesystem: df lists it once per path asked for.
DF_HEALTHY = (
    DF_HEADER
    + "/dev/mapper/vg-root 129000000 64000000 59000000 53% /\n"
    + "/dev/mapper/vg-root 129000000 64000000 59000000 53% /\n"
)
DF_FULL = (
    DF_HEADER
    + "/dev/mapper/vg-root 64000000 64000000 0 100% /\n"
    + "/dev/mapper/vg-root 64000000 64000000 0 100% /\n"
)
DF_VAR_FULL = (
    DF_HEADER
    + "/dev/sda1 20000000 5000000 14000000 27% /\n"
    + "/dev/sdb1 10240000 10200000 0 100% /var\n"
)
ENOSPC_OUTPUT = (
    "Err:1 http://deb.debian.org/debian bookworm InRelease\n"
    "  Error writing to file - write (28: No space left on device)\n"
    "E: Write error - write (28: No space left on device)\n"
)


class TestParseDfOutput:
    def test_one_row_per_filesystem(self):
        assert parse_df_output(DF_HEALTHY) == [
            {"mount": "/", "free_mb": 63476, "total_mb": 125976},
        ]

    def test_separate_var_is_its_own_row(self):
        assert [fs["mount"] for fs in parse_df_output(DF_VAR_FULL)] == ["/", "/var"]

    def test_free_space_counts_the_blocks_reserved_for_root(self):
        """ext4 shows 0 available to users while root (apt) can still write."""
        out = DF_HEADER + "/dev/sda1 10240000 9728000 0 100% /\n"
        assert parse_df_output(out)[0]["free_mb"] == 500

    @pytest.mark.parametrize("output", ["", None, "sudo: a password is required\n", DF_HEADER, MagicMock()])
    def test_unreadable_output_yields_nothing(self, output):
        assert parse_df_output(output) == []


class TestLowDiskSpaceMessage:
    def test_healthy_guest_has_no_message(self):
        assert low_disk_space_message("web1", DF_HEALTHY) is None

    def test_full_root_names_the_guest_mount_and_sizes(self):
        msg = low_disk_space_message("web1", DF_FULL)
        assert "web1" in msg
        assert "/ has 0 MB free of 62500 MB" in msg
        assert f"{UPDATE_MIN_FREE_MB} MB" in msg

    def test_only_the_full_filesystem_is_named(self):
        msg = low_disk_space_message("web1", DF_VAR_FULL)
        assert "/var has 39 MB free of 10000 MB" in msg
        assert "/ has" not in msg

    def test_just_above_the_floor_is_allowed(self):
        out = DF_HEADER + f"/dev/sda1 10240000 {10240000 - UPDATE_MIN_FREE_MB * 1024} 0 98% /\n"
        assert low_disk_space_message("web1", out) is None

    def test_unreadable_output_does_not_block(self):
        assert low_disk_space_message("web1", "df: command not found\n") is None


class TestCheckGuestDiskSpace:
    def test_returns_the_message_for_a_full_guest(self):
        assert "web1" in check_guest_disk_space("web1", lambda: DF_FULL)

    def test_a_check_that_raises_does_not_block(self):
        def _boom():
            raise RuntimeError("agent gone")

        assert check_guest_disk_space("web1", _boom) is None


class TestDiskFullSummary:
    def test_enospc_output_is_summarised_in_one_line(self):
        summary = disk_full_summary("web1", ENOSPC_OUTPUT)
        assert "web1" in summary
        assert "full" in summary
        assert "\n" not in summary

    @pytest.mark.parametrize("output", ["", None, "E: Could not get lock /var/lib/apt/lists/lock\n"])
    def test_other_failures_have_no_summary(self, output):
        assert disk_full_summary("web1", output) is None


# ---------------------------------------------------------------------------
# Interactive apply path (routes.api._run_update_background), SSH
# ---------------------------------------------------------------------------

def _make_ssh_guest(app, name):
    with app.app_context():
        cred = Credential(name=f"_dp-cred-{name}", username="root", auth_type="password",
                          encrypted_value="unused", is_default=False)
        db.session.add(cred)
        db.session.flush()
        g = Guest(name=name, guest_type="vm", enabled=True, ip_address="10.0.0.131",
                  connection_method="ssh", credential_id=cred.id, status="updates-available")
        db.session.add(g)
        db.session.flush()
        db.session.add(UpdatePackage(guest_id=g.id, package_name="pkg0", status="pending", severity="normal"))
        db.session.commit()
        return g.id, cred.id


def _make_agent_guest(app, name):
    with app.app_context():
        host = ProxmoxHost(name=f"_dp-host-{name}", hostname="pve.test", host_type="pve",
                           auth_type="token", username="root@pam", api_token_id="t",
                           api_token_secret="x")
        db.session.add(host)
        db.session.flush()
        g = Guest(name=name, guest_type="vm", vmid=902, enabled=True, ip_address="dhcp",
                  connection_method="agent", proxmox_host_id=host.id, status="updates-available")
        db.session.add(g)
        db.session.flush()
        db.session.add(UpdatePackage(guest_id=g.id, package_name="pkg0", status="pending", severity="normal"))
        db.session.commit()
        return g.id, host.id


def _cleanup(app, *objs):
    with app.app_context():
        for model, obj_id in objs:
            obj = model.query.get(obj_id)
            if obj:
                db.session.delete(obj)
        db.session.commit()


class _FakeSSH:
    """Plays a df answer for the pre-flight and a (chunk, code) per streamed command."""

    df_output = DF_HEALTHY
    streamed = {}  # command -> (output, exit code); anything else succeeds silently

    def __init__(self):
        self.sudo_calls = []
        self.stream_calls = []
        type(self).last = self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute_sudo(self, cmd, timeout=None):
        self.sudo_calls.append(cmd)
        if cmd == DISK_FREE_CMD:
            return (self.df_output, "", 0)
        return ("no", "", 0)

    def execute_sudo_streaming(self, cmd, callback, timeout=None, stop_fn=None):
        self.stream_calls.append(cmd)
        output, code = self.streamed.get(cmd, ("", 0))
        if output:
            callback(output)
        return code


def _run_ssh_job(app, monkeypatch, guest_id, name, fake_cls):
    monkeypatch.setattr(
        "clients.ssh_client.SSHClient.from_credential",
        classmethod(lambda cls, host, cred, port=22: fake_cls()),
    )
    with app.app_context():
        api_mod._update_jobs[guest_id] = api_mod.UpdateJob(guest_id, name)
    api_mod._run_update_background(app, guest_id, dist_upgrade=False)
    return api_mod._update_jobs.pop(guest_id)


class TestInteractiveSshPath:
    def test_full_disk_aborts_before_apt_or_dpkg(self, app, monkeypatch):
        guest_id, cred_id = _make_ssh_guest(app, "_dp-ssh-full")

        class Full(_FakeSSH):
            df_output = DF_FULL

        try:
            job = _run_ssh_job(app, monkeypatch, guest_id, "_dp-ssh-full", Full)
            assert job.success is False
            assert Full.last.stream_calls == [], "apt and dpkg must not run on a full disk"
            assert "[Disk space] Not enough free disk space on _dp-ssh-full" in job.log
            assert "/ has 0 MB free of 62500 MB" in job.log
            assert "$ apt-get update" not in job.log
            with app.app_context():
                assert Guest.query.get(guest_id).status == "updates-available"
        finally:
            _cleanup(app, (Guest, guest_id), (Credential, cred_id))

    def test_healthy_guest_updates_with_unchanged_output(self, app, monkeypatch):
        guest_id, cred_id = _make_ssh_guest(app, "_dp-ssh-ok")
        try:
            job = _run_ssh_job(app, monkeypatch, guest_id, "_dp-ssh-ok", _FakeSSH)
            assert job.success is True
            assert _FakeSSH.last.sudo_calls[0] == DISK_FREE_CMD
            assert _FakeSSH.last.stream_calls == ["apt-get update", apt_upgrade_command()]
            # the check itself leaves no trace in a healthy guest's log
            assert job.log.startswith("Connecting to _dp-ssh-ok (10.0.0.131) via SSH...\n$ apt-get update\n")
            assert "df " not in job.log
            assert "[Disk" not in job.log
        finally:
            _cleanup(app, (Guest, guest_id), (Credential, cred_id))

    def test_unreadable_df_does_not_block_the_update(self, app, monkeypatch):
        guest_id, cred_id = _make_ssh_guest(app, "_dp-ssh-nodf")

        class NoDf(_FakeSSH):
            df_output = "sh: 1: df: not found\n"

        try:
            job = _run_ssh_job(app, monkeypatch, guest_id, "_dp-ssh-nodf", NoDf)
            assert job.success is True
            assert NoDf.last.stream_calls == ["apt-get update", apt_upgrade_command()]
        finally:
            _cleanup(app, (Guest, guest_id), (Credential, cred_id))

    def test_disk_filling_mid_run_ends_with_a_summary(self, app, monkeypatch):
        guest_id, cred_id = _make_ssh_guest(app, "_dp-ssh-enospc")

        class FillsUp(_FakeSSH):
            streamed = {
                "apt-get update": (ENOSPC_OUTPUT, 100),
                apt_upgrade_command(): ("dpkg: unrecoverable fatal error, aborting:\n", 2),
            }

        try:
            job = _run_ssh_job(app, monkeypatch, guest_id, "_dp-ssh-enospc", FillsUp)
            assert job.success is False
            assert "apt exited with code 2." in job.log
            assert job.log.rstrip().splitlines()[-1].startswith("[Disk full] A filesystem on _dp-ssh-enospc is full")
        finally:
            _cleanup(app, (Guest, guest_id), (Credential, cred_id))

    def test_ordinary_failure_has_no_disk_summary(self, app, monkeypatch):
        guest_id, cred_id = _make_ssh_guest(app, "_dp-ssh-plain")

        class Broken(_FakeSSH):
            streamed = {apt_upgrade_command(): ("E: Unable to correct problems, you have held broken packages.\n", 100)}

        try:
            job = _run_ssh_job(app, monkeypatch, guest_id, "_dp-ssh-plain", Broken)
            assert job.success is False
            assert "[Disk" not in job.log
        finally:
            _cleanup(app, (Guest, guest_id), (Credential, cred_id))


# ---------------------------------------------------------------------------
# Interactive apply path, QEMU guest agent
# ---------------------------------------------------------------------------

class _FakeAgentClient:
    df_result = (DF_HEALTHY, None)
    chunks = ("Reading package lists...\n",)
    exit_code = 0

    def __init__(self, host_model):
        self.exec_calls = []
        self.stream_calls = []
        type(self).last = self

    def get_all_guests(self):
        return [{"vmid": 902, "node": "pve1"}]

    def exec_guest_agent(self, node, vmid, command, timeout=120):
        self.exec_calls.append(command)
        return self.df_result

    def exec_guest_agent_streaming(self, node, vmid, command, callback, timeout=None, stop_fn=None):
        self.stream_calls.append(command)
        for c in self.chunks:
            callback(c)
        return self.exit_code


def _run_agent_job(app, monkeypatch, guest_id, name, client_cls):
    monkeypatch.setattr("clients.proxmox_api.ProxmoxClient", client_cls)
    monkeypatch.setattr("core.scanner.check_reboot_required", lambda guest: None)
    with app.app_context():
        api_mod._update_jobs[guest_id] = api_mod.UpdateJob(guest_id, name)
    api_mod._run_update_background(app, guest_id, dist_upgrade=False)
    return api_mod._update_jobs.pop(guest_id)


class TestInteractiveAgentPath:
    def test_full_disk_aborts_before_the_streamed_run(self, app, monkeypatch):
        guest_id, host_id = _make_agent_guest(app, "_dp-ag-full")

        class Full(_FakeAgentClient):
            df_result = (DF_VAR_FULL, None)

        try:
            job = _run_agent_job(app, monkeypatch, guest_id, "_dp-ag-full", Full)
            assert job.success is False
            assert Full.last.exec_calls == [DISK_FREE_CMD]
            assert Full.last.stream_calls == []
            assert "[Disk space] Not enough free disk space on _dp-ag-full" in job.log
            assert "/var has 39 MB free of 10000 MB" in job.log
            with app.app_context():
                assert all(p.status == "pending" for p in UpdatePackage.query.filter_by(guest_id=guest_id))
        finally:
            _cleanup(app, (Guest, guest_id), (ProxmoxHost, host_id))

    def test_healthy_guest_runs_the_usual_command(self, app, monkeypatch):
        guest_id, host_id = _make_agent_guest(app, "_dp-ag-ok")
        try:
            job = _run_agent_job(app, monkeypatch, guest_id, "_dp-ag-ok", _FakeAgentClient)
            assert job.success is True
            assert _FakeAgentClient.last.stream_calls == [f"apt-get update && {apt_upgrade_command()}"]
            assert "[Disk" not in job.log
        finally:
            _cleanup(app, (Guest, guest_id), (ProxmoxHost, host_id))

    def test_failed_df_does_not_block_the_update(self, app, monkeypatch):
        guest_id, host_id = _make_agent_guest(app, "_dp-ag-nodf")

        class NoDf(_FakeAgentClient):
            df_result = (None, "Timeout waiting for command")

        try:
            job = _run_agent_job(app, monkeypatch, guest_id, "_dp-ag-nodf", NoDf)
            assert job.success is True
            assert len(NoDf.last.stream_calls) == 1
        finally:
            _cleanup(app, (Guest, guest_id), (ProxmoxHost, host_id))

    def test_disk_filling_mid_run_ends_with_a_summary(self, app, monkeypatch):
        guest_id, host_id = _make_agent_guest(app, "_dp-ag-enospc")

        class FillsUp(_FakeAgentClient):
            chunks = (ENOSPC_OUTPUT,)
            exit_code = 100

        try:
            job = _run_agent_job(app, monkeypatch, guest_id, "_dp-ag-enospc", FillsUp)
            assert job.success is False
            assert "apt exited with code 100." in job.log
            assert job.log.rstrip().splitlines()[-1].startswith("[Disk full] A filesystem on _dp-ag-enospc is full")
        finally:
            _cleanup(app, (Guest, guest_id), (ProxmoxHost, host_id))


# ---------------------------------------------------------------------------
# Scheduled apply path (core.scanner.apply_updates)
# ---------------------------------------------------------------------------

class _ScannerSSH:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def execute_sudo(self, cmd, timeout=None):
        self.calls.append(cmd)
        for substr, resp in self.responses:
            if substr in cmd:
                return resp
        return ("", "", 0)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _make_scanner_guest(app, name, connection_method="ssh", guest_type="ct"):
    from auth import credential_store

    with app.app_context():
        host = ProxmoxHost(name=f"_dp-pve-{name}", hostname=f"{name}.local", host_type="pve")
        cred = Credential(
            name=f"_dp-scred-{name}", username="root", auth_type="password",
            encrypted_value=credential_store.encrypt("test-only-passphrase"),
        )
        db.session.add_all([host, cred])
        db.session.commit()
        guest = Guest(
            name=name, vmid=9500 + len(name), guest_type=guest_type,
            proxmox_host_id=host.id, credential_id=cred.id,
            ip_address="10.0.0.9", connection_method=connection_method,
            status="updates-available",
        )
        db.session.add(guest)
        db.session.commit()
        db.session.add(UpdatePackage(
            guest_id=guest.id, package_name="curl",
            current_version="1.0", available_version="2.0", status="pending",
        ))
        db.session.commit()
        return guest.id


class TestScheduledApplySsh:
    def test_full_disk_runs_nothing_and_reports_why(self, app):
        guest_id = _make_scanner_guest(app, "dpsshfull")
        ssh = _ScannerSSH([(DISK_FREE_CMD, (DF_FULL, "", 0))])
        with app.app_context():
            guest = Guest.query.get(guest_id)
            with patch("core.scanner.SSHClient") as fake_cls:
                fake_cls.from_credential.return_value = ssh
                ok, err = apply_updates(guest)

            assert ok is False
            assert err.startswith("Not enough free disk space on dpsshfull")
            assert ssh.calls == [DISK_FREE_CMD]
            assert guest.updates[0].status == "pending"

    def test_healthy_guest_is_updated(self, app):
        guest_id = _make_scanner_guest(app, "dpsshok")
        ssh = _ScannerSSH([
            (DISK_FREE_CMD, (DF_HEALTHY, "", 0)),
            ("apt list --upgradable", ("Listing...\n", "", 0)),
        ])
        with app.app_context():
            guest = Guest.query.get(guest_id)
            with patch("core.scanner.SSHClient") as fake_cls, \
                 patch("core.scanner.check_reboot_required"):
                fake_cls.from_credential.return_value = ssh
                ok, _ = apply_updates(guest)

            assert ok is True
            assert ssh.calls[:3] == [DISK_FREE_CMD, "apt-get update -qq", apt_upgrade_command()]
            assert guest.updates[0].status == "applied"

    def test_disk_filling_mid_run_leads_the_error_with_a_summary(self, app):
        guest_id = _make_scanner_guest(app, "dpsshenospc")
        ssh = _ScannerSSH([
            (DISK_FREE_CMD, (DF_HEALTHY, "", 0)),
            ("apt-get upgrade", ("", ENOSPC_OUTPUT, 100)),
        ])
        with app.app_context():
            guest = Guest.query.get(guest_id)
            with patch("core.scanner.SSHClient") as fake_cls:
                fake_cls.from_credential.return_value = ssh
                ok, err = apply_updates(guest)

            assert ok is False
            first, rest = err.split("\n", 1)
            assert first.startswith("A filesystem on dpsshenospc is full")
            assert rest == ENOSPC_OUTPUT
            assert guest.updates[0].status == "pending"


class TestScheduledApplyAgent:
    def _client(self, guest, df_result):
        client = MagicMock()
        client.get_all_guests.return_value = [{"vmid": guest.vmid, "node": "pve1"}]
        client.exec_guest_agent.side_effect = (
            lambda node, vmid, command, timeout=120: df_result if command == DISK_FREE_CMD else ("Listing...\n", None)
        )
        return client

    def test_full_disk_runs_nothing_and_reports_why(self, app):
        guest_id = _make_scanner_guest(app, "dpagfull", connection_method="agent", guest_type="vm")
        with app.app_context():
            guest = Guest.query.get(guest_id)
            client = self._client(guest, (DF_FULL, None))
            with patch("core.scanner.ProxmoxClient", return_value=client):
                ok, err = apply_updates(guest)

            assert ok is False
            assert err.startswith("Not enough free disk space on dpagfull")
            assert not client.exec_guest_agent_streaming.called
            assert guest.updates[0].status == "pending"

    def test_healthy_guest_is_updated(self, app):
        guest_id = _make_scanner_guest(app, "dpagok", connection_method="agent", guest_type="vm")
        with app.app_context():
            guest = Guest.query.get(guest_id)
            client = self._client(guest, (DF_HEALTHY, None))
            client.exec_guest_agent_streaming.return_value = 0
            with patch("core.scanner.ProxmoxClient", return_value=client), \
                 patch("core.scanner.check_reboot_required"):
                ok, _ = apply_updates(guest)

            assert ok is True
            (call,) = client.exec_guest_agent_streaming.call_args_list
            assert call.args[2] == f"apt-get update -qq && {apt_upgrade_command()}"
            assert guest.updates[0].status == "applied"

    def test_disk_filling_mid_run_leads_the_error_with_a_summary(self, app):
        guest_id = _make_scanner_guest(app, "dpagenospc", connection_method="agent", guest_type="vm")
        with app.app_context():
            guest = Guest.query.get(guest_id)
            client = self._client(guest, (DF_HEALTHY, None))

            def _stream(node, vmid, command, callback, timeout=None, stop_fn=None):
                callback(ENOSPC_OUTPUT)
                return 100

            client.exec_guest_agent_streaming.side_effect = _stream
            with patch("core.scanner.ProxmoxClient", return_value=client):
                ok, err = apply_updates(guest)

            assert ok is False
            assert err.startswith("A filesystem on dpagenospc is full")
            assert ENOSPC_OUTPUT in err
            assert guest.updates[0].status == "pending"
