"""Tests for the Mastodon "Apply Donate Link" patch job (apps/mastodon_patch.py + its routes)."""
import base64
import dataclasses
import importlib.util
import re
from unittest.mock import MagicMock, patch

import pytest

import apps.mastodon_patch as mp

_MEMINFO_OK = "MemTotal:       32862208 kB\nMemAvailable:   16384000 kB\n"
_MEMINFO_LOW = "MemTotal:       32862208 kB\nMemAvailable:    1024000 kB\n"


@pytest.fixture(autouse=True)
def _synchronous_gevent_spawn():
    """Run gevent-spawned jobs inline when gevent is installed (see test_mastodon_follow.py)."""
    if importlib.util.find_spec("gevent") is None:
        yield
        return

    def _run_now(fn, *args, **kwargs):
        fn(*args, **kwargs)
        return MagicMock()

    with patch("gevent.spawn", side_effect=_run_now):
        yield


class _ImmediateThread:
    """Stand-in for threading.Thread that runs the target synchronously on start()."""

    def __init__(self, target=None, daemon=None):
        self._target = target

    def start(self):
        if self._target:
            self._target()


class _FakeSSH:
    """SSH stub that names each command as a step and answers from ``results``.

    ``results`` maps a step name to (stdout, stderr, code); anything not listed
    succeeds with no output.  The default reverse-check fails, i.e. the patch
    is not applied yet.
    """

    def __init__(self, results=None, steps=None, commands=None):
        self.results = {"reverse-check": ("", "error: patch failed", 1), "meminfo": (_MEMINFO_OK, "", 0)}
        self.results.update(results or {})
        self.steps = steps if steps is not None else []
        self.commands = commands if commands is not None else []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    @staticmethod
    def _step(cmd):
        if "git apply --reverse --check -" in cmd:
            return "reverse-check"
        if "git apply --check -" in cmd:
            return "check"
        if "git apply --reverse -" in cmd:
            return "rollback"
        if "git apply -" in cmd:
            return "apply"
        if cmd == "cat /proc/meminfo":
            return "meminfo"
        if "assets:precompile" in cmd:
            return "precompile"
        if cmd == "systemctl restart mastodon-web":
            return "restart"
        return "other"

    def execute_sudo(self, cmd, timeout=120):
        step = self._step(cmd)
        self.steps.append(step)
        self.commands.append(cmd)
        return self.results.get(step, ("", "", 0))


def _guest(name="mastodon", guest_id=1, ip="10.0.0.5"):
    guest = MagicMock()
    guest.id = guest_id
    guest.name = name
    guest.ip_address = ip
    guest.credential = MagicMock()
    return guest


def _setup_settings(app, guest_id_2=""):
    from models import Setting
    with app.app_context():
        Setting.set("mastodon_guest_id", "1")
        Setting.set("mastodon_guest_id_2", guest_id_2)
        Setting.set("mastodon_user", "mastodon")
        Setting.set("mastodon_app_dir", "/home/mastodon/live")


def _run(app, ssh, guests=None):
    """Run the patch job against ``ssh``; ``guests`` maps guest id -> guest mock."""
    guests = guests or {1: _guest()}
    with app.app_context(), \
         patch.object(mp, "Guest") as MockGuest, \
         patch.object(mp.SSHClient, "from_credential", return_value=ssh):
        MockGuest.query.get.side_effect = lambda gid: guests.get(gid)
        return mp.run_mastodon_donate_patch()


class TestVendoredPatchFile:
    def test_patch_touches_only_the_navigation_panel_files(self):
        text = mp.DONATE_PATCH_PATH.read_text(encoding="utf-8")
        files = re.findall(r"^diff --git a/(\S+) b/\S+$", text, flags=re.MULTILINE)
        assert len(files) == 6
        assert all("/features/navigation_panel/" in f for f in files)
        assert {f.split("/")[2] for f in files} == {"flavours", "mastodon"}  # glitch + vanilla flavour
        # Every link the patch adds (one per file) points at the donation site and nowhere else.
        added_links = re.findall(r"^\+.*href='([^']+)'", text, flags=re.MULTILINE)
        assert added_links == ["https://donate.mstdn.ca"] * 6

    def test_patch_header_names_the_revision_the_code_reports(self):
        # The "does not apply" error quotes DONATE_PATCH_BASE; a remade patch must update both.
        header = mp.DONATE_PATCH_PATH.read_text(encoding="utf-8").split("diff --git", 1)[0]
        assert f"Made against {mp.DONATE_PATCH_BASE}." in " ".join(header.split())

    def test_payload_is_lf_only_base64_of_the_patch(self):
        decoded = base64.b64decode(mp._load_patch_b64())
        assert b"\r" not in decoded
        assert decoded == mp.DONATE_PATCH_PATH.read_bytes().replace(b"\r\n", b"\n")
        # Blank context lines are a single space; stripping them corrupts the hunks.
        assert b"\n \n" in decoded

    def test_crlf_checkout_is_normalised(self, tmp_path):
        crlf = tmp_path / "donate.patch"
        crlf.write_bytes(b"diff --git a/x b/x\r\n+line\r\n")
        with patch.object(mp, "DONATE_PATCH", dataclasses.replace(mp.DONATE_PATCH, path=crlf)):
            assert base64.b64decode(mp._load_patch_b64()) == b"diff --git a/x b/x\n+line\n"


class TestRunDonatePatch:
    def test_applies_builds_and_restarts(self, app):
        _setup_settings(app)
        ssh = _FakeSSH()
        ok, log = _run(app, ssh)

        assert ok is True
        assert ssh.steps == ["reverse-check", "check", "meminfo", "apply", "precompile", "restart"]
        assert "Done" in log

        apply_cmd = ssh.commands[ssh.steps.index("apply")]
        assert "| base64 -d | su - mastodon -c 'cd /home/mastodon/live && git apply -'" in apply_cmd
        encoded = re.search(r"printf '%s' '([A-Za-z0-9+/=]+)'", apply_cmd).group(1)
        assert base64.b64decode(encoded) == mp.DONATE_PATCH_PATH.read_bytes().replace(b"\r\n", b"\n")

        precompile_cmd = ssh.commands[ssh.steps.index("precompile")]
        assert "su - mastodon -c" in precompile_cmd
        assert ".rbenv/shims" in precompile_cmd
        assert "cd /home/mastodon/live && RAILS_ENV=production bundle exec rails assets:precompile" in precompile_cmd

    def test_already_applied_changes_nothing(self, app):
        _setup_settings(app)
        ssh = _FakeSSH({"reverse-check": ("", "", 0)})
        ok, log = _run(app, ssh)

        assert ok is True
        assert ssh.steps == ["reverse-check"]
        assert "already applied" in log

    def test_patch_that_does_not_apply_is_refused(self, app):
        _setup_settings(app)
        ssh = _FakeSSH({"check": ("", "error: patch failed: app/javascript/mastodon/x.tsx:10", 1)})
        ok, log = _run(app, ssh)

        assert ok is False
        assert ssh.steps == ["reverse-check", "check"]
        assert "error: patch failed" in log
        assert "does not apply cleanly" in log
        assert f"made against {mp.DONATE_PATCH_BASE}" in log
        assert "Nothing was changed" in log

    def test_low_memory_aborts_before_touching_the_tree(self, app):
        _setup_settings(app)
        ssh = _FakeSSH({"meminfo": (_MEMINFO_LOW, "", 0)})
        ok, log = _run(app, ssh)

        assert ok is False
        assert ssh.steps == ["reverse-check", "check", "meminfo"]
        assert "[FAIL]" in log
        assert "nothing was changed" in log

    def test_failed_asset_build_rolls_the_patch_back(self, app):
        _setup_settings(app)
        ssh = _FakeSSH({"precompile": ("", "Killed", 137)})
        ok, log = _run(app, ssh)

        assert ok is False
        assert ssh.steps == ["reverse-check", "check", "meminfo", "apply", "precompile", "rollback"]
        assert "asset precompilation failed (exit 137)" in log
        assert "rolled back" in log

    def test_failed_rollback_says_the_patch_is_still_applied(self, app):
        _setup_settings(app)
        ssh = _FakeSSH({"precompile": ("", "boom", 1), "rollback": ("", "error: patch failed", 1)})
        ok, log = _run(app, ssh)

        assert ok is False
        assert "could not roll the patch back" in log
        assert "still applied" in log

    def test_failed_restart_is_reported(self, app):
        _setup_settings(app)
        ssh = _FakeSSH({"restart": ("", "Job for mastodon-web.service failed", 1)})
        ok, log = _run(app, ssh)

        assert ok is False
        assert "rollback" not in ssh.steps  # the build is good; only the restart is owed
        assert "did not restart" in log

    def test_connection_drop_during_build_rolls_back(self, app):
        _setup_settings(app)
        steps = []

        class _Dropping(_FakeSSH):
            def execute_sudo(self, cmd, timeout=120):
                if self._step(cmd) == "precompile":
                    self.steps.append("precompile")
                    raise OSError("connection reset")
                return super().execute_sudo(cmd, timeout)

        ok, log = _run(app, _Dropping(steps=steps))

        assert ok is False
        assert steps == ["reverse-check", "check", "meminfo", "apply", "precompile", "rollback"]
        assert "SSH ERROR: connection reset" in log

    def test_second_guest_is_patched_too(self, app):
        _setup_settings(app, guest_id_2="2")
        ssh = _FakeSSH()
        ok, log = _run(app, ssh, guests={1: _guest(), 2: _guest("mastodon-2", 2, "10.0.0.6")})

        assert ok is True
        assert ssh.steps == ["reverse-check", "check", "meminfo", "apply", "precompile", "restart"] * 2
        assert "=== Donate link patch: mastodon-2 ===" in log
        assert "[VM2] Patch applied." in log

    def test_second_guest_is_left_alone_when_the_primary_fails(self, app):
        _setup_settings(app, guest_id_2="2")
        ssh = _FakeSSH({"check": ("", "error: patch failed", 1)})
        ok, log = _run(app, ssh, guests={1: _guest(), 2: _guest("mastodon-2", 2, "10.0.0.6")})

        assert ok is False
        assert ssh.steps == ["reverse-check", "check"]
        assert "mastodon-2" not in log

    def test_same_guest_configured_twice_is_patched_once(self, app):
        _setup_settings(app, guest_id_2="1")
        ssh = _FakeSSH()
        ok, _ = _run(app, ssh)

        assert ok is True
        assert ssh.steps.count("apply") == 1

    def test_unsafe_app_dir_never_reaches_a_shell(self, app):
        from models import Setting
        _setup_settings(app)
        with app.app_context():
            Setting.set("mastodon_app_dir", "/home/mastodon/live; rm -rf /")
        ssh = _FakeSSH()
        try:
            ok, log = _run(app, ssh)
        finally:
            _setup_settings(app)

        assert ok is False
        assert ssh.steps == []
        assert "ERROR" in log

    def test_guest_without_ip_fails_cleanly(self, app):
        _setup_settings(app)
        ssh = _FakeSSH()
        ok, log = _run(app, ssh, guests={1: _guest(ip=None)})

        assert ok is False
        assert ssh.steps == []
        assert "no IP address" in log

    def test_no_guest_configured(self, app):
        from models import Setting
        _setup_settings(app)
        with app.app_context():
            Setting.set("mastodon_guest_id", "")
        try:
            ok, log = _run(app, _FakeSSH())
        finally:
            _setup_settings(app)

        assert ok is False
        assert "not configured" in log


def _reset_job(rm):
    rm._donate_patch_job.update({"running": False, "success": None, "log": []})


class TestDonatePatchRoutes:
    def test_start_runs_job_and_releases_the_upgrade_lock(self, app, auth_client):
        import routes.mastodon as rm
        from apps.utils import acquire_upgrade_lock, release_upgrade_lock
        _setup_settings(app)
        _reset_job(rm)

        def _fake_run(log_callback=None):
            log_callback("=== Donate link patch: mastodon ===")
            log_callback("Patch applied.")
            return True, ""

        with patch.object(rm._threading, "Thread", _ImmediateThread), \
             patch("apps.mastodon_patch.run_mastodon_donate_patch", side_effect=_fake_run):
            resp = auth_client.post("/mastodon/donate-patch")

        assert resp.status_code == 200
        assert resp.get_json() == {"started": True}
        assert rm._donate_patch_job["running"] is False
        assert rm._donate_patch_job["success"] is True

        status = auth_client.get("/mastodon/donate-patch/status").get_json()
        assert status == {
            "running": False,
            "success": True,
            "log": "=== Donate link patch: mastodon ===\nPatch applied.",
        }

        # The lock must be free again, or the next upgrade would be refused.
        assert acquire_upgrade_lock("mastodon") is True
        release_upgrade_lock("mastodon")

    def test_run_is_audited_with_who_started_it(self, app, auth_client):
        import routes.mastodon as rm
        from models import AuditLog
        _setup_settings(app)
        _reset_job(rm)

        with patch.object(rm._threading, "Thread", _ImmediateThread), \
             patch("apps.mastodon_patch.run_mastodon_donate_patch", return_value=(False, "")):
            auth_client.post("/mastodon/donate-patch")

        with app.app_context():
            entry = AuditLog.query.filter_by(action="mastodon_donate_patch").order_by(AuditLog.id.desc()).first()
            assert entry is not None
            assert entry.details == {"ok": False, "started_by": "admin"}

    def test_crash_in_job_marks_failure_and_releases_the_lock(self, app, auth_client):
        import routes.mastodon as rm
        from apps.utils import acquire_upgrade_lock, release_upgrade_lock
        _setup_settings(app)
        _reset_job(rm)

        with patch.object(rm._threading, "Thread", _ImmediateThread), \
             patch("apps.mastodon_patch.run_mastodon_donate_patch", side_effect=RuntimeError("boom")):
            resp = auth_client.post("/mastodon/donate-patch")

        assert resp.status_code == 200
        assert rm._donate_patch_job["success"] is False
        assert rm._donate_patch_job["running"] is False
        assert "FATAL ERROR: boom" in rm._donate_patch_job["log"]
        assert acquire_upgrade_lock("mastodon") is True
        release_upgrade_lock("mastodon")

    def test_refused_while_an_upgrade_holds_the_lock(self, app, auth_client):
        import routes.mastodon as rm
        from apps.utils import acquire_upgrade_lock, release_upgrade_lock
        _setup_settings(app)
        _reset_job(rm)

        assert acquire_upgrade_lock("mastodon") is True
        try:
            with patch("apps.mastodon_patch.run_mastodon_donate_patch") as mock_run:
                resp = auth_client.post("/mastodon/donate-patch")
        finally:
            release_upgrade_lock("mastodon")

        assert resp.status_code == 409
        assert "already in progress" in resp.get_json()["error"]
        mock_run.assert_not_called()
        assert rm._donate_patch_job["running"] is False

    def test_no_guest_configured_returns_400(self, app, auth_client):
        import routes.mastodon as rm
        from apps.utils import acquire_upgrade_lock, release_upgrade_lock
        from models import Setting
        _reset_job(rm)
        with app.app_context():
            Setting.set("mastodon_guest_id", "")
        try:
            resp = auth_client.post("/mastodon/donate-patch")
        finally:
            _setup_settings(app)

        assert resp.status_code == 400
        assert rm._donate_patch_job["running"] is False
        assert acquire_upgrade_lock("mastodon") is True  # the lock was never taken
        release_upgrade_lock("mastodon")

    def test_requires_login(self, app, client):
        resp = client.post("/mastodon/donate-patch")
        assert resp.status_code in (302, 401)

    def test_page_shows_the_button_and_modal(self, app, auth_client):
        _setup_settings(app)
        resp = auth_client.get("/mastodon/upgrade")
        assert resp.status_code == 200
        assert b'id="donatePatchBtn"' in resp.data
        assert b'id="donatePatchModal"' in resp.data
        assert b"startDonatePatch()" in resp.data

    def test_button_hidden_until_a_guest_is_configured(self, app, auth_client):
        from models import Setting
        with app.app_context():
            Setting.set("mastodon_guest_id", "")
        try:
            resp = auth_client.get("/mastodon/upgrade")
        finally:
            _setup_settings(app)
        assert resp.status_code == 200
        assert b'id="donatePatchBtn"' not in resp.data
