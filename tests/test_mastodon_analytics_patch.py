"""Tests for the Mastodon "Apply Web Analytics" patch job (apps/mastodon_patch.py + its routes).

The patch adds Cloudflare's Web Analytics beacon to the Mastodon layout and allows
its hosts in the Content-Security-Policy.  Unlike the Donate link patch it needs no
asset build; instead the run checks that Mastodon still boots before restarting it.
"""
import base64
import re
from unittest.mock import patch

import apps.mastodon_patch as mp
from tests.test_mastodon_donate_patch import (
    _MEMINFO_LOW,
    _FakeSSH,
    _guest,
    _ImmediateThread,
    _setup_settings,
    _synchronous_gevent_spawn,  # noqa: F401 - autouse fixture, shared with the Donate patch tests
)

LAYOUT = "app/views/layouts/application.html.haml"
CSP_INITIALIZER = "config/initializers/content_security_policy.rb"
SCRIPT_HOST = "https://static.cloudflareinsights.com"
REPORT_HOST = "https://cloudflareinsights.com"

_CSP_BASE = (
    "base-uri 'none'; default-src 'none'; "
    "connect-src 'self' data: blob: https://mstdn.ca wss://api.mstdn.ca{connect}; "
    "script-src 'self' https://mstdn.ca 'wasm-unsafe-eval'{script}; frame-src 'self' https:\n"
)
_CSP_PATCHED = _CSP_BASE.format(connect=f" {REPORT_HOST}", script=f" {SCRIPT_HOST}")
_CSP_UNPATCHED = _CSP_BASE.format(connect="", script="")
# A look-alike host must not pass for the real one.
_CSP_LOOKALIKE = _CSP_BASE.format(connect=f" {REPORT_HOST}.evil.example", script=f" {SCRIPT_HOST}.evil.example")


class _AnalyticsSSH(_FakeSSH):
    """The Donate tests' SSH stub, plus the boot check this patch runs instead of an asset build."""

    def __init__(self, results=None, steps=None, commands=None):
        merged = {"boot-check": (_CSP_PATCHED, "", 0)}
        merged.update(results or {})
        super().__init__(merged, steps, commands)

    @staticmethod
    def _step(cmd):
        if "rails runner" in cmd:
            return "boot-check"
        return _FakeSSH._step(cmd)


def _run(app, ssh, guests=None):
    guests = guests or {1: _guest()}
    with app.app_context(), \
         patch.object(mp, "Guest") as MockGuest, \
         patch.object(mp.SSHClient, "from_credential", return_value=ssh):
        MockGuest.query.get.side_effect = lambda gid: guests.get(gid)
        return mp.run_mastodon_analytics_patch()


def _patch_text():
    return mp.ANALYTICS_PATCH.path.read_text(encoding="utf-8")


def _changed_lines(sign):
    """Lines the patch adds ("+") or removes ("-"), without the diff marker."""
    marker = re.escape(sign)
    return [m.group(1) for m in re.finditer(rf"^{marker}(?!{marker}{marker} )(.*)$", _patch_text(), flags=re.MULTILINE)]


class TestVendoredPatchFile:
    def test_patch_touches_only_the_layout_and_the_csp_initializer(self):
        files = re.findall(r"^diff --git a/(\S+) b/\S+$", _patch_text(), flags=re.MULTILINE)
        assert files == [LAYOUT, CSP_INITIALIZER]

    def test_layout_gains_exactly_one_beacon_script(self):
        scripts = [line.strip() for line in _changed_lines("+") if "%script" in line]
        assert len(scripts) == 1
        assert f"src: '{SCRIPT_HOST}/beacon.min.js'" in scripts[0]
        assert "type: 'module'" in scripts[0]
        # The site token is the 32-hex value Cloudflare issues, and nothing else rides in the JSON.
        assert re.search(r"""'data-cf-beacon': '\{"token": "[0-9a-f]{32}"\}'""", scripts[0])

    def test_nothing_is_loaded_from_any_other_host(self):
        urls = set(re.findall(r"https?://[^'\"\s,]+", "\n".join(_changed_lines("+"))))
        assert urls == {f"{SCRIPT_HOST}/beacon.min.js", SCRIPT_HOST, REPORT_HOST}

    def test_csp_change_only_appends_the_two_hosts(self):
        removed = _changed_lines("-")
        added = [line for line in _changed_lines("+") if line.lstrip().startswith("p.")]
        assert [line.split()[0] for line in removed] == ["p.connect_src", "p.script_src"]
        assert added == [f"{removed[0]}, '{REPORT_HOST}'", f"{removed[1]}, '{SCRIPT_HOST}'"]

    def test_patch_header_names_the_revision_the_code_reports(self):
        header = _patch_text().split("diff --git", 1)[0]
        assert f"Made against {mp.ANALYTICS_PATCH.base}." in " ".join(header.split())

    def test_payload_is_lf_only_base64_of_the_patch(self):
        decoded = base64.b64decode(mp._load_patch_b64(mp.ANALYTICS_PATCH))
        assert b"\r" not in decoded
        assert decoded == mp.ANALYTICS_PATCH.path.read_bytes().replace(b"\r\n", b"\n")
        assert b"\n \n" in decoded  # blank context lines survive

    def test_it_is_carried_across_upgrades_with_the_donate_patch(self):
        assert mp._upgrade_patches() == (mp.DONATE_PATCH, mp.ANALYTICS_PATCH)
        assert mp.ANALYTICS_PATCH.rebuild_assets is False
        assert mp.ANALYTICS_PATCH.csp_must_include == (SCRIPT_HOST, REPORT_HOST)


class TestRunAnalyticsPatch:
    def test_applies_checks_the_boot_and_restarts_without_an_asset_build(self, app):
        _setup_settings(app)
        ssh = _AnalyticsSSH()
        ok, log = _run(app, ssh)

        assert ok is True
        assert ssh.steps == ["reverse-check", "check", "meminfo", "apply", "boot-check", "restart"]
        assert "=== Cloudflare Web Analytics patch: mastodon ===" in log
        assert "Done — Cloudflare Web Analytics is in place." in log

        apply_cmd = ssh.commands[ssh.steps.index("apply")]
        encoded = re.search(r"printf '%s' '([A-Za-z0-9+/=]+)'", apply_cmd).group(1)
        assert base64.b64decode(encoded) == mp.ANALYTICS_PATCH.path.read_bytes().replace(b"\r\n", b"\n")

        boot_cmd = ssh.commands[ssh.steps.index("boot-check")]
        assert boot_cmd.startswith("su - mastodon -c '")
        assert ".rbenv/shims" in boot_cmd
        assert ('cd /home/mastodon/live && RAILS_ENV=production bundle exec rails runner '
                '"puts Rails.application.config.content_security_policy.build"\'') in boot_cmd

    def test_boot_check_snippet_is_safe_inside_the_shell_quoting(self):
        # It sits inside su -c '... "<snippet>"': a quote or a $ would break out of it.
        assert not set(mp._BOOT_CHECK_RUBY) & set("'\"$`\\")

    def test_already_applied_changes_nothing(self, app):
        _setup_settings(app)
        ssh = _AnalyticsSSH({"reverse-check": ("", "", 0)})
        ok, log = _run(app, ssh)

        assert ok is True
        assert ssh.steps == ["reverse-check"]
        assert "The Cloudflare Web Analytics patch is already applied" in log

    def test_patch_that_does_not_apply_is_refused(self, app):
        _setup_settings(app)
        ssh = _AnalyticsSSH({"check": ("", f"error: patch failed: {CSP_INITIALIZER}:33", 1)})
        ok, log = _run(app, ssh)

        assert ok is False
        assert ssh.steps == ["reverse-check", "check"]
        assert "does not apply cleanly" in log
        assert f"made against {mp.ANALYTICS_PATCH.base}" in log
        assert "layout and Content-Security-Policy files have probably changed upstream" in log
        assert "Nothing was changed" in log

    def test_low_memory_aborts_before_touching_the_tree(self, app):
        _setup_settings(app)
        ssh = _AnalyticsSSH({"meminfo": (_MEMINFO_LOW, "", 0)})
        ok, log = _run(app, ssh)

        assert ok is False
        assert ssh.steps == ["reverse-check", "check", "meminfo"]
        assert "nothing was changed" in log

    def test_failed_boot_rolls_back_and_never_restarts(self, app):
        _setup_settings(app)
        ssh = _AnalyticsSSH({"boot-check": ("", "content_security_policy.rb:34: syntax error", 1)})
        ok, log = _run(app, ssh)

        assert ok is False
        assert ssh.steps == ["reverse-check", "check", "meminfo", "apply", "boot-check", "rollback"]
        assert "syntax error" in log
        assert "Mastodon does not boot with the patch applied (exit 1)" in log
        assert "rolled back" in log

    def test_boot_without_the_hosts_in_the_csp_rolls_back(self, app):
        _setup_settings(app)
        ssh = _AnalyticsSSH({"boot-check": (_CSP_UNPATCHED, "", 0)})
        ok, log = _run(app, ssh)

        assert ok is False
        assert ssh.steps[-2:] == ["boot-check", "rollback"]
        assert f"does not allow {SCRIPT_HOST}, {REPORT_HOST}" in log

    def test_lookalike_host_in_the_csp_does_not_pass(self, app):
        _setup_settings(app)
        ssh = _AnalyticsSSH({"boot-check": (_CSP_LOOKALIKE, "", 0)})
        ok, _log = _run(app, ssh)

        assert ok is False
        assert "restart" not in ssh.steps

    def test_failed_rollback_says_the_running_site_is_unaffected(self, app):
        _setup_settings(app)
        ssh = _AnalyticsSSH({"boot-check": ("", "boom", 1), "rollback": ("", "error: patch failed", 1)})
        ok, log = _run(app, ssh)

        assert ok is False
        assert "could not roll the patch back" in log
        assert "mastodon-web was not restarted, so the running site is unaffected" in log
        assert "assets" not in log

    def test_failed_restart_is_reported(self, app):
        _setup_settings(app)
        ssh = _AnalyticsSSH({"restart": ("", "Job for mastodon-web.service failed", 1)})
        ok, log = _run(app, ssh)

        assert ok is False
        assert "rollback" not in ssh.steps  # the patch is good; only the restart is owed
        assert "Mastodon boots with it, but mastodon-web did not restart" in log

    def test_connection_drop_during_the_boot_check_rolls_back(self, app):
        _setup_settings(app)
        steps = []

        class _Dropping(_AnalyticsSSH):
            def execute_sudo(self, cmd, timeout=120):
                if self._step(cmd) == "boot-check":
                    self.steps.append("boot-check")
                    raise OSError("connection reset")
                return super().execute_sudo(cmd, timeout)

        ok, log = _run(app, _Dropping(steps=steps))

        assert ok is False
        assert steps == ["reverse-check", "check", "meminfo", "apply", "boot-check", "rollback"]
        assert "SSH ERROR: connection reset" in log

    def test_second_guest_is_patched_too(self, app):
        _setup_settings(app, guest_id_2="2")
        ssh = _AnalyticsSSH()
        ok, log = _run(app, ssh, guests={1: _guest(), 2: _guest("mastodon-2", 2, "10.0.0.6")})

        assert ok is True
        assert ssh.steps == ["reverse-check", "check", "meminfo", "apply", "boot-check", "restart"] * 2
        assert "=== Cloudflare Web Analytics patch: mastodon-2 ===" in log
        assert "[VM2] Patch applied." in log

    def test_second_guest_is_left_alone_when_the_primary_fails(self, app):
        _setup_settings(app, guest_id_2="2")
        ssh = _AnalyticsSSH({"boot-check": ("", "boom", 1)})
        ok, log = _run(app, ssh, guests={1: _guest(), 2: _guest("mastodon-2", 2, "10.0.0.6")})

        assert ok is False
        assert ssh.steps.count("apply") == 1
        assert "mastodon-2" not in log

    def test_no_guest_configured(self, app):
        from models import Setting
        _setup_settings(app)
        with app.app_context():
            Setting.set("mastodon_guest_id", "")
        try:
            ok, log = _run(app, _AnalyticsSSH())
        finally:
            _setup_settings(app)

        assert ok is False
        assert "not configured" in log


def _reset_jobs(rm):
    for job in (rm._analytics_patch_job, rm._donate_patch_job):
        job.update({"running": False, "success": None, "log": []})


class TestAnalyticsPatchRoutes:
    def test_start_runs_job_and_releases_the_upgrade_lock(self, app, auth_client):
        import routes.mastodon as rm
        from apps.utils import acquire_upgrade_lock, release_upgrade_lock
        _setup_settings(app)
        _reset_jobs(rm)

        def _fake_run(log_callback=None):
            log_callback("=== Cloudflare Web Analytics patch: mastodon ===")
            log_callback("Patch applied.")
            return True, ""

        with patch.object(rm._threading, "Thread", _ImmediateThread), \
             patch("apps.mastodon_patch.run_mastodon_analytics_patch", side_effect=_fake_run), \
             patch("apps.mastodon_patch.run_mastodon_donate_patch") as donate_run:
            resp = auth_client.post("/mastodon/analytics-patch")

        assert resp.status_code == 200
        assert resp.get_json() == {"started": True}
        donate_run.assert_not_called()

        status = auth_client.get("/mastodon/analytics-patch/status").get_json()
        assert status == {
            "running": False,
            "success": True,
            "log": "=== Cloudflare Web Analytics patch: mastodon ===\nPatch applied.",
        }
        # The two jobs keep separate logs.
        assert auth_client.get("/mastodon/donate-patch/status").get_json()["log"] == ""

        assert acquire_upgrade_lock("mastodon") is True
        release_upgrade_lock("mastodon")

    def test_run_is_audited_with_who_started_it(self, app, auth_client):
        import routes.mastodon as rm
        from models import AuditLog
        _setup_settings(app)
        _reset_jobs(rm)

        with patch.object(rm._threading, "Thread", _ImmediateThread), \
             patch("apps.mastodon_patch.run_mastodon_analytics_patch", return_value=(True, "")):
            auth_client.post("/mastodon/analytics-patch")

        with app.app_context():
            entry = AuditLog.query.filter_by(action="mastodon_analytics_patch").order_by(AuditLog.id.desc()).first()
            assert entry is not None
            assert entry.details == {"ok": True, "started_by": "admin"}

    def test_crash_in_job_marks_failure_and_releases_the_lock(self, app, auth_client):
        import routes.mastodon as rm
        from apps.utils import acquire_upgrade_lock, release_upgrade_lock
        _setup_settings(app)
        _reset_jobs(rm)

        with patch.object(rm._threading, "Thread", _ImmediateThread), \
             patch("apps.mastodon_patch.run_mastodon_analytics_patch", side_effect=RuntimeError("boom")):
            resp = auth_client.post("/mastodon/analytics-patch")

        assert resp.status_code == 200
        assert rm._analytics_patch_job["success"] is False
        assert "FATAL ERROR: boom" in rm._analytics_patch_job["log"]
        assert acquire_upgrade_lock("mastodon") is True
        release_upgrade_lock("mastodon")

    def test_refused_while_an_upgrade_holds_the_lock(self, app, auth_client):
        import routes.mastodon as rm
        from apps.utils import acquire_upgrade_lock, release_upgrade_lock
        _setup_settings(app)
        _reset_jobs(rm)

        assert acquire_upgrade_lock("mastodon") is True
        try:
            with patch("apps.mastodon_patch.run_mastodon_analytics_patch") as mock_run:
                resp = auth_client.post("/mastodon/analytics-patch")
        finally:
            release_upgrade_lock("mastodon")

        assert resp.status_code == 409
        assert "already in progress" in resp.get_json()["error"]
        mock_run.assert_not_called()
        assert rm._analytics_patch_job["running"] is False

    def test_no_guest_configured_returns_400(self, app, auth_client):
        from models import Setting
        with app.app_context():
            Setting.set("mastodon_guest_id", "")
        try:
            resp = auth_client.post("/mastodon/analytics-patch")
        finally:
            _setup_settings(app)

        assert resp.status_code == 400

    def test_requires_login(self, app, client):
        resp = client.post("/mastodon/analytics-patch")
        assert resp.status_code in (302, 401)

    def test_page_shows_the_button_and_modal(self, app, auth_client):
        _setup_settings(app)
        html = auth_client.get("/mastodon/upgrade").get_data(as_text=True)
        for needle in ('id="analyticsPatchBtn"', 'id="analyticsPatchModal"', 'id="analyticsPatchLog"',
                       "startAnalyticsPatch()", "_patchJob('analyticsPatch', '/mastodon/analytics-patch'"):
            assert needle in html
        # The Donate link button keeps working off the same script.
        assert "_patchJob('donatePatch', '/mastodon/donate-patch'" in html

    def test_button_hidden_until_a_guest_is_configured(self, app, auth_client):
        from models import Setting
        with app.app_context():
            Setting.set("mastodon_guest_id", "")
        try:
            resp = auth_client.get("/mastodon/upgrade")
        finally:
            _setup_settings(app)
        assert b'id="analyticsPatchBtn"' not in resp.data
