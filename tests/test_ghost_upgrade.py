"""Tests for Ghost upgrade permission remediation.

The Ghost updater fixes file permissions both *before* and *after* ``ghost
update``: the update unpacks a new ``versions/<v>`` tree and runs migrations,
which can leave ``content/`` owned by root and make Ghost hit ``EACCES`` at
runtime (FM1 in the remediation runbook).  These tests pin that behaviour so a
future refactor can't silently drop the post-update pass.
"""
from unittest.mock import MagicMock, patch

import pytest

from apps.ghost import (
    _PERMS_FIX_TIMEOUT,
    _check_ghost_db_engine,
    _check_ghost_http,
    _ensure_ghost_db_privileges,
    _ensure_node_compatible,
    _fix_ghost_permissions,
    _ghost_service_name,
    _log_ghost_cli_debug,
    _node_satisfies,
    _node_target_major,
    _preflight_nginx_reload,
    _recover_after_failed_update,
    _report_ghost_state,
    _resolve_ghost_http_target,
    _resolve_ghost_service_user,
    _resolve_guest_binary,
    _stop_stale_permission_sweeps,
    run_ghost_preflight,
    run_ghost_upgrade,
)


@pytest.fixture(autouse=True)
def _no_npm_lookup(monkeypatch):
    """run_ghost_upgrade asks npm for the target release's Node range; keep
    the suite offline and deterministic.  Tests that need a range override."""
    monkeypatch.setattr("apps.ghost._fetch_ghost_node_range", lambda version: None)


class FakeSSH:
    """Mock SSHClient: matches command substrings to canned (stdout, stderr, code).

    Mirrors the harness in test_mastodon_remediation.py.  The first substring
    contained in the command wins; unmatched commands return ("", "", 0).
    Doubles as its own context manager so it can stand in for the object
    returned by SSHClient.from_credential(...).
    """

    def __init__(self, responses=None):
        self.responses = responses or []
        self.calls = []

    def execute_sudo(self, cmd, timeout=None):
        self.calls.append(cmd)
        for substr, resp in self.responses:
            if substr in cmd:
                return resp
        return ("", "", 0)

    def ran(self, substr):
        return any(substr in c for c in self.calls)

    def index_of(self, substr):
        for i, c in enumerate(self.calls):
            if substr in c:
                return i
        return -1

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _collect_log():
    lines = []
    return lines, lines.append


class TestFixGhostPermissions:
    def test_chowns_to_user_and_normalises_modes(self):
        logs, log = _collect_log()
        ssh = FakeSSH()
        assert _fix_ghost_permissions(ssh, "/opt/ghost", "ghost_user", log) is True
        cmd = ssh.calls[0]
        assert cmd.startswith("cd /opt/ghost && ")
        assert "! -user ghost_user -exec chown ghost_user: {} +" in cmd
        assert "-type f ! -perm 664 -exec chmod 664 {} +" in cmd
        assert "-type d ! -perm 775 -exec chmod 775 {} +" in cmd

    def test_prunes_versions_trees_instead_of_filtering_them(self):
        # ``! -path`` still descends into every versions/*/node_modules and
        # ``chown -R`` walked them all; on a host with several installed
        # releases that pushed the sweep past ten minutes.
        logs, log = _collect_log()
        ssh = FakeSSH()
        _fix_ghost_permissions(ssh, "/opt/ghost", "ghost_user", log)
        cmd = ssh.calls[0]
        assert '-path "./versions/*" -prune -o' in cmd
        assert "! -path" not in cmd
        assert "chown -R" not in cmd

    def test_sweep_is_killed_on_the_guest_not_abandoned(self):
        # A client-side timeout closes the channel but sshd leaves the remote
        # find/chown running; the guest's own ``timeout`` must own the budget
        # and the channel budget must outlast it.
        logs, log = _collect_log()
        ssh = FakeSSH()
        seen = {}

        def _execute_sudo(cmd, timeout=None):
            seen["timeout"] = timeout
            seen["cmd"] = cmd
            return ("", "", 0)

        ssh.execute_sudo = _execute_sudo
        _fix_ghost_permissions(ssh, "/opt/ghost", "ghost_user", log)
        assert f"timeout -k 10 {_PERMS_FIX_TIMEOUT} " in seen["cmd"]
        assert seen["timeout"] > _PERMS_FIX_TIMEOUT
        assert _PERMS_FIX_TIMEOUT >= 600

    def test_returns_false_and_warns_on_nonzero(self):
        logs, log = _collect_log()
        ssh = FakeSSH([("chown ghost_user:", ("", "Operation not permitted", 1))])
        assert _fix_ghost_permissions(ssh, "/opt/ghost", "ghost_user", log) is False
        assert any("WARNING" in line for line in logs)

    def test_guest_timeout_exit_is_reported_as_killed(self):
        logs, log = _collect_log()
        ssh = FakeSSH([("chown ghost_user:", ("", "", 124))])
        assert _fix_ghost_permissions(ssh, "/opt/ghost", "ghost_user", log) is False
        assert any("killed after" in line for line in logs), logs

    def test_hands_content_to_the_service_account(self):
        # ghost-cli's linux-user layout: install owned by the CLI user,
        # content/ by the account the unit runs as.  Chowning content/ to
        # the CLI user made ghost-cli refuse to stop/start the service
        # ("Systemd process manager has not been set up or is corrupted")
        # and made Ghost crash-loop on EACCES writing content/logs.
        logs, log = _collect_log()
        ssh = FakeSSH()
        _fix_ghost_permissions(ssh, "/opt/ghost", "ghost_user", log, service_user="ghost")
        cmd = ssh.calls[0]
        assert "chown ghost_user: {} +" in cmd
        assert cmd.index("chown ghost_user: {} +") < cmd.index("find ./content ! -user ghost -exec chown ghost: {} +")

    def test_no_content_chown_when_service_account_is_the_cli_user(self):
        logs, log = _collect_log()
        ssh = FakeSSH()
        _fix_ghost_permissions(ssh, "/opt/ghost", "ghost_user", log, service_user="ghost_user")
        assert "./content" not in ssh.calls[0]


class TestStopStalePermissionSweeps:
    def test_kills_only_the_old_sweep_command_shapes(self):
        logs, log = _collect_log()
        ssh = FakeSSH([("pgrep", ("2\n", "", 0))])
        _stop_stale_permission_sweeps(ssh, "/opt/ghost", log)
        cmd = ssh.calls[0]
        assert "pkill -f -- '^find /opt/ghost ! -path'" in cmd
        assert "pkill -f -- '^chown -R [A-Za-z0-9_.-]*: /opt/ghost'" in cmd
        assert any("Stopped 2 stale" in line for line in logs), logs

    def test_silent_when_nothing_was_running(self):
        logs, log = _collect_log()
        ssh = FakeSSH([("pgrep", ("0\n", "", 0))])
        _stop_stale_permission_sweeps(ssh, "/opt/ghost", log)
        assert logs == []


class TestResolveGhostServiceUser:
    UNIT = "ghost_news-mstdn-ca"

    def test_numeric_uid_is_resolved_to_a_name(self):
        # news.mstdn.ca's unit carries User=1000
        ssh = FakeSSH([
            ("systemctl show -p User", ("1000\n", "", 0)),
            ("getent passwd 1000", ("ghost\n", "", 0)),
        ])
        assert _resolve_ghost_service_user(ssh, self.UNIT) == "ghost"

    def test_named_user_is_used_directly(self):
        ssh = FakeSSH([("systemctl show -p User", ("ghost\n", "", 0))])
        assert _resolve_ghost_service_user(ssh, self.UNIT) == "ghost"
        assert not ssh.ran("getent")

    def test_falls_back_to_ghost_account_when_unit_has_no_user(self):
        ssh = FakeSSH([
            ("systemctl show -p User", ("", "", 0)),
            ("id -un ghost", ("ghost\n", "", 0)),
        ])
        assert _resolve_ghost_service_user(ssh, self.UNIT) == "ghost"

    def test_none_when_nothing_is_known(self):
        ssh = FakeSSH([
            ("systemctl show -p User", ("", "", 0)),
            ("id -un ghost", ("", "id: 'ghost': no such user", 1)),
        ])
        assert _resolve_ghost_service_user(ssh, self.UNIT) is None

    def test_rejects_unsafe_values(self):
        ssh = FakeSSH([
            ("systemctl show -p User", ("ghost; rm -rf /\n", "", 0)),
            ("id -un ghost", ("", "", 1)),
        ])
        assert _resolve_ghost_service_user(ssh, self.UNIT) is None


class TestResolveGuestBinary:
    def test_uses_path_reported_by_guest(self):
        ssh = FakeSSH([("command -v nginx", ("/usr/sbin/nginx\n", "", 0))])
        assert _resolve_guest_binary(ssh, "nginx", "/opt/nginx") == "/usr/sbin/nginx"

    def test_falls_back_to_default_when_guest_prints_nothing(self):
        ssh = FakeSSH([("command -v nginx", ("", "", 1))])
        assert _resolve_guest_binary(ssh, "nginx", "/usr/sbin/nginx") == "/usr/sbin/nginx"


class TestEnsureGhostDbPrivileges:
    """FM4: pre-update assertion that the Ghost MySQL user can run migration DDL."""

    def test_grants_all_when_user_lacks_db_privileges(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("config.production.json", ('["ghost", "ghost"]', "", 0)),
            ("SHOW GRANTS", (
                "GRANT USAGE ON *.* TO `ghost`@`localhost`\n"
                "GRANT SELECT, INSERT, UPDATE, DELETE ON `ghost`.* TO `ghost`@`localhost`",
                "", 0)),
            ("GRANT ALL PRIVILEGES ON", ("", "", 0)),
        ])
        assert _ensure_ghost_db_privileges(ssh, "/opt/ghost", log) is True
        assert ssh.ran("GRANT ALL PRIVILEGES ON ghost.* TO 'ghost'@'localhost'")

    def test_skips_grant_when_db_privileges_present(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("config.production.json", ('["ghost", "ghost"]', "", 0)),
            ("SHOW GRANTS", ("GRANT ALL PRIVILEGES ON `ghost`.* TO `ghost`@`localhost`", "", 0)),
        ])
        assert _ensure_ghost_db_privileges(ssh, "/opt/ghost", log) is True
        assert not ssh.ran("GRANT ALL PRIVILEGES ON ghost.*")

    def test_skips_grant_when_user_has_global_all(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("config.production.json", ('["ghost", "ghost"]', "", 0)),
            ("SHOW GRANTS", (
                "GRANT ALL PRIVILEGES ON *.* TO `ghost`@`localhost` WITH GRANT OPTION", "", 0)),
        ])
        assert _ensure_ghost_db_privileges(ssh, "/opt/ghost", log) is True
        assert not ssh.ran("GRANT ALL PRIVILEGES ON ghost.*")

    def test_resolves_db_and_user_from_config_not_hardcoded(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("config.production.json", ('["news_db", "news_user"]', "", 0)),
            ("SHOW GRANTS", ("GRANT USAGE ON *.* TO `news_user`@`localhost`", "", 0)),
            ("GRANT ALL PRIVILEGES ON", ("", "", 0)),
        ])
        assert _ensure_ghost_db_privileges(ssh, "/opt/ghost", log) is True
        assert ssh.ran("SHOW GRANTS FOR 'news_user'@'localhost'")
        assert ssh.ran("GRANT ALL PRIVILEGES ON news_db.* TO 'news_user'@'localhost'")

    def test_skips_when_account_missing(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("config.production.json", ('["ghost", "ghost"]', "", 0)),
            ("SHOW GRANTS", ("", "ERROR 1141 (42000): There is no such grant defined", 1)),
        ])
        # Never issues a bare GRANT (which would auto-create a passwordless account).
        assert _ensure_ghost_db_privileges(ssh, "/opt/ghost", log) is False
        assert not ssh.ran("GRANT ALL PRIVILEGES ON")

    def test_skips_when_config_unreadable(self):
        logs, log = _collect_log()
        ssh = FakeSSH([("config.production.json", ("", "No such file", 1))])
        assert _ensure_ghost_db_privileges(ssh, "/opt/ghost", log) is False
        assert not ssh.ran("SHOW GRANTS")
        assert not ssh.ran("mysql")

    def test_rejects_unsafe_identifier_without_touching_mysql(self):
        logs, log = _collect_log()
        # A DB name with shell/SQL metacharacters must never reach mysql.
        ssh = FakeSSH([
            ("config.production.json", ('["ghost; DROP DATABASE x", "ghost"]', "", 0)),
        ])
        assert _ensure_ghost_db_privileges(ssh, "/opt/ghost", log) is False
        assert not ssh.ran("mysql")
        assert any("unexpected characters" in line for line in logs)


def _make_settings(overrides=None):
    base = {
        "ghost_guest_id": "1",
        "ghost_user": "ghost_user",
        "ghost_dir": "/opt/ghost",
        "ghost_current_version": "6.21.0",
        "ghost_latest_version": "6.22.0",
        "ghost_protection_type": "snapshot",
        "ghost_backup_storage": "",
        "ghost_backup_mode": "snapshot",
        "ghost_auto_upgrade": "false",
    }
    if overrides:
        base.update(overrides)
    return base


class TestGhostUpgradePostUpdatePermissions:
    """End-to-end (mocked SSH) check that the permission fix runs after the update."""

    def _run(self, ssh):
        fake_setting = MagicMock()
        settings = _make_settings()
        fake_setting.get.side_effect = lambda k, d="": settings.get(k, d)

        fake_guest = MagicMock()
        fake_guest.credential = MagicMock()
        fake_guest.ip_address = "10.0.0.5"
        fake_guest.name = "ghost-vm"
        fake_guest_cls = MagicMock()
        fake_guest_cls.query.get.return_value = fake_guest

        with (
            patch("apps.ghost.Setting", fake_setting),
            patch("apps.ghost.Guest", fake_guest_cls),
            patch("apps.ghost.SSHClient") as fake_sshclient,
        ):
            fake_sshclient.from_credential.return_value = ssh
            return run_ghost_upgrade(skip_protection=True)

    def _healthy_ssh(self):
        ghost_cli_json = '{"name": "example-site", "active-version": "6.22.0"}'
        return FakeSSH([
            (".ghost-cli", (ghost_cli_json, "", 0)),
            ("config.production.json", ('["ghost", "ghost"]', "", 0)),
            ("SHOW GRANTS", ("GRANT ALL PRIVILEGES ON `ghost`.* TO `ghost`@`localhost`", "", 0)),
            ("command -v systemctl", ("/usr/bin/systemctl", "", 0)),
            ("npm install -g ghost-cli", ("ok", "", 0)),
            ("ghost update", ("Finished", "", 0)),
            ("is-active", ("active", "", 0)),
            ("curl", ("HTTP:200", "", 0)),
        ])

    def test_permissions_fixed_before_and_after_update(self):
        ssh = self._healthy_ssh()
        ok, _ = self._run(ssh)

        assert ok is True

        # The permission fix runs twice: once before, once after the update.
        perms_idxs = [i for i, c in enumerate(ssh.calls) if "chown ghost_user: {} +" in c]
        assert len(perms_idxs) == 2, ssh.calls
        update_idx = ssh.index_of("ghost update")
        assert perms_idxs[0] < update_idx < perms_idxs[1]

    def test_content_is_handed_to_the_service_account_before_and_after(self):
        ssh = self._healthy_ssh()
        ssh.responses.insert(0, ("systemctl show -p User", ("ghost\n", "", 0)))
        ok, _ = self._run(ssh)

        assert ok is True
        perms = [c for c in ssh.calls if "chown ghost_user: {} +" in c]
        assert len(perms) == 2
        assert all("find ./content ! -user ghost -exec chown ghost: {} +" in c for c in perms), perms

    def test_failed_pre_update_sweep_aborts_before_ghost_update(self):
        # A sweep that was killed on the guest (exit 124) or failed outright
        # leaves a tree ghost-cli's check-permissions would reject, so the
        # update must not be attempted on top of it.
        ssh = self._healthy_ssh()
        ssh.responses.insert(0, ("chown ghost_user: {} +", ("", "", 124)))
        ok, log_text = self._run(ssh)

        assert ok is False
        assert not ssh.ran("ghost update")
        assert "aborting before ghost update" in log_text

    def test_stale_sweeps_are_stopped_before_the_new_sweep(self):
        ssh = self._healthy_ssh()
        ok, _ = self._run(ssh)

        assert ok is True
        kill_idx = ssh.index_of("pkill -f -- '^find /opt/ghost ! -path'")
        perms_idx = ssh.index_of("chown ghost_user: {} +")
        assert 0 <= kill_idx < perms_idx, ssh.calls

    def test_db_privileges_checked_before_update(self):
        ssh = self._healthy_ssh()
        ok, _ = self._run(ssh)

        assert ok is True
        show_idx = ssh.index_of("SHOW GRANTS")
        update_idx = ssh.index_of("ghost update")
        assert 0 <= show_idx < update_idx, ssh.calls

    def test_service_restarted_after_post_update_fix(self):
        ssh = self._healthy_ssh()
        ok, _ = self._run(ssh)

        assert ok is True
        perms_idxs = [i for i, c in enumerate(ssh.calls) if "chown ghost_user: {} +" in c]
        # Match the actual restart command, not the "systemctl restart ..."
        # substring that also appears inside the sudoers NOPASSWD grant lines.
        restart_idx = ssh.index_of("systemctl restart ghost_example-site 2>&1")
        assert restart_idx > perms_idxs[1], ssh.calls


class TestGhostUpgradeReportsServiceFailure:
    """A dead service after 'ghost update' must not be reported as success (#125)."""

    def _run(self, ssh, settings_sink=None):
        fake_setting = MagicMock()
        settings = _make_settings()
        fake_setting.get.side_effect = lambda k, d="": settings.get(k, d)
        if settings_sink is not None:
            fake_setting.set.side_effect = lambda k, v: settings_sink.update({k: v})

        fake_guest = MagicMock()
        fake_guest.credential = MagicMock()
        fake_guest.ip_address = "10.0.0.5"
        fake_guest.name = "ghost-vm"
        fake_guest_cls = MagicMock()
        fake_guest_cls.query.get.return_value = fake_guest

        with (
            patch("apps.ghost.Setting", fake_setting),
            patch("apps.ghost.Guest", fake_guest_cls),
            patch("apps.ghost.SSHClient") as fake_sshclient,
        ):
            fake_sshclient.from_credential.return_value = ssh
            return run_ghost_upgrade(skip_protection=True)

    def _down_ssh(self):
        ghost_cli_json = '{"name": "news-mstdn-ca", "active-version": "6.22.0"}'
        return FakeSSH([
            (".ghost-cli", (ghost_cli_json, "", 0)),
            ("config.production.json", ('["ghost", "ghost"]', "", 0)),
            ("SHOW GRANTS", ("GRANT ALL PRIVILEGES ON `ghost`.* TO `ghost`@`localhost`", "", 0)),
            ("command -v systemctl", ("/usr/bin/systemctl", "", 0)),
            ("npm install -g ghost-cli", ("ok", "", 0)),
            ("ghost update", ("Finished", "", 0)),
            ("is-active", ("failed", "", 3)),
        ])

    def test_returns_false_when_service_is_down(self):
        ok, log = self._run(self._down_ssh())
        assert ok is False
        # The full log is preserved so the route records it against the failure.
        assert "ghost update completed successfully" in log
        assert "still failed after start attempt" in log

    def test_does_not_persist_version_when_service_is_down(self):
        written = {}
        ok, _ = self._run(self._down_ssh(), settings_sink=written)
        assert ok is False
        assert "ghost_current_version" not in written
        assert "ghost_update_available" not in written

    def test_start_attempt_recovers_and_reports_success(self):
        ghost_cli_json = '{"name": "news-mstdn-ca", "active-version": "6.22.0"}'
        states = iter(["inactive", "active"])
        ssh = FakeSSH([
            (".ghost-cli", (ghost_cli_json, "", 0)),
            ("config.production.json", ('["ghost", "ghost"]', "", 0)),
            ("SHOW GRANTS", ("GRANT ALL PRIVILEGES ON `ghost`.* TO `ghost`@`localhost`", "", 0)),
            ("command -v systemctl", ("/usr/bin/systemctl", "", 0)),
            ("npm install -g ghost-cli", ("ok", "", 0)),
            ("ghost update", ("Finished", "", 0)),
            ("is-active", None),  # placeholder, replaced below
        ])

        def _execute_sudo(cmd, timeout=None):
            ssh.calls.append(cmd)
            if "is-active" in cmd:
                return (next(states), "", 0)
            if ".ghost-cli" in cmd:
                return (ghost_cli_json, "", 0)
            if "config.production.json" in cmd:
                return ('["ghost", "ghost"]', "", 0)
            if "SHOW GRANTS" in cmd:
                return ("GRANT ALL PRIVILEGES ON `ghost`.* TO `ghost`@`localhost`", "", 0)
            if "command -v systemctl" in cmd:
                return ("/usr/bin/systemctl", "", 0)
            if "curl" in cmd:
                return ("HTTP:200", "", 0)
            return ("", "", 0)

        ssh.execute_sudo = _execute_sudo

        written = {}
        ok, _ = self._run(ssh, settings_sink=written)
        assert ok is True
        assert written["ghost_current_version"] == "6.22.0"


class TestGhostSudoersGrants:
    """The NOPASSWD grants must cover every 'sudo' ghost-cli issues during update.

    ghost-cli 1.31.0 added pre-update nginx migrations (ActivityPub resolver,
    X-Forwarded-For rewrite) that run 'sudo mv', 'sudo sed -i', 'sudo nginx -t'
    and 'sudo nginx -s reload'.  With only systemctl whitelisted, sudo asked for
    a password and ghost-cli aborted with "Prompts have been disabled".
    """

    def _run(self, ssh):
        fake_setting = MagicMock()
        settings = _make_settings()
        fake_setting.get.side_effect = lambda k, d="": settings.get(k, d)

        fake_guest = MagicMock()
        fake_guest.credential = MagicMock()
        fake_guest.ip_address = "10.0.0.5"
        fake_guest.name = "ghost-vm"
        fake_guest_cls = MagicMock()
        fake_guest_cls.query.get.return_value = fake_guest

        with (
            patch("apps.ghost.Setting", fake_setting),
            patch("apps.ghost.Guest", fake_guest_cls),
            patch("apps.ghost.SSHClient") as fake_sshclient,
        ):
            fake_sshclient.from_credential.return_value = ssh
            return run_ghost_upgrade(skip_protection=True)

    def _ssh(self):
        ghost_cli_json = '{"name": "news-mstdn-ca", "active-version": "6.22.0"}'
        return FakeSSH([
            (".ghost-cli", (ghost_cli_json, "", 0)),
            ("config.production.json", ('["ghost", "ghost"]', "", 0)),
            ("SHOW GRANTS", ("GRANT ALL PRIVILEGES ON `ghost`.* TO `ghost`@`localhost`", "", 0)),
            ("command -v systemctl", ("/usr/bin/systemctl", "", 0)),
            ("command -v mv", ("/usr/bin/mv", "", 0)),
            ("command -v sed", ("/usr/bin/sed", "", 0)),
            ("command -v nginx", ("/usr/sbin/nginx", "", 0)),
            ("npm install -g ghost-cli", ("ok", "", 0)),
            ("ghost update", ("Finished", "", 0)),
            ("is-active", ("active", "", 0)),
            ("curl", ("HTTP:200", "", 0)),
        ])

    def _sudoers_cmd(self, ssh):
        cmds = [c for c in ssh.calls if "/etc/sudoers.d/ghost-ghost_news-mstdn-ca" in c]
        assert len(cmds) == 1, ssh.calls
        return cmds[0]

    def test_grants_nginx_migration_commands(self):
        ssh = self._ssh()
        ok, _ = self._run(ssh)
        assert ok is True

        cmd = self._sudoers_cmd(ssh)
        assert "ghost_user ALL=(root) NOPASSWD: /usr/bin/mv /tmp/* /etc/nginx/sites-available/*" in cmd
        assert "ghost_user ALL=(root) NOPASSWD: /usr/bin/sed -i * /etc/nginx/sites-available/*" in cmd
        assert "ghost_user ALL=(root) NOPASSWD: /usr/sbin/nginx -t" in cmd
        assert "ghost_user ALL=(root) NOPASSWD: /usr/sbin/nginx -s reload" in cmd

    def test_keeps_systemctl_grants(self):
        ssh = self._ssh()
        self._run(ssh)
        cmd = self._sudoers_cmd(ssh)
        for action in ("start", "stop", "restart", "reset-failed",
                       "is-active", "is-enabled", "enable", "disable"):
            assert f"NOPASSWD: /usr/bin/systemctl {action} ghost_news-mstdn-ca" in cmd
        assert "NOPASSWD: /usr/bin/systemctl daemon-reload" in cmd

    def test_sudoers_written_before_update_and_locked_down(self):
        ssh = self._ssh()
        self._run(ssh)
        assert ssh.index_of("/etc/sudoers.d/") < ssh.index_of("ghost update")
        assert "chmod 440 /etc/sudoers.d/ghost-ghost_news-mstdn-ca" in self._sudoers_cmd(ssh)

    def test_binary_paths_fall_back_when_guest_lookup_fails(self):
        ssh = self._ssh()
        ssh.responses = [r for r in ssh.responses if not r[0].startswith("command -v")]
        self._run(ssh)
        cmd = self._sudoers_cmd(ssh)
        assert "/usr/bin/mv /tmp/*" in cmd
        assert "/usr/bin/sed -i *" in cmd
        assert "/usr/sbin/nginx -t" in cmd
        assert "/usr/bin/systemctl daemon-reload" in cmd

    def test_grants_ghost_cli_rollback_via_current_symlink(self):
        # ghost-cli's automatic rollback runs
        # 'sudo /opt/ghost/current/node_modules/.bin/knex-migrator-rollback ...'.
        # sudo matches the typed path, not the resolved one, so the grant
        # must use current/, not versions/*.  Without it the rollback died on
        # the password prompt and left current on the broken release.
        ssh = self._ssh()
        self._run(ssh)
        cmd = self._sudoers_cmd(ssh)
        assert ("ghost_user ALL=(root) NOPASSWD: "
                "/opt/ghost/current/node_modules/.bin/knex-migrator-rollback *") in cmd
        assert ("ghost_user ALL=(root) NOPASSWD: "
                "/opt/ghost/current/node_modules/.bin/knex-migrator-migrate *") in cmd


class TestCheckGhostDbEngine:
    def test_warns_on_mariadb(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("ghost-db-host", ('"localhost"', "", 0)),
            ("SELECT VERSION()", ("10.5.29-MariaDB-0+deb11u1\n", "", 0)),
        ])
        assert _check_ghost_db_engine(ssh, "/opt/ghost", log) == "10.5.29-MariaDB-0+deb11u1"
        warn = [line for line in logs if line.startswith("WARNING")]
        assert len(warn) == 1, logs
        assert "MariaDB (10.5.29-MariaDB-0+deb11u1)" in warn[0]
        assert "6.73" in warn[0]

    def test_quiet_on_mysql(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("ghost-db-host", ('"localhost"', "", 0)),
            ("SELECT VERSION()", ("8.4.13\n", "", 0)),
        ])
        assert _check_ghost_db_engine(ssh, "/opt/ghost", log) == "8.4.13"
        assert not any("WARNING" in line for line in logs), logs
        assert any("8.4.13" in line for line in logs)

    def test_skips_remote_host_without_querying(self):
        logs, log = _collect_log()
        ssh = FakeSSH([("ghost-db-host", ('"10.0.4.119"', "", 0))])
        assert _check_ghost_db_engine(ssh, "/opt/ghost", log) is None
        assert not ssh.ran("SELECT VERSION()")
        assert any("10.0.4.119 (remote)" in line for line in logs), logs
        assert not any("WARNING" in line for line in logs)

    def test_skips_when_no_local_server(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("ghost-db-host", ('""', "", 0)),
            ("SELECT VERSION()", ("", "ERROR 2002 (HY000): Can't connect", 1)),
        ])
        assert _check_ghost_db_engine(ssh, "/opt/ghost", log) is None
        assert not any("WARNING" in line for line in logs)

    def test_privilege_check_skips_remote_host(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("ghost-db-host", ('"10.0.4.119"', "", 0)),
            ("config.production.json", ('["ghost", "ghost"]', "", 0)),
        ])
        assert _ensure_ghost_db_privileges(ssh, "/opt/ghost", log) is False
        assert not ssh.ran("SHOW GRANTS")
        assert not ssh.ran("GRANT ALL")
        assert any("remote" in line and "skipping" in line for line in logs), logs
        assert not any("WARNING" in line for line in logs)


class TestReportGhostState:
    UNIT = "ghost_news-mstdn-ca"

    def test_reports_site_down_on_broken_release(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("readlink /opt/ghost/current", ("/opt/ghost/versions/6.73.0\n", "", 0)),
            ("is-active", ("inactive\n", "", 3)),
            ("ghost-http-target", ('{"url": "https://news.example", "host": "127.0.0.1", "port": 2370}', "", 0)),
            ("curl", ("HTTP:000", "", 0)),
        ])
        assert _report_ghost_state(ssh, "/opt/ghost", self.UNIT, log) == ("6.73.0", False, "000")
        assert any("current -> 6.73.0, service inactive, HTTP 000 at http://127.0.0.1:2370/" in line
                   for line in logs), logs
        assert any(line.startswith("SITE IS DOWN") for line in logs)

    def test_reports_site_up(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("readlink /opt/ghost/current", ("/opt/ghost/versions/6.64.0\n", "", 0)),
            ("is-active", ("active\n", "", 0)),
            ("curl", ("HTTP:301", "", 0)),
        ])
        assert _report_ghost_state(ssh, "/opt/ghost", self.UNIT, log) == ("6.64.0", True, "301")
        assert any("Site is up on 6.64.0" in line for line in logs), logs

    def test_unreadable_link_is_reported_as_unknown(self):
        logs, log = _collect_log()
        ssh = FakeSSH([("is-active", ("inactive\n", "", 3))])
        version, active, code = _report_ghost_state(ssh, "/opt/ghost", self.UNIT, log)
        assert version is None and active is False
        assert any("current -> unknown" in line for line in logs)


class TestRecoverAfterFailedUpdate:
    UNIT = "ghost_news-mstdn-ca"

    def _broken(self, extra=()):
        # current moved to 6.73.0 while 6.64.0 was running, service dead.
        return FakeSSH(list(extra) + [
            ("readlink /opt/ghost/current", ("/opt/ghost/versions/6.73.0\n", "", 0)),
            ("is-active", ("inactive\n", "", 3)),
            ("curl", ("HTTP:000", "", 0)),
        ])

    def test_retries_rollback_once_after_sweeping_permissions(self):
        logs, log = _collect_log()
        ssh = self._broken([("ghost update --rollback", ("Rolled back", "", 0))])
        _recover_after_failed_update(ssh, "/opt/ghost", "ghost_user", self.UNIT, "6.64.0", log,
                                     service_user="ghost")
        rollback_idx = ssh.index_of("ghost update --rollback --no-prompt")
        sweep_idx = ssh.index_of("chown ghost_user: {} +")
        assert 0 <= sweep_idx < rollback_idx, ssh.calls
        assert ssh.calls[rollback_idx].startswith("su - ghost_user -c 'cd /opt/ghost && ghost update --rollback")
        assert len([c for c in ssh.calls if "--rollback" in c]) == 1
        # Reported twice: before and after the rollback attempt.
        assert len([c for c in ssh.calls if "readlink /opt/ghost/current" in c]) == 2
        assert any("retrying ghost-cli's rollback once" in line for line in logs), logs
        assert any(line.startswith("State after rollback") for line in logs)

    def test_returns_true_when_rollback_restores_the_old_release(self):
        logs, log = _collect_log()
        state = {"rolled": False}

        def _execute_sudo(cmd, timeout=None):
            if "ghost update --rollback" in cmd:
                state["rolled"] = True
                return ("ok", "", 0)
            if "readlink" in cmd:
                return (f"/opt/ghost/versions/{'6.64.0' if state['rolled'] else '6.73.0'}\n", "", 0)
            if "is-active" in cmd:
                return ("active\n" if state["rolled"] else "inactive\n", "", 0)
            if "curl" in cmd:
                return ("HTTP:301" if state["rolled"] else "HTTP:000", "", 0)
            return ("", "", 0)

        ssh = FakeSSH()
        ssh.execute_sudo = _execute_sudo
        ok = _recover_after_failed_update(ssh, "/opt/ghost", "ghost_user", self.UNIT, "6.64.0", log)
        assert ok is True
        assert any("Site is up on 6.64.0" in line for line in logs), logs

    def test_no_rollback_when_service_is_still_active(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("readlink /opt/ghost/current", ("/opt/ghost/versions/6.64.0\n", "", 0)),
            ("is-active", ("active\n", "", 0)),
            ("curl", ("HTTP:301", "", 0)),
        ])
        assert _recover_after_failed_update(ssh, "/opt/ghost", "ghost_user", self.UNIT, "6.64.0", log) is False
        assert not ssh.ran("--rollback")
        assert not ssh.ran("chown")

    def test_no_rollback_when_current_never_moved(self):
        # Failed before linking (e.g. a doctor check): nothing to roll back.
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("readlink /opt/ghost/current", ("/opt/ghost/versions/6.64.0\n", "", 0)),
            ("is-active", ("inactive\n", "", 3)),
            ("curl", ("HTTP:000", "", 0)),
        ])
        assert _recover_after_failed_update(ssh, "/opt/ghost", "ghost_user", self.UNIT, "6.64.0", log) is False
        assert not ssh.ran("--rollback")
        assert any(line.startswith("SITE IS DOWN") for line in logs)

    def test_no_rollback_without_a_known_previous_version(self):
        logs, log = _collect_log()
        ssh = self._broken()
        assert _recover_after_failed_update(ssh, "/opt/ghost", "ghost_user", self.UNIT, None, log) is False
        assert not ssh.ran("--rollback")


class TestPreflightNginxReload:
    """ghost-cli's nginx migrations end in 'nginx -s reload' and hide its stderr
    behind "Failed to restart Nginx."; the pre-flight reproduces it up front."""

    NGINX = "/usr/sbin/nginx"

    def test_passes_when_reload_works(self):
        logs, log = _collect_log()
        ssh = FakeSSH()
        assert _preflight_nginx_reload(ssh, self.NGINX, log) is True
        assert ssh.ran(f"{self.NGINX} -t 2>&1 && {self.NGINX} -s reload 2>&1")
        assert not ssh.ran("systemctl restart nginx")

    def test_skips_when_nginx_absent(self):
        logs, log = _collect_log()
        ssh = FakeSSH([("test -x", ("", "", 1))])
        assert _preflight_nginx_reload(ssh, self.NGINX, log) is True
        assert not ssh.ran("-s reload")
        assert any("skipping" in line for line in logs)

    def test_restarts_nginx_when_active_but_unsignallable(self):
        # Debian race: nginx up under systemd, /run/nginx.pid empty ->
        # 'nginx -s reload' fails with "invalid PID number".
        logs, log = _collect_log()
        ssh = FakeSSH()
        reload_results = iter([
            ("nginx: [error] invalid PID number \"\" in \"/run/nginx.pid\"", "", 1),
            ("", "", 0),
        ])

        def _execute_sudo(cmd, timeout=None):
            ssh.calls.append(cmd)
            if "-s reload" in cmd:
                return next(reload_results)
            if "is-active nginx" in cmd:
                return ("active", "", 0)
            return ("", "", 0)

        ssh.execute_sudo = _execute_sudo
        assert _preflight_nginx_reload(ssh, self.NGINX, log) is True
        assert ssh.ran("systemctl restart nginx")
        assert ssh.index_of("systemctl restart nginx") < len(ssh.calls) - 1
        assert any("invalid PID number" in line for line in logs)

    def test_fails_without_restart_when_nginx_inactive(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("-s reload", ("nginx: [error] open() \"/run/nginx.pid\" failed", "", 1)),
            ("is-active nginx", ("inactive", "", 3)),
        ])
        assert _preflight_nginx_reload(ssh, self.NGINX, log) is False
        assert not ssh.ran("systemctl restart nginx")
        assert any("not active" in line for line in logs)

    def test_fails_when_reload_still_broken_after_restart(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("-s reload", ("nginx: [error] invalid PID number", "", 1)),
            ("is-active nginx", ("active", "", 0)),
        ])
        assert _preflight_nginx_reload(ssh, self.NGINX, log) is False
        assert ssh.ran("systemctl restart nginx")
        assert any("still fails after restart" in line for line in logs)


class TestGhostUpgradeNginxPreflightAndDebugLog:
    def _run(self, ssh):
        fake_setting = MagicMock()
        settings = _make_settings()
        fake_setting.get.side_effect = lambda k, d="": settings.get(k, d)

        fake_guest = MagicMock()
        fake_guest.credential = MagicMock()
        fake_guest.ip_address = "10.0.0.5"
        fake_guest.name = "ghost-vm"
        fake_guest_cls = MagicMock()
        fake_guest_cls.query.get.return_value = fake_guest

        with (
            patch("apps.ghost.Setting", fake_setting),
            patch("apps.ghost.Guest", fake_guest_cls),
            patch("apps.ghost.SSHClient") as fake_sshclient,
        ):
            fake_sshclient.from_credential.return_value = ssh
            return run_ghost_upgrade(skip_protection=True)

    def _base_responses(self):
        ghost_cli_json = '{"name": "example-site", "active-version": "6.22.0"}'
        return [
            (".ghost-cli", (ghost_cli_json, "", 0)),
            ("config.production.json", ('["ghost", "ghost"]', "", 0)),
            ("SHOW GRANTS", ("GRANT ALL PRIVILEGES ON `ghost`.* TO `ghost`@`localhost`", "", 0)),
            ("command -v systemctl", ("/usr/bin/systemctl", "", 0)),
            ("command -v nginx", ("/usr/sbin/nginx", "", 0)),
            ("npm install -g ghost-cli", ("ok", "", 0)),
        ]

    def test_preflight_runs_before_update_and_aborts_when_nginx_down(self):
        ssh = FakeSSH(self._base_responses() + [
            ("-s reload", ("nginx: [error] open() \"/run/nginx.pid\" failed", "", 1)),
            ("is-active nginx", ("inactive", "", 3)),
            ("ghost update", ("Finished", "", 0)),
        ])
        ok, msg = self._run(ssh)
        assert ok is False
        assert not ssh.ran("ghost update"), ssh.calls
        assert "aborting before ghost update" in msg

    def test_debug_log_tailed_when_update_fails(self):
        ssh = FakeSSH(self._base_responses() + [
            ("ghost update", ("[FAILED] Failed to restart Nginx.", "", 1)),
            ("ghost-cli-debug-", ("--- /opt/ghost/.ghost/logs/ghost-cli-debug-x.log ---\n"
                                  "nginx: [error] invalid PID number", "", 0)),
        ])
        ok, msg = self._run(ssh)
        assert ok is False
        assert ssh.index_of("ghost-cli-debug-") > ssh.index_of("ghost update")
        assert "ghost-cli debug log (tail)" in msg
        assert "invalid PID number" in msg

    def test_failed_update_reports_state_and_retries_rollback(self):
        # The 2026-10-30 shape: migrations blew up after ghost-cli had linked
        # 6.73.0; its own rollback was blocked.  The job must say the site is
        # down and try the rollback once itself, after a permission sweep.
        responses = self._base_responses()
        responses[0] = (".ghost-cli", ('{"name": "example-site", "active-version": "6.64.0"}', "", 0))
        ssh = FakeSSH(responses + [
            ("ghost update --rollback", ("Rolled back", "", 0)),
            ("ghost update", ("[FAILED] Ghost was able to start, but errored during boot", "", 1)),
            ("readlink /opt/ghost/current", ("/opt/ghost/versions/6.73.0\n", "", 0)),
            ("is-active", ("inactive\n", "", 3)),
            ("curl", ("HTTP:000", "", 0)),
        ])
        ok, msg = self._run(ssh)
        assert ok is False
        assert "SITE IS DOWN (current -> 6.73.0)" in msg
        rollback_idx = ssh.index_of("ghost update --rollback --no-prompt")
        assert rollback_idx > ssh.index_of("ghost update --no-prompt"), ssh.calls
        assert rollback_idx > ssh.index_of("ghost-cli-debug-")
        assert "retrying ghost-cli's rollback once" in msg
        assert "State after rollback" in msg

    def test_mariadb_warning_logged_before_update(self):
        ssh = FakeSSH(self._base_responses() + [
            ("SELECT VERSION()", ("10.5.29-MariaDB-0+deb11u1\n", "", 0)),
            ("ghost update", ("Finished", "", 0)),
            ("is-active", ("active", "", 0)),
            ("curl", ("HTTP:200", "", 0)),
        ])
        ok, msg = self._run(ssh)
        assert ok is True
        assert ssh.index_of("SELECT VERSION()") < ssh.index_of("ghost update --no-prompt")
        assert "WARNING: database server is MariaDB" in msg

    def test_debug_log_not_fetched_on_success(self):
        ssh = FakeSSH(self._base_responses() + [
            ("ghost update", ("Finished", "", 0)),
            ("is-active", ("active", "", 0)),
            ("curl", ("HTTP:200", "", 0)),
        ])
        ok, _ = self._run(ssh)
        assert ok is True
        assert not ssh.ran("ghost-cli-debug-")


class TestCheckGhostHttp:
    """After the update the site must answer over HTTP — an active Ghost unit
    is not enough (news.mstdn.ca was 'upgraded successfully' with nginx dead)."""

    NGINX = "/usr/sbin/nginx"
    TARGET = ('{"url": "https://news.example.com", "host": "127.0.0.1", "port": 2370}', "", 0)

    def test_resolves_target_from_config(self):
        ssh = FakeSSH([("ghost-http-target", self.TARGET)])
        assert _resolve_ghost_http_target(ssh, "/opt/ghost") == ("news.example.com", "127.0.0.1", 2370)

    def test_falls_back_to_defaults_when_config_unreadable(self):
        ssh = FakeSSH([("ghost-http-target", ("", "", 1))])
        assert _resolve_ghost_http_target(ssh, "/opt/ghost") == (None, "127.0.0.1", 2368)

    def test_rejects_unsafe_values(self):
        bad = ('{"url": "https://x;rm -rf /", "host": "127.0.0.1;id", "port": "abc"}', "", 0)
        ssh = FakeSSH([("ghost-http-target", bad)])
        assert _resolve_ghost_http_target(ssh, "/opt/ghost") == (None, "127.0.0.1", 2368)

    def test_passes_when_ghost_and_nginx_answer(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("ghost-http-target", self.TARGET),
            ("http://127.0.0.1:2370/", ("HTTP:200", "", 0)),
            ("https://127.0.0.1/", ("HTTP:200", "", 0)),
        ])
        assert _check_ghost_http(ssh, "/opt/ghost", self.NGINX, log) is True
        assert ssh.ran("-H 'Host: news.example.com' https://127.0.0.1/")

    def test_accepts_redirects(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("ghost-http-target", self.TARGET),
            ("http://127.0.0.1:2370/", ("HTTP:301", "", 0)),
            ("https://127.0.0.1/", ("HTTP:302", "", 0)),
        ])
        assert _check_ghost_http(ssh, "/opt/ghost", self.NGINX, log) is True

    def test_fails_when_ghost_does_not_answer(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("ghost-http-target", self.TARGET),
            ("http://127.0.0.1:2370/", ("HTTP:000", "", 0)),
        ])
        assert _check_ghost_http(ssh, "/opt/ghost", self.NGINX, log) is False
        assert not ssh.ran("https://127.0.0.1/")
        assert any("Ghost is not answering" in line for line in logs)

    def test_fails_when_nginx_is_dead(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("ghost-http-target", self.TARGET),
            ("http://127.0.0.1:2370/", ("HTTP:200", "", 0)),
            ("https://127.0.0.1/", ("HTTP:000", "", 0)),
            ("is-active nginx", ("failed", "", 3)),
        ])
        assert _check_ghost_http(ssh, "/opt/ghost", self.NGINX, log) is False
        assert any("not reachable through nginx" in line and "nginx is failed" in line for line in logs)

    def test_skips_nginx_check_when_nginx_absent(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("ghost-http-target", self.TARGET),
            ("http://127.0.0.1:2370/", ("HTTP:200", "", 0)),
            ("test -x", ("", "", 1)),
        ])
        assert _check_ghost_http(ssh, "/opt/ghost", self.NGINX, log) is True
        assert not ssh.ran("https://127.0.0.1/")


class TestGhostUpgradeHttpVerification:
    def _run(self, ssh, settings_sink=None):
        fake_setting = MagicMock()
        settings = _make_settings()
        fake_setting.get.side_effect = lambda k, d="": settings.get(k, d)
        if settings_sink is not None:
            fake_setting.set.side_effect = lambda k, v: settings_sink.update({k: v})

        fake_guest = MagicMock()
        fake_guest.credential = MagicMock()
        fake_guest.ip_address = "10.0.0.5"
        fake_guest.name = "ghost-vm"
        fake_guest_cls = MagicMock()
        fake_guest_cls.query.get.return_value = fake_guest

        with (
            patch("apps.ghost.Setting", fake_setting),
            patch("apps.ghost.Guest", fake_guest_cls),
            patch("apps.ghost.SSHClient") as fake_sshclient,
        ):
            fake_sshclient.from_credential.return_value = ssh
            return run_ghost_upgrade(skip_protection=True)

    def _responses(self, nginx_status):
        ghost_cli_json = '{"name": "news-mstdn-ca", "active-version": "6.46.0"}'
        return [
            (".ghost-cli", (ghost_cli_json, "", 0)),
            ("ghost-http-target", TestCheckGhostHttp.TARGET),
            ("config.production.json", ('["ghost", "ghost"]', "", 0)),
            ("SHOW GRANTS", ("GRANT ALL PRIVILEGES ON `ghost`.* TO `ghost`@`localhost`", "", 0)),
            ("command -v systemctl", ("/usr/bin/systemctl", "", 0)),
            ("command -v nginx", ("/usr/sbin/nginx", "", 0)),
            ("npm install -g ghost-cli", ("ok", "", 0)),
            ("ghost update", ("Finished", "", 0)),
            ("is-active nginx", ("failed" if nginx_status != "HTTP:200" else "active", "", 0)),
            ("is-active", ("active", "", 0)),
            ("http://127.0.0.1:2370/", ("HTTP:200", "", 0)),
            ("https://127.0.0.1/", (nginx_status, "", 0)),
        ]

    def test_reports_failure_when_site_unreachable_despite_active_unit(self):
        written = {}
        ssh = FakeSSH(self._responses("HTTP:000"))
        ok, msg = self._run(ssh, settings_sink=written)
        assert ok is False
        assert "not reachable through nginx" in msg
        assert "nginx is failed" in msg
        assert "ghost_current_version" not in written

    def test_succeeds_when_site_answers(self):
        written = {}
        ssh = FakeSSH(self._responses("HTTP:200"))
        ok, _ = self._run(ssh, settings_sink=written)
        assert ok is True
        assert written["ghost_current_version"] == "6.46.0"
        assert ssh.index_of("https://127.0.0.1/") > ssh.index_of("ghost update")


class TestNodeSemver:
    RANGE = "^22.23.1 || ^24.20.0"

    @pytest.mark.parametrize("version,expected", [
        ("v22.23.1", True),
        ("v22.23.2", True),
        ("v22.99.0", True),
        ("v22.18.0", False),   # news.mstdn.ca on 2026-09-16
        ("v24.20.0", True),
        ("v24.19.9", False),
        ("v23.0.0", False),    # no alternative for major 23
        ("v26.0.0", False),    # caret never crosses majors
        ("", False),
        ("garbage", False),
    ])
    def test_caret_alternatives(self, version, expected):
        assert _node_satisfies(version, self.RANGE) is expected

    def test_gte_and_exact(self):
        assert _node_satisfies("v30.1.0", ">=26.0.0") is True
        assert _node_satisfies("v25.9.9", ">=26.0.0") is False
        assert _node_satisfies("v22.18.0", "22.18.0") is True
        assert _node_satisfies("v22.18.1", "22.18.0") is False

    def test_unknown_syntax_is_not_satisfied(self):
        assert _node_satisfies("v22.23.2", "~22.23.0") is False
        assert _node_satisfies("v22.23.2", "") is False

    def test_target_major_prefers_current_major(self):
        assert _node_target_major(self.RANGE, 22) == 22
        assert _node_target_major(self.RANGE, 24) == 24
        assert _node_target_major(self.RANGE, 20) == 22
        assert _node_target_major("", 22) is None


class TestEnsureNodeCompatible:
    RANGE = "^22.23.1 || ^24.20.0"

    def test_passes_when_already_compatible(self):
        logs, log = _collect_log()
        ssh = FakeSSH([("node --version", ("v22.23.2\n", "", 0))])
        assert _ensure_node_compatible(ssh, "ghost_user", self.RANGE, log) is True
        assert not ssh.ran("command -v n")

    def test_skips_when_range_unknown(self):
        logs, log = _collect_log()
        ssh = FakeSSH()
        assert _ensure_node_compatible(ssh, "ghost_user", None, log) is True
        assert not ssh.ran("node --version")

    def test_leaves_it_to_ghost_cli_when_node_version_unreadable(self):
        logs, log = _collect_log()
        ssh = FakeSSH([("node --version", ("", "", 127))])
        assert _ensure_node_compatible(ssh, "ghost_user", self.RANGE, log) is True
        assert any("WARNING" in line for line in logs)

    def test_upgrades_with_n_same_major(self):
        logs, log = _collect_log()
        ssh = FakeSSH()
        versions = iter(["v22.18.0\n", "v22.23.2\n"])

        def _execute_sudo(cmd, timeout=None):
            ssh.calls.append(cmd)
            if "node --version" in cmd:
                return (next(versions), "", 0)
            if cmd.startswith("n 22"):
                return ("   installed : v22.23.2", "", 0)
            return ("", "", 0)

        ssh.execute_sudo = _execute_sudo
        assert _ensure_node_compatible(ssh, "ghost_user", self.RANGE, log) is True
        assert ssh.ran("n 22 2>&1")
        assert not ssh.ran("n 24")
        assert any("Node.js is now v22.23.2" in line for line in logs)

    def test_fails_clearly_without_n(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("node --version", ("v22.18.0\n", "", 0)),
            ("command -v n", ("", "", 1)),
        ])
        assert _ensure_node_compatible(ssh, "ghost_user", self.RANGE, log) is False
        assert not ssh.ran("n 22")
        assert any("must be upgraded on the guest" in line for line in logs)

    def test_fails_when_n_fails(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("node --version", ("v22.18.0\n", "", 0)),
            ("n 22", ("Error: failed to download", "", 1)),
        ])
        assert _ensure_node_compatible(ssh, "ghost_user", self.RANGE, log) is False
        assert any("'n 22' failed" in line for line in logs)

    def test_fails_when_still_incompatible_after_n(self):
        logs, log = _collect_log()
        ssh = FakeSSH([
            ("node --version", ("v22.18.0\n", "", 0)),
            ("n 22", ("", "", 0)),
        ])
        assert _ensure_node_compatible(ssh, "ghost_user", self.RANGE, log) is False
        assert any("still outside" in line for line in logs)


class TestGhostUpgradeNodeCheck:
    def _run(self, ssh):
        fake_setting = MagicMock()
        settings = _make_settings({"ghost_latest_version": "6.64.0"})
        fake_setting.get.side_effect = lambda k, d="": settings.get(k, d)

        fake_guest = MagicMock()
        fake_guest.credential = MagicMock()
        fake_guest.ip_address = "10.0.0.5"
        fake_guest.name = "ghost-vm"
        fake_guest_cls = MagicMock()
        fake_guest_cls.query.get.return_value = fake_guest

        with (
            patch("apps.ghost.Setting", fake_setting),
            patch("apps.ghost.Guest", fake_guest_cls),
            patch("apps.ghost.SSHClient") as fake_sshclient,
        ):
            fake_sshclient.from_credential.return_value = ssh
            return run_ghost_upgrade(skip_protection=True)

    def _responses(self):
        ghost_cli_json = '{"name": "news-mstdn-ca", "active-version": "6.64.0"}'
        return [
            (".ghost-cli", (ghost_cli_json, "", 0)),
            ("config.production.json", ('["ghost", "ghost"]', "", 0)),
            ("SHOW GRANTS", ("GRANT ALL PRIVILEGES ON `ghost`.* TO `ghost`@`localhost`", "", 0)),
            ("command -v systemctl", ("/usr/bin/systemctl", "", 0)),
            ("npm install -g ghost-cli", ("ok", "", 0)),
            ("ghost update", ("Finished", "", 0)),
            ("is-active", ("active", "", 0)),
            ("curl", ("HTTP:200", "", 0)),
        ]

    def test_asks_npm_for_the_target_release_and_aborts_when_incompatible(self, monkeypatch):
        asked = {}

        def _fake_fetch(version):
            asked["version"] = version
            return "^22.23.1 || ^24.20.0"

        monkeypatch.setattr("apps.ghost._fetch_ghost_node_range", _fake_fetch)
        ssh = FakeSSH(self._responses() + [
            ("node --version", ("v22.18.0\n", "", 0)),
            ("command -v n", ("", "", 1)),
        ])
        ok, msg = self._run(ssh)
        assert ok is False
        assert asked["version"] == "6.64.0"
        assert not ssh.ran("ghost update"), ssh.calls
        assert "does not satisfy" in msg and "aborting before ghost update" in msg

    def test_node_check_runs_before_nginx_preflight(self, monkeypatch):
        monkeypatch.setattr("apps.ghost._fetch_ghost_node_range", lambda v: "^22.23.1")
        ssh = FakeSSH(self._responses() + [("node --version", ("v22.23.2\n", "", 0))])
        ok, _ = self._run(ssh)
        assert ok is True
        # "-s reload 2>&1" is the pre-flight; the bare "-s reload" also appears
        # in the sudoers grant written earlier.
        assert ssh.index_of("node --version") < ssh.index_of("-s reload 2>&1") < ssh.index_of("ghost update")


class TestDebugLogFreshness:
    def test_only_logs_written_during_this_run_are_shown(self):
        logs, log = _collect_log()
        ssh = FakeSSH([("ghost-cli-debug-", ("", "", 0))])
        _log_ghost_cli_debug(ssh, "/opt/ghost", log, since="1789000000")
        assert ssh.ran("-newermt @1789000000")
        assert not any("debug log" in line for line in logs)

    def test_falls_back_to_newest_without_timestamp(self):
        logs, log = _collect_log()
        ssh = FakeSSH([("ghost-cli-debug-", ("--- x.log ---\nboom", "", 0))])
        _log_ghost_cli_debug(ssh, "/opt/ghost", log)
        assert ssh.ran("ls -t /opt/ghost/.ghost/logs/ghost-cli-debug-*.log")
        assert any("boom" in line for line in logs)


class TestGhostPreflightReportsSshFailures:
    """2026-12-13: on a loaded host the first two pre-flight commands timed out,
    their sessions filled sshd's MaxSessions 2, and every later command was
    refused.  The pre-flight then claimed /opt/ghost did not exist and that
    file permissions looked correct.  Failures must carry the real reason."""

    TIMEOUT = ("", "\n[timeout after 30 s]", -1)
    REFUSED = ("", "SSH command failed: SSH server refused a new session (too many open sessions)", -1)

    def _run(self, ssh):
        fake_setting = MagicMock()
        settings = _make_settings()
        fake_setting.get.side_effect = lambda k, d="": settings.get(k, d)

        fake_guest = MagicMock()
        fake_guest.proxmox_host = None
        fake_guest.credential = MagicMock()
        fake_guest.ip_address = "10.0.0.5"
        fake_guest.name = "ghost-vm"
        fake_guest_cls = MagicMock()
        fake_guest_cls.query.get.return_value = fake_guest

        with (
            patch("apps.ghost.Setting", fake_setting),
            patch("apps.ghost.Guest", fake_guest_cls),
            patch("apps.ghost.SSHClient") as fake_sshclient,
        ):
            fake_sshclient.from_credential.return_value = ssh
            return run_ghost_preflight()

    def test_timeouts_and_refusals_are_reported_as_such(self):
        ssh = FakeSSH([
            ("test -d", self.TIMEOUT),
            ("which ghost", self.TIMEOUT),
            ("node --version", self.REFUSED),
            (".ghost-cli", self.REFUSED),
            ("! -perm 664", self.REFUSED),
            ("is-active", self.REFUSED),
        ])
        ok, out = self._run(ssh)
        assert ok is False
        assert "[FAIL] Ghost directory /opt/ghost exists — [timeout after 30 s]" in out
        assert "directory not found" not in out
        assert "[FAIL] Ghost CLI available — [timeout after 30 s]" in out
        assert "File permissions look correct" not in out
        assert "[WARN] Could not check file permissions — SSH command failed: SSH server refused" in out
        assert "[WARN] Could not determine Node.js version — SSH command failed" in out
        assert "[WARN] Could not determine Ghost service status — SSH command failed" in out

    def test_a_real_miss_still_says_not_found(self):
        ssh = FakeSSH([
            ("test -d", ("", "", 1)),
            ("which ghost", ("", "", 1)),
        ])
        ok, out = self._run(ssh)
        assert ok is False
        assert "[FAIL] Ghost directory /opt/ghost exists — directory not found" in out
        assert "ghost command not found" in out

    def test_healthy_guest_passes_with_longer_budgets(self):
        timeouts = []

        class _TimedSSH(FakeSSH):
            def execute_sudo(self, cmd, timeout=None):
                timeouts.append(timeout)
                return super().execute_sudo(cmd, timeout)

        ssh = _TimedSSH([
            ("test -d", ("ok\n", "", 0)),
            ("which ghost", ("/usr/local/bin/ghost\nok\n", "", 0)),
            ("node --version", ("v22.23.2\n", "", 0)),
            (".ghost-cli", ('{"active-version": "6.64.0"}', "", 0)),
            ("is-active", ("active\n", "", 0)),
        ])
        ok, out = self._run(ssh)
        assert ok is True, out
        assert "File permissions look correct" in out
        assert "Ghost current version: 6.64.0" in out
        assert min(timeouts) >= 30

    def test_service_status_uses_the_unit_named_in_ghost_cli(self):
        # The unit is ghost_<site name>, not ghost_<dir basename>: asking for
        # ghost_ghost reported a healthy site as "inactive".
        ssh = FakeSSH([
            ("test -d", ("ok\n", "", 0)),
            ("which ghost", ("ok\n", "", 0)),
            (".ghost-cli", ('{"name": "news-mstdn-ca", "active-version": "6.64.0"}', "", 0)),
            ("is-active ghost_news-mstdn-ca", ("active\n", "", 0)),
            ("is-active", ("inactive\n", "", 3)),
        ])
        ok, out = self._run(ssh)
        assert ok is True, out
        assert "Ghost service (ghost_news-mstdn-ca) is active" in out
        assert not ssh.ran("ghost_ghost")

    def test_permission_scan_prunes_release_trees(self):
        # ``! -path '*/versions/*'`` still walks every release's node_modules
        # (over 60 s on the news guest); -prune skips them.
        ssh = FakeSSH([("test -d", ("ok\n", "", 0)), ("which ghost", ("ok\n", "", 0))])
        self._run(ssh)
        scan = ssh.calls[ssh.index_of("-perm 664")]
        assert scan.startswith("cd /opt/ghost && find . -path './versions/*' -prune -o ")
        assert "-type f ! -perm 664 -print" in scan
        assert "! -path" not in scan


class TestGhostServiceName:
    def test_uses_site_name_from_ghost_cli(self):
        assert _ghost_service_name("/opt/ghost", '{"name": "news-mstdn-ca"}') == "ghost_news-mstdn-ca"

    def test_falls_back_to_directory_basename(self):
        assert _ghost_service_name("/var/www/ghost/", "") == "ghost_ghost"
        assert _ghost_service_name("/var/www/blog", None) == "ghost_blog"

    def test_rejects_unsafe_site_names(self):
        assert _ghost_service_name("/opt/ghost", '{"name": "x; reboot"}') == "ghost_ghost"
