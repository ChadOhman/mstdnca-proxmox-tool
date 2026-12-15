"""The Mastodon upgrade takes the mstdn.ca patches out before pulling and reapplies them afterwards.

Left in the tree, a patch rides `git stash` / `git stash pop`; a conflict there is
auto-resolved by keeping the stashed copy of the file, which drops upstream's changes
to the patched files.  Removing it first and reapplying it to the new code avoids that.
There are two patches: the Donate link and Cloudflare Web Analytics.
"""
import dataclasses
import sys
from unittest.mock import MagicMock, patch

import pytest

import apps.mastodon as m
import apps.mastodon_patch as mp

# Shaped like a Cloudflare site token (32 hex chars); not a real one.
FAKE_TOKEN = "ab" * 16


@pytest.fixture(autouse=True)
def _analytics_token_saved():
    """These tests run without a database: answer the token lookup directly."""
    with patch.object(mp, "analytics_token", return_value=FAKE_TOKEN):
        yield

REVERSE_CHECK = "git apply --reverse --check -"
CHECK = "git apply --check -"
REVERSE = "git apply --reverse -'"
# The closing quote of the `su -c '...'` wrapper keeps this from matching the flagged forms.
APPLY = "git apply -'"

_NOT_APPLIED = (REVERSE_CHECK, ("", "error: patch failed", 1))


class FakeSSH:
    """Records every command; answers from the first matching (substring, response) pair.

    A tuple in place of the substring matches a command containing all of its
    members — used to answer for one patch only, by its base64 payload.
    """

    def __init__(self, responses=None, raise_on=None):
        self.responses = responses or []
        self.raise_on = raise_on
        self.calls = []

    def execute_sudo(self, cmd, timeout=None):
        self.calls.append(cmd)
        if self.raise_on and self.raise_on in cmd:
            raise OSError("connection reset")
        for substr, resp in self.responses:
            needles = substr if isinstance(substr, tuple) else (substr,)
            if all(needle in cmd for needle in needles):
                return resp
        return ("", "", 0)

    def index(self, substr):
        """Position of the first command containing ``substr`` (StopIteration if none)."""
        return next(i for i, c in enumerate(self.calls) if substr in c)

    def last_index(self, substr):
        """Position of the last command containing ``substr`` (ValueError if none)."""
        return max(i for i, c in enumerate(self.calls) if substr in c)

    def count(self, substr):
        return sum(1 for c in self.calls if substr in c)


def _collect_log():
    lines = []
    return lines, lines.append


class TestRemovePatchForUpgrade:
    def test_not_applied_leaves_the_tree_alone(self):
        ssh = FakeSSH([_NOT_APPLIED])
        lines, log = _collect_log()

        assert mp.remove_patch_for_upgrade(ssh, "mastodon", "/srv/live", log) is None
        assert ssh.count("git apply") == 1  # only the check
        assert lines == []

    def test_applied_patch_is_removed_and_a_token_returned(self):
        ssh = FakeSSH()
        lines, log = _collect_log()

        token = mp.remove_patch_for_upgrade(ssh, "mastodon", "/srv/live", log)

        assert token == mp._load_patch_b64()
        assert ssh.index(REVERSE_CHECK) < ssh.index(REVERSE)
        assert "su - mastodon -c 'cd /srv/live && git apply --reverse -'" in ssh.calls[-1]
        assert any("Donate link patch removed" in line for line in lines)

    def test_failed_removal_falls_back_to_the_stash(self):
        ssh = FakeSSH([(REVERSE, ("", "error: patch failed", 1))])
        lines, log = _collect_log()

        assert mp.remove_patch_for_upgrade(ssh, "mastodon", "/srv/live", log) is None
        assert any("leaving it to git stash" in line for line in lines)

    def test_never_raises(self):
        ssh = FakeSSH(raise_on="git apply")
        lines, log = _collect_log()

        assert mp.remove_patch_for_upgrade(ssh, "mastodon", "/srv/live", log) is None
        assert any("WARNING" in line for line in lines)

    def test_unreadable_patch_file_does_not_block_the_upgrade(self, tmp_path):
        ssh = FakeSSH()
        lines, log = _collect_log()

        missing = dataclasses.replace(mp.DONATE_PATCH, path=tmp_path / "missing.patch")
        with patch.object(mp, "DONATE_PATCH", missing):
            assert mp.remove_patch_for_upgrade(ssh, "mastodon", "/srv/live", log) is None

        assert ssh.calls == []
        assert any("WARNING" in line for line in lines)


class TestReapplyPatchAfterUpgrade:
    def test_reapplies_when_the_patch_still_fits(self):
        ssh = FakeSSH()
        lines, log = _collect_log()

        assert mp.reapply_patch_after_upgrade(ssh, "mastodon", "/srv/live", "dG9rZW4=", log) is True
        assert ssh.index(CHECK) < ssh.index(APPLY)
        assert "printf '%s' 'dG9rZW4='" in ssh.calls[-1]
        assert any("Donate link patch reapplied" in line for line in lines)

    def test_patch_that_no_longer_fits_is_skipped_with_a_warning(self):
        ssh = FakeSSH([(CHECK, ("", "error: patch failed: app/javascript/x.tsx:10", 1))])
        lines, log = _collect_log()

        assert mp.reapply_patch_after_upgrade(ssh, "mastodon", "/srv/live", "dG9rZW4=", log) is False
        assert ssh.count("git apply") == 1  # checked, never applied
        text = "\n".join(lines)
        assert "error: patch failed" in text
        assert "WITHOUT the Donate link" in text

    def test_failed_apply_is_a_warning(self):
        ssh = FakeSSH([(CHECK, ("", "", 0)), (APPLY, ("", "error: boom", 1))])
        lines, log = _collect_log()

        assert mp.reapply_patch_after_upgrade(ssh, "mastodon", "/srv/live", "dG9rZW4=", log) is False
        assert any("WARNING" in line for line in lines)

    def test_never_raises(self):
        ssh = FakeSSH(raise_on="git apply")
        lines, log = _collect_log()

        assert mp.reapply_patch_after_upgrade(ssh, "mastodon", "/srv/live", "dG9rZW4=", log) is False
        assert any("WARNING" in line for line in lines)


def _run_upgrade(responses):
    """Drive run_mastodon_upgrade with ``responses`` layered over a successful SSH sequence."""
    cfg = {
        "guest_id": "1", "db_guest_id": "2", "db_name": "mastodon_production",
        "user": "mastodon", "app_dir": "/srv/live", "branch": "main",
        "pgbouncer_host": "10.0.0.9", "pgbouncer_port": "6432",
        "direct_db_host": "10.0.0.2", "direct_db_port": "5432",
        "protection_type": "snapshot", "backup_storage": "", "backup_mode": "snapshot",
        "guest_id_2": "", "current_version": "5.0.0", "latest_version": "5.1.0",
        "auto_upgrade": False,
    }

    mastodon_guest = MagicMock()
    mastodon_guest.ip_address = "10.0.0.5"
    mastodon_guest.credential = MagicMock()
    mastodon_guest.name = "mastodon-app"

    db_guest = MagicMock()
    db_guest.ip_address = None  # skip pg_dump
    db_guest.name = "mastodon-db"

    fake_ssh = FakeSSH(list(responses) + [
        # "git stash pop" must precede "git stash" — first contained substring wins.
        ("git stash pop", ("Dropped stash", "", 0)),
        ("git stash", ("No local changes to save", "", 0)),
        ("git pull", ("Updating aa6da88..deadbee", "", 0)),
    ])
    ssh_ctx = MagicMock()
    ssh_ctx.__enter__ = MagicMock(return_value=fake_ssh)
    ssh_ctx.__exit__ = MagicMock(return_value=False)

    with patch.object(m, "_get_mastodon_config", return_value=cfg), \
         patch.object(m, "Guest") as mock_guest_cls, \
         patch.object(m, "Setting") as mock_setting, \
         patch.object(m, "snapshot_guest", return_value=(True, "ok")), \
         patch.object(m, "SSHClient") as mock_ssh_cls, \
         patch.object(m, "_swap_env_db", return_value=(True, "swapped")), \
         patch.object(m, "_remediate_environment", return_value=True), \
         patch.dict(sys.modules, {"models": MagicMock()}):

        mock_setting.get.return_value = ""
        mock_guest_cls.query.get.side_effect = lambda gid: mastodon_guest if gid == 1 else db_guest
        mock_ssh_cls.from_credential.return_value = ssh_ctx

        ok, log_out = m.run_mastodon_upgrade()

    return ok, log_out, fake_ssh


class TestUpgradeCarriesThePatch:
    def test_patch_is_removed_before_the_stash_and_reapplied_before_the_asset_build(self):
        ok, log_out, ssh = _run_upgrade([])

        assert ok is True
        order = [ssh.index(s) for s in (
            REVERSE_CHECK, REVERSE, "git stash", "git pull", CHECK, APPLY, "assets:precompile",
        )]
        assert order == sorted(order), order
        # Both patches: every removal precedes the stash, every reapply follows the pull.
        assert ssh.count(REVERSE) == 2
        assert ssh.count(APPLY) == 2
        assert ssh.last_index(REVERSE) < ssh.index("git stash")
        assert ssh.index("git pull") < ssh.index(CHECK)
        assert ssh.last_index(APPLY) < ssh.index("assets:precompile")
        for label in ("Donate link", "Cloudflare Web Analytics"):
            assert f"{label} patch removed." in log_out
            assert f"{label} patch reapplied." in log_out

    def test_upgrade_without_the_patch_never_touches_it(self):
        ok, log_out, ssh = _run_upgrade([_NOT_APPLIED])

        assert ok is True
        assert ssh.count("git apply") == 2  # one reverse-check per patch
        assert "Donate link" not in log_out
        assert "Cloudflare Web Analytics" not in log_out

    def test_patch_that_no_longer_fits_does_not_fail_the_upgrade(self):
        ok, log_out, ssh = _run_upgrade([(CHECK, ("", "error: patch failed: index.tsx:10", 1))])

        assert ok is True
        assert ssh.count(APPLY) == 0
        assert ssh.count("assets:precompile") == 1
        assert ssh.count("rails db:migrate") == 2
        assert "WITHOUT the Donate link" in log_out
        assert "WITHOUT the Cloudflare Web Analytics" in log_out

    def test_failed_pull_puts_the_patch_back(self):
        ok, log_out, ssh = _run_upgrade([("git pull", ("", "fatal: unable to access", 1))])

        assert ok is False
        assert ssh.index(REVERSE) < ssh.index("git pull") < ssh.index(APPLY)
        assert ssh.count("assets:precompile") == 0
        assert "Donate link patch reapplied." in log_out

    def test_failed_stash_puts_the_patch_back(self):
        ok, log_out, ssh = _run_upgrade([("git stash", ("", "fatal: index locked", 1))])

        assert ok is False
        assert ssh.count("git pull") == 0
        assert ssh.index(REVERSE) < ssh.index(APPLY)
        assert "Donate link patch reapplied." in log_out

    def test_later_failure_does_not_reapply_twice(self):
        ok, _log, ssh = _run_upgrade([("bundle install", ("", "boom", 1))])

        assert ok is False
        assert ssh.count(REVERSE) == 2  # once per patch
        assert ssh.count(APPLY) == 2  # reapplied after the pull, not again on abort


class TestUpgradeTreatsEachPatchOnItsOwn:
    """Answers are keyed on a patch's base64 payload, so one patch can differ from the other."""

    def test_only_the_applied_patch_is_carried(self):
        donate = mp._load_patch_b64(mp.DONATE_PATCH)
        analytics = mp._load_patch_b64(mp.ANALYTICS_PATCH)
        ok, log_out, ssh = _run_upgrade([((donate, REVERSE_CHECK), ("", "error: patch failed", 1))])

        assert ok is True
        assert ssh.count(REVERSE) == 1
        assert ssh.count(APPLY) == 1
        assert analytics in ssh.calls[ssh.index(REVERSE)]
        assert analytics in ssh.calls[ssh.index(APPLY)]
        assert "Cloudflare Web Analytics patch reapplied." in log_out
        assert "Donate link" not in log_out

    def test_one_patch_that_no_longer_fits_does_not_hold_back_the_other(self):
        donate = mp._load_patch_b64(mp.DONATE_PATCH)
        analytics = mp._load_patch_b64(mp.ANALYTICS_PATCH)
        ok, log_out, ssh = _run_upgrade([
            ((analytics, CHECK), ("", "error: patch failed: config/initializers/content_security_policy.rb:33", 1)),
        ])

        assert ok is True
        assert ssh.count(APPLY) == 1
        assert donate in ssh.calls[ssh.index(APPLY)]
        assert "Donate link patch reapplied." in log_out
        assert "WITHOUT the Cloudflare Web Analytics" in log_out
        assert "layout and Content-Security-Policy files changed upstream" in log_out
        assert "'Apply Web Analytics'" in log_out
        assert "WITHOUT the Donate link" not in log_out

    def test_analytics_patch_is_ignored_until_a_token_is_saved(self):
        with patch.object(mp, "analytics_token", return_value=None):
            ok, log_out, ssh = _run_upgrade([])

        assert ok is True
        assert ssh.count(REVERSE_CHECK) == 1  # the Donate link only
        assert ssh.count(REVERSE) == 1
        assert ssh.count(APPLY) == 1
        assert "Donate link patch reapplied." in log_out
        assert "Cloudflare Web Analytics" not in log_out
        assert "could not check for" not in log_out  # skipped quietly, not as a failed check

    def test_failed_pull_puts_both_patches_back(self):
        ok, log_out, ssh = _run_upgrade([("git pull", ("", "fatal: unable to access", 1))])

        assert ok is False
        assert ssh.count(APPLY) == 2
        assert ssh.index("git pull") < ssh.index(APPLY)
        assert "Donate link patch reapplied." in log_out
        assert "Cloudflare Web Analytics patch reapplied." in log_out


def _run_vm2_sync(responses):
    guest2 = MagicMock()
    guest2.ip_address = "10.0.0.6"
    guest2.credential = MagicMock()
    guest2.name = "mastodon-app-2"

    fake_ssh = FakeSSH(list(responses) + [
        ("git stash pop", ("Dropped stash", "", 0)),
        ("git stash", ("No local changes to save", "", 0)),
    ])
    ssh_ctx = MagicMock()
    ssh_ctx.__enter__ = MagicMock(return_value=fake_ssh)
    ssh_ctx.__exit__ = MagicMock(return_value=False)

    lines, log = _collect_log()
    with patch.object(m.SSHClient, "from_credential", return_value=ssh_ctx), \
         patch.object(m, "_remediate_environment", return_value=True), \
         patch.dict(sys.modules, {"models": MagicMock()}):
        ok = m._run_second_guest_sync(guest2, "mastodon", "/srv/live", log, branch="main")
    return ok, "\n".join(lines), fake_ssh


class TestSecondGuestSyncCarriesThePatch:
    def test_patch_is_removed_before_the_stash_and_reapplied_before_the_asset_build(self):
        ok, log_out, ssh = _run_vm2_sync([])

        assert ok is True
        order = [ssh.index(s) for s in (
            REVERSE_CHECK, REVERSE, "git stash", "git pull", CHECK, APPLY, "assets:precompile",
        )]
        assert order == sorted(order), order
        assert ssh.last_index(REVERSE) < ssh.index("git stash")
        assert ssh.last_index(APPLY) < ssh.index("assets:precompile")
        assert "[VM2] Donate link patch reapplied." in log_out
        assert "[VM2] Cloudflare Web Analytics patch reapplied." in log_out

    def test_sync_without_the_patch_never_touches_it(self):
        ok, log_out, ssh = _run_vm2_sync([_NOT_APPLIED])

        assert ok is True
        assert ssh.count("git apply") == 2  # one reverse-check per patch
        assert "Donate link" not in log_out
        assert "Cloudflare Web Analytics" not in log_out

    def test_failed_pull_puts_the_patch_back(self):
        ok, log_out, ssh = _run_vm2_sync([("git pull", ("", "fatal: unable to access", 1))])

        assert ok is False
        assert ssh.index(REVERSE) < ssh.index("git pull") < ssh.index(APPLY)
        assert "[VM2] Donate link patch reapplied." in log_out
