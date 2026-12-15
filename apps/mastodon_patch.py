"""
Apply the vendored "Donate link" patch to the Mastodon checkout.

The patch (apps/patches/mastodon-donate-link.patch, made against the glitch-soc
revision in DONATE_PATCH_BASE) adds a Donate link to the Mastodon web interface.  It is an
uncommitted change in the checkout on the app guest, so it has to be put back
whenever the working tree is reset; this module does that from the Mastodon
page: check, apply, rebuild the assets, restart mastodon-web.

The patch is shipped to the guest inline (base64 on the command line, decoded
into `git apply`'s stdin), so nothing is written outside the checkout.
"""

import base64
import logging
from pathlib import Path

from apps.mastodon import _RBENV_PATH, _check_memory_headroom, _get_mastodon_config
from apps.utils import _log_cmd_output, _validate_abs_path, _validate_username
from clients.ssh_client import SSHClient
from models import Guest

logger = logging.getLogger(__name__)

DONATE_PATCH_PATH = Path(__file__).resolve().parent / "patches" / "mastodon-donate-link.patch"
# The glitch-soc revision the patch was last remade against; the patch header says the same.
DONATE_PATCH_BASE = "glitch-soc main cb3dd4d086 (2026-12-10)"

_PRECOMPILE_TIMEOUT = 900

# Outcomes of patching one guest.
APPLIED = "applied"
ALREADY_APPLIED = "already"
FAILED = "failed"


def _load_patch_b64():
    """Return the patch base64-encoded, with LF line endings.

    A Windows checkout with core.autocrlf would hand `git apply` CRLF lines
    that match nothing in the Mastodon tree, so normalise regardless of how
    this repository was checked out.
    """
    data = DONATE_PATCH_PATH.read_bytes().replace(b"\r\n", b"\n")
    return base64.b64encode(data).decode("ascii")


def _git_apply(ssh, user, app_dir, encoded, flags=""):
    """Run `git apply <flags> -` as the Mastodon user with the patch on stdin.

    ``encoded`` is base64 (no quotes or shell metacharacters); ``user`` and
    ``app_dir`` are validated by the caller.  Returns (stdout, stderr, code).
    """
    git_cmd = f"git apply {flags} -" if flags else "git apply -"
    return ssh.execute_sudo(
        f"printf '%s' '{encoded}' | base64 -d | su - {user} -c 'cd {app_dir} && {git_cmd}'",
        timeout=30,
    )


def _rollback(ssh, user, app_dir, encoded, log, prefix=""):
    """Take the patch back out so the checkout matches the assets being served."""
    log(f"--- {prefix}Rolling the patch back ---")
    stdout, stderr, code = _git_apply(ssh, user, app_dir, encoded, "--reverse")
    if code == 0:
        log(f"{prefix}Patch rolled back — the checkout is unchanged. Fix the problem above and run this again.")
        return True
    _log_cmd_output(log, stdout, stderr, code, max_chars=1000)
    log(f"ERROR: {prefix}could not roll the patch back (exit {code}). It is still applied in "
        f"{app_dir} but the assets were not rebuilt — run 'RAILS_ENV=production bundle exec rails "
        "assets:precompile' there and restart mastodon-web, or revert the navigation_panel files with git.")
    return False


def remove_patch_for_upgrade(ssh, user, app_dir, log, prefix=""):
    """Take the Donate link patch out of the tree before an upgrade pulls new code.

    Left in place, the patch rides the upgrade's git stash / stash pop, and a
    conflict there is auto-resolved by keeping the stashed copy of the whole
    file — which silently drops upstream's changes to the navigation files.
    Removing it first and reapplying it to the new code avoids that.

    Returns a token (the encoded patch) when the patch was removed, so the
    caller owes a :func:`reapply_patch_after_upgrade`; None when the patch was
    not (fully) applied or could not be removed, in which case the tree is
    untouched and the stash handles any local changes as before.  Never raises:
    the Donate link must not be able to block an upgrade.
    """
    try:
        encoded = _load_patch_b64()
        _, _, code = _git_apply(ssh, user, app_dir, encoded, "--reverse --check")
        if code != 0:
            return None
        log(f"--- {prefix}Removing the Donate link patch (reapplied after the pull) ---")
        stdout, stderr, code = _git_apply(ssh, user, app_dir, encoded, "--reverse")
        if code != 0:
            _log_cmd_output(log, stdout, stderr, code, max_chars=1000)
            log(f"WARNING: {prefix}could not remove the Donate link patch (exit {code}) — "
                "leaving it to git stash")
            return None
        log(f"{prefix}Donate link patch removed.")
        return encoded
    except Exception as e:
        log(f"WARNING: {prefix}could not check for the Donate link patch: {e}")
        return None


def reapply_patch_after_upgrade(ssh, user, app_dir, token, log, prefix=""):
    """Put the patch removed by :func:`remove_patch_for_upgrade` back. Returns True if it is applied.

    Runs before the asset build, so the link is compiled into the new assets.
    A patch that no longer fits the new code is skipped with a warning — the
    upgrade carries on without the link.  Never raises.
    """
    try:
        log(f"--- {prefix}Reapplying the Donate link patch ---")
        stdout, stderr, code = _git_apply(ssh, user, app_dir, token, "--check")
        if code != 0:
            _log_cmd_output(log, stdout, stderr, code, max_chars=1000)
            log(f"WARNING: {prefix}the Donate link patch no longer applies to this version — continuing "
                "WITHOUT the Donate link. The navigation files changed upstream; remake the patch, "
                "then use 'Apply Donate Link'.")
            return False
        stdout, stderr, code = _git_apply(ssh, user, app_dir, token)
        if code != 0:
            _log_cmd_output(log, stdout, stderr, code, max_chars=1000)
            log(f"WARNING: {prefix}reapplying the Donate link patch failed (exit {code}) — continuing "
                "without it. Use 'Apply Donate Link' afterwards.")
            return False
        log(f"{prefix}Donate link patch reapplied.")
        return True
    except Exception as e:
        log(f"WARNING: {prefix}could not reapply the Donate link patch: {e} — use 'Apply Donate Link' afterwards.")
        return False


def _patch_guest(guest, credential, user, app_dir, encoded, log, prefix=""):
    """Apply the patch on one app guest. Returns APPLIED, ALREADY_APPLIED or FAILED."""
    applied = False
    try:
        with SSHClient.from_credential(guest.ip_address, credential) as ssh:
            # A patch that reverses cleanly is already in the tree.
            log(f"--- {prefix}Checking the checkout ---")
            _, _, code = _git_apply(ssh, user, app_dir, encoded, "--reverse --check")
            if code == 0:
                log(f"{prefix}The Donate link patch is already applied — nothing to do.")
                return ALREADY_APPLIED

            stdout, stderr, code = _git_apply(ssh, user, app_dir, encoded, "--check")
            if code != 0:
                _log_cmd_output(log, stdout, stderr, code, max_chars=1500)
                log(f"ERROR: {prefix}the patch does not apply cleanly to {app_dir} (and is not already "
                    f"fully applied). It was made against {DONATE_PATCH_BASE} — the navigation files have "
                    "probably changed upstream and the patch needs to be remade. Nothing was changed.")
                return FAILED
            log(f"{prefix}Patch applies cleanly.")

            # The asset build is what needs the memory; check before touching the tree.
            mem_ok, mem_detail = _check_memory_headroom(ssh)
            if mem_ok is None:
                log(f"  [WARN] {prefix}Memory headroom: {mem_detail}")
            elif mem_ok:
                log(f"  [PASS] {prefix}Memory headroom: {mem_detail}")
            else:
                log(f"  [FAIL] {prefix}Memory headroom: {mem_detail}")
                log(f"ERROR: {prefix}aborting before applying the patch — nothing was changed.")
                return FAILED

            log(f"--- {prefix}git apply ---")
            stdout, stderr, code = _git_apply(ssh, user, app_dir, encoded)
            if code != 0:
                _log_cmd_output(log, stdout, stderr, code, max_chars=1500)
                log(f"ERROR: {prefix}git apply failed (exit {code})")
                return FAILED
            applied = True
            log(f"{prefix}Patch applied.")

            log(f"--- {prefix}Asset precompilation (this takes several minutes) ---")
            stdout, stderr, code = ssh.execute_sudo(
                f"su - {user} -c '{_RBENV_PATH}; cd {app_dir} && "
                "RAILS_ENV=production bundle exec rails assets:precompile'",
                timeout=_PRECOMPILE_TIMEOUT,
            )
            _log_cmd_output(log, stdout, stderr, code)
            if code != 0:
                log(f"ERROR: {prefix}asset precompilation failed (exit {code})")
                if _rollback(ssh, user, app_dir, encoded, log, prefix):
                    applied = False
                return FAILED

            log(f"--- {prefix}Restarting mastodon-web ---")
            stdout, stderr, code = ssh.execute_sudo("systemctl restart mastodon-web", timeout=60)
            if code != 0:
                _log_cmd_output(log, stdout, stderr, code, max_chars=1000)
                log(f"ERROR: {prefix}the patch is applied and the assets are built, but mastodon-web "
                    f"did not restart (exit {code}) — restart it by hand for the link to appear.")
                return FAILED
            log(f"{prefix}mastodon-web restarted.")
            return APPLIED
    except Exception as e:
        log(f"{prefix}SSH ERROR: {e}")
        if applied:
            # The connection dropped after the tree was changed and before the
            # build was known good — reconnect and take the patch back out.
            try:
                with SSHClient.from_credential(guest.ip_address, credential) as ssh:
                    _rollback(ssh, user, app_dir, encoded, log, prefix)
            except Exception:
                log(f"WARNING: {prefix}could not reconnect to roll the patch back — it is still applied "
                    f"in {app_dir} and the assets may not have been rebuilt.")
        return FAILED


def run_mastodon_donate_patch(log_callback=None):
    """Apply the Donate link patch on the Mastodon app guest(s).

    For each configured app guest: skip if the patch is already in the tree,
    refuse if it does not apply cleanly or memory is too low for the asset
    build, otherwise apply it, precompile the assets and restart mastodon-web.
    A failed asset build rolls the patch back.

    log_callback: optional callable(str) invoked after each log line.

    Returns (success, log_output).
    """
    from models import Credential

    config = _get_mastodon_config()
    log_lines = []

    def log(msg):
        logger.info(msg)
        log_lines.append(msg)
        if log_callback:
            log_callback(msg)

    def fail(msg):
        log(f"ERROR: {msg}")
        return False, "\n".join(log_lines)

    if not config["guest_id"]:
        return fail("Mastodon app guest not configured")
    mastodon_guest = Guest.query.get(int(config["guest_id"]))
    if not mastodon_guest:
        return fail("Mastodon app guest not found")

    user = config["user"]
    app_dir = config["app_dir"]
    # Both are interpolated into a root shell on the guest.
    try:
        _validate_username(user, "Mastodon user")
        _validate_abs_path(app_dir, "Mastodon app_dir")
    except ValueError as e:
        return fail(str(e))

    try:
        encoded = _load_patch_b64()
    except OSError as e:
        return fail(f"could not read the patch file {DONATE_PATCH_PATH.name}: {e}")

    targets = [("", mastodon_guest)]
    guest_id_2 = config.get("guest_id_2", "")
    if guest_id_2:
        mastodon_guest_2 = Guest.query.get(int(guest_id_2))
        if not mastodon_guest_2:
            log("WARNING: Second Mastodon guest configured but not found — proceeding without it")
        elif mastodon_guest_2.id != mastodon_guest.id:
            targets.append(("[VM2] ", mastodon_guest_2))

    success = True
    for prefix, guest in targets:
        log(f"=== Donate link patch: {guest.name} ===")
        credential = guest.credential or Credential.query.filter_by(is_default=True).first()
        if not credential:
            log(f"ERROR: {prefix}no SSH credential available for '{guest.name}'")
            success = False
        elif not guest.ip_address:
            log(f"ERROR: {prefix}no IP address configured for '{guest.name}'")
            success = False
        elif _patch_guest(guest, credential, user, app_dir, encoded, log, prefix) == FAILED:
            success = False
        if not success:
            # Leave the remaining guest alone rather than end up half-patched without notice.
            break
        log("")

    if success:
        log("Done — the Donate link is in place.")
    return success, "\n".join(log_lines)
