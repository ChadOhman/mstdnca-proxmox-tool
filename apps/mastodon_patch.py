"""
Apply the vendored mstdn.ca patches to the Mastodon checkout.

Two patches live in apps/patches/, each made against the glitch-soc revision
its ``base`` names:

- the "Donate link" patch adds a Donate link to the Mastodon web interface
  (front-end sources, so the assets have to be rebuilt);
- the "Cloudflare Web Analytics" patch adds Cloudflare's beacon script to the
  application layout and allows its hosts in the Content-Security-Policy
  (a view and an initializer, so only a restart is needed).  The site token is
  not in the patch file: it is saved on the Mastodon page and put into the
  patch when the patch is shipped.

Each is an uncommitted change in the checkout on the app guest, so it has to be
put back whenever the working tree is reset; this module does that from the
Mastodon page: check, apply, rebuild the assets or check that Mastodon still
boots, restart mastodon-web.

A patch is shipped to the guest inline (base64 on the command line, decoded
into `git apply`'s stdin), so nothing is written outside the checkout.
"""

import base64
import logging
import re
from dataclasses import dataclass
from pathlib import Path

from apps.mastodon import _RBENV_PATH, _check_memory_headroom, _get_mastodon_config
from apps.utils import _log_cmd_output, _validate_abs_path, _validate_username
from clients.ssh_client import SSHClient
from models import Guest, Setting

logger = logging.getLogger(__name__)

_PATCH_DIR = Path(__file__).resolve().parent / "patches"

_PRECOMPILE_TIMEOUT = 900
_BOOT_CHECK_TIMEOUT = 300

# Run by `rails runner` to prove the patched code still boots: loading the app
# evaluates every initializer, and the policy it prints shows what browsers
# will be sent. No quotes or `$` — it sits inside `su -c '... "<this>"'`.
_BOOT_CHECK_RUBY = "puts Rails.application.config.content_security_policy.build"


@dataclass(frozen=True)
class MastodonPatch:
    """One vendored patch and how it is put in place."""

    label: str            # how the log names it: "the <label> patch"
    path: Path
    base: str             # the glitch-soc revision the patch was last remade against
    action: str           # the button on the Mastodon page that applies it
    upstream_files: str   # what must have changed upstream when it stops applying
    done: str             # last log line of a successful run
    # True: the patch changes front-end sources, so the assets are rebuilt.
    # False: Rails reads the patched files at boot, so the run checks that the
    # app still boots instead (a broken initializer would take the site down on
    # restart, with no asset build in between to catch it).
    rebuild_assets: bool = True
    # Strings the booted app's Content-Security-Policy must contain.
    csp_must_include: tuple = ()
    # Text in the patch file that stands for the Cloudflare site token. A patch
    # with one cannot be used until a token is saved (see analytics_token).
    token_placeholder: str = ""


DONATE_PATCH = MastodonPatch(
    label="Donate link",
    path=_PATCH_DIR / "mastodon-donate-link.patch",
    # The patch header says the same.
    base="glitch-soc main cb3dd4d086 (2026-12-10)",
    action="Apply Donate Link",
    upstream_files="navigation files",
    done="the Donate link is in place",
)

ANALYTICS_PATCH = MastodonPatch(
    label="Cloudflare Web Analytics",
    path=_PATCH_DIR / "mastodon-cloudflare-analytics.patch",
    base="glitch-soc main cb3dd4d086 (2026-12-10)",
    action="Apply Web Analytics",
    upstream_files="layout and Content-Security-Policy files",
    done="Cloudflare Web Analytics is in place",
    rebuild_assets=False,
    csp_must_include=("https://static.cloudflareinsights.com", "https://cloudflareinsights.com"),
    token_placeholder="__CLOUDFLARE_BEACON_TOKEN__",
)

# The Cloudflare Web Analytics site token for the Mastodon site. It is public
# (it ends up in every page's HTML) and stored in plain text, but it is kept
# out of this repository and held to the exact shape Cloudflare issues, since
# it is written into a patch that is piped through a root shell.
ANALYTICS_TOKEN_SETTING = "mastodon_cf_analytics_token"
_TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")
_SNIPPET_TOKEN_RE = re.compile(r"""["']token["']\s*:\s*["']([0-9a-fA-F]{32})["']""")


class PatchNotConfigured(ValueError):
    """The patch needs a value (the site token) that has not been saved yet."""


def parse_analytics_token(raw):
    """Return the site token from ``raw``, or None if there isn't a valid one.

    Accepts the bare token or the whole snippet pasted from the Cloudflare
    dashboard, so nobody has to pick the token out of the JSON by hand.
    """
    raw = (raw or "").strip()
    match = _SNIPPET_TOKEN_RE.search(raw)
    candidate = (match.group(1) if match else raw).lower()
    return candidate if _TOKEN_RE.match(candidate) else None


def analytics_token():
    """The saved site token, or None when there is none or the value is malformed."""
    value = Setting.get(ANALYTICS_TOKEN_SETTING, "") or ""
    return value if _TOKEN_RE.match(value) else None

DONATE_PATCH_PATH = DONATE_PATCH.path
DONATE_PATCH_BASE = DONATE_PATCH.base


def _upgrade_patches():
    """The patches an upgrade carries across the pull, in the order they are handled."""
    return (DONATE_PATCH, ANALYTICS_PATCH)


# Outcomes of patching one guest.
APPLIED = "applied"
ALREADY_APPLIED = "already"
FAILED = "failed"


def _load_patch_b64(patch=None):
    """Return the patch base64-encoded, with LF line endings.

    A Windows checkout with core.autocrlf would hand `git apply` CRLF lines
    that match nothing in the Mastodon tree, so normalise regardless of how
    this repository was checked out.

    A patch with a token placeholder gets the saved token put in; with no
    token saved it raises PatchNotConfigured.
    """
    patch = patch or DONATE_PATCH
    data = patch.path.read_bytes().replace(b"\r\n", b"\n")
    if patch.token_placeholder:
        token = analytics_token()
        if not token:
            raise PatchNotConfigured(
                f"no Cloudflare Web Analytics token is saved — enter it under Configuration on the "
                f"Mastodon page, save, then use '{patch.action}' again")
        data = data.replace(patch.token_placeholder.encode("ascii"), token.encode("ascii"))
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


def _rollback(ssh, user, app_dir, encoded, log, prefix="", patch=None):
    """Take the patch back out so the checkout matches what is being served."""
    patch = patch or DONATE_PATCH
    log(f"--- {prefix}Rolling the patch back ---")
    stdout, stderr, code = _git_apply(ssh, user, app_dir, encoded, "--reverse")
    if code == 0:
        log(f"{prefix}Patch rolled back — the checkout is unchanged. Fix the problem above and run this again.")
        return True
    _log_cmd_output(log, stdout, stderr, code, max_chars=1000)
    if patch.rebuild_assets:
        log(f"ERROR: {prefix}could not roll the patch back (exit {code}). It is still applied in "
            f"{app_dir} but the assets were not rebuilt — run 'RAILS_ENV=production bundle exec rails "
            "assets:precompile' there and restart mastodon-web, or revert the navigation_panel files with git.")
    else:
        log(f"ERROR: {prefix}could not roll the patch back (exit {code}). It is still applied in "
            f"{app_dir}; mastodon-web was not restarted, so the running site is unaffected. Revert the "
            "patched files with git before mastodon-web is next restarted.")
    return False


def remove_patch_for_upgrade(ssh, user, app_dir, log, prefix="", patch=None):
    """Take one patch out of the tree before an upgrade pulls new code.

    Left in place, the patch rides the upgrade's git stash / stash pop, and a
    conflict there is auto-resolved by keeping the stashed copy of the whole
    file — which silently drops upstream's changes to the patched files.
    Removing it first and reapplying it to the new code avoids that.

    Returns a token (the encoded patch) when the patch was removed, so the
    caller owes a :func:`reapply_patch_after_upgrade`; None when the patch was
    not (fully) applied or could not be removed, in which case the tree is
    untouched and the stash handles any local changes as before.  Never raises:
    a patch must not be able to block an upgrade.
    """
    patch = patch or DONATE_PATCH
    try:
        try:
            encoded = _load_patch_b64(patch)
        except PatchNotConfigured:
            return None  # never set up here, so there is nothing of ours in the tree
        _, _, code = _git_apply(ssh, user, app_dir, encoded, "--reverse --check")
        if code != 0:
            return None
        log(f"--- {prefix}Removing the {patch.label} patch (reapplied after the pull) ---")
        stdout, stderr, code = _git_apply(ssh, user, app_dir, encoded, "--reverse")
        if code != 0:
            _log_cmd_output(log, stdout, stderr, code, max_chars=1000)
            log(f"WARNING: {prefix}could not remove the {patch.label} patch (exit {code}) — "
                "leaving it to git stash")
            return None
        log(f"{prefix}{patch.label} patch removed.")
        return encoded
    except Exception as e:
        log(f"WARNING: {prefix}could not check for the {patch.label} patch: {e}")
        return None


def reapply_patch_after_upgrade(ssh, user, app_dir, token, log, prefix="", patch=None):
    """Put the patch removed by :func:`remove_patch_for_upgrade` back. Returns True if it is applied.

    Runs before the asset build, so a front-end patch is compiled into the new
    assets.  A patch that no longer fits the new code is skipped with a warning
    — the upgrade carries on without it.  Never raises.
    """
    patch = patch or DONATE_PATCH
    try:
        log(f"--- {prefix}Reapplying the {patch.label} patch ---")
        stdout, stderr, code = _git_apply(ssh, user, app_dir, token, "--check")
        if code != 0:
            _log_cmd_output(log, stdout, stderr, code, max_chars=1000)
            log(f"WARNING: {prefix}the {patch.label} patch no longer applies to this version — continuing "
                f"WITHOUT the {patch.label}. The {patch.upstream_files} changed upstream; remake the patch, "
                f"then use '{patch.action}'.")
            return False
        stdout, stderr, code = _git_apply(ssh, user, app_dir, token)
        if code != 0:
            _log_cmd_output(log, stdout, stderr, code, max_chars=1000)
            log(f"WARNING: {prefix}reapplying the {patch.label} patch failed (exit {code}) — continuing "
                f"without it. Use '{patch.action}' afterwards.")
            return False
        log(f"{prefix}{patch.label} patch reapplied.")
        return True
    except Exception as e:
        log(f"WARNING: {prefix}could not reapply the {patch.label} patch: {e} — use '{patch.action}' afterwards.")
        return False


def remove_patches_for_upgrade(ssh, user, app_dir, log, prefix=""):
    """Take every applied patch out of the tree before an upgrade pulls new code.

    Returns the (patch, token) pairs that were removed and are owed back through
    :func:`reapply_patches_after_upgrade` — an empty list when none was applied.
    Never raises.
    """
    removed = []
    for patch in _upgrade_patches():
        token = remove_patch_for_upgrade(ssh, user, app_dir, log, prefix=prefix, patch=patch)
        if token:
            removed.append((patch, token))
    return removed


def reapply_patches_after_upgrade(ssh, user, app_dir, removed, log, prefix=""):
    """Put back what :func:`remove_patches_for_upgrade` removed. Never raises.

    Each patch stands alone: one that no longer fits is skipped with a warning
    and the others are still reapplied.
    """
    for patch, token in removed:
        reapply_patch_after_upgrade(ssh, user, app_dir, token, log, prefix=prefix, patch=patch)


def _build_assets(ssh, user, app_dir, log, prefix):
    """Rebuild the assets with the patch in the tree. Returns True on success."""
    log(f"--- {prefix}Asset precompilation (this takes several minutes) ---")
    stdout, stderr, code = ssh.execute_sudo(
        f"su - {user} -c '{_RBENV_PATH}; cd {app_dir} && "
        "RAILS_ENV=production bundle exec rails assets:precompile'",
        timeout=_PRECOMPILE_TIMEOUT,
    )
    _log_cmd_output(log, stdout, stderr, code)
    if code != 0:
        log(f"ERROR: {prefix}asset precompilation failed (exit {code})")
        return False
    return True


def _check_boot(ssh, user, app_dir, patch, log, prefix):
    """Boot Mastodon with the patch in the tree, before the running site is touched.

    Returns True when the app loads and its Content-Security-Policy contains
    everything the patch is there to add.
    """
    log(f"--- {prefix}Checking that Mastodon boots with the patch (about a minute) ---")
    stdout, stderr, code = ssh.execute_sudo(
        f"su - {user} -c '{_RBENV_PATH}; cd {app_dir} && "
        f'RAILS_ENV=production bundle exec rails runner "{_BOOT_CHECK_RUBY}"\'',
        timeout=_BOOT_CHECK_TIMEOUT,
    )
    if code != 0:
        _log_cmd_output(log, stdout, stderr, code)
        log(f"ERROR: {prefix}Mastodon does not boot with the patch applied (exit {code})")
        return False
    sources = (stdout or "").replace(";", " ").split()
    missing = [needed for needed in patch.csp_must_include if not any(src == needed for src in sources)]
    if missing:
        _log_cmd_output(log, stdout, stderr, code, max_chars=1500)
        log(f"ERROR: {prefix}Mastodon boots, but its Content-Security-Policy does not allow "
            f"{', '.join(missing)} — the patch would have no effect.")
        return False
    log(f"{prefix}Mastodon boots and the Content-Security-Policy allows {', '.join(patch.csp_must_include)}.")
    return True


def _patch_guest(guest, credential, user, app_dir, encoded, log, prefix="", patch=None):
    """Apply the patch on one app guest. Returns APPLIED, ALREADY_APPLIED or FAILED."""
    patch = patch or DONATE_PATCH
    applied = False
    try:
        with SSHClient.from_credential(guest.ip_address, credential) as ssh:
            # A patch that reverses cleanly is already in the tree.
            log(f"--- {prefix}Checking the checkout ---")
            _, _, code = _git_apply(ssh, user, app_dir, encoded, "--reverse --check")
            if code == 0:
                log(f"{prefix}The {patch.label} patch is already applied — nothing to do.")
                return ALREADY_APPLIED

            stdout, stderr, code = _git_apply(ssh, user, app_dir, encoded, "--check")
            if code != 0:
                _log_cmd_output(log, stdout, stderr, code, max_chars=1500)
                log(f"ERROR: {prefix}the patch does not apply cleanly to {app_dir} (and is not already "
                    f"fully applied). It was made against {patch.base} — the {patch.upstream_files} have "
                    "probably changed upstream and the patch needs to be remade. Nothing was changed.")
                if patch.token_placeholder:
                    log(f"{prefix}If the token was changed since the patch was last applied, that is the "
                        "cause instead: the checkout still carries the patch with the old token. Save the "
                        "old token again, or revert the patched files on the guest, and retry.")
                return FAILED
            log(f"{prefix}Patch applies cleanly.")

            # The asset build / boot check is what needs the memory; check before touching the tree.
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

            if patch.rebuild_assets:
                ready = _build_assets(ssh, user, app_dir, log, prefix)
            else:
                ready = _check_boot(ssh, user, app_dir, patch, log, prefix)
            if not ready:
                if _rollback(ssh, user, app_dir, encoded, log, prefix, patch=patch):
                    applied = False
                return FAILED

            log(f"--- {prefix}Restarting mastodon-web ---")
            stdout, stderr, code = ssh.execute_sudo("systemctl restart mastodon-web", timeout=60)
            if code != 0:
                _log_cmd_output(log, stdout, stderr, code, max_chars=1000)
                built = "the assets are built" if patch.rebuild_assets else "Mastodon boots with it"
                log(f"ERROR: {prefix}the patch is applied and {built}, but mastodon-web "
                    f"did not restart (exit {code}) — restart it by hand for the change to appear.")
                return FAILED
            log(f"{prefix}mastodon-web restarted.")
            return APPLIED
    except Exception as e:
        log(f"{prefix}SSH ERROR: {e}")
        if applied:
            # The connection dropped after the tree was changed and before the
            # build / boot check was known good — reconnect and take the patch back out.
            try:
                with SSHClient.from_credential(guest.ip_address, credential) as ssh:
                    _rollback(ssh, user, app_dir, encoded, log, prefix, patch=patch)
            except Exception:
                log(f"WARNING: {prefix}could not reconnect to roll the patch back — it is still applied "
                    f"in {app_dir} and has not been verified.")
        return FAILED


def run_mastodon_patch(patch, log_callback=None):
    """Apply ``patch`` on the Mastodon app guest(s).

    For each configured app guest: skip if the patch is already in the tree,
    refuse if it does not apply cleanly or memory is too low, otherwise apply
    it, rebuild the assets (or, for a patch that needs no build, check that
    Mastodon still boots) and restart mastodon-web.  A failed build or boot
    check rolls the patch back before anything is restarted.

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
        encoded = _load_patch_b64(patch)
    except PatchNotConfigured as e:
        return fail(str(e))
    except OSError as e:
        return fail(f"could not read the patch file {patch.path.name}: {e}")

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
        log(f"=== {patch.label} patch: {guest.name} ===")
        credential = guest.credential or Credential.query.filter_by(is_default=True).first()
        if not credential:
            log(f"ERROR: {prefix}no SSH credential available for '{guest.name}'")
            success = False
        elif not guest.ip_address:
            log(f"ERROR: {prefix}no IP address configured for '{guest.name}'")
            success = False
        elif _patch_guest(guest, credential, user, app_dir, encoded, log, prefix, patch=patch) == FAILED:
            success = False
        if not success:
            # Leave the remaining guest alone rather than end up half-patched without notice.
            break
        log("")

    if success:
        log(f"Done — {patch.done}.")
    return success, "\n".join(log_lines)


def run_mastodon_donate_patch(log_callback=None):
    """Apply the Donate link patch on the Mastodon app guest(s). Returns (success, log_output)."""
    return run_mastodon_patch(DONATE_PATCH, log_callback=log_callback)


def run_mastodon_analytics_patch(log_callback=None):
    """Apply the Cloudflare Web Analytics patch on the Mastodon app guest(s). Returns (success, log_output)."""
    return run_mastodon_patch(ANALYTICS_PATCH, log_callback=log_callback)
