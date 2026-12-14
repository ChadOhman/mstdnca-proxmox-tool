"""Who may assign which SSH credential, and to what.

A credential can be limited to tags (Security > Credentials).  Two rules follow,
and they answer different questions:

* **Where a credential may be used.**  A credential with tags may only be
  assigned to, and used on, a guest or host carrying one of those tags.  The
  use-time half lives on the models (``Credential.usable_on``,
  ``Guest.credential``, ``ProxmoxHost.ssh_credential``); this module is the
  assignment-time half, so a bad pick is refused with a message instead of
  silently not working.

* **Who may pick a credential.**  Admin-tier users may pick any credential.
  Everyone else may only pick a credential that shares a tag with them, so a
  credential without tags is admin-only to assign, the same way a guest or host
  without tags is admin-only.  Without this, someone with root on one of their
  own guests could attach another group's password credential to it and read
  the password off the wire when the tool next connected.

A root password saved at container creation (``Credential.revealable``) is never
an SSH credential and is never offered or accepted here.

There is a third rule, for the Credentials pages rather than the pickers:

* **Who may add, edit or delete a credential.**  ``can_manage_credentials``
  (super admin) manages all of them.  ``can_manage_tag_credentials`` is the
  self-service form: such a user manages only credentials whose tags are *all*
  tags they hold, and must tag every credential they add with at least one of
  their own.  "All", not "any": a credential shared with a second group is not
  theirs alone to change.
"""

from models import Credential, db


class ScopeError(Exception):
    """A credential may not be assigned here. ``message`` is safe to show."""

    def __init__(self, message):
        super().__init__(message)
        self.message = message


# Shown when the credential does not exist, is not an SSH credential, or is one
# this user may not pick.  One message for all three, so the form cannot be
# used to find out which credentials exist.
INVALID = "Invalid credential selection."


def may_assign(user, credential):
    """May ``user`` pick ``credential`` at all (leaving aside where it goes)?"""
    if credential is None or credential.revealable:
        return False
    if user.is_admin:
        return True
    allowed = {t.id for t in user.allowed_tags}
    return any(t.id in allowed for t in credential.tags)


def may_manage(user, credential):
    """May ``user`` edit or delete ``credential``?"""
    if user.can_manage_credentials:
        return True
    if not user.can_manage_tag_credentials:
        return False
    # Never the default (it reaches every group's guests), a saved root
    # password, or a credential with no tag limit.
    if credential.revealable or credential.is_default or not credential.tags:
        return False
    allowed = {t.id for t in user.allowed_tags}
    return all(t.id in allowed for t in credential.tags)


def manageable_by(user):
    """Credentials ``user`` may edit or delete, by name."""
    return [c for c in Credential.query.order_by(Credential.name).all() if may_manage(user, c)]


def assignable_by(user, target=None, keep_id=None):
    """Credentials to offer ``user`` in a picker, by name.

    With ``target`` (a guest or host) the list is narrowed to credentials that
    may be used on it.  ``keep_id`` is the credential already assigned: it stays
    in the list so that saving the form unchanged does not drop it.
    """
    offered = []
    for credential in Credential.query.filter_by(revealable=False).order_by(Credential.name).all():
        if credential.id == keep_id:
            offered.append(credential)
        elif may_assign(user, credential) and (target is None or credential.usable_on(target)):
            offered.append(credential)
    return offered


def limit_text(credential, noun="guests"):
    """ "limited to guests tagged a or b", for messages and option labels."""
    names = sorted(t.name for t in credential.tags)
    return f"limited to {noun} tagged {' or '.join(names)}"


def resolve(user, raw_id, tags, *, current_id=None, noun="guests"):
    """Turn a submitted ``credential_id`` into a credential ``user`` may assign.

    ``tags`` are the tags the guest or host will carry once the form is saved.
    Returns None for an empty value ("use the default").  Raises
    :class:`ScopeError` otherwise when the pick is not allowed.  The credential
    already assigned (``current_id``) is always accepted, so an unrelated edit
    by someone who could not have picked it does not fail or clear it.
    """
    raw_id = (raw_id or "").strip() if isinstance(raw_id, str) else raw_id
    if not raw_id:
        return None
    try:
        credential_id = int(raw_id)
    except (TypeError, ValueError):
        raise ScopeError(INVALID) from None

    credential = db.session.get(Credential, credential_id)
    if credential is None or credential.revealable:
        raise ScopeError(INVALID)
    if credential.id == current_id:
        return credential
    if not may_assign(user, credential):
        raise ScopeError(INVALID)
    if credential.tags:
        wanted = {t.id for t in credential.tags}
        if not any(t.id in wanted for t in tags):
            raise ScopeError(f"Credential '{credential.name}' is {limit_text(credential, noun)}.")
    return credential
