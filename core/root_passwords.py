"""Root passwords saved when a container is created.

A container's root password normally goes to Proxmox and is then forgotten.
When the creator asks for it to be kept, it becomes a :class:`Credential`
marked ``revealable`` and linked from the guest (``Guest.root_credential``).

Only these credentials can ever be read back.  Everything else in the
credential store -- SSH private keys, passwords typed into the Credentials
tab, sudo passwords -- stays write-only, exactly as before.  The link is not
the guest's SSH credential (``Guest.credential``): container templates usually
refuse root password logins over SSH, so the tool keeps connecting with
whatever credential it would have used anyway.
"""
import logging

from auth.credential_store import decrypt, encrypt
from models import Credential, Guest, ProxmoxHost, db

logger = logging.getLogger(__name__)


class RevealError(Exception):
    """The saved password cannot be shown; ``message`` is safe for the browser."""

    def __init__(self, message, status=404):
        super().__init__(message)
        self.message = message
        self.status = status


def credential_name(guest_name, vmid):
    return f"root@{guest_name} (CT {vmid})"[:128]


def save(guest_name, vmid, password):
    """Add (not commit) the revealable credential holding a new container's root password."""
    credential = Credential(
        name=credential_name(guest_name, vmid),
        username="root",
        auth_type="password",
        encrypted_value=encrypt(password),
        revealable=True,
        is_default=False,
    )
    db.session.add(credential)
    db.session.flush()
    return credential


def discard(credential_id):
    """Delete (not commit) a saved root password that no longer belongs to a guest.

    Only ever removes a revealable credential nothing else uses, so a mistaken
    id can never take out a credential the tool connects with.
    """
    if credential_id is None:
        return False
    credential = db.session.get(Credential, credential_id)
    if credential is None or not credential.revealable or credential.is_default:
        return False
    if Guest.query.filter_by(credential_id=credential.id).count():
        return False
    if ProxmoxHost.query.filter_by(ssh_credential_id=credential.id).count():
        return False
    Guest.query.filter_by(root_credential_id=credential.id).update({"root_credential_id": None})
    db.session.delete(credential)
    return True


def reveal(credential):
    """Return the plaintext of a saved root password, or raise :class:`RevealError`.

    The caller decides who may ask and writes the audit entry; this only
    enforces that nothing but a saved root password can be read back.
    """
    if credential is None or not credential.revealable or credential.auth_type != "password":
        raise RevealError("No saved root password to show.")
    try:
        value = decrypt(credential.encrypted_value)
    except Exception:
        logger.exception("Could not decrypt saved root password %s", credential.id)
        value = None
    if not value:
        raise RevealError("The saved password could not be decrypted.", status=500)
    return value
