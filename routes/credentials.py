from flask import Blueprint, flash, jsonify, redirect, request, url_for
from flask_login import current_user, login_required

from auth.audit import log_action
from auth.credential_store import encrypt
from core import root_passwords
from models import Credential, Guest, ProxmoxHost, Tag, db

bp = Blueprint("credentials", __name__)

# The only values SSHClient.from_credential() knows how to use.
VALID_AUTH_TYPES = ("password", "key")

_TAGGED_DEFAULT = (
    "A credential limited to tags cannot be the default credential: "
    "the default is used on every guest that has no credential of its own."
)


def _posted_tags():
    """Tags ticked on the credential form, or None when the selection is invalid."""
    try:
        tag_ids = {int(t) for t in request.form.getlist("tag_ids")}
    except (TypeError, ValueError):
        return None
    if not tag_ids:
        return []
    tags = Tag.query.filter(Tag.id.in_(tag_ids)).order_by(Tag.name).all()
    return tags if len(tags) == len(tag_ids) else None


@bp.before_request
@login_required
def _require_login():
    if not current_user.can_manage_credentials:
        flash("Super admin access required.", "error")
        return redirect(url_for("dashboard.index"))


@bp.route("/")
def index():
    return redirect(url_for("security.index"))


@bp.route("/add", methods=["POST"])
def add():
    name = request.form.get("name", "").strip()
    username = request.form.get("username", "root").strip()
    auth_type = request.form.get("auth_type", "password")
    is_default = "is_default" in request.form

    if not name:
        flash("Name is required.", "error")
        return redirect(url_for("security.index"))

    if auth_type not in VALID_AUTH_TYPES:
        flash("Authentication type must be 'password' or 'key'.", "error")
        return redirect(url_for("security.index"))

    if auth_type == "password":
        value = request.form.get("password", "")
    else:
        value = request.form.get("private_key", "")

    if not value:
        flash("Password or private key is required.", "error")
        return redirect(url_for("security.index"))

    tags = _posted_tags()
    if tags is None:
        flash("Invalid tag selection.", "error")
        return redirect(url_for("security.index"))
    if tags and is_default:
        flash(_TAGGED_DEFAULT, "error")
        return redirect(url_for("security.index"))

    # If setting as default, unset other defaults
    if is_default:
        Credential.query.filter_by(is_default=True).update({"is_default": False})

    sudo_password = request.form.get("sudo_password", "").strip()

    cred = Credential(
        name=name,
        username=username,
        auth_type=auth_type,
        encrypted_value=encrypt(value),
        encrypted_sudo_password=encrypt(sudo_password) if sudo_password else None,
        is_default=is_default,
    )
    cred.tags = tags
    db.session.add(cred)
    db.session.flush()
    log_action("credential_add", "credential", resource_id=cred.id, resource_name=name,
               details={"tags": [t.name for t in tags]} if tags else None)
    db.session.commit()

    flash(f"Credential '{name}' added.", "success")
    return redirect(url_for("security.index"))


@bp.route("/<int:cred_id>/edit", methods=["POST"])
def edit(cred_id):
    cred = Credential.query.get_or_404(cred_id)

    name = request.form.get("name", "").strip()
    username = request.form.get("username", "").strip()
    auth_type = request.form.get("auth_type", "")
    is_default = "is_default" in request.form

    if not name:
        flash("Name is required.", "error")
        return redirect(url_for("security.index"))

    # A saved root password is never used to connect, so it has no tag limit.
    tags = [] if cred.revealable else _posted_tags()
    if tags is None:
        flash("Invalid tag selection.", "error")
        return redirect(url_for("security.index"))
    if tags and is_default:
        flash(_TAGGED_DEFAULT, "error")
        return redirect(url_for("security.index"))

    cred.name = name
    cred.username = username or cred.username

    # Only update auth type and value if a new value is provided
    if auth_type:
        if auth_type not in VALID_AUTH_TYPES:
            flash("Authentication type must be 'password' or 'key'.", "error")
            return redirect(url_for("security.index"))
        if auth_type == "password":
            new_value = request.form.get("password", "")
        else:
            new_value = request.form.get("private_key", "")
        if new_value:
            cred.auth_type = auth_type
            cred.encrypted_value = encrypt(new_value)
            # Only a password can stay readable: a private key never is.
            if auth_type != "password":
                cred.revealable = False

    # Update sudo password (blank = clear it)
    sudo_password = request.form.get("sudo_password", "").strip()
    if sudo_password:
        cred.encrypted_sudo_password = encrypt(sudo_password)
    elif "clear_sudo_password" in request.form:
        cred.encrypted_sudo_password = None

    if is_default and not cred.is_default:
        Credential.query.filter_by(is_default=True).update({"is_default": False})
        cred.is_default = True
    elif not is_default and cred.is_default:
        cred.is_default = False

    old_tags = sorted(t.name for t in cred.tags)
    new_tags = sorted(t.name for t in tags)
    cred.tags = tags
    log_action("credential_edit", "credential", resource_id=cred.id, resource_name=name,
               details={"tags": new_tags, "previous_tags": old_tags} if new_tags != old_tags else None)
    db.session.commit()
    flash(f"Credential '{name}' updated.", "success")
    return redirect(url_for("security.index"))


@bp.route("/<int:cred_id>/reveal", methods=["POST"])
def reveal(cred_id):
    """Show a root password saved at container creation. Nothing else is readable.

    Reached from the Credentials tab, so it also covers a saved password whose
    guest has since been removed from the tool. Logged before the value leaves.
    """
    cred = Credential.query.get_or_404(cred_id)
    try:
        password = root_passwords.reveal(cred)
    except root_passwords.RevealError as e:
        return jsonify({"error": e.message}), e.status

    log_action("credential_reveal", "credential", resource_id=cred.id, resource_name=cred.name,
               details={"via": "credentials"})
    db.session.commit()

    response = jsonify({"username": cred.username, "password": password})
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/<int:cred_id>/set-default", methods=["POST"])
def set_default(cred_id):
    cred = Credential.query.get_or_404(cred_id)
    if cred.revealable:
        flash("A saved root password cannot be the default credential.", "error")
        return redirect(url_for("security.index"))
    if cred.tags:
        flash(_TAGGED_DEFAULT, "error")
        return redirect(url_for("security.index"))
    Credential.query.filter_by(is_default=True).update({"is_default": False})
    cred.is_default = True
    log_action("credential_set_default", "credential", resource_id=cred.id, resource_name=cred.name)
    db.session.commit()
    flash(f"'{cred.name}' set as default credential.", "success")
    return redirect(url_for("security.index"))


@bp.route("/<int:cred_id>/delete", methods=["POST"])
def delete(cred_id):
    cred = Credential.query.get_or_404(cred_id)
    name = cred.name

    # Refuse while anything still points at it: guests would silently fall back
    # to the default credential and hosts would keep a dangling FK.
    guest_count = Guest.query.filter_by(credential_id=cred.id).count()
    host_count = ProxmoxHost.query.filter_by(ssh_credential_id=cred.id).count()
    if guest_count or host_count:
        parts = []
        if guest_count:
            parts.append(f"{guest_count} guest(s)")
        if host_count:
            parts.append(f"{host_count} host(s)")
        flash(
            f"Credential '{name}' is still used by {' and '.join(parts)}. "
            "Reassign them before deleting it.",
            "error",
        )
        return redirect(url_for("security.index"))

    log_action("credential_delete", "credential", resource_id=cred.id, resource_name=name)
    Guest.query.filter_by(root_credential_id=cred.id).update({"root_credential_id": None})
    db.session.delete(cred)
    db.session.commit()
    flash(f"Credential '{name}' deleted.", "warning")
    return redirect(url_for("security.index"))
