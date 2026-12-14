from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from auth.audit import log_action
from auth.credential_store import encrypt
from core import credential_scope, root_passwords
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


_NOT_YOURS = "Only a super admin can do that."


def _scoped():
    """True for a self-service user: one limited to credentials within their own tags."""
    return not current_user.can_manage_credentials


def _home():
    """Where this user's credential list lives."""
    return url_for("credentials.index") if _scoped() else url_for("security.index")


def _load(cred_id):
    """The credential, or 404 when a self-service user may not manage it.

    404 rather than "permission denied", so the id cannot be used to find out
    which credentials exist.
    """
    cred = Credential.query.get_or_404(cred_id)
    if not credential_scope.may_manage(current_user, cred):
        abort(404)
    return cred


def _own_tags_only(tags):
    """Error message when a self-service user's tag choice is not allowed, else None."""
    if not _scoped():
        return None
    if not tags:
        return "Tick at least one of your tags: a credential you add is limited to your own tags."
    allowed = {t.id for t in current_user.allowed_tags}
    if any(t.id not in allowed for t in tags):
        return "Invalid tag selection."
    return None


@bp.before_request
@login_required
def _require_login():
    if not (current_user.can_manage_credentials or current_user.can_manage_tag_credentials):
        flash("Super admin access required.", "error")
        return redirect(url_for("dashboard.index"))


@bp.route("/")
def index():
    """Super admins manage credentials on the Security page; this is the self-service list."""
    if not _scoped():
        return redirect(url_for("security.index"))
    return render_template(
        "credentials.html",
        credentials=credential_scope.manageable_by(current_user),
        tags=sorted(current_user.allowed_tags, key=lambda t: t.name),
    )


@bp.route("/add", methods=["POST"])
def add():
    name = request.form.get("name", "").strip()
    username = request.form.get("username", "root").strip()
    auth_type = request.form.get("auth_type", "password")
    is_default = "is_default" in request.form

    if not name:
        flash("Name is required.", "error")
        return redirect(_home())

    if auth_type not in VALID_AUTH_TYPES:
        flash("Authentication type must be 'password' or 'key'.", "error")
        return redirect(_home())

    if auth_type == "password":
        value = request.form.get("password", "")
    else:
        value = request.form.get("private_key", "")

    if not value:
        flash("Password or private key is required.", "error")
        return redirect(_home())

    tags = _posted_tags()
    if tags is None:
        flash("Invalid tag selection.", "error")
        return redirect(_home())
    tag_error = _own_tags_only(tags)
    if tag_error:
        flash(tag_error, "error")
        return redirect(_home())
    if tags and is_default:
        flash(_TAGGED_DEFAULT, "error")
        return redirect(_home())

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
    return redirect(_home())


@bp.route("/<int:cred_id>/edit", methods=["POST"])
def edit(cred_id):
    cred = _load(cred_id)

    name = request.form.get("name", "").strip()
    username = request.form.get("username", "").strip()
    auth_type = request.form.get("auth_type", "")
    is_default = "is_default" in request.form

    if not name:
        flash("Name is required.", "error")
        return redirect(_home())

    # A saved root password is never used to connect, so it has no tag limit.
    tags = [] if cred.revealable else _posted_tags()
    if tags is None:
        flash("Invalid tag selection.", "error")
        return redirect(_home())
    tag_error = _own_tags_only(tags)
    if tag_error:
        flash(tag_error, "error")
        return redirect(_home())
    if tags and is_default:
        flash(_TAGGED_DEFAULT, "error")
        return redirect(_home())

    cred.name = name
    cred.username = username or cred.username

    # Only update auth type and value if a new value is provided
    if auth_type:
        if auth_type not in VALID_AUTH_TYPES:
            flash("Authentication type must be 'password' or 'key'.", "error")
            return redirect(_home())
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
    return redirect(_home())


@bp.route("/<int:cred_id>/reveal", methods=["POST"])
def reveal(cred_id):
    """Show a root password saved at container creation. Nothing else is readable.

    Reached from the Credentials tab, so it also covers a saved password whose
    guest has since been removed from the tool. Logged before the value leaves.
    """
    if _scoped():
        return jsonify({"error": _NOT_YOURS}), 403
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
    if _scoped():
        flash(_NOT_YOURS, "error")
        return redirect(_home())
    cred = Credential.query.get_or_404(cred_id)
    if cred.revealable:
        flash("A saved root password cannot be the default credential.", "error")
        return redirect(_home())
    if cred.tags:
        flash(_TAGGED_DEFAULT, "error")
        return redirect(_home())
    Credential.query.filter_by(is_default=True).update({"is_default": False})
    cred.is_default = True
    log_action("credential_set_default", "credential", resource_id=cred.id, resource_name=cred.name)
    db.session.commit()
    flash(f"'{cred.name}' set as default credential.", "success")
    return redirect(_home())


@bp.route("/<int:cred_id>/delete", methods=["POST"])
def delete(cred_id):
    cred = _load(cred_id)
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
        return redirect(_home())

    log_action("credential_delete", "credential", resource_id=cred.id, resource_name=name)
    Guest.query.filter_by(root_credential_id=cred.id).update({"root_credential_id": None})
    db.session.delete(cred)
    db.session.commit()
    flash(f"Credential '{name}' deleted.", "warning")
    return redirect(_home())
