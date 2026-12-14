"""Self-service credentials: "Manage Credentials for Own Tags".

A user with that permission (and without the super-admin Manage Credentials)
gets a Credentials page limited to credentials whose tags are all tags they
hold. They can add one, but only limited to their own tags, and can never set
the default, read a secret, or touch a credential outside their tags.
"""
import pytest

from auth.credential_store import decrypt, encrypt
from core import credential_scope
from models import DEFAULT_ROLES, AuditLog, Credential, Role, Tag, User, db

_USER_PASSWORD = "test-only-SelfServiceUser123!"
_SECRET = "test-only-self-service-secret"
_NEW_SECRET = "test-only-self-service-rotated"
_USER = "ss_owner"
_ROLE = "ss_owner_role"
_PLAIN_USER = "ss_plain"
_PLAIN_ROLE = "ss_plain_role"


def _login(client, username):
    return client.post("/login", data={"username": username, "password": _USER_PASSWORD}, follow_redirects=False)


def _seed(name, *tags, auth_type="key", **fields):
    cred = Credential(name=name, username="root", auth_type=auth_type, encrypted_value=encrypt(_SECRET), **fields)
    cred.tags = list(tags)
    db.session.add(cred)
    return cred


def _user(username, role_name, tags, **flags):
    role = Role(name=role_name, display_name=role_name, level=2, base_tier="operator", can_view_guests=True, **flags)
    db.session.add(role)
    db.session.flush()
    user = User(username=username, display_name=username, role_id=role.id)
    user.set_password(_USER_PASSWORD)
    user.allowed_tags = list(tags)
    db.session.add(user)


@pytest.fixture()
def world(app):
    """Credentials inside and outside the owner's one tag. Returns a dict of ids."""
    with app.app_context():
        mine, other = Tag(name="ss-mine"), Tag(name="ss-other")
        db.session.add_all([mine, other])
        db.session.flush()

        ids = {
            "mine": mine.id, "other": other.id,
            "own": _seed("ss-own-key", mine),
            "shared": _seed("ss-shared-key", mine, other),
            "foreign": _seed("ss-foreign-key", other),
            "open": _seed("ss-open-key"),
            "saved_root": _seed("ss-saved-root", auth_type="password", revealable=True),
        }
        _user(_USER, _ROLE, [mine], can_manage_tag_credentials=True)
        _user(_PLAIN_USER, _PLAIN_ROLE, [mine])
        db.session.commit()
        ids = {k: (v if isinstance(v, int) else v.id) for k, v in ids.items()}
    yield ids
    with app.app_context():
        db.session.rollback()
        for username in (_USER, _PLAIN_USER):
            user = User.query.filter_by(username=username).first()
            if user:
                user.allowed_tags = []
                db.session.delete(user)
        for role_name in (_ROLE, _PLAIN_ROLE):
            role = Role.query.filter_by(name=role_name).first()
            if role:
                db.session.delete(role)
        for cred in Credential.query.filter(Credential.name.like("ss-%")).all():
            db.session.delete(cred)
        for tag in Tag.query.filter(Tag.name.like("ss-%")).all():
            db.session.delete(tag)
        db.session.commit()


@pytest.fixture()
def owner(app, world):
    with app.test_client() as c:
        assert _login(c, _USER).status_code == 302
        yield c


def _get(ident):
    return db.session.get(Credential, ident)


def _add_form(name, *tag_ids, **extra):
    return {"name": name, "username": "root", "auth_type": "key", "private_key": _SECRET,
            "tag_ids": [str(t) for t in tag_ids], **extra}


def _edit_form(name, *tag_ids, **extra):
    return {"name": name, "username": "root", "tag_ids": [str(t) for t in tag_ids], **extra}


# ---------------------------------------------------------------------------
# The permission
# ---------------------------------------------------------------------------


class TestPermission:
    def test_it_is_a_role_permission(self):
        assert "can_manage_tag_credentials" in Role.PERMISSION_FIELDS
        assert Role.PERMISSION_LABELS["can_manage_tag_credentials"] == "Manage Credentials for Own Tags"

    def test_only_super_admin_has_it_by_default(self):
        granted = {r["name"] for r in DEFAULT_ROLES if r["can_manage_tag_credentials"]}
        assert granted == {"super_admin"}

    def test_user_property_follows_the_role(self, app, world):
        with app.app_context():
            assert User.query.filter_by(username=_USER).one().can_manage_tag_credentials is True
            assert User.query.filter_by(username=_PLAIN_USER).one().can_manage_tag_credentials is False
            assert User.query.filter_by(username="admin").one().can_manage_tag_credentials is True
            assert User(username="ss_no_role").can_manage_tag_credentials is False


class TestMayManage:
    def _may(self, username, key, world):
        return credential_scope.may_manage(User.query.filter_by(username=username).one(), _get(world[key]))

    def test_owner_manages_only_credentials_wholly_within_their_tags(self, app, world):
        with app.app_context():
            assert self._may(_USER, "own", world)
            # Shared with a tag they do not hold: not theirs alone to change.
            assert not self._may(_USER, "shared", world)
            assert not self._may(_USER, "foreign", world)
            assert not self._may(_USER, "open", world)
            assert not self._may(_USER, "saved_root", world)

    def test_owner_never_manages_the_default(self, app, world):
        with app.app_context():
            _get(world["own"]).is_default = True
            db.session.flush()
            assert not self._may(_USER, "own", world)
            db.session.rollback()

    def test_without_the_permission_nothing_is_manageable(self, app, world):
        with app.app_context():
            assert not self._may(_PLAIN_USER, "own", world)

    def test_super_admin_manages_everything(self, app, world):
        with app.app_context():
            for key in ("own", "shared", "foreign", "open", "saved_root"):
                assert self._may("admin", key, world)

    def test_manageable_by_lists_only_their_own(self, app, world):
        with app.app_context():
            user = User.query.filter_by(username=_USER).one()
            assert [c.name for c in credential_scope.manageable_by(user)] == ["ss-own-key"]


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------


class TestPage:
    def test_owner_sees_only_their_own_credentials(self, owner, world):
        resp = owner.get("/credentials/")
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "ss-own-key" in html
        for hidden in ("ss-shared-key", "ss-foreign-key", "ss-open-key", "ss-saved-root"):
            assert hidden not in html
        assert _SECRET not in html

    def test_owner_is_offered_only_their_own_tags(self, owner, world):
        html = owner.get("/credentials/").get_data(as_text=True)
        assert f'id="addCredTag{world["mine"]}"' in html
        assert f'id="addCredTag{world["other"]}"' not in html

    def test_owner_gets_a_navigation_link(self, owner, world):
        assert 'href="/credentials"' in owner.get("/credentials/").get_data(as_text=True)

    def test_super_admin_has_no_separate_link_and_is_sent_to_security(self, auth_client, world):
        resp = auth_client.get("/credentials/", follow_redirects=False)
        assert resp.status_code == 302
        assert "/security/" in resp.headers["Location"]
        assert 'href="/credentials"' not in auth_client.get("/").get_data(as_text=True)

    def test_user_without_the_permission_is_turned_away(self, app, world):
        with app.test_client() as c:
            _login(c, _PLAIN_USER)
            resp = c.get("/credentials/", follow_redirects=False)
            assert resp.status_code == 302
            assert resp.headers["Location"] == "/"
            resp = c.post("/credentials/add", data=_add_form("ss-added", world["mine"]))
            assert resp.status_code == 302
        with app.app_context():
            assert Credential.query.filter_by(name="ss-added").first() is None


# ---------------------------------------------------------------------------
# Adding
# ---------------------------------------------------------------------------


class TestAdd:
    def test_owner_adds_a_credential_limited_to_their_tag(self, app, owner, world):
        resp = owner.post("/credentials/add", data=_add_form("ss-added", world["mine"]))
        assert resp.status_code == 302
        assert resp.headers["Location"].endswith("/credentials/")
        with app.app_context():
            cred = Credential.query.filter_by(name="ss-added").one()
            assert [t.name for t in cred.tags] == ["ss-mine"]
            assert decrypt(cred.encrypted_value) == _SECRET
            assert not cred.is_default
            entry = AuditLog.query.filter_by(action="credential_add", resource_id=cred.id).order_by(AuditLog.id.desc()).first()
            assert entry.details == {"tags": ["ss-mine"]}
            assert entry.user.username == _USER

    def test_a_tag_is_required(self, app, owner, world):
        resp = owner.post("/credentials/add", data=_add_form("ss-added"), follow_redirects=True)
        assert b"Tick at least one of your tags" in resp.data
        with app.app_context():
            assert Credential.query.filter_by(name="ss-added").first() is None

    @pytest.mark.parametrize("keys", [("other",), ("mine", "other")])
    def test_a_tag_the_owner_does_not_hold_is_refused(self, app, owner, world, keys):
        form = _add_form("ss-added", *[world[k] for k in keys])
        resp = owner.post("/credentials/add", data=form, follow_redirects=True)
        assert b"Invalid tag selection." in resp.data
        with app.app_context():
            assert Credential.query.filter_by(name="ss-added").first() is None

    def test_owner_cannot_add_a_default_credential(self, app, owner, world):
        form = _add_form("ss-added", world["mine"], is_default="on")
        resp = owner.post("/credentials/add", data=form, follow_redirects=True)
        assert b"cannot be the default credential" in resp.data
        with app.app_context():
            assert Credential.query.filter_by(name="ss-added").first() is None


# ---------------------------------------------------------------------------
# Editing and deleting
# ---------------------------------------------------------------------------


class TestEdit:
    def test_owner_edits_their_own_credential(self, app, owner, world):
        form = _edit_form("ss-own-renamed", world["mine"], auth_type="key", private_key=_NEW_SECRET)
        resp = owner.post(f"/credentials/{world['own']}/edit", data=form)
        assert resp.status_code == 302
        assert resp.headers["Location"].endswith("/credentials/")
        with app.app_context():
            cred = _get(world["own"])
            assert cred.name == "ss-own-renamed"
            assert decrypt(cred.encrypted_value) == _NEW_SECRET
            assert [t.name for t in cred.tags] == ["ss-mine"]

    @pytest.mark.parametrize("key", ["shared", "foreign", "open", "saved_root"])
    def test_other_credentials_do_not_exist_for_the_owner(self, app, owner, world, key):
        form = _edit_form("ss-hijacked", world["mine"], auth_type="key", private_key=_NEW_SECRET)
        resp = owner.post(f"/credentials/{world[key]}/edit", data=form)
        assert resp.status_code == 404
        with app.app_context():
            cred = _get(world[key])
            assert cred.name != "ss-hijacked"
            assert decrypt(cred.encrypted_value) == _SECRET

    def test_owner_cannot_remove_the_limit(self, app, owner, world):
        resp = owner.post(f"/credentials/{world['own']}/edit", data=_edit_form("ss-own-key"), follow_redirects=True)
        assert b"Tick at least one of your tags" in resp.data
        with app.app_context():
            assert [t.name for t in _get(world["own"]).tags] == ["ss-mine"]

    def test_owner_cannot_widen_it_to_a_tag_they_do_not_hold(self, app, owner, world):
        form = _edit_form("ss-own-key", world["mine"], world["other"])
        resp = owner.post(f"/credentials/{world['own']}/edit", data=form, follow_redirects=True)
        assert b"Invalid tag selection." in resp.data
        with app.app_context():
            assert [t.name for t in _get(world["own"]).tags] == ["ss-mine"]

    def test_owner_cannot_make_it_the_default(self, app, owner, world):
        form = _edit_form("ss-own-key", world["mine"], is_default="on")
        owner.post(f"/credentials/{world['own']}/edit", data=form)
        resp = owner.post(f"/credentials/{world['own']}/set-default", follow_redirects=True)
        assert b"Only a super admin can do that." in resp.data
        with app.app_context():
            assert not _get(world["own"]).is_default


class TestDelete:
    def test_owner_deletes_their_own_credential(self, app, owner, world):
        resp = owner.post(f"/credentials/{world['own']}/delete")
        assert resp.status_code == 302
        with app.app_context():
            assert _get(world["own"]) is None

    @pytest.mark.parametrize("key", ["shared", "foreign", "open", "saved_root"])
    def test_owner_cannot_delete_other_credentials(self, app, owner, world, key):
        resp = owner.post(f"/credentials/{world[key]}/delete")
        assert resp.status_code == 404
        with app.app_context():
            assert _get(world[key]) is not None


class TestReveal:
    def test_owner_cannot_reveal_a_saved_root_password(self, owner, world):
        resp = owner.post(f"/credentials/{world['saved_root']}/reveal")
        assert resp.status_code == 403
        assert _SECRET not in resp.get_data(as_text=True)


class TestSuperAdminIsUnchanged:
    def test_super_admin_still_adds_a_credential_without_tags(self, app, auth_client, world):
        resp = auth_client.post("/credentials/add", data=_add_form("ss-added"))
        assert resp.status_code == 302
        assert "/security/" in resp.headers["Location"]
        with app.app_context():
            assert Credential.query.filter_by(name="ss-added").one().tags == []

    def test_super_admin_still_edits_any_credential(self, app, auth_client, world):
        resp = auth_client.post(f"/credentials/{world['foreign']}/edit",
                                data=_edit_form("ss-foreign-renamed", world["other"]))
        assert resp.status_code == 302
        with app.app_context():
            assert _get(world["foreign"]).name == "ss-foreign-renamed"
