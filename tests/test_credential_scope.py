"""An SSH credential can be limited to tags.

Two rules are covered. Where a credential may be used: one with tags is only
used on, and only accepted for, a guest or host carrying one of them. Who may
pick it: admins any credential, everyone else only one that shares a tag with
them, so a credential without tags is admin-only to assign.
"""
from unittest.mock import patch

import pytest

from auth.credential_store import encrypt
from core import credential_scope
from models import AuditLog, Credential, Guest, ProxmoxHost, Role, Tag, User, db
from tests.test_guest_create import _ct_form, _proxmox

_USER_PASSWORD = "test-only-CredScopeUser123!"
_SECRET = "test-only-cred-scope-secret"
_OPERATOR = "cs_operator"
_OPERATOR_ROLE = "cs_operator_role"


def _login(client, username):
    return client.post("/login", data={"username": username, "password": _USER_PASSWORD}, follow_redirects=False)


def _seed(name, *tags, auth_type="key", **fields):
    cred = Credential(name=name, username="root", auth_type=auth_type, encrypted_value=encrypt(_SECRET), **fields)
    cred.tags = list(tags)
    db.session.add(cred)
    return cred


def _guest(name, host_id, vmid, *tags):
    guest = Guest(name=name, guest_type="ct", vmid=vmid, proxmox_host_id=host_id, ip_address="192.0.2.10")
    guest.tags = list(tags)
    db.session.add(guest)
    return guest


@pytest.fixture()
def world(app):
    """Two tags, a credential for each plus one without tags, and guests to match.

    Returns a dict of ids. The operator holds only the "cs-pix" tag.
    """
    with app.app_context():
        pix, other = Tag(name="cs-pix"), Tag(name="cs-other")
        host = ProxmoxHost(name="cs-node-a", hostname="cs-node-a.lab.test", host_type="pve")
        db.session.add_all([pix, other, host])
        db.session.flush()

        open_cred = _seed("cs-open")
        pix_cred = _seed("cs-pix-key", pix)
        other_cred = _seed("cs-other-key", other)
        saved_root = _seed("cs-saved-root", auth_type="password", revealable=True)

        g_pix = _guest("cs-guest-pix", host.id, 901, pix)
        g_other = _guest("cs-guest-other", host.id, 902, other)
        g_none = _guest("cs-guest-none", host.id, 903)

        role = Role(name=_OPERATOR_ROLE, display_name=_OPERATOR_ROLE, level=2, base_tier="operator",
                    can_view_guests=True, can_manage_guests=True, can_create_guests=True)
        db.session.add(role)
        db.session.flush()
        user = User(username=_OPERATOR, display_name=_OPERATOR, role_id=role.id)
        user.set_password(_USER_PASSWORD)
        user.allowed_tags = [pix]
        db.session.add(user)
        db.session.commit()

        ids = {
            "pix": pix.id, "other": other.id, "host": host.id,
            "open_cred": open_cred.id, "pix_cred": pix_cred.id, "other_cred": other_cred.id,
            "saved_root": saved_root.id,
            "g_pix": g_pix.id, "g_other": g_other.id, "g_none": g_none.id,
        }
    yield ids
    with app.app_context():
        db.session.rollback()
        user = User.query.filter_by(username=_OPERATOR).first()
        if user:
            user.allowed_tags = []
            db.session.delete(user)
        role = Role.query.filter_by(name=_OPERATOR_ROLE).first()
        if role:
            db.session.delete(role)
        for guest in Guest.query.filter(Guest.name.like("cs-%")).all():
            db.session.delete(guest)
        db.session.flush()
        host = db.session.get(ProxmoxHost, ids["host"])
        if host:
            host.ssh_credential_id = None
            db.session.delete(host)
        for cred in Credential.query.filter(Credential.name.like("cs-%")).all():
            db.session.delete(cred)
        for tag in Tag.query.filter(Tag.name.like("cs-%")).all():
            db.session.delete(tag)
        db.session.commit()
    import routes.api as api_mod
    for key in [k for k in api_mod._create_jobs if k[0] == ids["host"]]:
        api_mod._create_jobs.pop(key, None)


@pytest.fixture()
def operator_client(app, world):
    with app.test_client() as c:
        assert _login(c, _OPERATOR).status_code == 302
        yield c


def _get(model, ident):
    return db.session.get(model, ident)


# ---------------------------------------------------------------------------
# Where a credential may be used
# ---------------------------------------------------------------------------


class TestUsableOn:
    def test_a_credential_without_tags_is_usable_anywhere(self, app, world):
        with app.app_context():
            cred = _get(Credential, world["open_cred"])
            assert cred.usable_on(_get(Guest, world["g_pix"]))
            assert cred.usable_on(_get(Guest, world["g_none"]))
            assert cred.scope_label == ""

    def test_a_tagged_credential_is_usable_only_on_a_guest_with_its_tag(self, app, world):
        with app.app_context():
            cred = _get(Credential, world["pix_cred"])
            assert cred.usable_on(_get(Guest, world["g_pix"]))
            assert not cred.usable_on(_get(Guest, world["g_other"]))
            assert not cred.usable_on(_get(Guest, world["g_none"]))
            assert cred.scope_label == "cs-pix only"

    def test_one_shared_tag_is_enough(self, app, world):
        with app.app_context():
            cred = _get(Credential, world["pix_cred"])
            cred.tags = [_get(Tag, world["pix"]), _get(Tag, world["other"])]
            db.session.commit()
            assert cred.usable_on(_get(Guest, world["g_other"]))
            assert cred.scope_label == "cs-other, cs-pix only"


class TestGuestCredential:
    def test_in_scope_assignment_is_used(self, app, world):
        with app.app_context():
            guest = _get(Guest, world["g_pix"])
            guest.credential_id = world["pix_cred"]
            db.session.commit()
            assert guest.credential.id == world["pix_cred"]

    def test_out_of_scope_assignment_is_kept_but_not_used(self, app, world):
        with app.app_context():
            guest = _get(Guest, world["g_other"])
            guest.credential_id = world["pix_cred"]
            db.session.commit()
            assert guest.credential is None
            assert guest.assigned_credential.id == world["pix_cred"]

    def test_losing_the_tag_stops_the_credential_being_used(self, app, world):
        with app.app_context():
            guest = _get(Guest, world["g_pix"])
            guest.credential_id = world["pix_cred"]
            db.session.commit()
            guest.tags = []
            db.session.commit()
            assert guest.credential is None

    def test_limiting_a_credential_later_stops_it_on_guests_outside_the_limit(self, app, world):
        with app.app_context():
            guest = _get(Guest, world["g_other"])
            guest.credential_id = world["open_cred"]
            db.session.commit()
            assert guest.credential.id == world["open_cred"]

            _get(Credential, world["open_cred"]).tags = [_get(Tag, world["pix"])]
            db.session.commit()
            assert guest.credential is None

    def test_setting_the_property_assigns_the_credential(self, app, world):
        with app.app_context():
            guest = _get(Guest, world["g_pix"])
            guest.credential = _get(Credential, world["pix_cred"])
            db.session.commit()
            assert guest.credential_id == world["pix_cred"]
            assert guest in _get(Credential, world["pix_cred"]).guests

    def test_constructor_still_takes_a_credential(self, app, world):
        with app.app_context():
            cred = _get(Credential, world["open_cred"])
            guest = Guest(name="cs-guest-ctor", guest_type="vm", credential=cred)
            db.session.add(guest)
            db.session.commit()
            assert guest.credential_id == cred.id

    def test_deleting_the_tag_lifts_the_limit(self, app, world):
        with app.app_context():
            db.session.delete(_get(Tag, world["pix"]))
            db.session.commit()
            cred = _get(Credential, world["pix_cred"])
            assert cred.tags == []
            assert cred.usable_on(_get(Guest, world["g_none"]))


class TestHostCredential:
    def test_tagged_credential_needs_the_host_to_carry_the_tag(self, app, world):
        with app.app_context():
            host = _get(ProxmoxHost, world["host"])
            host.ssh_credential_id = world["pix_cred"]
            db.session.commit()
            assert host.ssh_credential is None
            assert host.assigned_ssh_credential.id == world["pix_cred"]

            host.tags = [_get(Tag, world["pix"])]
            db.session.commit()
            assert host.ssh_credential.id == world["pix_cred"]


# ---------------------------------------------------------------------------
# Who may pick a credential
# ---------------------------------------------------------------------------


class TestMayAssign:
    def test_admin_may_pick_any_ssh_credential(self, app, world):
        with app.app_context():
            admin = User.query.filter_by(username="admin").one()
            for key in ("open_cred", "pix_cred", "other_cred"):
                assert credential_scope.may_assign(admin, _get(Credential, world[key]))

    def test_operator_may_pick_only_a_credential_sharing_a_tag(self, app, world):
        with app.app_context():
            user = User.query.filter_by(username=_OPERATOR).one()
            assert credential_scope.may_assign(user, _get(Credential, world["pix_cred"]))
            assert not credential_scope.may_assign(user, _get(Credential, world["other_cred"]))
            assert not credential_scope.may_assign(user, _get(Credential, world["open_cred"]))

    def test_a_saved_root_password_is_never_assignable(self, app, world):
        with app.app_context():
            admin = User.query.filter_by(username="admin").one()
            assert not credential_scope.may_assign(admin, _get(Credential, world["saved_root"]))
            assert not credential_scope.may_assign(admin, None)


class TestAssignableBy:
    def _names(self, user, **kwargs):
        return [c.name for c in credential_scope.assignable_by(user, **kwargs) if c.name.startswith("cs-")]

    def test_admin_is_offered_every_ssh_credential(self, app, world):
        with app.app_context():
            admin = User.query.filter_by(username="admin").one()
            assert self._names(admin) == ["cs-open", "cs-other-key", "cs-pix-key"]

    def test_operator_is_offered_only_their_own(self, app, world):
        with app.app_context():
            user = User.query.filter_by(username=_OPERATOR).one()
            assert self._names(user) == ["cs-pix-key"]

    def test_a_target_narrows_the_list_to_what_can_be_used_on_it(self, app, world):
        with app.app_context():
            admin = User.query.filter_by(username="admin").one()
            assert self._names(admin, target=_get(Guest, world["g_other"])) == ["cs-open", "cs-other-key"]
            assert self._names(admin, target=_get(Guest, world["g_none"])) == ["cs-open"]

    def test_the_assigned_credential_stays_in_the_list(self, app, world):
        with app.app_context():
            user = User.query.filter_by(username=_OPERATOR).one()
            names = self._names(user, target=_get(Guest, world["g_pix"]), keep_id=world["open_cred"])
            assert names == ["cs-open", "cs-pix-key"]


class TestResolve:
    def _resolve(self, world, username, raw_id, tag_keys=(), **kwargs):
        user = User.query.filter_by(username=username).one()
        tags = [_get(Tag, world[k]) for k in tag_keys]
        return credential_scope.resolve(user, raw_id, tags, **kwargs)

    def test_empty_means_use_the_default(self, app, world):
        with app.app_context():
            assert self._resolve(world, "admin", "") is None
            assert self._resolve(world, "admin", None) is None

    @pytest.mark.parametrize("raw_id", ["abc", "999999"])
    def test_unknown_credential_is_refused(self, app, world, raw_id):
        with app.app_context(), pytest.raises(credential_scope.ScopeError) as err:
            self._resolve(world, "admin", raw_id)
        assert err.value.message == credential_scope.INVALID

    def test_saved_root_password_is_refused(self, app, world):
        with app.app_context(), pytest.raises(credential_scope.ScopeError) as err:
            self._resolve(world, "admin", str(world["saved_root"]))
        assert err.value.message == credential_scope.INVALID

    def test_tagged_credential_needs_a_matching_tag(self, app, world):
        with app.app_context():
            with pytest.raises(credential_scope.ScopeError) as err:
                self._resolve(world, "admin", str(world["pix_cred"]), ("other",))
            assert err.value.message == "Credential 'cs-pix-key' is limited to guests tagged cs-pix."
            assert self._resolve(world, "admin", str(world["pix_cred"]), ("pix", "other")).id == world["pix_cred"]

    def test_operator_cannot_pick_another_groups_credential(self, app, world):
        with app.app_context():
            # The message names nothing, so the form cannot be used to list credentials.
            for key in ("open_cred", "other_cred"):
                with pytest.raises(credential_scope.ScopeError) as err:
                    self._resolve(world, _OPERATOR, str(world[key]), ("pix", "other"))
                assert err.value.message == credential_scope.INVALID

    def test_the_credential_already_assigned_is_always_accepted(self, app, world):
        with app.app_context():
            kept = self._resolve(world, _OPERATOR, str(world["open_cred"]), ("pix",), current_id=world["open_cred"])
            assert kept.id == world["open_cred"]


# ---------------------------------------------------------------------------
# Guest forms
# ---------------------------------------------------------------------------


def _edit(client, guest_id, credential_id, *tag_ids):
    data = {"connection_method": "ssh", "credential_id": str(credential_id) if credential_id else "",
            "tag_ids": [str(t) for t in tag_ids]}
    return client.post(f"/guests/{guest_id}/edit", data=data, follow_redirects=True)


class TestGuestEdit:
    @patch("routes.guests.ProxmoxClient")
    def test_admin_cannot_put_a_tagged_credential_on_a_guest_without_the_tag(self, mock_cls, app, auth_client, world):
        mock_cls.side_effect = ConnectionError("no Proxmox in tests")
        resp = _edit(auth_client, world["g_other"], world["pix_cred"], world["other"])
        assert b"is limited to guests tagged cs-pix" in resp.data
        with app.app_context():
            assert _get(Guest, world["g_other"]).credential_id is None

    @patch("routes.guests.ProxmoxClient")
    def test_admin_can_put_it_on_a_guest_with_the_tag(self, mock_cls, app, auth_client, world):
        mock_cls.side_effect = ConnectionError("no Proxmox in tests")
        _edit(auth_client, world["g_pix"], world["pix_cred"], world["pix"])
        with app.app_context():
            assert _get(Guest, world["g_pix"]).credential.id == world["pix_cred"]

    @patch("routes.guests.ProxmoxClient")
    def test_the_tags_being_saved_are_the_ones_checked(self, mock_cls, app, auth_client, world):
        mock_cls.side_effect = ConnectionError("no Proxmox in tests")
        # The guest gains the tag in the same save, so the credential is accepted.
        _edit(auth_client, world["g_none"], world["pix_cred"], world["pix"])
        with app.app_context():
            assert _get(Guest, world["g_none"]).credential.id == world["pix_cred"]

    @patch("routes.guests.ProxmoxClient")
    def test_a_refused_edit_changes_nothing(self, mock_cls, app, auth_client, world):
        mock_cls.side_effect = ConnectionError("no Proxmox in tests")
        with app.app_context():
            guest = _get(Guest, world["g_other"])
            guest.connection_method = "agent"
            db.session.commit()
        _edit(auth_client, world["g_other"], world["pix_cred"])
        with app.app_context():
            guest = _get(Guest, world["g_other"])
            assert guest.connection_method == "agent"
            assert [t.id for t in guest.tags] == [world["other"]]

    @patch("routes.guests.ProxmoxClient")
    def test_operator_cannot_attach_a_credential_without_tags(self, mock_cls, app, operator_client, world):
        mock_cls.side_effect = ConnectionError("no Proxmox in tests")
        resp = _edit(operator_client, world["g_pix"], world["open_cred"], world["pix"])
        assert credential_scope.INVALID.encode() in resp.data
        with app.app_context():
            assert _get(Guest, world["g_pix"]).credential_id is None

    @patch("routes.guests.ProxmoxClient")
    def test_operator_can_attach_their_groups_credential(self, mock_cls, app, operator_client, world):
        mock_cls.side_effect = ConnectionError("no Proxmox in tests")
        _edit(operator_client, world["g_pix"], world["pix_cred"], world["pix"])
        with app.app_context():
            assert _get(Guest, world["g_pix"]).credential_id == world["pix_cred"]

    @patch("routes.guests.ProxmoxClient")
    def test_operator_saving_unchanged_keeps_what_an_admin_assigned(self, mock_cls, app, operator_client, world):
        mock_cls.side_effect = ConnectionError("no Proxmox in tests")
        with app.app_context():
            _get(Guest, world["g_pix"]).credential_id = world["open_cred"]
            db.session.commit()
        resp = _edit(operator_client, world["g_pix"], world["open_cred"], world["pix"])
        assert credential_scope.INVALID.encode() not in resp.data
        with app.app_context():
            assert _get(Guest, world["g_pix"]).credential_id == world["open_cred"]


class TestGuestAdd:
    def _add(self, client, name, credential_id, *tag_ids):
        return client.post("/guests/add", data={
            "name": name, "guest_type": "vm", "ip_address": "192.0.2.50",
            "credential_id": str(credential_id), "tag_ids": [str(t) for t in tag_ids],
        }, follow_redirects=True)

    def test_tagged_credential_needs_the_new_guest_to_carry_the_tag(self, app, auth_client, world):
        resp = self._add(auth_client, "cs-guest-added", world["pix_cred"], world["other"])
        assert b"is limited to guests tagged cs-pix" in resp.data
        with app.app_context():
            assert Guest.query.filter_by(name="cs-guest-added").first() is None

    def test_matching_tag_is_accepted(self, app, auth_client, world):
        self._add(auth_client, "cs-guest-added", world["pix_cred"], world["pix"])
        with app.app_context():
            guest = Guest.query.filter_by(name="cs-guest-added").one()
            assert guest.credential.id == world["pix_cred"]


class TestGuestCreate:
    def _submit(self, client, world, credential_id, *tag_ids):
        form = _ct_form(vmid="950", name="cs-guest-new", credential_id=str(credential_id))
        with patch("routes.api.start_create_job") as start_job:
            resp = client.post("/guests/create", data={
                **form, "host_id": str(world["host"]), "tag_ids": [str(t) for t in tag_ids]})
        return resp, start_job

    @patch("routes.guests.ProxmoxClient")
    def test_tagged_credential_without_the_tag_is_refused_before_proxmox(self, mock_cls, auth_client, world):
        mock_cls.return_value = _proxmox()
        resp, start_job = self._submit(auth_client, world, world["pix_cred"], world["other"])
        assert b"is limited to guests tagged cs-pix" in resp.data
        mock_cls.return_value.create_guest.assert_not_called()
        start_job.assert_not_called()

    @patch("routes.guests.ProxmoxClient")
    def test_tagged_credential_with_the_tag_is_accepted(self, mock_cls, auth_client, world):
        mock_cls.return_value = _proxmox()
        resp, start_job = self._submit(auth_client, world, world["pix_cred"], world["pix"])
        assert resp.status_code == 302
        start_job.assert_called_once()

    @patch("routes.guests.ProxmoxClient")
    def test_operator_cannot_create_with_a_credential_without_tags(self, mock_cls, operator_client, world):
        mock_cls.return_value = _proxmox()
        resp, start_job = self._submit(operator_client, world, world["open_cred"], world["pix"])
        assert credential_scope.INVALID.encode() in resp.data
        start_job.assert_not_called()


class TestPickers:
    @patch("routes.guests.ProxmoxClient")
    def test_operator_sees_only_their_groups_credential_on_the_create_form(self, mock_cls, operator_client, world):
        mock_cls.return_value = _proxmox()
        html = operator_client.get(f"/guests/create?host_id={world['host']}").get_data(as_text=True)
        assert "cs-pix-key" in html
        assert "cs-open" not in html
        assert "cs-other-key" not in html

    @patch("routes.guests.ProxmoxClient")
    def test_operator_sees_only_their_groups_credential_on_the_guest_page(self, mock_cls, operator_client, world):
        mock_cls.side_effect = ConnectionError("no Proxmox in tests")
        html = operator_client.get(f"/guests/{world['g_pix']}").get_data(as_text=True)
        assert "cs-pix-key" in html
        assert "cs-open" not in html
        assert "cs-other-key" not in html

    def test_operator_sees_only_their_groups_credential_on_the_guest_list(self, operator_client, world):
        html = operator_client.get("/guests/").get_data(as_text=True)
        assert "cs-open" not in html
        assert "cs-other-key" not in html

    @patch("routes.guests.ProxmoxClient")
    def test_guest_page_offers_only_credentials_usable_on_that_guest(self, mock_cls, auth_client, world):
        mock_cls.side_effect = ConnectionError("no Proxmox in tests")
        html = auth_client.get(f"/guests/{world['g_other']}").get_data(as_text=True)
        assert "cs-open" in html
        assert "cs-other-key" in html
        assert "cs-pix-key" not in html

    @patch("routes.guests.ProxmoxClient")
    def test_guest_page_says_when_the_assigned_credential_is_not_used(self, mock_cls, app, auth_client, world):
        mock_cls.side_effect = ConnectionError("no Proxmox in tests")
        with app.app_context():
            _get(Guest, world["g_other"]).credential_id = world["pix_cred"]
            db.session.commit()
        html = auth_client.get(f"/guests/{world['g_other']}").get_data(as_text=True)
        assert "cs-pix-key is assigned but not used" in html


# ---------------------------------------------------------------------------
# Hosts
# ---------------------------------------------------------------------------


class TestHostSshCredential:
    def _set(self, client, world, credential_id):
        return client.post(f"/hosts/{world['host']}/ssh-credential",
                           data={"credential_id": str(credential_id) if credential_id else ""},
                           follow_redirects=False)

    def test_tagged_credential_is_refused_for_a_host_without_the_tag(self, app, auth_client, world):
        self._set(auth_client, world, world["pix_cred"])
        with app.app_context():
            assert _get(ProxmoxHost, world["host"]).ssh_credential_id is None

    def test_tagged_credential_is_accepted_for_a_host_with_the_tag(self, app, auth_client, world):
        with app.app_context():
            _get(ProxmoxHost, world["host"]).tags = [_get(Tag, world["pix"])]
            db.session.commit()
        self._set(auth_client, world, world["pix_cred"])
        with app.app_context():
            assert _get(ProxmoxHost, world["host"]).ssh_credential.id == world["pix_cred"]

    def test_untagged_credential_and_clearing_still_work(self, app, auth_client, world):
        self._set(auth_client, world, world["open_cred"])
        with app.app_context():
            assert _get(ProxmoxHost, world["host"]).ssh_credential_id == world["open_cred"]
        self._set(auth_client, world, None)
        with app.app_context():
            assert _get(ProxmoxHost, world["host"]).ssh_credential_id is None

    def test_saved_root_password_is_refused(self, app, auth_client, world):
        self._set(auth_client, world, world["saved_root"])
        with app.app_context():
            assert _get(ProxmoxHost, world["host"]).ssh_credential_id is None


# ---------------------------------------------------------------------------
# Security > Credentials
# ---------------------------------------------------------------------------


def _edit_form(cred, *tag_ids, **extra):
    return {"name": cred.name, "username": cred.username, "tag_ids": [str(t) for t in tag_ids], **extra}


class TestCredentialsTab:
    def test_add_with_tags_stores_the_limit_and_logs_it(self, app, auth_client, world):
        auth_client.post("/credentials/add", data={
            "name": "cs-added", "username": "root", "auth_type": "key", "private_key": _SECRET,
            "tag_ids": [str(world["pix"])],
        })
        with app.app_context():
            cred = Credential.query.filter_by(name="cs-added").one()
            assert [t.name for t in cred.tags] == ["cs-pix"]
            entry = AuditLog.query.filter_by(action="credential_add", resource_id=cred.id).order_by(AuditLog.id.desc()).first()
            assert entry.details == {"tags": ["cs-pix"]}

    def test_add_refuses_tags_together_with_default(self, app, auth_client, world):
        resp = auth_client.post("/credentials/add", data={
            "name": "cs-added", "username": "root", "auth_type": "key", "private_key": _SECRET,
            "tag_ids": [str(world["pix"])], "is_default": "on",
        }, follow_redirects=True)
        assert b"cannot be the default credential" in resp.data
        with app.app_context():
            assert Credential.query.filter_by(name="cs-added").first() is None

    def test_add_refuses_a_tag_that_does_not_exist(self, app, auth_client, world):
        resp = auth_client.post("/credentials/add", data={
            "name": "cs-added", "username": "root", "auth_type": "key", "private_key": _SECRET,
            "tag_ids": ["999999"],
        }, follow_redirects=True)
        assert b"Invalid tag selection." in resp.data
        with app.app_context():
            assert Credential.query.filter_by(name="cs-added").first() is None

    def test_edit_sets_and_clears_the_limit(self, app, auth_client, world):
        with app.app_context():
            form = _edit_form(_get(Credential, world["open_cred"]), world["pix"], world["other"])
        auth_client.post(f"/credentials/{world['open_cred']}/edit", data=form)
        with app.app_context():
            cred = _get(Credential, world["open_cred"])
            assert sorted(t.name for t in cred.tags) == ["cs-other", "cs-pix"]
            entry = AuditLog.query.filter_by(action="credential_edit", resource_id=cred.id).order_by(AuditLog.id.desc()).first()
            assert entry.details == {"tags": ["cs-other", "cs-pix"], "previous_tags": []}
            form = _edit_form(cred)

        auth_client.post(f"/credentials/{world['open_cred']}/edit", data=form)
        with app.app_context():
            assert _get(Credential, world["open_cred"]).tags == []

    def test_edit_refuses_to_limit_the_default_credential(self, app, auth_client, world):
        with app.app_context():
            form = _edit_form(_get(Credential, world["open_cred"]), world["pix"], is_default="on")
        resp = auth_client.post(f"/credentials/{world['open_cred']}/edit", data=form, follow_redirects=True)
        assert b"cannot be the default credential" in resp.data
        with app.app_context():
            cred = _get(Credential, world["open_cred"])
            assert cred.tags == []
            assert not cred.is_default

    def test_set_default_refuses_a_limited_credential(self, app, auth_client, world):
        resp = auth_client.post(f"/credentials/{world['pix_cred']}/set-default", follow_redirects=True)
        assert b"cannot be the default credential" in resp.data
        with app.app_context():
            assert not _get(Credential, world["pix_cred"]).is_default

    def test_a_saved_root_password_takes_no_tags(self, app, auth_client, world):
        with app.app_context():
            form = _edit_form(_get(Credential, world["saved_root"]), world["pix"])
        auth_client.post(f"/credentials/{world['saved_root']}/edit", data=form)
        with app.app_context():
            assert _get(Credential, world["saved_root"]).tags == []

    def test_tab_shows_the_limit_and_guests_it_is_not_used_on(self, app, auth_client, world):
        with app.app_context():
            _get(Guest, world["g_other"]).credential_id = world["pix_cred"]
            db.session.commit()
        html = auth_client.get("/security/").get_data(as_text=True)
        assert "Limited To" in html
        assert "Not used on 1 without its tags" in html
        assert "cs-guest-other" in html
