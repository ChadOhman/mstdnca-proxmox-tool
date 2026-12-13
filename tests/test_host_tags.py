"""Host tags: labelling hosts, and scoping who may power which host on and off."""
import json
from unittest.mock import MagicMock, patch

import pytest

from core import config_backup
from models import AuditLog, ProxmoxHost, Role, Tag, User, db

_PASSWORD = "test-only-HostTagPass123!"


def _login(client, username):
    return client.post("/login", data={"username": username, "password": _PASSWORD}, follow_redirects=False)


@pytest.fixture()
def tags(app):
    with app.app_context():
        rows = [Tag(name="ht-rack-a", color="#198754"), Tag(name="ht-rack-b")]
        db.session.add_all(rows)
        db.session.commit()
        ids = {t.name: t.id for t in rows}
    yield ids
    with app.app_context():
        for tag in Tag.query.filter(Tag.id.in_(ids.values())).all():
            db.session.delete(tag)
        db.session.commit()


@pytest.fixture()
def hosts(app, tags):
    """Three IPMI hosts: one tagged rack-a, one tagged rack-b, one untagged."""
    with app.app_context():
        rack_a = ProxmoxHost(name="ht-host-a", hostname="10.0.0.1", host_type="pve",
                             ipmi_enabled=True, ipmi_address="10.0.0.101", ipmi_username="ADMIN")
        rack_b = ProxmoxHost(name="ht-host-b", hostname="10.0.0.2", host_type="pve",
                             ipmi_enabled=True, ipmi_address="10.0.0.102", ipmi_username="ADMIN")
        untagged = ProxmoxHost(name="ht-host-untagged", hostname="10.0.0.3", host_type="pbs",
                               ipmi_enabled=True, ipmi_address="10.0.0.103", ipmi_username="ADMIN")
        db.session.add_all([rack_a, rack_b, untagged])
        rack_a.tags = [db.session.get(Tag, tags["ht-rack-a"])]
        rack_b.tags = [db.session.get(Tag, tags["ht-rack-b"])]
        db.session.commit()
        ids = {"a": rack_a.id, "b": rack_b.id, "untagged": untagged.id}
    yield ids
    with app.app_context():
        for host in ProxmoxHost.query.filter(ProxmoxHost.id.in_(ids.values())).all():
            db.session.delete(host)
        db.session.commit()


@pytest.fixture()
def rack_a_operator(app, tags):
    """A level-2 user who holds every host permission but only the rack-a tag."""
    with app.app_context():
        role = Role(name="ht_power_operator", display_name="Power operator", level=2, base_tier="operator",
                    can_view_hosts=True, can_manage_hosts=True, can_view_ipmi=True, can_manage_ipmi=True,
                    can_use_ai=True)
        db.session.add(role)
        db.session.flush()
        user = User(username="ht_operator", display_name="Rack A operator", role_id=role.id)
        user.set_password(_PASSWORD)
        user.allowed_tags = [db.session.get(Tag, tags["ht-rack-a"])]
        db.session.add(user)
        db.session.commit()
        user_id = user.id
    yield user_id
    with app.app_context():
        user = db.session.get(User, user_id)
        user.allowed_tags = []
        db.session.delete(user)
        db.session.delete(Role.query.filter_by(name="ht_power_operator").first())
        db.session.commit()


def _offline_pve(mock_cls):
    """Make the patched ProxmoxClient look like an unreachable node, so host pages render without stats."""
    mock_cls.return_value.get_local_node_name.return_value = None


def _bmc():
    client = MagicMock()
    client.power_action.return_value = (True, "OK")
    client.get_health_snapshot.return_value = None
    client.get_sel_entries.return_value = []
    client.get_system_info.return_value = {"power_state": "On"}
    return client


# ---------------------------------------------------------------------------
# The access rule
# ---------------------------------------------------------------------------


class TestMayAccessHost:
    def test_non_admin_is_limited_to_hosts_sharing_a_tag(self, app, hosts, rack_a_operator):
        with app.app_context():
            user = db.session.get(User, rack_a_operator)
            assert user.may_access_host(db.session.get(ProxmoxHost, hosts["a"])) is True
            assert user.may_access_host(db.session.get(ProxmoxHost, hosts["b"])) is False
            # Untagged hosts are admin-only, the same as untagged guests.
            assert user.may_access_host(db.session.get(ProxmoxHost, hosts["untagged"])) is False

    def test_admin_tier_may_access_every_host(self, app, hosts):
        with app.app_context():
            admin = User.query.filter_by(username="admin").first()
            assert admin.is_admin
            for host_id in hosts.values():
                assert admin.may_access_host(db.session.get(ProxmoxHost, host_id)) is True

    def test_user_without_tags_can_access_no_host(self, app, hosts, rack_a_operator):
        with app.app_context():
            user = db.session.get(User, rack_a_operator)
            user.allowed_tags = []
            db.session.commit()
            assert not any(user.may_access_host(db.session.get(ProxmoxHost, h)) for h in hosts.values())

    def test_deleting_a_tag_or_host_clears_the_link(self, app, hosts, tags):
        with app.app_context():
            db.session.delete(db.session.get(Tag, tags["ht-rack-b"]))
            db.session.commit()
            assert db.session.get(ProxmoxHost, hosts["b"]).tags == []

            db.session.delete(db.session.get(ProxmoxHost, hosts["a"]))
            db.session.commit()
            assert db.session.get(Tag, tags["ht-rack-a"]).hosts == []


# ---------------------------------------------------------------------------
# Power control is scoped by tag
# ---------------------------------------------------------------------------


class TestIpmiPowerScope:
    @patch("routes.ipmi._get_redfish_client")
    def test_operator_can_power_a_host_carrying_their_tag(self, factory, app, client, hosts, rack_a_operator):
        bmc = _bmc()
        factory.return_value = bmc
        _login(client, "ht_operator")
        resp = client.post(f"/ipmi/host/{hosts['a']}/power", data={"action": "graceful_shutdown"})
        assert resp.status_code == 302
        bmc.power_action.assert_called_once_with("graceful_shutdown")

    @pytest.mark.parametrize("which", ["b", "untagged"])
    @patch("routes.ipmi._get_redfish_client")
    def test_operator_cannot_power_other_hosts(self, factory, which, app, client, hosts, rack_a_operator):
        bmc = _bmc()
        factory.return_value = bmc
        _login(client, "ht_operator")
        with app.app_context():
            before = AuditLog.query.filter(AuditLog.action.like("ipmi_power_%")).count()

        resp = client.post(f"/ipmi/host/{hosts[which]}/power", data={"action": "off"}, follow_redirects=True)

        assert "permission to control power on" in resp.get_data(as_text=True)
        bmc.power_action.assert_not_called()
        with app.app_context():
            assert AuditLog.query.filter(AuditLog.action.like("ipmi_power_%")).count() == before

    @patch("routes.ipmi._get_redfish_client")
    def test_admin_can_power_an_untagged_host(self, factory, auth_client, hosts):
        bmc = _bmc()
        factory.return_value = bmc
        resp = auth_client.post(f"/ipmi/host/{hosts['untagged']}/power", data={"action": "on"})
        assert resp.status_code == 302
        bmc.power_action.assert_called_once_with("on")

    @patch("routes.ipmi._get_redfish_client")
    def test_detail_page_offers_power_buttons_only_in_scope(self, factory, client, hosts, rack_a_operator):
        bmc = _bmc()
        bmc.get_health_snapshot.return_value = {
            "power_state": "On", "health": "OK", "total_watts": 200, "temperatures": [], "fans": [],
            "power_supplies": [], "manufacturer": "Supermicro", "model": "X11", "serial": "S1",
            "bios_version": "1", "hostname": "h", "processor_count": 1, "processor_model": "Xeon",
            "total_memory_gb": 64, "cpu_temp": 40, "system_temp": 30, "health_issues": [], "state": "Enabled",
        }
        factory.return_value = bmc
        _login(client, "ht_operator")

        in_scope = client.get(f"/ipmi/host/{hosts['a']}").get_data(as_text=True)
        assert 'name="action" value="graceful_shutdown"' in in_scope

        # Viewing stays open to anyone with can_view_ipmi; only the switch is withheld.
        other = client.get(f"/ipmi/host/{hosts['b']}")
        assert other.status_code == 200
        html = other.get_data(as_text=True)
        assert 'name="action" value="graceful_shutdown"' not in html
        assert "limited to admins and users holding one of its tags" in html
        assert "ht-rack-b" in html

        html = client.get(f"/ipmi/host/{hosts['untagged']}").get_data(as_text=True)
        assert 'name="action" value="graceful_shutdown"' not in html
        assert "no tags, so only admins can control its power" in html


class TestAiPowerScope:
    def test_ai_tool_refuses_hosts_outside_the_users_tags(self, app, hosts, rack_a_operator):
        from core.ai_tools import execute_tool

        with app.app_context(), patch("routes.ipmi._get_redfish_client") as factory:
            bmc = _bmc()
            factory.return_value = bmc
            user = db.session.get(User, rack_a_operator)

            # Refused at the preview step as well as at the confirmed step.
            for confirm in (False, True):
                for which in ("b", "untagged"):
                    denied = json.loads(execute_tool(
                        "control_ipmi_power", {"host_id": hosts[which], "action": "off", "confirm": confirm}, user))
                    assert "not allowed to control power" in denied["error"]
            factory.assert_not_called()

            done = json.loads(execute_tool(
                "control_ipmi_power", {"host_id": hosts["a"], "action": "on", "confirm": True}, user))
            assert done["success"] is True
            bmc.power_action.assert_called_once_with("on")

    def test_system_prompt_states_the_scope_for_non_admins(self, app, hosts, rack_a_operator):
        from core.ai_context import build_system_prompt

        with app.app_context():
            prompt = build_system_prompt(db.session.get(User, rack_a_operator))
            assert "only on hosts carrying one of this user's tags" in prompt
            admin = User.query.filter_by(username="admin").first()
            assert "only on hosts carrying" not in build_system_prompt(admin)


# ---------------------------------------------------------------------------
# Tagging hosts
# ---------------------------------------------------------------------------


class TestSetHostTags:
    def test_admin_sets_and_clears_tags(self, app, auth_client, hosts, tags):
        resp = auth_client.post(f"/hosts/{hosts['untagged']}/tags",
                                data={"tag_ids": [str(tags["ht-rack-a"]), str(tags["ht-rack-b"])]})
        assert resp.status_code == 302
        with app.app_context():
            host = db.session.get(ProxmoxHost, hosts["untagged"])
            assert sorted(t.name for t in host.tags) == ["ht-rack-a", "ht-rack-b"]
            entry = AuditLog.query.filter_by(action="host_tags_update").order_by(AuditLog.id.desc()).first()
            assert entry.resource_id == hosts["untagged"]
            assert entry.details == {"before": [], "after": ["ht-rack-a", "ht-rack-b"]}

        auth_client.post(f"/hosts/{hosts['untagged']}/tags", data={})
        with app.app_context():
            assert db.session.get(ProxmoxHost, hosts["untagged"]).tags == []

    def test_unknown_tag_rejected(self, app, auth_client, hosts):
        resp = auth_client.post(f"/hosts/{hosts['a']}/tags", data={"tag_ids": ["999999"]}, follow_redirects=True)
        assert "Invalid tag selection" in resp.get_data(as_text=True)
        resp = auth_client.post(f"/hosts/{hosts['a']}/tags", data={"tag_ids": ["x"]}, follow_redirects=True)
        assert "Invalid tag selection" in resp.get_data(as_text=True)
        with app.app_context():
            assert [t.name for t in db.session.get(ProxmoxHost, hosts["a"]).tags] == ["ht-rack-a"]

    @patch("routes.hosts.ProxmoxClient")
    def test_non_admin_cannot_tag_their_way_into_a_host(self, pve, app, client, hosts, tags, rack_a_operator):
        """can_manage_hosts alone must not let a user add their own tag to a host out of scope."""
        _offline_pve(pve)
        _login(client, "ht_operator")
        for which in ("b", "untagged"):
            resp = client.post(f"/hosts/{hosts[which]}/tags", data={"tag_ids": [str(tags["ht-rack-a"])]},
                               follow_redirects=True)
            assert "permission to change the tags of" in resp.get_data(as_text=True)
        with app.app_context():
            assert [t.name for t in db.session.get(ProxmoxHost, hosts["b"]).tags] == ["ht-rack-b"]
            assert db.session.get(ProxmoxHost, hosts["untagged"]).tags == []

    @patch("routes.hosts.ProxmoxClient")
    def test_non_admin_must_keep_one_of_their_own_tags(self, pve, app, client, hosts, tags, rack_a_operator):
        _offline_pve(pve)
        _login(client, "ht_operator")
        resp = client.post(f"/hosts/{hosts['a']}/tags", data={"tag_ids": [str(tags["ht-rack-b"])]},
                           follow_redirects=True)
        assert "lock yourself out" in resp.get_data(as_text=True)
        with app.app_context():
            assert [t.name for t in db.session.get(ProxmoxHost, hosts["a"]).tags] == ["ht-rack-a"]

        resp = client.post(f"/hosts/{hosts['a']}/tags",
                           data={"tag_ids": [str(tags["ht-rack-a"]), str(tags["ht-rack-b"])]})
        assert resp.status_code == 302
        with app.app_context():
            assert sorted(t.name for t in db.session.get(ProxmoxHost, hosts["a"]).tags) == ["ht-rack-a", "ht-rack-b"]

    def test_requires_manage_hosts(self, app, client, hosts, tags):
        with app.app_context():
            operator = Role.query.filter_by(name="operator").first()
            assert operator.can_manage_hosts is False
            user = User(username="ht_plain_operator", display_name="Op", role_id=operator.id)
            user.set_password(_PASSWORD)
            db.session.add(user)
            db.session.commit()
        try:
            _login(client, "ht_plain_operator")
            client.post(f"/hosts/{hosts['a']}/tags", data={"tag_ids": [str(tags["ht-rack-b"])]})
            with app.app_context():
                assert [t.name for t in db.session.get(ProxmoxHost, hosts["a"]).tags] == ["ht-rack-a"]
        finally:
            with app.app_context():
                User.query.filter_by(username="ht_plain_operator").delete()
                db.session.commit()


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------


class TestHostPages:
    def _names(self, html):
        return {name for name in ("ht-host-a", "ht-host-b", "ht-host-untagged") if f">{name}</a>" in html}

    def test_hosts_page_filters_by_tag_and_remembers_it(self, auth_client, hosts):
        try:
            html = auth_client.get("/hosts/?tag=ht-rack-a&q=&filter=").get_data(as_text=True)
            assert self._names(html) == {"ht-host-a"}
            # The choice sticks for the session, like the search box and status filter.
            assert self._names(auth_client.get("/hosts/").get_data(as_text=True)) == {"ht-host-a"}

            html = auth_client.get("/hosts/?tag=__untagged__").get_data(as_text=True)
            assert self._names(html) == {"ht-host-untagged"}

            html = auth_client.get("/hosts/?tag=").get_data(as_text=True)
            assert self._names(html) == {"ht-host-a", "ht-host-b", "ht-host-untagged"}
            assert 'href="/hosts/?tag=ht-rack-b"' in html
        finally:
            auth_client.get("/hosts/?tag=&q=&filter=")

    @patch("routes.hosts.ProxmoxClient")
    def test_host_detail_has_the_tag_editor(self, mock_cls, auth_client, hosts, tags):
        _offline_pve(mock_cls)
        html = auth_client.get(f"/hosts/{hosts['a']}").get_data(as_text=True)
        assert f'action="/hosts/{hosts["a"]}/tags"' in html
        assert f'id="hostTag{tags["ht-rack-a"]}" value="{tags["ht-rack-a"]}" checked' in html
        assert f'id="hostTag{tags["ht-rack-b"]}" value="{tags["ht-rack-b"]}" >' in html

    @patch("routes.hosts.ProxmoxClient")
    def test_host_detail_hides_the_editor_out_of_scope(self, mock_cls, client, hosts, rack_a_operator):
        _offline_pve(mock_cls)
        _login(client, "ht_operator")
        assert f'action="/hosts/{hosts["a"]}/tags"' in client.get(f"/hosts/{hosts['a']}").get_data(as_text=True)
        html = client.get(f"/hosts/{hosts['b']}").get_data(as_text=True)
        assert f'action="/hosts/{hosts["b"]}/tags"' not in html
        assert "ht-rack-b" in html  # the tags themselves stay visible

    @patch("routes.ipmi._get_redfish_client")
    def test_ipmi_page_filters_by_tag(self, factory, auth_client, hosts):
        factory.return_value = None
        html = auth_client.get("/ipmi/").get_data(as_text=True)
        assert "ht-host-a" in html and "ht-host-b" in html and "ht-host-untagged" in html
        html = auth_client.get("/ipmi/?tag=ht-rack-b").get_data(as_text=True)
        assert "ht-host-b" in html
        assert "ht-host-a" not in html and "ht-host-untagged" not in html

    def test_security_page_counts_tagged_hosts(self, auth_client, hosts):
        assert "1 host(s)" in auth_client.get("/security/").get_data(as_text=True)


# ---------------------------------------------------------------------------
# Config backup
# ---------------------------------------------------------------------------


class TestConfigBackup:
    def test_export_includes_host_tags(self, app, hosts):
        with app.app_context():
            exported = {h["name"]: h for h in config_backup.build_export()["hosts"]}
        assert exported["ht-host-a"]["tags"] == ["ht-rack-a"]
        assert exported["ht-host-untagged"]["tags"] == []

    def test_import_restores_host_tags(self, app, hosts, tags):
        with app.app_context():
            doc = config_backup.build_export()
            # Drift: host a loses its tag, the untagged host gains one.
            db.session.get(ProxmoxHost, hosts["a"]).tags = []
            db.session.get(ProxmoxHost, hosts["untagged"]).tags = [db.session.get(Tag, tags["ht-rack-b"])]
            db.session.commit()

            # Tags come back without the import_hosts opt-in: they are not connection fields.
            config_backup.apply_import(doc)
            db.session.commit()
            assert [t.name for t in db.session.get(ProxmoxHost, hosts["a"]).tags] == ["ht-rack-a"]
            assert db.session.get(ProxmoxHost, hosts["untagged"]).tags == []

    def test_import_without_a_tags_key_leaves_host_tags_alone(self, app, hosts):
        """An export made before host tags existed must not wipe them."""
        with app.app_context():
            doc = config_backup.build_export()
            for row in doc["hosts"]:
                row.pop("tags", None)
            config_backup.apply_import(doc)
            db.session.commit()
            assert [t.name for t in db.session.get(ProxmoxHost, hosts["a"]).tags] == ["ht-rack-a"]


class TestSchema:
    def test_host_tags_table_exists_on_a_fresh_database(self, app):
        from sqlalchemy import inspect as sa_inspect
        with app.app_context():
            assert "host_tags" in sa_inspect(db.engine).get_table_names()
