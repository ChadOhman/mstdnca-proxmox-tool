"""Tests for creating new CTs/VMs: form validation, Proxmox client calls, routes, job tracking."""
import io
import logging
from unittest.mock import MagicMock, patch

import paramiko
import pytest
from proxmoxer.core import ResourceException

from auth.credential_store import encrypt
from clients.proxmox_api import ProxmoxClient
from core import guest_create
from core.guest_create import GuestCreateError, build_create_request
from models import AuditLog, Credential, Guest, ProxmoxHost, Role, Tag, User, db

_ROOT_PASSWORD = "test-only-root-pw"
_CREATOR_PASSWORD = "test-only-CreatorPass123!"
_ED25519_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtZtestonlytestonlytestonlytestonlytestonly1 ops@example"


def _options(**overrides):
    options = {
        "node": "node-a",
        "next_vmid": 105,
        "ct_storages": [{"name": "local-zfs", "type": "zfspool", "avail": 500 * 1024**3}],
        "vm_storages": [{"name": "local-zfs", "type": "zfspool", "avail": 500 * 1024**3},
                        {"name": "nvme", "type": "lvmthin", "avail": 0}],
        "templates": [{"volid": "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst", "storage": "local", "size": 1}],
        "isos": [{"volid": "local:iso/debian-12.8.0-amd64-netinst.iso", "storage": "local", "size": 1}],
        "bridges": ["vmbr0", "vmbr1"],
    }
    options.update(overrides)
    return options


def _ct_form(**overrides):
    form = {
        "guest_type": "ct",
        "vmid": "105",
        "name": "web-01",
        "cores": "2",
        "memory": "1024",
        "swap": "512",
        "disk_size": "8",
        "ct_storage": "local-zfs",
        "template": "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
        "bridge": "vmbr0",
        "ip_mode": "dhcp",
        "unprivileged": "on",
        "nesting": "on",
    }
    form.update(overrides)
    return form


def _vm_form(**overrides):
    form = {
        "guest_type": "vm",
        "vmid": "210",
        "name": "db-01",
        "cores": "4",
        "memory": "4096",
        "disk_size": "32",
        "vm_storage": "nvme",
        "iso": "local:iso/debian-12.8.0-amd64-netinst.iso",
        "bridge": "vmbr1",
        "ostype": "l26",
        "cpu": "x86-64-v2-AES",
        "bios": "seabios",
        "agent": "on",
    }
    form.update(overrides)
    return form


# ---------------------------------------------------------------------------
# core.guest_create — containers
# ---------------------------------------------------------------------------


class TestBuildContainer:
    def test_dhcp_container(self):
        req = build_create_request(_ct_form(), _options())
        assert req.guest_type == "ct"
        assert req.vmid == 105
        assert req.name == "web-01"
        assert req.ip_address is None
        assert req.start is False
        assert req.params == {
            "vmid": 105,
            "hostname": "web-01",
            "ostemplate": "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
            "rootfs": "local-zfs:8",
            "cores": 2,
            "memory": 1024,
            "swap": 512,
            "net0": "name=eth0,bridge=vmbr0,firewall=1,ip=dhcp",
            "unprivileged": 1,
            "features": "nesting=1",
            "onboot": 0,
            "start": 0,
        }

    def test_static_ip_vlan_and_flags(self):
        form = _ct_form(ip_mode="static", ip_address="10.0.4.50/24", gateway="10.0.4.1", vlan="40",
                        start="on", onboot="on")
        form.pop("unprivileged")
        form.pop("nesting")
        req = build_create_request(form, _options())
        assert req.params["net0"] == "name=eth0,bridge=vmbr0,firewall=1,tag=40,ip=10.0.4.50/24,gw=10.0.4.1"
        assert req.params["unprivileged"] == 0
        assert "features" not in req.params
        assert req.params["start"] == 1
        assert req.params["onboot"] == 1
        assert req.ip_address == "10.0.4.50"
        assert req.start is True

    def test_static_ip_without_gateway(self):
        req = build_create_request(_ct_form(ip_mode="static", ip_address="192.168.1.9/24"), _options())
        assert req.params["net0"].endswith(",ip=192.168.1.9/24")

    @pytest.mark.parametrize("address", ["10.0.4.50", "10.0.4.0/24", "10.0.4.255/24", "nope/24", "10.0.4.5/33", ""])
    def test_bad_static_address_rejected(self, address):
        with pytest.raises(GuestCreateError):
            build_create_request(_ct_form(ip_mode="static", ip_address=address), _options())

    def test_bad_gateway_rejected(self):
        with pytest.raises(GuestCreateError, match="gateway"):
            build_create_request(
                _ct_form(ip_mode="static", ip_address="10.0.4.50/24", gateway="10.0.4.1,firewall=0"), _options())

    def test_password_and_keys(self):
        form = _ct_form(password=_ROOT_PASSWORD, password_confirm=_ROOT_PASSWORD,
                        ssh_public_keys=f"# ops\n{_ED25519_KEY}\n\n{_ED25519_KEY}\n")
        req = build_create_request(form, _options(), extra_ssh_keys=["ssh-rsa AAAAB3Nza tool", _ED25519_KEY])
        assert req.params["password"] == _ROOT_PASSWORD
        assert req.params["ssh-public-keys"] == f"{_ED25519_KEY}\nssh-rsa AAAAB3Nza tool"
        # The audit summary records that a password was set, never the password.
        assert req.summary["root_password_set"] is True
        assert req.summary["ssh_keys"] == 2
        assert _ROOT_PASSWORD not in repr(req.summary)

    def test_password_is_optional(self):
        req = build_create_request(_ct_form(), _options())
        assert "password" not in req.params
        assert "ssh-public-keys" not in req.params
        assert req.summary["root_password_set"] is False

    def test_password_mismatch_rejected(self):
        with pytest.raises(GuestCreateError, match="do not match"):
            build_create_request(
                _ct_form(password=_ROOT_PASSWORD, password_confirm=_ROOT_PASSWORD + "-typo"), _options())

    def test_short_password_rejected(self):
        # Derived from the test-only constant: a literal here reads as a real
        # credential to secret scanners.
        too_short = _ROOT_PASSWORD[:4]
        with pytest.raises(GuestCreateError, match="5 to 128"):
            build_create_request(_ct_form(password=too_short, password_confirm=too_short), _options())

    def test_malformed_ssh_key_rejected(self):
        with pytest.raises(GuestCreateError, match="OpenSSH"):
            build_create_request(_ct_form(ssh_public_keys="not a key"), _options())

    def test_tags_are_joined_for_proxmox(self):
        req = build_create_request(_ct_form(), _options(), tag_names=["prod", "web"])
        assert req.params["tags"] == "prod;web"

    def test_tag_proxmox_cannot_hold_is_rejected(self):
        with pytest.raises(GuestCreateError, match="cannot be set in Proxmox"):
            build_create_request(_ct_form(), _options(), tag_names=["has space"])

    @pytest.mark.parametrize("field,value", [
        ("template", "local:vztmpl/other.tar.zst"),
        ("template", ""),
        ("ct_storage", "local-zfs:8,size=1"),
        ("ct_storage", "nvme"),  # holds VM images only
        ("bridge", "vmbr9"),
        ("bridge", "vmbr0,firewall=0"),
        ("ip_mode", "slaac"),
        ("guest_type", "pod"),
    ])
    def test_values_proxmox_did_not_offer_are_rejected(self, field, value):
        with pytest.raises(GuestCreateError):
            build_create_request(_ct_form(**{field: value}), _options())

    @pytest.mark.parametrize("field,value", [
        ("vmid", "99"), ("vmid", ""), ("vmid", "abc"), ("vmid", "1000000000"),
        ("cores", "0"), ("cores", "257"), ("memory", "8"), ("swap", "-1"),
        ("disk_size", "0"), ("disk_size", "1.5"), ("vlan", "4095"), ("vlan", "0"),
    ])
    def test_out_of_range_numbers_rejected(self, field, value):
        with pytest.raises(GuestCreateError):
            build_create_request(_ct_form(**{field: value}), _options())

    @pytest.mark.parametrize("name", ["", "-web", "web-", "web_01", "web 01", "web..01", "a" * 64, "x" * 200])
    def test_bad_hostnames_rejected(self, name):
        with pytest.raises(GuestCreateError):
            build_create_request(_ct_form(name=name), _options())

    def test_fqdn_hostname_accepted(self):
        assert build_create_request(_ct_form(name="web-01.mstdn.ca"), _options()).name == "web-01.mstdn.ca"

    def test_no_storage_on_node(self):
        with pytest.raises(GuestCreateError, match="no storage"):
            build_create_request(_ct_form(), _options(ct_storages=[]))

    def test_bridge_typed_by_hand_when_proxmox_lists_none(self):
        req = build_create_request(_ct_form(bridge="vnet10"), _options(bridges=[]))
        assert "bridge=vnet10" in req.params["net0"]

    def test_hand_typed_bridge_cannot_inject_options(self):
        with pytest.raises(GuestCreateError, match="interface name"):
            build_create_request(_ct_form(bridge="vmbr0,ip=1.2.3.4/8"), _options(bridges=[]))


# ---------------------------------------------------------------------------
# core.guest_create — virtual machines
# ---------------------------------------------------------------------------


class TestBuildVm:
    def test_linux_vm(self):
        req = build_create_request(_vm_form(), _options())
        assert req.guest_type == "vm"
        assert req.ip_address is None
        assert req.params == {
            "vmid": 210,
            "name": "db-01",
            "ostype": "l26",
            "sockets": 1,
            "cores": 4,
            "cpu": "x86-64-v2-AES",
            "memory": 4096,
            "scsihw": "virtio-scsi-single",
            "scsi0": "nvme:32,discard=on,iothread=1",
            "net0": "virtio,bridge=vmbr1,firewall=1",
            "ide2": "local:iso/debian-12.8.0-amd64-netinst.iso,media=cdrom",
            "boot": "order=scsi0;ide2;net0",
            "agent": 1,
            "onboot": 0,
            "start": 0,
        }

    def test_vm_without_media(self):
        form = _vm_form(iso="")
        form.pop("agent")
        req = build_create_request(form, _options())
        assert "ide2" not in req.params
        assert req.params["boot"] == "order=scsi0;net0"
        assert req.params["agent"] == 0

    def test_uefi_vm_gets_efi_disk_and_q35(self):
        req = build_create_request(_vm_form(bios="ovmf", tpm="on", vlan="12"), _options())
        assert req.params["bios"] == "ovmf"
        assert req.params["machine"] == "q35"
        assert req.params["efidisk0"] == "nvme:1,efitype=4m,pre-enrolled-keys=1"
        assert req.params["tpmstate0"] == "nvme:1,version=v2.0"
        assert req.params["net0"] == "virtio,bridge=vmbr1,firewall=1,tag=12"

    def test_seabios_vm_has_no_efi_disk(self):
        req = build_create_request(_vm_form(), _options())
        assert "bios" not in req.params
        assert "efidisk0" not in req.params
        assert "tpmstate0" not in req.params

    def test_windows_vm_avoids_virtio_hardware(self):
        req = build_create_request(_vm_form(ostype="win11"), _options())
        assert req.params["sata0"] == "nvme:32,discard=on"
        assert "scsi0" not in req.params
        assert req.params["net0"].startswith("e1000,")
        assert req.params["boot"] == "order=sata0;ide2;net0"

    def test_container_only_fields_are_ignored(self):
        form = _vm_form(password=_ROOT_PASSWORD, password_confirm=_ROOT_PASSWORD, ssh_public_keys=_ED25519_KEY)
        req = build_create_request(form, _options(), extra_ssh_keys=[_ED25519_KEY])
        assert "password" not in req.params
        assert "ssh-public-keys" not in req.params

    @pytest.mark.parametrize("field,value", [
        ("iso", "local:iso/other.iso"),
        ("vm_storage", "tank"),
        ("ostype", "solaris"),
        ("cpu", "host,flags=+aes"),
        ("bios", "coreboot"),
    ])
    def test_values_proxmox_did_not_offer_are_rejected(self, field, value):
        with pytest.raises(GuestCreateError):
            build_create_request(_vm_form(**{field: value}), _options())


class TestPublicKeyFromPrivate:
    def test_derives_openssh_line_with_safe_comment(self):
        key = paramiko.ECDSAKey.generate()
        buf = io.StringIO()
        key.write_private_key(buf)

        line = guest_create.public_key_from_private(buf.getvalue(), comment="Tool key (prod)\n")
        assert line == f"{key.get_name()} {key.get_base64()} Tool-key-prod"
        # Round-trips through the same check a pasted key goes through.
        assert guest_create.parse_ssh_public_keys(line) == [line]

    def test_unreadable_key_returns_none(self):
        assert guest_create.public_key_from_private("not a private key") is None
        assert guest_create.public_key_from_private("") is None


# ---------------------------------------------------------------------------
# ProxmoxClient
# ---------------------------------------------------------------------------


def _client_with_api():
    client = ProxmoxClient(MagicMock())
    client._api = MagicMock()
    return client


class TestClientCreate:
    def test_create_ct_posts_to_lxc(self):
        client = _client_with_api()
        endpoint = client._api.nodes.return_value.lxc
        endpoint.post.return_value = "UPID:create"

        ok, upid = client.create_guest("node-a", "ct", {"vmid": 105, "hostname": "web-01"})
        assert (ok, upid) == (True, "UPID:create")
        client._api.nodes.assert_called_with("node-a")
        endpoint.post.assert_called_once_with(vmid=105, hostname="web-01")

    def test_create_vm_posts_to_qemu(self):
        client = _client_with_api()
        endpoint = client._api.nodes.return_value.qemu
        endpoint.post.return_value = "UPID:create"

        ok, upid = client.create_guest("node-a", "vm", {"vmid": 210, "name": "db-01"})
        assert (ok, upid) == (True, "UPID:create")
        endpoint.post.assert_called_once_with(vmid=210, name="db-01")

    @pytest.mark.parametrize("status,expected", [
        (403, "VM.Allocate"),
        (400, "rejected one of the settings"),
        (500, "Proxmox API rejected the request"),
    ])
    def test_failure_is_described_from_the_status_only(self, status, expected, caplog):
        client = _client_with_api()
        client._api.nodes.return_value.lxc.post.side_effect = ResourceException(
            status, "Bad", "internal detail /etc/pve/secret", None)

        with caplog.at_level(logging.ERROR, logger="clients.proxmox_api"):
            ok, message = client.create_guest("node-a", "ct", {"vmid": 105, "password": _ROOT_PASSWORD})

        assert ok is False
        assert expected in message
        assert "internal detail" not in message
        # The root password travels in params and must never reach the log.
        assert _ROOT_PASSWORD not in caplog.text

    def test_is_vmid_free(self):
        client = _client_with_api()
        nextid = client._api.cluster.nextid
        nextid.get.return_value = "105"
        assert client.is_vmid_free(105) is True
        nextid.get.assert_called_once_with(vmid=105)

        nextid.get.side_effect = ResourceException(400, "Bad Request", "VM 105 already exists")
        assert client.is_vmid_free(105) is False

        nextid.get.side_effect = ResourceException(500, "Oops", "")
        assert client.is_vmid_free(105) is None

        nextid.get.side_effect = ConnectionError("down")
        assert client.is_vmid_free(105) is None

    def test_list_bridges(self):
        client = _client_with_api()
        network = client._api.nodes.return_value.network
        network.get.return_value = [{"iface": "vmbr1"}, {"iface": "vmbr0"}, {}]
        assert client.list_bridges("node-a") == ["vmbr0", "vmbr1"]
        network.get.assert_called_once_with(type="any_bridge")

        network.get.side_effect = ResourceException(403, "Forbidden", "")
        assert client.list_bridges("node-a") == []

    def test_get_create_options_sorts_storages_by_content(self):
        client = _client_with_api()
        node = client._api.nodes.return_value
        node.storage.get.return_value = [
            {"storage": "local", "type": "dir", "content": "iso,vztmpl,backup", "avail": 10},
            {"storage": "local-zfs", "type": "zfspool", "content": "images,rootdir", "avail": 20},
            {"storage": "nvme", "type": "lvmthin", "content": "images", "avail": 30},
            {"storage": "offline", "type": "nfs", "content": "images,rootdir,iso", "active": 0},
            {"storage": "disabled", "type": "dir", "content": "images", "enabled": 0},
        ]

        def _content(content):
            return {
                "vztmpl": [{"volid": "local:vztmpl/b.tar.zst", "size": 2}, {"volid": "local:vztmpl/a.tar.zst", "size": 1}],
                "iso": [{"volid": "local:iso/debian.iso", "size": 3}],
            }[content]

        node.storage.return_value.content.get.side_effect = _content
        node.network.get.return_value = [{"iface": "vmbr0"}]
        client._api.cluster.nextid.get.return_value = "105"

        options = client.get_create_options("node-a")
        assert options["node"] == "node-a"
        assert options["next_vmid"] == 105
        assert [s["name"] for s in options["ct_storages"]] == ["local-zfs"]
        assert [s["name"] for s in options["vm_storages"]] == ["local-zfs", "nvme"]
        assert [t["volid"] for t in options["templates"]] == ["local:vztmpl/a.tar.zst", "local:vztmpl/b.tar.zst"]
        assert [i["volid"] for i in options["isos"]] == ["local:iso/debian.iso"]
        assert options["bridges"] == ["vmbr0"]

    def test_get_create_options_survives_one_unlistable_storage(self):
        client = _client_with_api()
        node = client._api.nodes.return_value
        node.storage.get.return_value = [{"storage": "local", "type": "dir", "content": "vztmpl"}]
        node.storage.return_value.content.get.side_effect = ResourceException(500, "Oops", "")
        node.network.get.return_value = []
        client._api.cluster.nextid.get.return_value = "100"

        options = client.get_create_options("node-a")
        assert options["templates"] == []

    def test_get_create_options_raises_when_storage_list_fails(self):
        client = _client_with_api()
        client._api.nodes.return_value.storage.get.side_effect = ConnectionError("down")
        with pytest.raises(ConnectionError):
            client.get_create_options("node-a")


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


def _login(client, username, password):
    return client.post("/login", data={"username": username, "password": password}, follow_redirects=False)


@pytest.fixture()
def host(app):
    with app.app_context():
        h = ProxmoxHost(name="gc-node-a", hostname="10.0.0.1", host_type="pve")
        db.session.add(h)
        db.session.commit()
        host_id = h.id
    yield host_id
    with app.app_context():
        for g in Guest.query.filter_by(proxmox_host_id=host_id).all():
            db.session.delete(g)
        h = db.session.get(ProxmoxHost, host_id)
        if h:
            db.session.delete(h)
        db.session.commit()
    import routes.api as api_mod
    for key in [k for k in api_mod._create_jobs if k[0] == host_id]:
        api_mod._create_jobs.pop(key, None)


@pytest.fixture()
def tags(app):
    with app.app_context():
        rows = [Tag(name="gc-prod"), Tag(name="gc-web")]
        db.session.add_all(rows)
        db.session.commit()
        ids = {t.name: t.id for t in rows}
    yield ids
    with app.app_context():
        for tag in Tag.query.filter(Tag.id.in_(ids.values())).all():
            db.session.delete(tag)
        db.session.commit()


@pytest.fixture()
def creator(app, tags):
    """A non-admin (level 2) user whose only extra permission is can_create_guests."""
    with app.app_context():
        role = Role(name="gc_creator", display_name="Creator", level=2, base_tier="operator",
                    can_view_guests=True, can_create_guests=True)
        db.session.add(role)
        db.session.flush()
        user = User(username="gc_creator", display_name="Creator", role_id=role.id)
        user.set_password(_CREATOR_PASSWORD)
        user.allowed_tags = [db.session.get(Tag, tags["gc-web"])]
        db.session.add(user)
        db.session.commit()
    yield "gc_creator"
    with app.app_context():
        user = User.query.filter_by(username="gc_creator").first()
        user.allowed_tags = []
        db.session.delete(user)
        db.session.delete(Role.query.filter_by(name="gc_creator").first())
        db.session.commit()


def _proxmox(options=None):
    inst = MagicMock()
    inst.get_local_node_name.return_value = "node-a"
    inst.get_create_options.return_value = options or _options()
    inst.is_vmid_free.return_value = True
    inst.create_guest.return_value = (True, "UPID:node-a:create")
    return inst


class TestCreateForm:
    @patch("routes.guests.ProxmoxClient")
    def test_form_offers_what_the_node_reports(self, mock_cls, auth_client, host):
        mock_cls.return_value = _proxmox()
        resp = auth_client.get(f"/guests/create?host_id={host}")
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert 'value="105"' in html  # next free VMID
        assert "debian-12-standard_12.7-1_amd64.tar.zst" in html
        assert "debian-12.8.0-amd64-netinst.iso" in html
        assert "local-zfs (zfspool, 500 GiB free)" in html
        assert '<option value="vmbr1"' in html
        assert "gc-node-a" in html
        mock_cls.return_value.get_create_options.assert_called_once_with("node-a")

    @patch("routes.guests.ProxmoxClient")
    def test_type_query_preselects_vm(self, mock_cls, auth_client, host):
        mock_cls.return_value = _proxmox()
        html = auth_client.get(f"/guests/create?host_id={host}&type=vm").get_data(as_text=True)
        assert 'id="typeVm" value="vm" checked' in html
        # A VM starts from VM-sized memory and disk, a container from smaller ones.
        assert 'id="memory" required min="16" step="1" value="2048"' in html
        assert 'id="disk_size" required min="1" max="65536" value="32"' in html
        html = auth_client.get(f"/guests/create?host_id={host}").get_data(as_text=True)
        assert 'id="memory" required min="16" step="1" value="512"' in html
        assert 'id="disk_size" required min="1" max="65536" value="8"' in html

    @patch("routes.guests.ProxmoxClient")
    def test_unreachable_host_shows_error_instead_of_form(self, mock_cls, auth_client, host):
        inst = _proxmox()
        inst.get_create_options.side_effect = ConnectionError("tls: internal detail")
        mock_cls.return_value = inst
        resp = auth_client.get(f"/guests/create?host_id={host}")
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "Could not load storage and network options" in html
        assert "internal detail" not in html
        assert 'id="createBtn"' not in html

    @patch("routes.guests.ProxmoxClient")
    def test_unknown_node_shows_error(self, mock_cls, auth_client, host):
        inst = _proxmox()
        inst.get_local_node_name.return_value = None
        mock_cls.return_value = inst
        html = auth_client.get(f"/guests/create?host_id={host}").get_data(as_text=True)
        assert "work out which cluster node" in html
        inst.get_create_options.assert_not_called()

    @patch("routes.guests.ProxmoxClient")
    def test_backup_servers_are_not_offered(self, mock_cls, app, auth_client, host):
        mock_cls.return_value = _proxmox()
        with app.app_context():
            pbs = ProxmoxHost(name="gc-pbs", hostname="10.0.0.9", host_type="pbs")
            db.session.add(pbs)
            db.session.commit()
            pbs_id = pbs.id
        try:
            html = auth_client.get(f"/guests/create?host_id={host}").get_data(as_text=True)
            assert "gc-pbs" not in html
            # Asking for it by id falls back to a real PVE host rather than a PBS.
            resp = auth_client.post("/guests/create", data={**_ct_form(), "host_id": str(pbs_id)})
            assert resp.status_code == 302
            assert resp.headers["Location"].endswith("/guests/create")
            mock_cls.return_value.create_guest.assert_not_called()
        finally:
            with app.app_context():
                db.session.delete(db.session.get(ProxmoxHost, pbs_id))
                db.session.commit()

    def test_guests_page_links_to_the_form(self, auth_client):
        assert 'href="/guests/create"' in auth_client.get("/guests/").get_data(as_text=True)

    def test_denied_without_permission(self, app, client, host):
        with app.app_context():
            operator = Role.query.filter_by(name="operator").first()
            assert operator.can_create_guests is False
            user = User(username="gc_operator", display_name="Op", role_id=operator.id)
            user.set_password(_CREATOR_PASSWORD)
            db.session.add(user)
            db.session.commit()
        try:
            _login(client, "gc_operator", _CREATOR_PASSWORD)
            with patch("routes.guests.ProxmoxClient") as mock_cls:
                assert 'href="/guests/create"' not in client.get("/guests/").get_data(as_text=True)
                resp = client.get("/guests/create", follow_redirects=True)
                assert "permission to create guests" in resp.get_data(as_text=True)
                resp = client.post("/guests/create", data={**_ct_form(), "host_id": str(host)},
                                   follow_redirects=True)
                assert "permission to create guests" in resp.get_data(as_text=True)
                mock_cls.assert_not_called()
            assert client.get(f"/api/create-task/{host}/105/status").status_code == 403
            assert client.post(f"/api/create-task/{host}/105/cancel").status_code == 403
        finally:
            with app.app_context():
                User.query.filter_by(username="gc_operator").delete()
                db.session.commit()


class TestCreateSubmit:
    @patch("routes.guests.ProxmoxClient")
    def test_container_is_sent_to_proxmox_and_tracked(self, mock_cls, app, auth_client, host, tags):
        inst = _proxmox()
        mock_cls.return_value = inst
        data = {**_ct_form(password=_ROOT_PASSWORD, password_confirm=_ROOT_PASSWORD, start="on"),
                "host_id": str(host), "tag_ids": [str(tags["gc-prod"])]}

        with patch("routes.api.start_create_job") as start_job:
            resp = auth_client.post("/guests/create", data=data)

        assert resp.status_code == 302
        assert resp.headers["Location"].endswith(f"/api/create-task/{host}/105/progress")

        inst.is_vmid_free.assert_called_once_with(105)
        node, guest_type, params = inst.create_guest.call_args.args
        assert (node, guest_type) == ("node-a", "ct")
        assert params["hostname"] == "web-01"
        assert params["password"] == _ROOT_PASSWORD
        assert params["tags"] == "gc-prod"
        assert params["start"] == 1

        args, kwargs = start_job.call_args
        assert args == (host, 105, "web-01", "UPID:node-a:create", "node-a")
        hook = kwargs["on_success"]
        assert hook.keywords["tag_ids"] == [tags["gc-prod"]]
        assert hook.keywords["started"] is True

        with app.app_context():
            entry = AuditLog.query.filter_by(action="guest_create").order_by(AuditLog.id.desc()).first()
            assert entry.resource_name == "web-01"
            assert entry.details["vmid"] == 105
            assert entry.details["host"] == "gc-node-a"
            assert entry.details["root_password_set"] is True
            assert _ROOT_PASSWORD not in str(entry.details)

    @patch("routes.guests.ProxmoxClient")
    def test_vm_is_sent_to_proxmox(self, mock_cls, auth_client, host):
        inst = _proxmox()
        mock_cls.return_value = inst
        with patch("routes.api.start_create_job"):
            resp = auth_client.post("/guests/create", data={**_vm_form(), "host_id": str(host)})
        assert resp.status_code == 302
        node, guest_type, params = inst.create_guest.call_args.args
        assert guest_type == "vm"
        assert params["scsi0"] == "nvme:32,discard=on,iothread=1"

    @patch("routes.guests.ProxmoxClient")
    def test_invalid_form_is_shown_again_without_the_password(self, mock_cls, auth_client, host):
        inst = _proxmox()
        mock_cls.return_value = inst
        data = {**_ct_form(name="bad name", password=_ROOT_PASSWORD, password_confirm=_ROOT_PASSWORD,
                           memory="2048"), "host_id": str(host)}
        resp = auth_client.post("/guests/create", data=data)
        assert resp.status_code == 400
        html = resp.get_data(as_text=True)
        assert "Hostname may only contain" in html
        assert 'value="2048"' in html  # what was typed is kept
        assert _ROOT_PASSWORD not in html
        inst.create_guest.assert_not_called()

    @patch("routes.guests.ProxmoxClient")
    def test_taken_vmid_is_reported_before_calling_create(self, mock_cls, auth_client, host):
        inst = _proxmox()
        inst.is_vmid_free.return_value = False
        mock_cls.return_value = inst
        resp = auth_client.post("/guests/create", data={**_ct_form(), "host_id": str(host)})
        assert resp.status_code == 400
        assert "VMID 105 is already in use" in resp.get_data(as_text=True)
        inst.create_guest.assert_not_called()

    @patch("routes.guests.ProxmoxClient")
    def test_proxmox_refusal_is_reported(self, mock_cls, app, auth_client, host):
        inst = _proxmox()
        inst.is_vmid_free.return_value = None  # could not tell: let the create call decide
        inst.create_guest.return_value = (False, "Proxmox rejected one of the settings (the server log names it)")
        mock_cls.return_value = inst
        with app.app_context():
            before = AuditLog.query.filter_by(action="guest_create").count()

        with patch("routes.api.start_create_job") as start_job:
            resp = auth_client.post("/guests/create", data={**_ct_form(), "host_id": str(host)})

        assert resp.status_code == 400
        assert "Could not create the container: Proxmox rejected one of the settings" in resp.get_data(as_text=True)
        start_job.assert_not_called()
        with app.app_context():
            assert AuditLog.query.filter_by(action="guest_create").count() == before

    @patch("routes.guests.ProxmoxClient")
    def test_unknown_tag_rejected(self, mock_cls, auth_client, host):
        inst = _proxmox()
        mock_cls.return_value = inst
        resp = auth_client.post("/guests/create", data={**_ct_form(), "host_id": str(host), "tag_ids": ["999999"]})
        assert resp.status_code == 400
        assert "Invalid tag selection" in resp.get_data(as_text=True)
        inst.create_guest.assert_not_called()

    @patch("routes.guests.ProxmoxClient")
    def test_non_admin_must_pick_one_of_their_own_tags(self, mock_cls, client, host, tags, creator):
        inst = _proxmox()
        mock_cls.return_value = inst
        _login(client, creator, _CREATOR_PASSWORD)

        # A tag that is not theirs would leave the new guest invisible to them.
        resp = client.post("/guests/create",
                           data={**_ct_form(), "host_id": str(host), "tag_ids": [str(tags["gc-prod"])]})
        assert resp.status_code == 400
        assert "at least one of your own tags" in resp.get_data(as_text=True)
        inst.create_guest.assert_not_called()

        with patch("routes.api.start_create_job"):
            resp = client.post("/guests/create",
                               data={**_ct_form(), "host_id": str(host),
                                     "tag_ids": [str(tags["gc-prod"]), str(tags["gc-web"])]})
        assert resp.status_code == 302
        assert inst.create_guest.call_args.args[2]["tags"] == "gc-prod;gc-web"


class TestAuthorizeCredential:
    @pytest.fixture()
    def credentials(self, app):
        key = paramiko.ECDSAKey.generate()
        buf = io.StringIO()
        key.write_private_key(buf)
        with app.app_context():
            key_cred = Credential(name="gc key", username="root", auth_type="key",
                                  encrypted_value=encrypt(buf.getvalue()))
            pw_cred = Credential(name="gc password", username="root", auth_type="password",
                                 encrypted_value=encrypt("test-only-ssh-password"))
            db.session.add_all([key_cred, pw_cred])
            db.session.commit()
            ids = {"key": key_cred.id, "password": pw_cred.id}
        yield ids, f"{key.get_name()} {key.get_base64()} gc-key"
        with app.app_context():
            for cred in Credential.query.filter(Credential.id.in_(ids.values())).all():
                db.session.delete(cred)
            db.session.commit()

    @patch("routes.guests.ProxmoxClient")
    def test_key_credential_is_authorized_and_assigned(self, mock_cls, auth_client, host, credentials):
        ids, public_line = credentials
        inst = _proxmox()
        mock_cls.return_value = inst
        data = {**_ct_form(), "host_id": str(host), "credential_id": str(ids["key"]), "authorize_credential": "on"}
        with patch("routes.api.start_create_job") as start_job:
            resp = auth_client.post("/guests/create", data=data)
        assert resp.status_code == 302
        params = inst.create_guest.call_args.args[2]
        assert params["ssh-public-keys"] == public_line
        assert "PRIVATE KEY" not in str(params)
        assert start_job.call_args.kwargs["on_success"].keywords["credential_id"] == ids["key"]

    @patch("routes.guests.ProxmoxClient")
    def test_password_credential_has_no_key_to_authorize(self, mock_cls, auth_client, host, credentials):
        ids, _ = credentials
        inst = _proxmox()
        mock_cls.return_value = inst
        data = {**_ct_form(), "host_id": str(host), "credential_id": str(ids["password"]),
                "authorize_credential": "on"}
        resp = auth_client.post("/guests/create", data=data)
        assert resp.status_code == 400
        assert "password-based" in resp.get_data(as_text=True)
        inst.create_guest.assert_not_called()

    @patch("routes.guests.ProxmoxClient")
    def test_credential_without_authorizing_adds_no_key(self, mock_cls, auth_client, host, credentials):
        ids, _ = credentials
        inst = _proxmox()
        mock_cls.return_value = inst
        with patch("routes.api.start_create_job"):
            resp = auth_client.post("/guests/create",
                                    data={**_ct_form(), "host_id": str(host), "credential_id": str(ids["password"])})
        assert resp.status_code == 302
        assert "ssh-public-keys" not in inst.create_guest.call_args.args[2]

    @patch("routes.guests.ProxmoxClient")
    def test_unknown_credential_rejected(self, mock_cls, auth_client, host):
        inst = _proxmox()
        mock_cls.return_value = inst
        resp = auth_client.post("/guests/create",
                                data={**_ct_form(), "host_id": str(host), "credential_id": "999999"})
        assert resp.status_code == 400
        assert "Invalid credential selection" in resp.get_data(as_text=True)


# ---------------------------------------------------------------------------
# Registering the finished guest + job tracking
# ---------------------------------------------------------------------------


def _hook_kwargs(host_id, **overrides):
    kwargs = {"host_id": host_id, "vmid": 105, "name": "web-01", "guest_type": "ct", "tag_ids": [],
              "credential_id": None, "ip_address": None, "started": False}
    kwargs.update(overrides)
    return kwargs


class TestRegisterCreatedGuest:
    def test_new_guest_gets_a_row(self, app, host, tags):
        from routes.guests import _register_created_guest

        job = MagicMock(node="node-a")
        client = MagicMock()
        client.get_guest_mac.return_value = "aa:bb:cc:dd:ee:ff"

        with app.app_context():
            _register_created_guest(job, client, **_hook_kwargs(
                host, tag_ids=[tags["gc-web"]], ip_address="10.0.4.50", started=True))
            guest = Guest.query.filter_by(proxmox_host_id=host, vmid=105).one()
            assert guest.name == "web-01"
            assert guest.guest_type == "ct"
            assert guest.ip_address == "10.0.4.50"
            assert guest.mac_address == "aa:bb:cc:dd:ee:ff"
            assert guest.power_state == "running"
            assert guest.connection_method == "auto"
            assert [t.name for t in guest.tags] == ["gc-web"]
            assert job.result_guest_id == guest.id
        client.get_guest_mac.assert_called_once_with("node-a", 105, "ct")

    def test_row_left_by_a_destroyed_guest_is_reused(self, app, host):
        from routes.guests import _register_created_guest

        with app.app_context():
            old = Guest(name="old-vm", guest_type="vm", vmid=105, proxmox_host_id=host,
                        status="updates-available", ip_address="10.9.9.9", power_state="running")
            db.session.add(old)
            db.session.commit()
            old_id = old.id

            job = MagicMock(node="node-a")
            client = MagicMock()
            client.get_guest_mac.return_value = None
            _register_created_guest(job, client, **_hook_kwargs(host))

            guest = Guest.query.filter_by(proxmox_host_id=host, vmid=105).one()
            assert guest.id == old_id
            assert (guest.name, guest.guest_type) == ("web-01", "ct")
            assert guest.status == "unknown"
            assert guest.ip_address is None
            assert guest.power_state == "stopped"


class TestCreateJob:
    def _job(self, host_id, **attrs):
        import routes.api as api_mod

        job = api_mod.ProxmoxJob(None, "web-01", "create", "UPID:node-a:create", "node-a", host_id=host_id)
        job.vmid = 105
        for name, value in attrs.items():
            setattr(job, name, value)
        api_mod._create_jobs[(host_id, 105)] = job
        return job

    def _poll(self, app, job, statuses):
        import routes.api as api_mod

        client = MagicMock()
        client.get_task_log.return_value = [{"n": 1, "t": "extracting archive"}]
        client.get_task_status.side_effect = statuses
        client.get_guest_mac.return_value = None
        with app.app_context(), \
             patch.object(api_mod.ProxmoxJob, "get_host", return_value=MagicMock()), \
             patch("clients.proxmox_api.ProxmoxClient", return_value=client), \
             patch("routes.api.time.sleep"):
            api_mod._poll_job(job, "create:test")
        return client

    def test_hook_runs_once_the_task_succeeds(self, app, host):
        calls = []
        job = self._job(host, on_success=lambda j, c: calls.append((j, c)))
        client = self._poll(app, job, [{"status": "running"}, {"status": "stopped", "exitstatus": "OK"}])
        assert calls == [(job, client)]
        assert job.success is True
        assert "extracting archive" in job.log

    def test_hook_does_not_run_for_a_failed_task(self, app, host):
        calls = []
        job = self._job(host, on_success=lambda j, c: calls.append(j))
        self._poll(app, job, [{"status": "stopped", "exitstatus": "unable to create CT 105"}])
        assert calls == []
        assert job.success is False
        assert "Task failed" in job.log

    def test_failing_hook_leaves_the_task_successful_with_a_warning(self, app, host):
        def _boom(_job, _client):
            raise RuntimeError("db is locked")

        job = self._job(host, on_success=_boom)
        self._poll(app, job, [{"status": "stopped", "exitstatus": "OK"}])
        assert job.success is True
        assert "Run Discover" in job.log
        assert "db is locked" not in job.log

    def test_end_to_end_hook_registers_the_guest(self, app, host):
        import functools

        from routes.guests import _register_created_guest

        job = self._job(host, on_success=functools.partial(_register_created_guest, **_hook_kwargs(host)))
        self._poll(app, job, [{"status": "stopped", "exitstatus": "OK"}])
        with app.app_context():
            guest = Guest.query.filter_by(proxmox_host_id=host, vmid=105).one()
            assert job.result_guest_id == guest.id
        assert "Added 'web-01' to the guest list." in job.log

    def test_progress_page_and_status(self, auth_client, host):
        job = self._job(host)
        resp = auth_client.get(f"/api/create-task/{host}/105/progress")
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "Creating Guest — web-01" in html
        assert f'"/api/create-task/{host}/105"' in html
        assert "Back to Guests" in html

        data = auth_client.get(f"/api/create-task/{host}/105/status").get_json()
        assert data["running"] is True
        assert data["job_type"] == "create"
        assert "guest_url" not in data

        job.result_guest_id = 77
        job.finish(True)
        data = auth_client.get(f"/api/create-task/{host}/105/status").get_json()
        assert data["success"] is True
        assert data["guest_url"] == "/guests/77"

    def test_unknown_job(self, auth_client, host):
        resp = auth_client.get(f"/api/create-task/{host}/4242/progress")
        assert resp.status_code == 302
        assert resp.headers["Location"].endswith("/guests/")
        assert auth_client.get(f"/api/create-task/{host}/4242/status").get_json() == {
            "running": False, "log": "", "success": None}
        assert auth_client.post(f"/api/create-task/{host}/4242/cancel").get_json()["ok"] is False

    def test_cancel_stops_the_proxmox_task(self, app, auth_client, host):
        job = self._job(host)
        with patch("clients.proxmox_api.ProxmoxClient") as mock_cls:
            resp = auth_client.post(f"/api/create-task/{host}/105/cancel")
        assert resp.get_json() == {"ok": True}
        assert job.cancel_requested is True
        mock_cls.return_value.cancel_task.assert_called_once_with("node-a", "UPID:node-a:create")

    def test_create_jobs_are_not_reachable_through_guest_task_routes(self, app, auth_client, host):
        """A create job must not leak through /api/task/<guest_id>/<job_type>."""
        self._job(host)
        with app.app_context():
            guest = Guest(name="gc-other", guest_type="ct", vmid=105, proxmox_host_id=host)
            db.session.add(guest)
            db.session.commit()
            guest_id = guest.id
        data = auth_client.get(f"/api/task/{guest_id}/create/status").get_json()
        assert data == {"running": False, "log": "", "success": None}

    def test_existing_guest_task_page_still_renders(self, app, auth_client, host):
        """The shared progress template keeps working for guest-bound tasks."""
        import routes.api as api_mod

        with app.app_context():
            guest = Guest(name="gc-existing", guest_type="vm", vmid=300, proxmox_host_id=host)
            db.session.add(guest)
            db.session.commit()
            guest_id = guest.id
        key = f"clone:{guest_id}"
        api_mod._proxmox_jobs[key] = api_mod.ProxmoxJob(guest_id, "gc-existing", "clone", "UPID:x", "node-a",
                                                        host_id=host)
        try:
            html = auth_client.get(f"/api/task/{guest_id}/clone/progress").get_data(as_text=True)
            assert "Cloning Guest — gc-existing" in html
            assert f'"/api/task/{guest_id}/clone"' in html
            assert f'href="/guests/{guest_id}" id="backBtn"' in html
            assert "Back to Guest" in html
        finally:
            api_mod._proxmox_jobs.pop(key, None)


# ---------------------------------------------------------------------------
# Permission
# ---------------------------------------------------------------------------


class TestCreatePermission:
    def test_default_roles(self, app):
        with app.app_context():
            granted = {r.name: r.can_create_guests for r in Role.query.filter_by(is_builtin=True).all()}
        assert granted["super_admin"] and granted["admin"]
        assert not granted["operator"] and not granted["viewer"] and not granted["moderator"]

    def test_permission_is_editable_like_the_others(self):
        assert "can_create_guests" in Role.PERMISSION_FIELDS
        assert "can_create_guests" in Role.PERMISSION_LABELS
