"""Validate a create-guest form and turn it into Proxmox API parameters.

Pure logic: no Flask, no database, no network.  The route hands in the
submitted form plus the options Proxmox reported for the target node
(``ProxmoxClient.get_create_options``) and gets back a :class:`CreateRequest`
whose ``params`` go straight to ``POST /nodes/{node}/{lxc|qemu}``.

Every value that ends up inside a Proxmox property string (``rootfs``,
``net0``, ``scsi0`` ...) is either a bounded integer or was matched against a
list that Proxmox itself returned, so a form field can never smuggle an extra
``,key=value`` option into one.
"""

import io
import ipaddress
import re
from dataclasses import dataclass

import paramiko

VMID_MIN = 100
VMID_MAX = 999_999_999
MAX_CORES = 256
MIN_MEMORY_MIB = 16
MAX_MEMORY_MIB = 4 * 1024 * 1024  # 4 TiB
MAX_DISK_GIB = 64 * 1024  # 64 TiB
MIN_PASSWORD_LENGTH = 5  # Proxmox's own minimum for a container root password
MAX_PASSWORD_LENGTH = 128

VM_OS_TYPES = {
    "l26": "Linux",
    "win11": "Windows 11 / Server 2022 / 2025",
    "win10": "Windows 10 / Server 2016 / 2019",
    "other": "Other",
}
VM_CPU_TYPES = ("x86-64-v2-AES", "host", "kvm64")
VM_BIOS_TYPES = {
    "seabios": "SeaBIOS (legacy BIOS)",
    "ovmf": "OVMF (UEFI)",
}

_NAME_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_NAME_RE = re.compile(rf"^{_NAME_LABEL}(?:\.{_NAME_LABEL})*$")
_MAX_NAME_LENGTH = 128  # Guest.name column width
_TAG_RE = re.compile(r"^[a-z0-9_][a-z0-9_\-+.]*$", re.IGNORECASE)
_BRIDGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.\-]{0,14}$")
_SSH_KEY_RE = re.compile(
    r"^(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)"
    r"|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)"
    r" [A-Za-z0-9+/]+={0,3}(?: [^\r\n]*)?$"
)
_TRUTHY = {"1", "on", "true", "yes"}


class GuestCreateError(ValueError):
    """A validation failure. ``message`` is written for the person at the form."""

    def __init__(self, message):
        super().__init__(message)
        self.message = message


@dataclass
class CreateRequest:
    guest_type: str  # "ct" or "vm"
    vmid: int
    name: str
    # POSTed to Proxmox as-is. A container's holds the root password: never log it.
    params: dict
    # The same request without secrets, for the audit log.
    summary: dict
    # Static IPv4 address the guest was given, when there is one.
    ip_address: str | None = None
    start: bool = False


# ---------------------------------------------------------------------------
# Field helpers
# ---------------------------------------------------------------------------


def _text(form, key):
    return (form.get(key) or "").strip()


def _flag(form, key):
    return _text(form, key).lower() in _TRUTHY


def _int(form, key, label, lo, hi, optional=False):
    raw = _text(form, key)
    if not raw:
        if optional:
            return None
        raise GuestCreateError(f"{label} is required.")
    try:
        value = int(raw)
    except ValueError:
        raise GuestCreateError(f"{label} must be a whole number.") from None
    if not lo <= value <= hi:
        raise GuestCreateError(f"{label} must be between {lo} and {hi}.")
    return value


def _choice(value, allowed, label):
    if value not in allowed:
        raise GuestCreateError(f"Choose a valid {label}.")
    return value


def _name(form, label):
    name = _text(form, "name")
    if not name:
        raise GuestCreateError(f"{label} is required.")
    if len(name) > _MAX_NAME_LENGTH or not _NAME_RE.match(name):
        raise GuestCreateError(
            f"{label} may only contain letters, digits, hyphens and dots, "
            "and each part must start and end with a letter or digit."
        )
    return name


def _bridge(form, options):
    bridge = _text(form, "bridge")
    known = options.get("bridges") or []
    if known:
        return _choice(bridge, known, "network bridge")
    # Proxmox would not list the node's bridges (the API user lacks Sys.Audit),
    # so the form took the name as text: hold it to an interface-name shape.
    if not _BRIDGE_RE.match(bridge):
        raise GuestCreateError("Network bridge must be an interface name such as vmbr0.")
    return bridge


def _storage(form, key, storages, label):
    names = [s["name"] for s in storages]
    if not names:
        raise GuestCreateError(f"This node has no storage that can hold a {label}.")
    return _choice(_text(form, key), names, f"storage for the {label}")


def _volume(form, key, volumes, label, optional=False):
    volid = _text(form, key)
    if not volid and optional:
        return None
    return _choice(volid, [v["volid"] for v in volumes], label)


def _tags(tag_names):
    for tag in tag_names:
        if not _TAG_RE.match(tag):
            raise GuestCreateError(
                f"Tag '{tag}' cannot be set in Proxmox: tags may only contain "
                "letters, digits and the characters _ - + ."
            )
    return list(tag_names)


def _password(form):
    # Deliberately not stripped: leading/trailing spaces are part of a password.
    password = form.get("password") or ""
    if not password:
        return None
    if password != (form.get("password_confirm") or ""):
        raise GuestCreateError("The root password and its confirmation do not match.")
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise GuestCreateError(
            f"The root password must be {MIN_PASSWORD_LENGTH} to {MAX_PASSWORD_LENGTH} characters long."
        )
    return password


def parse_ssh_public_keys(text):
    """Split a pasted block into validated OpenSSH public-key lines (deduplicated)."""
    keys = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not _SSH_KEY_RE.match(line):
            raise GuestCreateError(
                "Each SSH public key must be one line in OpenSSH format, "
                "for example 'ssh-ed25519 AAAA... comment'."
            )
        if line not in keys:
            keys.append(line)
    return keys


def public_key_from_private(private_key_text, comment=""):
    """Derive the OpenSSH public-key line for an unencrypted private key.

    Returns None when the text is not a private key paramiko can read (wrong
    format, or protected by a passphrase).
    """
    for key_class in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            key = key_class.from_private_key(io.StringIO(private_key_text))
        except Exception:  # noqa: S112 - not this key type; try the next one
            continue
        line = f"{key.get_name()} {key.get_base64()}"
        comment = re.sub(r"[^A-Za-z0-9_.@\-]+", "-", comment).strip("-")
        return f"{line} {comment}" if comment else line
    return None


def _ct_network(form, bridge, vlan):
    """Build a container's net0 string. Returns (net0, static_ip_or_None, mode)."""
    net = f"name=eth0,bridge={bridge},firewall=1"
    if vlan is not None:
        net += f",tag={vlan}"

    mode = _choice(_text(form, "ip_mode") or "dhcp", ("dhcp", "static"), "IPv4 mode")
    if mode == "dhcp":
        return net + ",ip=dhcp", None, mode

    raw = _text(form, "ip_address")
    if "/" not in raw:
        raise GuestCreateError("The static IPv4 address needs its prefix length, for example 10.0.0.50/24.")
    try:
        iface = ipaddress.IPv4Interface(raw)
    except ValueError:
        raise GuestCreateError("The static IPv4 address is not valid, for example 10.0.0.50/24.") from None
    network = iface.network
    if network.prefixlen < 31 and iface.ip in (network.network_address, network.broadcast_address):
        raise GuestCreateError(f"{iface.ip} is the network or broadcast address of {network}, not a host address.")
    net += f",ip={iface.with_prefixlen}"

    raw_gw = _text(form, "gateway")
    if raw_gw:
        try:
            gateway = ipaddress.IPv4Address(raw_gw)
        except ValueError:
            raise GuestCreateError("The gateway is not a valid IPv4 address.") from None
        net += f",gw={gateway}"
    return net, str(iface.ip), mode


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------


def build_create_request(form, options, tag_names=(), extra_ssh_keys=()):
    """Validate ``form`` against ``options`` and build the Proxmox create call.

    ``form`` is any mapping with ``.get`` (a werkzeug MultiDict or a dict).
    ``tag_names`` are the Proxmox tags to set; ``extra_ssh_keys`` are public-key
    lines to authorize in a container besides the pasted ones.

    Raises :class:`GuestCreateError` with a user-facing message on bad input.
    """
    guest_type = _choice(_text(form, "guest_type"), ("ct", "vm"), "guest type")
    is_ct = guest_type == "ct"

    vmid = _int(form, "vmid", "VMID", VMID_MIN, VMID_MAX)
    name = _name(form, "Hostname" if is_ct else "Name")
    cores = _int(form, "cores", "CPU cores", 1, MAX_CORES)
    memory = _int(form, "memory", "Memory", MIN_MEMORY_MIB, MAX_MEMORY_MIB)
    disk = _int(form, "disk_size", "Disk size", 1, MAX_DISK_GIB)
    bridge = _bridge(form, options)
    vlan = _int(form, "vlan", "VLAN tag", 1, 4094, optional=True)
    tags = _tags(tag_names)
    start = _flag(form, "start")
    onboot = _flag(form, "onboot")

    params = {
        "vmid": vmid,
        "cores": cores,
        "memory": memory,
        "onboot": int(onboot),
        "start": int(start),
    }
    if tags:
        params["tags"] = ";".join(tags)
    summary = {
        "guest_type": guest_type, "vmid": vmid, "name": name, "cores": cores,
        "memory_mb": memory, "disk_gb": disk, "bridge": bridge, "vlan": vlan,
        "start": start, "onboot": onboot, "tags": tags,
    }

    if is_ct:
        ip_address = _build_ct(form, options, params, summary, name, disk, bridge, vlan, extra_ssh_keys)
    else:
        ip_address = None
        _build_vm(form, options, params, summary, name, disk, bridge, vlan)

    return CreateRequest(
        guest_type=guest_type, vmid=vmid, name=name, params=params,
        summary=summary, ip_address=ip_address, start=start,
    )


def _build_ct(form, options, params, summary, name, disk, bridge, vlan, extra_ssh_keys):
    template = _volume(form, "template", options.get("templates") or [], "container template")
    storage = _storage(form, "ct_storage", options.get("ct_storages") or [], "container")
    swap = _int(form, "swap", "Swap", 0, MAX_MEMORY_MIB)
    net0, ip_address, ip_mode = _ct_network(form, bridge, vlan)
    unprivileged = _flag(form, "unprivileged")
    nesting = _flag(form, "nesting")
    password = _password(form)

    keys = parse_ssh_public_keys(form.get("ssh_public_keys"))
    for key in extra_ssh_keys:
        if key not in keys:
            keys.append(key)

    params.update({
        "hostname": name,
        "ostemplate": template,
        "rootfs": f"{storage}:{disk}",
        "swap": swap,
        "net0": net0,
        "unprivileged": int(unprivileged),
    })
    if nesting:
        params["features"] = "nesting=1"
    if password:
        params["password"] = password
    if keys:
        params["ssh-public-keys"] = "\n".join(keys)

    summary.update({
        "template": template, "storage": storage, "swap_mb": swap, "ip_mode": ip_mode,
        "ip_address": ip_address, "unprivileged": unprivileged, "nesting": nesting,
        "root_password_set": bool(password), "ssh_keys": len(keys),
    })
    return ip_address


def _build_vm(form, options, params, summary, name, disk, bridge, vlan):
    storage = _storage(form, "vm_storage", options.get("vm_storages") or [], "virtual machine")
    iso = _volume(form, "iso", options.get("isos") or [], "installer ISO", optional=True)
    ostype = _choice(_text(form, "ostype") or "l26", VM_OS_TYPES, "OS type")
    cpu = _choice(_text(form, "cpu") or VM_CPU_TYPES[0], VM_CPU_TYPES, "CPU type")
    bios = _choice(_text(form, "bios") or "seabios", VM_BIOS_TYPES, "firmware")
    agent = _flag(form, "agent")
    tpm = _flag(form, "tpm")

    # Windows installers carry no VirtIO drivers, so give them hardware they
    # can see out of the box; everything else gets the paravirtualised kind.
    windows = ostype.startswith("win")
    disk_key = "sata0" if windows else "scsi0"
    disk_spec = f"{storage}:{disk},discard=on" + ("" if windows else ",iothread=1")
    net0 = f"{'e1000' if windows else 'virtio'},bridge={bridge},firewall=1"
    if vlan is not None:
        net0 += f",tag={vlan}"

    boot = [disk_key]
    params.update({
        "name": name,
        "ostype": ostype,
        "sockets": 1,
        "cpu": cpu,
        "scsihw": "virtio-scsi-single",
        disk_key: disk_spec,
        "net0": net0,
        "agent": int(agent),
    })
    if iso:
        params["ide2"] = f"{iso},media=cdrom"
        boot.append("ide2")
    boot.append("net0")
    params["boot"] = "order=" + ";".join(boot)
    if bios == "ovmf":
        params["bios"] = "ovmf"
        params["machine"] = "q35"
        params["efidisk0"] = f"{storage}:1,efitype=4m,pre-enrolled-keys=1"
    if tpm:
        params["tpmstate0"] = f"{storage}:1,version=v2.0"

    summary.update({
        "iso": iso, "storage": storage, "ostype": ostype, "cpu": cpu,
        "bios": bios, "agent": agent, "tpm": tpm,
    })
