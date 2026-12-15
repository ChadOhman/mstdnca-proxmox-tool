# Mastodon Canada Administration Tool

A datacenter-wide administration tool for Proxmox environments. Runs as an LXC container and provides a web interface for managing APT updates, UniFi network devices, and Mastodon upgrades across all your Proxmox hosts, VMs, and CTs.

## Features

- **Datacenter-wide update scanning** — Scan all hosts, VMs, and CTs for available APT updates with severity detection
- **Update history & trends** — Per-host update tracking with a trends page showing update activity over time
- **Web SSH terminal** — Browser-based SSH sessions to any managed guest, with real-time terminal sharing
- **UniFi network visibility** — View all UniFi devices and clients with subnet filtering and device restart support
- **IPMI monitoring** — Sensor readings and power status for bare-metal hosts
- **Service monitoring** — Track systemd service state across guests with failure/recovery alerts
- **Application upgrade automation** — One-click upgrades for Mastodon (glitch-soc), Ghost, PeerTube, Elk, Harmony, Jitsi Meet/Jibri, and Prometheus exporters, with Proxmox snapshots and auto-upgrade support
- **Moderation tools** — PeerTube/Mastodon email cross-check for spam account detection, plus a Mastodon Admin API console: reports queue, pending signup approvals, account lookup with limit/suspend actions, and domain blocks
- **Discord notifications** — Webhook alerts for available updates, upgrade results, and service failures, with severity breakdown and tag scoping
- **Scheduled scans & auto-updates** — Configurable scan intervals and maintenance windows
- **4-tier role-based access control** — Super Admin, Admin, Operator, and Viewer roles with tag-based guest filtering
- **Encrypted credential storage** — SSH passwords and API tokens encrypted at rest with Fernet
- **Cloudflare Zero Trust** — Optional SSO authentication via Cloudflare Access
- **Local network bypass** — Trusted subnets skip authentication entirely
- **Config export/import & backups** — Export settings and back up the app database from the web UI
- **Self-updating** — Check for updates and apply them from the web UI

## Quick Start

### Option 1: Automated CT Creation

Run this on any Proxmox host to create a ready-to-use CT:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/ChadOhman/mstdnca-proxmox-tool/main/scripts/create-ct.sh)" -- \
  --hostname mstdnca \
  --storage local-lvm \
  --memory 1024 \
  --disk 8 \
  --cores 2 \
  --bridge vmbr0 \
  --ip dhcp
```

With a static IP:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/ChadOhman/mstdnca-proxmox-tool/main/scripts/create-ct.sh)" -- \
  --hostname mstdnca \
  --ip 10.0.0.100/24 \
  --gateway 10.0.0.1
```

With Cloudflare Tunnel support:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/ChadOhman/mstdnca-proxmox-tool/main/scripts/create-ct.sh)" -- \
  --hostname mstdnca \
  --ip dhcp \
  --cloudflared
```

#### CT Creation Options

| Flag | Default | Description |
|------|---------|-------------|
| `--ctid <ID>` | next available | Proxmox CT ID |
| `--hostname <NAME>` | `mstdnca` | CT hostname |
| `--storage <STORE>` | `local-lvm` | Storage for CT rootfs |
| `--template <PATH>` | auto-download Debian 12 | CT template path |
| `--memory <MB>` | `1024` | Memory allocation |
| `--disk <GB>` | `8` | Disk size |
| `--cores <N>` | `2` | CPU cores |
| `--bridge <BRIDGE>` | `vmbr0` | Network bridge |
| `--ip <IP/CIDR>` | `dhcp` | Static IP or `dhcp` |
| `--gateway <GW>` | — | Gateway (required for static IP) |
| `--cloudflared` | — | Also install cloudflared |

### Option 2: Manual Setup

Create a Debian 12 or Ubuntu 22.04+ CT in Proxmox, then inside the CT:

```bash
apt-get update && apt-get install -y git
git clone https://github.com/ChadOhman/mstdnca-proxmox-tool.git /tmp/mstdnca
cd /tmp/mstdnca && bash scripts/setup.sh
```

### First Login

Once deployed, open `http://<CT-IP>:5000` in your browser.

- **Username:** `admin`
- **Password:** randomly generated on first start and written to a root-only
  file (mode `0600`) — read it with:

```bash
sudo cat /var/lib/mstdnca/initial-admin-password
```

The password is never printed to the console or the journal. The first login is
forced through **Change Password**; the file is deleted as soon as you set a new
one, and every API token and saved login issued earlier stops working.

### Deployment: reverse proxies and client IPs

Every IP-based decision in the app — the local-network bypass, login rate
limiting, and the `ip_address` column of the audit log — uses the address of the
TCP connection. `X-Forwarded-For`, `X-Real-IP` and `CF-Connecting-IP` are
client-supplied, so they are only honoured when you tell the app how many
reverse proxies you actually operate:

| `TRUSTED_PROXY_COUNT` | Meaning |
| --- | --- |
| `0` (default) | Clients connect straight to gunicorn. Forwarded headers are ignored everywhere. |
| `1` | Exactly one proxy you control (cloudflared, nginx) fronts the app and appends `X-Forwarded-For`. |
| `N` | N chained proxies you control. |

**If you put cloudflared or nginx in front of this app, set
`TRUSTED_PROXY_COUNT=1`** in the systemd unit
(`/etc/systemd/system/mstdnca-proxmox-tool.service`) and restart the service —
otherwise every request appears to come from the proxy and LAN bypass, rate
limiting and audit entries will all key on the proxy's address:

```ini
Environment=TRUSTED_PROXY_COUNT=1
```

Never set it higher than the number of proxies you control: each extra hop lets
the client choose one more entry of `X-Forwarded-For`, i.e. forge its own IP.

Forwarded headers are also only honoured when the TCP connection comes from a
proxy you trust, so a client that reaches gunicorn directly (bypassing the
proxy) cannot forge its address even with `TRUSTED_PROXY_COUNT=1`:

| `TRUSTED_PROXY_PEERS` | Meaning |
| --- | --- |
| unset (default) | Loopback and private (RFC 1918 / ULA) peers are trusted — cloudflared or nginx on the same host or LAN. |
| `10.0.0.7,192.168.1.0/24` | Only these addresses/ranges are trusted. Use this when the proxy has a public address, or to pin the exact proxy host. |

The listen address is configurable too — `scripts/setup.sh --bind 127.0.0.1:5000`
(or `Environment=BIND_ADDR=...` in the unit) when a proxy on the same host fronts
the app. The default stays `0.0.0.0:5000` for direct LAN access.

### Hardening the service (recommended, not applied by `setup.sh`)

`scripts/setup.sh` writes a unit tuned for a trusted LAN. When the app is
reachable from anywhere else, edit `/etc/systemd/system/mstdnca-proxmox-tool.service`:

- **Bind to loopback and terminate TLS in the proxy.** `Environment=BIND_ADDR=127.0.0.1:5000`
  together with `TRUSTED_PROXY_COUNT=1`; nothing then reaches gunicorn except
  through the proxy.
- **Secure cookies once TLS fronts the app.** Remove `Environment=SESSION_COOKIE_SECURE=0`
  (the default is secure) so the session and remember-me cookies are never
  sent over plain HTTP.
- **Systemd sandboxing.** The unit ships with `NoNewPrivileges`, `PrivateTmp` and
  `ProtectHome=read-only`. Add `ProtectSystem=strict` with
  `ReadWritePaths=/var/lib/mstdnca /etc/mstdnca /opt/mstdnca` (the data, secret
  and application directories the updater writes to).
- The service runs as root because the SSH/sudo model needs it today; that is
  tracked separately.

After editing: `systemctl daemon-reload && systemctl restart mstdnca-proxmox-tool`.

## Configuration

### Adding Proxmox Hosts

1. Navigate to **Hosts** and click **Add Host**
2. Enter the Proxmox hostname/IP, port (default 8006), and authentication credentials (API token recommended)
3. Click **Test Connection** to verify, then save
4. Click **Discover Guests** to automatically import all VMs and CTs

### Creating Guests

**Guests > Create VM / CT** provisions a new guest on a Proxmox VE host and adds it to the guest list once Proxmox has finished:

- **Container (CT)** — from a container template already downloaded to the node, with root disk, CPU/memory/swap, bridge + optional VLAN, DHCP or a static IPv4 address, and an optional root password and SSH public keys. Tick **Authorize that credential's public key for root** to let the tool's own key-based SSH credential log in straight away.
- **Virtual Machine (VM)** — an empty VM with an optional installer ISO attached; install the OS from the Proxmox console. UEFI adds an EFI disk, and Windows OS types get SATA/e1000 hardware the installer can see without VirtIO drivers.

A container's root password is kept only if **Save the root password in this tool** stays ticked (it is by default). It is then stored encrypted alongside the other credentials and linked to the guest: an admin-tier user can look it up with **Reveal** on the guest's page, a super admin also from **Security > Credentials**, and every reveal is written to the audit log. It is not used to connect to the guest, and it is the only kind of stored credential that can be read back: SSH keys and passwords entered under Credentials stay write-only. A VM has no password to save, since its operating system is installed by hand.

The guest is created on the selected host's own node. Tags picked on the form are set in Proxmox too, so they survive the next **Discover Guests**. Requires the **Create Guests** role permission (admin-tier roles have it by default), and the Proxmox API user needs `VM.Allocate`, `Datastore.AllocateSpace`, `Datastore.Audit` and `SDN.Use` (plus `Sys.Audit` to list the node's bridges). A user below admin tier must pick at least one of their own tags, since tag scope is what lets them see the guest afterwards.

### Adding Standalone Guests

Guests not managed by Proxmox (e.g. bare-metal servers) can be added manually under **Guests > Add Guest** with an IP address and SSH credential.

### Credentials

Under **Credentials** (super admin only), add SSH credentials (password or private key) that will be used to connect to your guests. You can assign a specific credential to each guest, or set one as the default.

A credential can be **limited to tags**. A limited credential is only used on guests and hosts carrying one of those tags, and a user below admin tier can only pick a credential that shares a tag with them. A credential without tags can be used anywhere but only admins can assign it. This keeps one group's secret from being sent to another group's machine: give each group its own key-based credential and tag it. The default credential cannot be limited, because it is used on every guest that has no credential of its own.

A role can be given **Manage Credentials for Own Tags** (off by default, under **Security > Roles**). People in that role get a **Credentials** page where they can add SSH credentials, which must be limited to tags they hold, and change or delete credentials whose tags are all theirs. They cannot see other credentials, set the default, or read any stored secret.

### Discord Notifications

1. In Discord, create a webhook for the channel you want alerts in: **Channel Settings > Integrations > Webhooks > New Webhook**, then copy the webhook URL
2. In MCAT, go to **Settings > Discord Notifications** and paste the **Webhook URL**
3. Check **Enable Discord notifications** and pick which events to notify on — guest & host package updates (optionally security updates only), app version updates and upgrade started/result for Mastodon, Ghost, PeerTube, Elk, Harmony, and Jitsi Meet, Prometheus exporter changes, and MCAT application updates
4. Click **Send Test Notification** to verify, then **Save Discord Settings**

Notifications arrive as rich embeds with per-guest update counts and severity colouring. Repeat scans that find the same set of pending updates are deduplicated, so you're only notified when something changes.

### Scan Settings

Under **Settings > Scan Settings**, configure how often to automatically scan for updates (1–168 hours). The scanner checks all enabled guests for available APT packages and flags security updates as critical.

### Maintenance Windows & Auto-Updates

Under **Schedules**, create maintenance windows specifying day, time range, and update type (`upgrade` or `dist-upgrade`). Assign windows to guests, then enable auto-update on each guest to have updates applied automatically during their window.

## UniFi Network Visibility

The **Network** page shows all devices and clients from your Ubiquiti UniFi controller.

### Setup

1. Go to **Settings > UniFi Controller** (super admin only)
2. Enter your controller URL (e.g. `https://192.168.1.1`), username, and password
3. Set the site name (default: `default`) and optionally filter by subnet (e.g. `192.168.1.0/24`)
4. Check **UDM / UniFi OS** if running on a UDM, UDM Pro, or UniFi OS Console; uncheck for standalone controller software
5. Click **Test Connection** to verify, then enable and save

### Capabilities

- **View devices** — All adopted UniFi network devices with name, model, IP, MAC, status, uptime, and firmware version
- **View clients** — All active clients with hostname, IP, MAC, network, connection type (wired/wireless), signal, and uptime
- **Restart devices** — Admins can restart individual devices (with confirmation)
- **Subnet filtering** — Optionally filter devices and clients to a specific subnet

All logged-in users can view the Network page. Only admins and super admins can restart devices.

## Mastodon Upgrades

The **Applications > Mastodon** page automates glitch-soc upgrades:

1. Navigate to **Applications > Mastodon** and configure:
   - **Mastodon App Guest** — the VM/CT running puma/sidekiq
   - **PostgreSQL Guest** — the VM/CT running your database
   - **PGBouncer host/port** — your normal DB connection (via PGBouncer)
   - **Direct DB host/port** — direct PostgreSQL connection (used during migrations)
   - **Current version** — your installed Mastodon version
2. Click **Check for Updates** to query the [mastodon/mastodon](https://github.com/mastodon/mastodon/releases) GitHub repo
3. Click **Upgrade Now** to run the full upgrade sequence:

The upgrade process:
1. Snapshots both the app and database guests via Proxmox API
2. `git stash` to save local customizations
3. Swaps `.env.production` DB_HOST/DB_PORT from PGBouncer to direct PostgreSQL
4. `git pull` to fetch the latest glitch-soc code
5. `git stash pop` to restore local customizations
6. `bundle install` and `yarn install`
7. Pre-deployment database migrations
8. Asset precompilation
9. Service reload/restart
10. Cache clear and post-deployment migrations
11. Restores `.env.production` back to PGBouncer
12. Final service restart

Enable **automatic upgrades** to have this run whenever a new release is detected.

## Mastodon Traffic Metrics

With Prometheus configured, the Puma service page shows traffic at two levels:

- **Traffic Breakdown** (Rails): requests by status code and the top `controller#action` endpoints with latency, share of Puma time and 5xx counts. It uses the Mastodon built-in exporter and needs **Detailed web metrics** turned on.
- **Edge Traffic (nginx)**: requests, bandwidth, p50/p95 latency, and a breakdown by route group, client type (fediverse servers, apps, browsers, bots), proxy cache status and status code. It needs the **nginx Access Log Exporter** ([prometheus-nginxlog-exporter](https://github.com/martin-helmich/prometheus-nginxlog-exporter)) installed on the nginx guest from **Prometheus → Exporters**.

Installing the nginx exporter:

- adds `/etc/nginx/conf.d/mstdnca-metrics-log.conf`, which defines a JSON `log_format` and writes a separate log at `/var/log/nginx/mstdnca-metrics.log`. That log has no client IPs, referrers or cookies. nginx is checked with `nginx -t` before the reload, and the snippet is removed again if the check fails.
- logs a warning for each `server`/`location` block that sets its own `access_log` (including `access_log off`). nginx doesn't inherit `access_log` into such blocks, so add `access_log /var/log/nginx/mstdnca-metrics.log mstdnca_metrics;` to each one you want counted.
- groups paths and user agents into fixed sets (see `apps/nginxlog.py`) and labels sites by `$server_name`, so the number of Prometheus series stays bounded. The site picker on the card switches between vhosts on a shared proxy.

Uninstalling removes the snippet, the log files and the exporter config. The new log is rotated by Debian's standard `/var/log/nginx/*.log` logrotate rule.

## Harmony Upgrades

The **Applications > Harmony** page manages a [Harmony](https://docs.mony.lol/self-host/) chat server
installed with Harmony's own installer (a git checkout, `/opt/harmony` by default, running a Docker Compose
stack). The tool does not install Harmony; it drives the `self-host/harmony` CLI over SSH, so local compose
overlays named by `COMPOSE_FILE` in `self-host/.env` keep applying.

1. Register the Harmony VM under **Guests** with its IP address and an SSH credential (root, or a user with
   passwordless sudo), and install that credential's public key on the VM
2. Select the guest on **Applications > Harmony**, then **Detect Version** (`harmony version`) and
   **Check for Updates** (GitHub releases of [y4my4my4m/harmony](https://github.com/y4my4my4m/harmony/releases))
3. **Pre-flight Check** and **Health Check** confirm the instance is ready before the first upgrade

The upgrade process:
1. Snapshot (or vzdump backup) of the Harmony VM via the Proxmox API
2. `harmony backup --no-storage` (database, roles and configuration secrets)
3. `harmony update --version X.Y.Z` with its output streamed live (pulls images, applies migrations,
   recreates containers)
4. Verification: the version matches the target; `harmony doctor --offline` shows no container FAILs and
   passing `migrations`, `auth`, `database` and (with voice) `livekit` checks; `realtime.messages` still has a
   SELECT policy

The doctor's exit status is not used: behind a tunnel or NAT its DNS and reachability checks can fail
permanently. Automatic upgrades are off by default.

## User Management & Access Control

### Roles

MCAT uses a 4-tier role system:

| Role | Level | Capabilities |
|------|-------|-------------|
| **Super Admin** | 4 | Full access. Configure API keys (UniFi, Proxmox), manage settings, credentials, users, app updates |
| **Admin** | 3 | Manage guests, hosts, schedules, apply updates, scan all, restart UniFi devices, manage non-super users |
| **Operator** | 2 | SSH into assigned guests, scan/apply updates on assigned guests, view network, view dashboard |
| **Viewer** | 1 | Read-only dashboard, view assigned guests and network devices |

### Tags

Tags map to Proxmox guest tags and control which guests non-admin users can access:

- Create tags under **Users** and assign them to users
- Users can only see and manage guests that share their assigned tags
- Admins and super admins see all guests regardless of tags
- Untagged guests are accessible to admins only

Hosts can carry the same tags (set on a host's page under **Tags**; hosts can be filtered by tag on the **Hosts** and **IPMI** pages). Host tags live only in this tool and decide who may power a host on and off:

- Admins and super admins can power any host
- A role below admin tier that has **Manage IPMI (Power Control)** can only power hosts that share one of the user's tags, on the IPMI page and through the AI assistant alike
- Untagged hosts are admin-only for power control
- Viewing hosts and their hardware health is not restricted by tags

### User Management

Admins and super admins can manage users under **Users**:

- Create users with a role and optional tag assignments
- Users can only edit/delete users with a lower role level
- Super admins can assign any role; admins can assign operator and viewer roles

## Cloudflare Zero Trust

For secure external access without a VPN. MCAT validates Cloudflare Access JWTs — it doesn't matter where `cloudflared` runs.

### Using an Existing Tunnel

If you already have `cloudflared` running on another CT, VM, or your Proxmox host:

1. Open the **Cloudflare Zero Trust dashboard** > Networks > Tunnels
2. Select your existing tunnel and click **Configure**
3. Add a **Public Hostname** entry pointing to `http://<MCAT-CT-IP>:5000`
4. Go to **Access > Applications**, create an application for the hostname
5. Copy the **Application Audience (AUD)** tag
6. In MCAT, go to **Settings > Cloudflare Zero Trust**, enter your team domain and AUD tag, and enable

### Creating a New Tunnel

If you don't have a tunnel yet:

1. Run `bash scripts/setup.sh --cloudflared` inside the MCAT CT to install cloudflared
2. `cloudflared tunnel login` and `cloudflared tunnel create mstdnca`
3. Configure the tunnel to route to `http://localhost:5000`
4. Create an Access Application in the Zero Trust dashboard
5. Enter the team domain and AUD tag in MCAT settings

### Options

- **Auto-provision users** — automatically creates accounts for new CF Access users (viewer role, no tags until admin assigns them)
- **CF Access as sole authentication** — disables local login entirely (ensure CF Access is working first)

## Local Network Bypass

Under **Settings > Local Network Access**, requests from a trusted subnet are automatically authenticated as admin without login. This allows seamless LAN access while requiring authentication for external connections.

No subnets are trusted until you enter them — the field starts empty, and `0.0.0.0/0` / `::/0` are rejected. These sessions are recorded like any other login (visible and revocable under **Profile > Sessions** and **Security > Sessions**, audited as `login_local_bypass`) and are re-checked on every request, so disabling the bypass or narrowing the subnet list ends them immediately. Because the match is on the connection's source address, this feature only behaves correctly behind a proxy when `TRUSTED_PROXY_COUNT` is set (see [Deployment](#deployment-reverse-proxies-and-client-ips)).

Requests that arrive through Cloudflare are never eligible for the bypass, regardless of `TRUSTED_PROXY_COUNT`. The presence of `CF-Connecting-IP`, `Cf-Ray`, `Cf-Access-Jwt-Assertion` or the `CF_Authorization` cookie marks a request as external, so a `cloudflared` running on a trusted subnet cannot turn every Cloudflare visitor into an admin session — those visitors fall through to Cloudflare Access or the login page. Forging these markers can only deny a client the bypass, never grant it. If you see the log message "Cloudflare traffic is arriving from a trusted-subnet peer", set `TRUSTED_PROXY_COUNT=1` so audit and rate-limit entries record the real client IP.

## Cloudflare Web Analytics

Optional and off by default. Under **Settings > Cloudflare Web Analytics**, paste the site token (or the whole JS snippet) from **Analytics & Logs > Web Analytics** in the Cloudflare dashboard. Every page, including the login page, then loads Cloudflare's `beacon.min.js`, which reports page URLs and load timings to Cloudflare; the terminal pop-out window does not load it. The Content-Security-Policy allows `static.cloudflareinsights.com` and `cloudflareinsights.com` only on pages that carry the beacon, and only while a token is saved. Clear the field to turn it off.

Cloudflare only records hits for the hostname the token was created for, and browsers behind a DNS or browser ad blocker usually cannot reach the beacon at all.

## Updating

### From the Web UI

Go to **Settings > Application** and click **Check for Updates**. If a new version is available, click **Update Now**.

### From the Command Line

```bash
bash /opt/mstdnca/scripts/update.sh
```

This backs up the database, pulls the latest code, updates dependencies, and restarts the service.

## Architecture

```
Flask Web UI (:5000)
├── Dashboard ────── update overview across datacenter
├── Hosts ────────── PVE/PBS node management + guest discovery
├── Guests ───────── VM/CT list with update status
├── Update History ─ per-host update tracking and trends
├── Terminal ─────── browser-based SSH (xterm.js + WebSocket)
├── Network ──────── UniFi device/client visibility
├── IPMI ─────────── sensor readings for bare-metal hosts
├── Schedules ────── maintenance windows for auto-updates
├── Services ─────── systemd service monitoring across guests
├── Applications ─── upgrades for Mastodon, Ghost, PeerTube, Elk, Harmony, Jitsi, exporters
├── Moderation ───── PeerTube/Mastodon spam cross-check; Mastodon reports, approvals, account actions, domain blocks
├── Security ─────── users, roles, tags, sessions, audit log, credentials
└── Settings ─────── Discord, scan, UniFi, CF Access, local bypass, backups

Background Services (APScheduler)
├── Update scanner ─── periodic APT check across all guests
├── App checkers ───── poll GitHub for new releases (Mastodon, Ghost, ...)
├── Auto-updater ───── applies updates during maintenance windows
└── Discord notifier ─ webhook alerts for updates & upgrades
```

A lightweight `/health` endpoint is available for load balancers and uptime monitoring.

## Requirements

### System Dependencies

Installed automatically by `setup.sh`:

- **Python 3.13** with `pip` and `venv`
- **git** (for cloning and self-update)
- **curl** (for template downloads)
- **Debian 12** or **Ubuntu 22.04+** (LXC container or VM)

### Python Dependencies

Pinned versions live in [requirements.txt](requirements.txt).

| Package | Purpose |
|---------|---------|
| Flask / Werkzeug | Web framework |
| Flask-SQLAlchemy / SQLAlchemy | Database ORM |
| Flask-Login | Session-based authentication |
| flask-sock | WebSocket support for SSH terminal |
| proxmoxer | Proxmox API client |
| requests | HTTP client (used by proxmoxer and UniFi API) |
| paramiko | SSH client for remote command execution |
| cryptography | Fernet encryption for stored credentials |
| APScheduler | Background job scheduling |
| PyJWT[crypto] | JWT validation for Cloudflare Access |
| geoip2 | GeoIP lookups for UniFi clients |
| prometheus-client | Metrics endpoint |
| gunicorn | Production WSGI server |
| gevent | Async worker for WebSocket support (installed by `setup.sh`) |

### Frontend (CDN, no install needed)

- **Bootstrap 5.3.3** — UI framework (dark theme)
- **Bootstrap Icons 1.11.3** — Icon set
- **xterm.js** — Terminal emulator for web SSH

### Optional

- **cloudflared** — Cloudflare Tunnel agent for Zero Trust access (install with `setup.sh --cloudflared`)

## Tech Stack

- **Backend:** Python 3.13, Flask, SQLAlchemy, APScheduler
- **Frontend:** Bootstrap 5 (dark theme), xterm.js
- **Database:** SQLite
- **Connections:** proxmoxer (Proxmox API), paramiko (SSH), UniFi Controller API
- **Security:** Fernet encryption, PyJWT (Cloudflare Access), 4-tier RBAC
- **Production server:** gunicorn with gevent worker

## File Layout

```
/opt/mstdnca/          # Application code + Python venv
/var/lib/mstdnca/      # SQLite database + backups
/etc/mstdnca/          # Encryption keys (secret.key, flask_secret)
```

## License

This project is licensed under the GNU Affero General Public License v3.0 — see the [LICENSE](LICENSE) file for details.
