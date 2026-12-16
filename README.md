# ZimaOS SSL Manager

All-in-one, lightweight (~50 MB RAM) SSL certificate manager and HTTPS reverse proxy built specifically for **ZimaOS**. Issues and auto-renews **Let's Encrypt wildcard certificates** via DuckDNS DNS-01 (plus Cloudflare DNS-01 and HTTP-01), syncs trusted PEMs into ZimaOS system SSL, exports shared certificates for any Docker app, and manages a built-in **Caddy v2** reverse proxy with 1-click app discovery.

## Features

- **Automated Let's Encrypt Wildcard SSL (`lego`)**: Issue and auto-renew `<domain>` + `*.<domain>` certificates via **DuckDNS DNS-01** (works behind NAT/CGNAT without opening port 80), plus Cloudflare DNS-01 and HTTP-01 support. Includes a Staging vs. Production toggle and automatic renewal checks (default `<= 30` days before expiry).
- **Built-in Caddy v2 Reverse Proxy**: Serves wildcard HTTPS on `:443` and automatic HTTP->HTTPS (`308`) redirects on `:80` using `network_mode: host` for real client IPs and transparent WebSocket support.
- **1-Click ZimaOS & Docker App Discovery**: Scans `/var/lib/casaos/apps` and live Docker containers (read-only) to suggest HTTPS subdomains (e.g., `watchdog.<domain>`, `dispatcharr.<domain>`, `ssl.<domain>`, and apex `<domain>` for ZimaOS Dashboard).
- **Per-Route Access Controls**: Toggle **LAN-Only** (`remote_ip` RFC1918/loopback/CGNAT matcher with `403` for external IPs while still serving valid Let's Encrypt HTTPS on LAN) and optional per-route **HTTP Basic Auth** (bcrypt-hashed).
- **System-Wide Certificate Export & ZimaOS SSL Sync**:
  - Writes shared live PEMs to `/DATA/AppData/ssl-manager/certs/live/<domain>/` for any Docker container to mount.
  - Backs up ZimaOS's original self-signed certs once, atomically syncs the live Let's Encrypt PEMs into `/var/lib/casaos/ssl/`, and signals a lightweight host `systemd` path watcher to reload `zimaos-gateway` with zero Docker privilege escalation.
- **Zero-CDN Web UI**: Responsive dark/light dashboard served directly on port `8780`, 100% LAN-offline ready.
- **Zero-Idle-RAM Auto-Updates**: Lightweight `systemd` timer checks GHCR every 10 minutes, restarts only when a new image or compose change is published, verifies `/api/health`, and prunes replaced layers.

## 1-Click Install on ZimaOS

Run on your ZimaOS host via SSH:

```bash
curl -fsSL https://raw.githubusercontent.com/DigitalniVuk/zimaos-ssl-manager/main/scripts/install-zimaos.sh | sudo bash
```

If you already run a `duckdns` container on ZimaOS, you can automatically seed your DuckDNS `TOKEN` and domain into `/DATA/AppData/ssl-manager/config/config.json` (`chmod 600`, token is read locally and never logged):

```bash
curl -fsSL https://raw.githubusercontent.com/DigitalniVuk/zimaos-ssl-manager/main/scripts/install-zimaos.sh \
  | sudo bash -s -- --seed-from-duckdns --email you@example.com
```

Or from a local checkout:

```bash
sudo bash scripts/install-zimaos.sh --seed-from-duckdns --email you@example.com
```

### What the Installer Does

1. Creates persistent directories under `/DATA/AppData/ssl-manager/{config,certs}`.
2. Safely backs up `/etc/casaos/gateway.ini` once to `/etc/casaos/gateway.ini.bak-ssl-manager` and moves `zimaos-gateway`'s `[ssl] port` from `443` to `8443` (leaving HTTP `:81` online and untouched) so Caddy can bind `:443` with zero port conflicts.
3. Pulls `ghcr.io/digitalnivuk/zimaos-ssl-manager:latest` and installs the app via `casaos-cli app-management install -f` so it appears natively on the ZimaOS dashboard (port `8780`).
4. Installs and enables:
   - `zimaos-ssl-reload.path` -> `/etc/local/zimaos-ssl-reload.sh` (watches `.reload-trigger` and reloads `zimaos-gateway` when certificates update).
   - `ssl-manager-updater.timer` -> `/etc/local/ssl-manager-updater.sh` (checks GHCR every 10 minutes).

## DuckDNS Wildcard Let's Encrypt Setup

1. Open the Web UI at `http://<zimaos-ip>:8780/` (or click **SSL Manager** on your ZimaOS dashboard).
2. Open the **ACME & Proxy Settings** tab:
   - **Provider**: `DuckDNS (DNS-01)`
   - **Base Domain**: e.g. `example.duckdns.org`
   - **Wildcard (`*.domain`)**: Enabled (covers both `example.duckdns.org` and `*.example.duckdns.org`)
   - **ACME Email**: your email for Let's Encrypt expiry notifications
   - **DNS Token**: your DuckDNS token (pre-filled if you used `--seed-from-duckdns`)
   - **Staging Mode**: Optional dry-run against Let's Encrypt Staging to verify DNS-01 propagation without hitting production rate limits; disable Staging for browser-trusted certificates.
3. Save settings, go to **Overview & Certificates**, and click **Issue / Obtain Certificate** (DuckDNS TXT propagation typically takes 30–60 seconds).
4. Once issued, SSL Manager automatically:
   - Exports live PEMs to `/DATA/AppData/ssl-manager/certs/live/<domain>/`
   - Syncs `/var/lib/casaos/ssl/zimaos.local.{fullchain,key}.pem` and triggers `zimaos-gateway` reload on `:8443`
   - Hot-reloads Caddy on `:443` with your wildcard certificate!

## 1-Click HTTPS for Apps

Open the **Apps & HTTPS Routes** tab:

- Click **1-Click Enable HTTPS** next to any discovered ZimaOS or Docker app (`ZimaOS Dashboard`, `SSL Manager`, `Telegram Watchdog`, `Dispatcharr`, etc.) to create `<subdomain>.<domain>` -> `http://127.0.0.1:<port>` and hot-reload Caddy immediately.
- Click **+ Add Custom Route** for any LAN service or custom port.
- Edit any route to enable:
  - **LAN Only**: restricts access to private/loopback/CGNAT subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `127.0.0.1/8`, `::1/128`, `fc00::/7`) and returns `403` to public IPs.
  - **Basic Auth**: adds per-route username/password protection (bcrypt-hashed).
  - **WebSockets**: enabled by default for dashboards and streaming apps.

## System-Wide Certificate Paths

Certificates are stored on the host and updated atomically on every issuance or renewal:

| Purpose | Host Path | Mode |
| --- | --- | --- |
| Shared fullchain PEM (for any Docker app) | `/DATA/AppData/ssl-manager/certs/live/<domain>/fullchain.pem` | `0644` |
| Shared private key PEM (for any Docker app) | `/DATA/AppData/ssl-manager/certs/live/<domain>/privkey.pem` | `0600` |
| ZimaOS system fullchain PEM | `/var/lib/casaos/ssl/zimaos.local.fullchain.pem` | `0644` |
| ZimaOS system private key PEM | `/var/lib/casaos/ssl/zimaos.local.key.pem` | `0600` |
| Original ZimaOS self-signed backup | `/var/lib/casaos/ssl/.backup-selfsigned/` | preserved once |

To mount the shared certificate read-only into another Docker app:

```yaml
volumes:
  - /DATA/AppData/ssl-manager/certs/live/<domain>:/certs:ro
```

## Auto-Updates & Host Systemd Units

Check status and logs on ZimaOS:

```bash
# Auto-updater timer (runs every 10 minutes, zero idle RAM)
systemctl status ssl-manager-updater.timer
journalctl -u ssl-manager-updater.service -n 50 --no-pager

# Host ZimaOS gateway SSL reload watcher
systemctl status zimaos-ssl-reload.path
journalctl -u zimaos-ssl-reload.service -n 50 --no-pager
```

Trigger a manual update check immediately:

```bash
sudo /etc/local/ssl-manager-updater.sh
```

## Uninstall & Clean Rollback

To cleanly remove SSL Manager, stop the systemd units, restore `/etc/casaos/gateway.ini` back to port `443`, and restart `zimaos-gateway`:

```bash
curl -fsSL https://raw.githubusercontent.com/DigitalniVuk/zimaos-ssl-manager/main/scripts/uninstall-zimaos.sh | sudo bash
```

Optional flags:

- `--restore-certs`: also restores the backed-up original self-signed PEMs from `/var/lib/casaos/ssl/.backup-selfsigned/`.
- `--purge-data`: deletes `/DATA/AppData/ssl-manager` (by default, your config, ACME account, and certificates are preserved).

Example full rollback:

```bash
sudo bash scripts/uninstall-zimaos.sh --restore-certs --purge-data
```

## Local Development & CI

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt

# Validate shell scripts & Compose parity
bash -n scripts/*.sh
diff -u docker-compose.yml Apps/ssl-manager/docker-compose.yml

# Run test suite
pytest -v

# Build multi-stage Docker image locally
docker build -t zimaos-ssl-manager:local .
```

GitHub Actions (`.github/workflows/ci-and-publish.yml`) runs validation and `pytest` on every push/PR, and publishes multi-arch (`linux/amd64`, `linux/arm64`) images to `ghcr.io/digitalnivuk/zimaos-ssl-manager:latest` and `:sha-<short>` on pushes to `main`.
