#!/usr/bin/env bash
set -euo pipefail

# ZimaOS 1-click installer for SSL Manager + host gateway reload watcher + auto-updater.
# Supports running either from a cloned repo or directly via:
#   curl -fsSL https://raw.githubusercontent.com/DigitalniVuk/zimaos-ssl-manager/main/scripts/install-zimaos.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/DigitalniVuk/zimaos-ssl-manager/main/scripts/install-zimaos.sh | sudo bash -s -- --seed-from-duckdns --email you@example.com

APP_NAME="ssl-manager"
IMAGE="ghcr.io/digitalnivuk/zimaos-ssl-manager:latest"
RAW_BASE="${RAW_BASE:-https://raw.githubusercontent.com/DigitalniVuk/zimaos-ssl-manager/main}"
DATA_DIR="/DATA/AppData/ssl-manager"
CONFIG_DIR="${DATA_DIR}/config"
CERTS_DIR="${DATA_DIR}/certs"
CONFIG_FILE="${CONFIG_DIR}/config.json"
GATEWAY_INI="/etc/casaos/gateway.ini"
GATEWAY_INI_BACKUP="/etc/casaos/gateway.ini.bak-ssl-manager"
GATEWAY_SERVICE="zimaos-gateway"
RELOAD_BIN="/etc/local/zimaos-ssl-reload.sh"
UPDATER_BIN="/etc/local/ssl-manager-updater.sh"
SYSTEMD_DIR="/etc/systemd/system"

SEED_FROM_DUCKDNS=0
ACME_EMAIL=""
ZIMAOS_SSL_PORT="8443"
SKIP_GATEWAY_PORT=0

usage() {
    cat <<'EOF'
Usage: install-zimaos.sh [OPTIONS]

Options:
  --seed-from-duckdns      Read TOKEN and SUBDOMAINS from local 'duckdns' container
                           and seed /DATA/AppData/ssl-manager/config/config.json
                           (only if dns_token is not already configured; never logged).
  --email <email>          ACME registration email address for Let's Encrypt expiry notices.
  --zimaos-ssl-port <port> Port to move zimaos-gateway [ssl] port to so :443 stays free
                           for Caddy (default: 8443).
  --skip-gateway-port      Do not modify /etc/casaos/gateway.ini during installation.
  -h, --help               Show this help message and exit.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --seed-from-duckdns)
            SEED_FROM_DUCKDNS=1
            shift
            ;;
        --email)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: --email requires a value." >&2
                exit 1
            fi
            ACME_EMAIL="$2"
            shift 2
            ;;
        --email=*)
            ACME_EMAIL="${1#--email=}"
            shift
            ;;
        --zimaos-ssl-port)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: --zimaos-ssl-port requires a value." >&2
                exit 1
            fi
            ZIMAOS_SSL_PORT="$2"
            shift 2
            ;;
        --zimaos-ssl-port=*)
            ZIMAOS_SSL_PORT="${1#--zimaos-ssl-port=}"
            shift
            ;;
        --skip-gateway-port)
            SKIP_GATEWAY_PORT=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [[ ! "${ZIMAOS_SSL_PORT}" =~ ^[0-9]+$ ]] || (( ZIMAOS_SSL_PORT < 1 || ZIMAOS_SSL_PORT > 65535 )); then
    echo "ERROR: --zimaos-ssl-port must be an integer between 1 and 65535." >&2
    exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Please run this installer as root (e.g. sudo bash scripts/install-zimaos.sh)." >&2
    exit 1
fi

log() {
    printf '[install-zimaos] %s\n' "$*"
}

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/}"
    s="${s//$'\r'/}"
    printf '%s' "${s}"
}

ini_get() {
    local file="$1"
    local section="$2"
    local key="$3"
    awk -v sec="${section}" -v key="${key}" '
        BEGIN { in_sec = 0 }
        { sub(/\r$/, "") }
        /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
            hdr = $0
            sub(/^[[:space:]]*\[/, "", hdr)
            sub(/\][[:space:]]*$/, "", hdr)
            in_sec = (hdr == sec) ? 1 : 0
            next
        }
        in_sec && $0 ~ "^[[:space:]]*" key "[[:space:]]*=" {
            val = $0
            sub("^[^=]*=[[:space:]]*", "", val)
            sub("[[:space:]]*$", "", val)
            print val
            exit
        }
    ' "${file}"
}

ini_set() {
    local file="$1"
    local section="$2"
    local key="$3"
    local val="$4"
    local dir tmp_file
    dir="$(dirname "${file}")"
    tmp_file="$(mktemp "${dir}/.gateway.ini.tmp.XXXXXX")"

    awk -v sec="${section}" -v key="${key}" -v val="${val}" '
        BEGIN {
            in_sec = 0
            found_sec = 0
            updated = 0
            buf_blank = 0
        }
        { sub(/\r$/, "") }
        /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
            if (in_sec && !updated) {
                print key " = " val
                updated = 1
            }
            for (i = 0; i < buf_blank; i++) print ""
            buf_blank = 0

            hdr = $0
            sub(/^[[:space:]]*\[/, "", hdr)
            sub(/\][[:space:]]*$/, "", hdr)
            if (hdr == sec) {
                in_sec = 1
                found_sec = 1
            } else {
                in_sec = 0
            }
            print $0
            next
        }
        {
            if (in_sec) {
                if ($0 ~ /^[[:space:]]*$/) {
                    buf_blank++
                    next
                }
                for (i = 0; i < buf_blank; i++) print ""
                buf_blank = 0
                if ($0 ~ "^[[:space:]]*" key "[[:space:]]*=") {
                    if (!updated) {
                        print key " = " val
                        updated = 1
                    }
                    next
                }
            }
            print $0
        }
        END {
            if (in_sec && !updated) {
                print key " = " val
                updated = 1
            }
            for (i = 0; i < buf_blank; i++) print ""
            if (!found_sec) {
                print ""
                print "[" sec "]"
                print key " = " val
            }
        }
    ' "${file}" > "${tmp_file}"

    chmod 0644 "${tmp_file}"
    mv "${tmp_file}" "${file}"
}

write_seed_config() {
    local domain="$1"
    local email="$2"
    local token="$3"
    local ssl_port="$4"
    local esc_domain esc_email esc_token tmp_cfg
    esc_domain="$(json_escape "${domain}")"
    esc_email="$(json_escape "${email}")"
    esc_token="$(json_escape "${token}")"

    (
        umask 077
        tmp_cfg="$(mktemp "${CONFIG_DIR}/.config.json.tmp.XXXXXX")"
        cat > "${tmp_cfg}" <<EOF
{
  "acme": {
    "provider": "duckdns",
    "domain": "${esc_domain}",
    "include_wildcard": true,
    "email": "${esc_email}",
    "dns_token": "${esc_token}",
    "staging": false,
    "auto_renew": true,
    "renew_before_days": 30,
    "propagation_seconds": 60
  },
  "sync": {
    "sync_zimaos_ssl": true,
    "zimaos_ssl_port": ${ssl_port}
  },
  "proxy": {
    "enabled": true,
    "http_port": 80,
    "https_port": 443,
    "hsts_enabled": true
  },
  "routes": [
    {
      "id": "zimaos",
      "name": "ZimaOS Dashboard",
      "subdomain": "",
      "target": "127.0.0.1:81",
      "target_scheme": "http",
      "enabled": true,
      "lan_only": false,
      "websocket": true,
      "basic_auth_enabled": false,
      "basic_auth_user": "",
      "basic_auth_hash": "",
      "app_id": "zimaos-dashboard"
    }
  ]
}
EOF
        chmod 0600 "${tmp_cfg}"
        mv "${tmp_cfg}" "${CONFIG_FILE}"
    )
}

seed_from_duckdns_container() {
    if [[ -f "${CONFIG_FILE}" ]] && grep -qE '"dns_token"[[:space:]]*:[[:space:]]*"[^"]+"' "${CONFIG_FILE}"; then
        log "Existing config.json already contains a dns_token; keeping existing configuration."
        return 0
    fi

    if ! command -v docker >/dev/null 2>&1; then
        log "WARN: docker not found; cannot seed from duckdns container."
        return 0
    fi

    local duck_container=""
    if docker inspect duckdns >/dev/null 2>&1; then
        duck_container="duckdns"
    else
        duck_container="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -i '^duckdns' | head -n 1 || true)"
    fi

    if [[ -z "${duck_container}" ]]; then
        log "WARN: No local 'duckdns' container found; skipping DuckDNS credential seeding."
        return 0
    fi

    local env_lines=""
    env_lines="$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "${duck_container}" 2>/dev/null || true)"

    local raw_token=""
    local raw_subs=""
    local line=""
    while IFS= read -r line; do
        case "${line}" in
            TOKEN=*)
                raw_token="${line#TOKEN=}"
                ;;
            SUBDOMAINS=*)
                raw_subs="${line#SUBDOMAINS=}"
                ;;
        esac
    done <<< "${env_lines}"

    if [[ -z "${raw_token}" ]]; then
        log "WARN: Container '${duck_container}' has no TOKEN env var; skipping DuckDNS seeding."
        return 0
    fi

    # Take first non-placeholder comma-separated subdomain and normalize to <sub>.duckdns.org
    local first_sub="${raw_subs%%,*}"
    first_sub="$(printf '%s' "${first_sub}" | tr -d '[:space:]')"
    local domain="peric-net.duckdns.org"
    if [[ -n "${first_sub}" && "${first_sub}" != "subdomain1" && "${first_sub}" != "subdomain" ]]; then
        if [[ "${first_sub}" == *.duckdns.org ]]; then
            domain="${first_sub}"
        else
            domain="${first_sub}.duckdns.org"
        fi
    fi

    write_seed_config "${domain}" "${ACME_EMAIL}" "${raw_token}" "${ZIMAOS_SSL_PORT}"
    log "Seeded ${CONFIG_FILE} (chmod 600) from container '${duck_container}' for domain '${domain}'."
}

# Detect local repository root if executed from a file on disk
SCRIPT_DIR=""
REPO_ROOT=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if [[ -f "${SCRIPT_DIR}/../docker-compose.yml" ]]; then
        REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
    fi
fi

TMP_DIR="$(mktemp -d /tmp/ssl-manager-install.XXXXXX)"
cleanup() {
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

fetch_file() {
    local rel_path="$1"
    local dest="$2"
    if [[ -n "${REPO_ROOT}" && -f "${REPO_ROOT}/${rel_path}" ]]; then
        cp "${REPO_ROOT}/${rel_path}" "${dest}"
    else
        curl -fsSL "${RAW_BASE}/${rel_path}" -o "${dest}"
    fi
}

log "Preparing persistent directories under ${DATA_DIR}..."
mkdir -p "${CONFIG_DIR}" "${CERTS_DIR}" /etc/local

# Seed DuckDNS config if requested (or initialize email-only config if no config exists yet)
if [[ "${SEED_FROM_DUCKDNS}" -eq 1 ]]; then
    seed_from_duckdns_container
elif [[ -n "${ACME_EMAIL}" && ! -f "${CONFIG_FILE}" ]]; then
    write_seed_config "peric-net.duckdns.org" "${ACME_EMAIL}" "" "${ZIMAOS_SSL_PORT}"
    log "Initialized ${CONFIG_FILE} (chmod 600) with ACME email '${ACME_EMAIL}'."
fi

# Safely move zimaos-gateway [ssl] port from 443 -> 8443 BEFORE starting ssl-manager
# so port 443 is immediately free for Caddy while HTTP :81 remains online.
if [[ "${SKIP_GATEWAY_PORT}" -eq 0 && -f "${GATEWAY_INI}" ]]; then
    if [[ ! -f "${GATEWAY_INI_BACKUP}" ]]; then
        cp -p "${GATEWAY_INI}" "${GATEWAY_INI_BACKUP}"
        log "Backed up original ${GATEWAY_INI} to ${GATEWAY_INI_BACKUP}."
    fi

    CURRENT_SSL_PORT="$(ini_get "${GATEWAY_INI}" "ssl" "port" || true)"
    if [[ -z "${CURRENT_SSL_PORT}" || "${CURRENT_SSL_PORT}" == "443" ]]; then
        log "Moving zimaos-gateway [ssl] port from ${CURRENT_SSL_PORT:-443} to ${ZIMAOS_SSL_PORT} to free :443 for Caddy..."
        ini_set "${GATEWAY_INI}" "ssl" "port" "${ZIMAOS_SSL_PORT}"
        if command -v systemctl >/dev/null 2>&1; then
            if systemctl cat "${GATEWAY_SERVICE}.service" >/dev/null 2>&1; then
                systemctl restart "${GATEWAY_SERVICE}"
                sleep 2
                log "${GATEWAY_SERVICE} restarted on SSL port ${ZIMAOS_SSL_PORT} (HTTP :81 unchanged)."
            fi
        fi
    else
        log "zimaos-gateway [ssl] port is already ${CURRENT_SSL_PORT}; keeping as-is."
    fi
fi

COMPOSE_FILE="${TMP_DIR}/docker-compose.yml"
log "Fetching docker-compose.yml..."
fetch_file "docker-compose.yml" "${COMPOSE_FILE}"
cp "${COMPOSE_FILE}" "${DATA_DIR}/.docker-compose.last.yml"

log "Pulling container image ${IMAGE}..."
docker pull "${IMAGE}"

if command -v casaos-cli >/dev/null 2>&1; then
    if docker inspect "${APP_NAME}" >/dev/null 2>&1; then
        log "Existing '${APP_NAME}' app detected; updating via casaos-cli..."
        casaos-cli app-management apply "${APP_NAME}" -f "${COMPOSE_FILE}" \
            || casaos-cli app-management update app "${APP_NAME}" --force
    else
        log "Installing '${APP_NAME}' via casaos-cli..."
        casaos-cli app-management install -f "${COMPOSE_FILE}"
    fi
else
    if docker compose version >/dev/null 2>&1; then
        log "casaos-cli not found; deploying via docker compose..."
        cp "${COMPOSE_FILE}" "${DATA_DIR}/docker-compose.yml"
        docker compose -p "${APP_NAME}" -f "${DATA_DIR}/docker-compose.yml" up -d
    else
        echo "ERROR: Neither casaos-cli nor docker compose plugin is available." >&2
        exit 1
    fi
fi

log "Installing host SSL reload helper to ${RELOAD_BIN}..."
fetch_file "scripts/zimaos-ssl-reload.sh" "${RELOAD_BIN}"
chmod 0755 "${RELOAD_BIN}"

log "Installing auto-updater script to ${UPDATER_BIN}..."
fetch_file "scripts/zimaos-auto-update.sh" "${UPDATER_BIN}"
chmod 0755 "${UPDATER_BIN}"

if command -v systemctl >/dev/null 2>&1 && [[ -d "${SYSTEMD_DIR}" ]]; then
    log "Installing and enabling systemd SSL reload watcher and auto-update timer..."
    fetch_file "scripts/zimaos-ssl-reload.path" "${SYSTEMD_DIR}/zimaos-ssl-reload.path"
    fetch_file "scripts/zimaos-ssl-reload.service" "${SYSTEMD_DIR}/zimaos-ssl-reload.service"
    fetch_file "scripts/ssl-manager-updater.service" "${SYSTEMD_DIR}/ssl-manager-updater.service"
    fetch_file "scripts/ssl-manager-updater.timer" "${SYSTEMD_DIR}/ssl-manager-updater.timer"
    chmod 0644 \
        "${SYSTEMD_DIR}/zimaos-ssl-reload.path" \
        "${SYSTEMD_DIR}/zimaos-ssl-reload.service" \
        "${SYSTEMD_DIR}/ssl-manager-updater.service" \
        "${SYSTEMD_DIR}/ssl-manager-updater.timer"

    systemctl daemon-reload
    systemctl enable --now zimaos-ssl-reload.path
    systemctl enable --now ssl-manager-updater.timer
    log "Enabled zimaos-ssl-reload.path (host cert reload) and ssl-manager-updater.timer (10m zero-idle-RAM updates)."
else
    log "WARN: systemd not available; skipped path/timer installation."
fi

HOST_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')"
HOST_IP="${HOST_IP:-localhost}"

cat <<EOF

====================================================================
ZimaOS SSL Manager installed successfully!

  Web UI:          http://${HOST_IP}:8780/
  ZimaOS Backup:   https://${HOST_IP}:${ZIMAOS_SSL_PORT}/ (HTTP :81 unchanged)
  Config dir:      ${CONFIG_DIR}
  Shared certs:    ${CERTS_DIR}/live/<domain>/
  Reload watcher:  systemctl status zimaos-ssl-reload.path
  Auto-updater:    systemctl status ssl-manager-updater.timer
  Reload logs:     journalctl -u zimaos-ssl-reload.service -n 50
  Update logs:     journalctl -u ssl-manager-updater.service -n 50

Next step: Open http://${HOST_IP}:8780/ to issue your Let's Encrypt
wildcard certificate and enable 1-click HTTPS for your ZimaOS apps.
====================================================================
EOF
