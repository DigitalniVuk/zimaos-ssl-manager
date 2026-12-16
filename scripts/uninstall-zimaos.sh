#!/usr/bin/env bash
set -euo pipefail

# Clean uninstaller & rollback script for ZimaOS SSL Manager.
# Stops systemd watchers/timers, removes the ssl-manager app, restores
# /etc/casaos/gateway.ini (returning zimaos-gateway SSL to port 443), and
# optionally restores backed-up self-signed certificates.

APP_NAME="ssl-manager"
DATA_DIR="/DATA/AppData/ssl-manager"
GATEWAY_INI="/etc/casaos/gateway.ini"
GATEWAY_INI_BACKUP="/etc/casaos/gateway.ini.bak-ssl-manager"
GATEWAY_SERVICE="zimaos-gateway"
ZIMAOS_SSL_DIR="/var/lib/casaos/ssl"
SELFSIGNED_BACKUP_DIR="${ZIMAOS_SSL_DIR}/.backup-selfsigned"
RELOAD_BIN="/etc/local/zimaos-ssl-reload.sh"
UPDATER_BIN="/etc/local/ssl-manager-updater.sh"
SYSTEMD_DIR="/etc/systemd/system"

RESTORE_CERTS=0
PURGE_DATA=0

usage() {
    cat <<'EOF'
Usage: uninstall-zimaos.sh [OPTIONS]

Options:
  --restore-certs    Also restore original self-signed certificates from
                     /var/lib/casaos/ssl/.backup-selfsigned/ (if present).
  --purge-data       Delete /DATA/AppData/ssl-manager (config, ACME account, certs).
                     By default, /DATA/AppData/ssl-manager is preserved.
  -h, --help         Show this help message and exit.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --restore-certs)
            RESTORE_CERTS=1
            shift
            ;;
        --purge-data)
            PURGE_DATA=1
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

if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Please run this uninstaller as root (e.g. sudo bash scripts/uninstall-zimaos.sh)." >&2
    exit 1
fi

log() {
    printf '[uninstall-zimaos] %s\n' "$*"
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

if command -v systemctl >/dev/null 2>&1; then
    log "Stopping and disabling systemd watcher and auto-updater units..."
    systemctl disable --now ssl-manager-updater.timer 2>/dev/null || true
    systemctl stop ssl-manager-updater.service 2>/dev/null || true
    systemctl disable --now zimaos-ssl-reload.path 2>/dev/null || true
    systemctl stop zimaos-ssl-reload.service 2>/dev/null || true

    rm -f \
        "${SYSTEMD_DIR}/ssl-manager-updater.timer" \
        "${SYSTEMD_DIR}/ssl-manager-updater.service" \
        "${SYSTEMD_DIR}/zimaos-ssl-reload.path" \
        "${SYSTEMD_DIR}/zimaos-ssl-reload.service"

    systemctl daemon-reload
fi

rm -f "${RELOAD_BIN}" "${UPDATER_BIN}"
log "Removed host helper scripts (${RELOAD_BIN}, ${UPDATER_BIN})."

# Uninstall ssl-manager container/app so :80 and :443 are freed before restoring zimaos-gateway
if command -v casaos-cli >/dev/null 2>&1; then
    if docker inspect "${APP_NAME}" >/dev/null 2>&1 || [[ -d "/var/lib/casaos/apps/${APP_NAME}" ]]; then
        log "Uninstalling '${APP_NAME}' via casaos-cli..."
        casaos-cli app-management uninstall "${APP_NAME}" || true
    fi
fi

if docker inspect "${APP_NAME}" >/dev/null 2>&1; then
    if [[ -f "${DATA_DIR}/docker-compose.yml" ]] && docker compose version >/dev/null 2>&1; then
        log "Stopping '${APP_NAME}' via docker compose..."
        docker compose -p "${APP_NAME}" -f "${DATA_DIR}/docker-compose.yml" down || true
    fi
    if docker inspect "${APP_NAME}" >/dev/null 2>&1; then
        log "Removing remaining container '${APP_NAME}'..."
        docker rm -f "${APP_NAME}" >/dev/null 2>&1 || true
    fi
fi

# Restore /etc/casaos/gateway.ini (returns zimaos-gateway SSL to port 443)
if [[ -f "${GATEWAY_INI_BACKUP}" ]]; then
    log "Restoring original ${GATEWAY_INI} from ${GATEWAY_INI_BACKUP}..."
    cp -p "${GATEWAY_INI_BACKUP}" "${GATEWAY_INI}"
    rm -f "${GATEWAY_INI_BACKUP}"
elif [[ -f "${GATEWAY_INI}" ]]; then
    log "No backup found; setting [ssl] port = 443 in ${GATEWAY_INI}..."
    ini_set "${GATEWAY_INI}" "ssl" "port" "443"
fi

# Optionally restore original self-signed ZimaOS certs
if [[ "${RESTORE_CERTS}" -eq 1 ]]; then
    if [[ -s "${SELFSIGNED_BACKUP_DIR}/zimaos.local.fullchain.pem" \
       && -s "${SELFSIGNED_BACKUP_DIR}/zimaos.local.key.pem" ]]; then
        log "Restoring original self-signed certificates from ${SELFSIGNED_BACKUP_DIR}..."
        cp -p "${SELFSIGNED_BACKUP_DIR}/zimaos.local.fullchain.pem" "${ZIMAOS_SSL_DIR}/.restore.fullchain.tmp"
        cp -p "${SELFSIGNED_BACKUP_DIR}/zimaos.local.key.pem" "${ZIMAOS_SSL_DIR}/.restore.key.tmp"
        chmod 0644 "${ZIMAOS_SSL_DIR}/.restore.fullchain.tmp"
        chmod 0600 "${ZIMAOS_SSL_DIR}/.restore.key.tmp"
        mv "${ZIMAOS_SSL_DIR}/.restore.fullchain.tmp" "${ZIMAOS_SSL_DIR}/zimaos.local.fullchain.pem"
        mv "${ZIMAOS_SSL_DIR}/.restore.key.tmp" "${ZIMAOS_SSL_DIR}/zimaos.local.key.pem"
    else
        log "WARN: Self-signed backup not found in ${SELFSIGNED_BACKUP_DIR}; leaving current certs in place."
    fi
fi

if command -v systemctl >/dev/null 2>&1; then
    if systemctl cat "${GATEWAY_SERVICE}.service" >/dev/null 2>&1; then
        log "Restarting ${GATEWAY_SERVICE}..."
        systemctl restart "${GATEWAY_SERVICE}"
        log "${GATEWAY_SERVICE} restored and running."
    fi
fi

if [[ "${PURGE_DATA}" -eq 1 ]]; then
    log "Purging persistent data directory ${DATA_DIR}..."
    rm -rf "${DATA_DIR}"
else
    log "Preserved persistent data under ${DATA_DIR} (pass --purge-data to remove)."
fi

cat <<EOF

====================================================================
ZimaOS SSL Manager uninstalled cleanly.

  Gateway config:  ${GATEWAY_INI} restored (SSL port 443)
  Systemd units:   Removed (zimaos-ssl-reload.path, ssl-manager-updater.timer)
  Data directory:  $(if [[ "${PURGE_DATA}" -eq 1 ]]; then echo "Purged (${DATA_DIR})"; else echo "Preserved (${DATA_DIR})"; fi)
====================================================================
EOF
