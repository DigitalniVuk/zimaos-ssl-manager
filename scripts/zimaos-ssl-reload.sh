#!/usr/bin/env bash
set -euo pipefail

# Host-side ZimaOS Gateway SSL reload helper.
# Intended path on ZimaOS: /etc/local/zimaos-ssl-reload.sh
# Triggered automatically by zimaos-ssl-reload.path when ssl-manager touches
# /DATA/AppData/ssl-manager/certs/.reload-trigger after syncing live PEMs.

TRIGGER_FILE="${TRIGGER_FILE:-/DATA/AppData/ssl-manager/certs/.reload-trigger}"
GATEWAY_INI="${GATEWAY_INI:-/etc/casaos/gateway.ini}"
GATEWAY_INI_BACKUP="${GATEWAY_INI_BACKUP:-/etc/casaos/gateway.ini.bak-ssl-manager}"
ZIMAOS_SSL_DIR="${ZIMAOS_SSL_DIR:-/var/lib/casaos/ssl}"
CERT_PATH="${CERT_PATH:-${ZIMAOS_SSL_DIR}/zimaos.local.fullchain.pem}"
KEY_PATH="${KEY_PATH:-${ZIMAOS_SSL_DIR}/zimaos.local.key.pem}"
DEFAULT_SSL_PORT="${DEFAULT_SSL_PORT:-8443}"
GATEWAY_SERVICE="${GATEWAY_SERVICE:-zimaos-gateway}"

log() {
    printf '[%s] [zimaos-ssl-reload] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"
}

# Prevent overlapping runs if trigger is touched rapidly
LOCK_FILE="/run/zimaos-ssl-reload.lock"
if [[ ! -w /run ]]; then
    LOCK_FILE="/tmp/zimaos-ssl-reload.lock"
fi
if command -v flock >/dev/null 2>&1; then
    exec 9>"${LOCK_FILE}"
    if ! flock -w 15 9; then
        log "WARN: Timed out waiting for lock ${LOCK_FILE}; exiting."
        exit 0
    fi
fi

# Minimal dependency-free JSON extractors (ZimaOS host has no jq/python3)
json_get_str() {
    local file="$1"
    local key="$2"
    tr -d '\r\n' < "${file}" \
        | sed -nE "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\"([^\"]*)\".*/\1/p" \
        | head -n 1
}

json_get_scalar() {
    local file="$1"
    local key="$2"
    tr -d '\r\n' < "${file}" \
        | sed -nE "s/.*\"${key}\"[[:space:]]*:[[:space:]]*([0-9]+|true|false).*/\1/p" \
        | head -n 1
}

# Section-scoped atomic INI key updater (preserves all other sections, e.g. [gateway] port = 81)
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
        {
            sub(/\r$/, "")
        }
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

if [[ ! -s "${CERT_PATH}" || ! -s "${KEY_PATH}" ]]; then
    log "WARN: Synced certificate or key missing/empty (${CERT_PATH}, ${KEY_PATH}); skipping gateway reload."
    exit 0
fi

DOMAIN=""
ZIMAOS_SSL_PORT=""
PROXY_ENABLED="true"

if [[ -f "${TRIGGER_FILE}" && -r "${TRIGGER_FILE}" ]]; then
    RAW_DOMAIN="$(json_get_str "${TRIGGER_FILE}" "domain" || true)"
    if [[ -n "${RAW_DOMAIN}" && "${RAW_DOMAIN}" =~ ^[A-Za-z0-9.-]+$ ]]; then
        DOMAIN="${RAW_DOMAIN}"
    fi

    RAW_PORT="$(json_get_scalar "${TRIGGER_FILE}" "zimaos_ssl_port" || true)"
    if [[ -n "${RAW_PORT}" && "${RAW_PORT}" =~ ^[0-9]+$ ]]; then
        if (( RAW_PORT >= 1 && RAW_PORT <= 65535 )); then
            ZIMAOS_SSL_PORT="${RAW_PORT}"
        fi
    fi

    RAW_PROXY="$(json_get_scalar "${TRIGGER_FILE}" "proxy_enabled" || true)"
    if [[ "${RAW_PROXY}" == "true" || "${RAW_PROXY}" == "false" ]]; then
        PROXY_ENABLED="${RAW_PROXY}"
    fi
fi

# Choose safe [ssl] port: keep :443 free for Caddy whenever proxy is enabled
TARGET_SSL_PORT="${ZIMAOS_SSL_PORT:-${DEFAULT_SSL_PORT}}"
if [[ "${PROXY_ENABLED}" == "true" && "${TARGET_SSL_PORT}" == "443" ]]; then
    TARGET_SSL_PORT="${DEFAULT_SSL_PORT}"
fi

if [[ -f "${GATEWAY_INI}" ]]; then
    if [[ ! -f "${GATEWAY_INI_BACKUP}" ]]; then
        cp -p "${GATEWAY_INI}" "${GATEWAY_INI_BACKUP}"
        log "Backed up original ${GATEWAY_INI} to ${GATEWAY_INI_BACKUP}."
    fi

    ini_set "${GATEWAY_INI}" "ssl" "enabled" "true"
    ini_set "${GATEWAY_INI}" "ssl" "port" "${TARGET_SSL_PORT}"
    ini_set "${GATEWAY_INI}" "ssl" "cert_path" "${CERT_PATH}"
    ini_set "${GATEWAY_INI}" "ssl" "key_path" "${KEY_PATH}"
    if [[ -n "${DOMAIN}" ]]; then
        ini_set "${GATEWAY_INI}" "ssl" "domain" "${DOMAIN}"
    fi

    log "Updated ${GATEWAY_INI} ([ssl] port=${TARGET_SSL_PORT}, domain=${DOMAIN:-unchanged}, cert_path=${CERT_PATH})."
else
    log "WARN: ${GATEWAY_INI} not found; skipping gateway.ini update."
fi

if command -v systemctl >/dev/null 2>&1; then
    if systemctl cat "${GATEWAY_SERVICE}.service" >/dev/null 2>&1; then
        log "Restarting ${GATEWAY_SERVICE}..."
        systemctl restart "${GATEWAY_SERVICE}"
        log "${GATEWAY_SERVICE} restarted successfully."
    else
        log "WARN: systemd unit '${GATEWAY_SERVICE}.service' not found; skipping restart."
    fi
else
    log "WARN: systemctl not available; skipping ${GATEWAY_SERVICE} restart."
fi
