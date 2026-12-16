#!/usr/bin/env bash
set -euo pipefail

# Lightweight zero-idle-RAM auto-updater for ZimaOS SSL Manager.
# Intended path on ZimaOS: /etc/local/ssl-manager-updater.sh
# Triggered every 10 minutes by ssl-manager-updater.timer.

APP_NAME="${APP_NAME:-ssl-manager}"
CONTAINER_NAME="${CONTAINER_NAME:-ssl-manager}"
IMAGE="${IMAGE:-ghcr.io/digitalnivuk/zimaos-ssl-manager:latest}"
COMPOSE_URL="${COMPOSE_URL:-https://raw.githubusercontent.com/DigitalniVuk/zimaos-ssl-manager/main/docker-compose.yml}"
SYNC_COMPOSE="${SYNC_COMPOSE:-1}"
COMPOSE_CACHE="${COMPOSE_CACHE:-/DATA/AppData/ssl-manager/.docker-compose.last.yml}"
ZIMAOS_COMPOSE_PATH="${ZIMAOS_COMPOSE_PATH:-/var/lib/casaos/apps/${APP_NAME}/docker-compose.yml}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:8780/api/health}"

log() {
    printf '[%s] [ssl-manager-updater] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"
}

TMP_COMPOSE=""
cleanup() {
    if [[ -n "${TMP_COMPOSE}" && -f "${TMP_COMPOSE}" ]]; then
        rm -f "${TMP_COMPOSE}"
    fi
}
trap cleanup EXIT

# Prevent overlapping runs
LOCK_FILE="/run/ssl-manager-updater.lock"
if [[ ! -w /run ]]; then
    LOCK_FILE="/tmp/ssl-manager-updater.lock"
fi
if command -v flock >/dev/null 2>&1; then
    exec 9>"${LOCK_FILE}"
    if ! flock -n 9; then
        log "Another updater instance is already running; exiting."
        exit 0
    fi
fi

# Ensure Docker is reachable
if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    log "Docker daemon is not available; skipping."
    exit 0
fi

# Check current running container image ID
RUNNING_IMAGE_ID="$(docker inspect --format '{{.Image}}' "${CONTAINER_NAME}" 2>/dev/null || true)"
if [[ -z "${RUNNING_IMAGE_ID}" ]]; then
    log "Container '${CONTAINER_NAME}' is not installed; skipping auto-update."
    exit 0
fi

# Pull latest image first so we can compare IDs without touching the running container
if ! docker pull --quiet "${IMAGE}" >/dev/null 2>&1; then
    log "WARN: Failed to pull ${IMAGE} (network offline or registry unreachable); keeping current container."
    exit 0
fi

LATEST_IMAGE_ID="$(docker image inspect --format '{{.Id}}' "${IMAGE}" 2>/dev/null || true)"
if [[ -z "${LATEST_IMAGE_ID}" ]]; then
    log "WARN: Unable to inspect pulled image ${IMAGE}; aborting."
    exit 0
fi

IMAGE_CHANGED=0
if [[ "${RUNNING_IMAGE_ID}" != "${LATEST_IMAGE_ID}" ]]; then
    IMAGE_CHANGED=1
    log "New image detected: running=${RUNNING_IMAGE_ID:0:19} latest=${LATEST_IMAGE_ID:0:19}"
fi

# Optionally check whether upstream docker-compose.yml changed
COMPOSE_CHANGED=0
if [[ "${SYNC_COMPOSE}" == "1" ]] && command -v curl >/dev/null 2>&1; then
    TMP_COMPOSE="$(mktemp /tmp/ssl-manager-compose.XXXXXX.yml)"
    if curl -fsSL --connect-timeout 10 --max-time 20 "${COMPOSE_URL}" -o "${TMP_COMPOSE}" 2>/dev/null; then
        if grep -q '^x-casaos:' "${TMP_COMPOSE}" && grep -q 'ssl-manager:' "${TMP_COMPOSE}"; then
            if [[ -f "${COMPOSE_CACHE}" ]]; then
                if ! cmp -s "${TMP_COMPOSE}" "${COMPOSE_CACHE}"; then
                    COMPOSE_CHANGED=1
                    log "Upstream docker-compose.yml changed."
                fi
            else
                mkdir -p "$(dirname "${COMPOSE_CACHE}")"
                cp "${TMP_COMPOSE}" "${COMPOSE_CACHE}"
            fi
        else
            log "WARN: Downloaded docker-compose.yml failed sanity validation; ignoring."
            rm -f "${TMP_COMPOSE}"
            TMP_COMPOSE=""
        fi
    else
        rm -f "${TMP_COMPOSE}"
        TMP_COMPOSE=""
    fi
fi

# Fast no-op path: zero restarts if nothing changed
if [[ "${IMAGE_CHANGED}" -eq 0 && "${COMPOSE_CHANGED}" -eq 0 ]]; then
    exit 0
fi

UPDATED=0
APPLY_TRIED=0
if command -v casaos-cli >/dev/null 2>&1; then
    if [[ "${COMPOSE_CHANGED}" -eq 1 && -n "${TMP_COMPOSE}" ]]; then
        log "Applying updated compose to ZimaOS app '${APP_NAME}'..."
        APPLY_TRIED=1
        if casaos-cli app-management apply "${APP_NAME}" -f "${TMP_COMPOSE}"; then
            UPDATED=1
        else
            log "WARN: casaos-cli apply failed; falling back to casaos-cli update --force."
        fi
    fi

    if [[ "${UPDATED}" -eq 0 ]]; then
        log "Updating ZimaOS app '${APP_NAME}' via casaos-cli --force..."
        if casaos-cli app-management update app "${APP_NAME}" --force; then
            UPDATED=1
        else
            log "WARN: casaos-cli update app --force failed; will verify container image and fallback if needed."
        fi
    fi
fi

# Helper to wait briefly for container image ID to match LATEST_IMAGE_ID
wait_for_new_image() {
    local attempts="$1"
    local current_id=""
    for _ in $(seq 1 "${attempts}"); do
        current_id="$(docker inspect --format '{{.Image}}' "${CONTAINER_NAME}" 2>/dev/null || true)"
        if [[ "${current_id}" == "${LATEST_IMAGE_ID}" ]]; then
            return 0
        fi
        sleep 3
    done
    return 1
}

# Verify the running container actually switched to the new image ID (or run fallback)
NEEDS_FALLBACK=0
if [[ "${IMAGE_CHANGED}" -eq 1 ]]; then
    if [[ "${UPDATED}" -eq 1 ]]; then
        if ! wait_for_new_image 6; then
            NEEDS_FALLBACK=1
        fi
    else
        NEEDS_FALLBACK=1
    fi
elif [[ "${COMPOSE_CHANGED}" -eq 1 && "${UPDATED}" -eq 0 ]]; then
    NEEDS_FALLBACK=1
fi

if [[ "${NEEDS_FALLBACK}" -eq 1 ]]; then
    COMPOSE_SRC=""
    if [[ "${COMPOSE_CHANGED}" -eq 1 && -n "${TMP_COMPOSE}" && -f "${TMP_COMPOSE}" ]]; then
        COMPOSE_SRC="${TMP_COMPOSE}"
    elif [[ -f "${ZIMAOS_COMPOSE_PATH}" ]]; then
        COMPOSE_SRC="${ZIMAOS_COMPOSE_PATH}"
    elif [[ -n "${TMP_COMPOSE}" && -f "${TMP_COMPOSE}" ]]; then
        COMPOSE_SRC="${TMP_COMPOSE}"
    elif [[ -f "${COMPOSE_CACHE}" ]]; then
        COMPOSE_SRC="${COMPOSE_CACHE}"
    fi

    # On ZimaOS, try casaos-cli apply before falling back to docker compose (which ZimaOS does not bundle)
    if command -v casaos-cli >/dev/null 2>&1 && [[ "${APPLY_TRIED}" -eq 0 && -n "${COMPOSE_SRC}" ]]; then
        log "Container still on old image after update --force; trying casaos-cli apply with ${COMPOSE_SRC}..."
        APPLY_TRIED=1
        if casaos-cli app-management apply "${APP_NAME}" -f "${COMPOSE_SRC}"; then
            if [[ "${IMAGE_CHANGED}" -eq 0 ]] || wait_for_new_image 4; then
                NEEDS_FALLBACK=0
            fi
        else
            log "WARN: casaos-cli apply fallback failed."
        fi
    fi

    if [[ "${NEEDS_FALLBACK}" -eq 1 ]]; then
        if [[ -n "${COMPOSE_SRC}" ]] && docker compose version >/dev/null 2>&1; then
            log "Applying update via docker compose fallback (${COMPOSE_SRC})..."
            docker compose -p "${APP_NAME}" -f "${COMPOSE_SRC}" up -d --force-recreate
        else
            log "ERROR: Unable to recreate '${CONTAINER_NAME}' (no working casaos-cli apply or docker compose plugin)."
            exit 1
        fi
    fi
fi

# Persist latest upstream compose fingerprint after successful update
if [[ "${COMPOSE_CHANGED}" -eq 1 && -n "${TMP_COMPOSE}" && -f "${TMP_COMPOSE}" ]]; then
    mkdir -p "$(dirname "${COMPOSE_CACHE}")"
    cp "${TMP_COMPOSE}" "${COMPOSE_CACHE}"
fi

FINAL_IMAGE_ID="$(docker inspect --format '{{.Image}}' "${CONTAINER_NAME}" 2>/dev/null || true)"
log "Update finished. Running container image: ${FINAL_IMAGE_ID:0:19}"

# Brief health verification
if command -v curl >/dev/null 2>&1; then
    for _ in 1 2 3 4 5; do
        if curl -fsS --max-time 3 "${HEALTH_URL}" >/dev/null 2>&1; then
            log "Health check OK (${HEALTH_URL})."
            break
        fi
        sleep 2
    done
fi

# Clean up replaced dangling image layers so storage stays clean
docker image prune -f >/dev/null 2>&1 || true
log "Pruned dangling Docker images."
