#!/bin/sh
set -e

mkdir -p "${SYNC_LOCAL_DIR:-/data/sync}" "$(dirname "${SYNC_STATE_DB:-/data/state/state.db}")"

if [ -n "${PUID}" ] && [ -n "${PGID}" ] && [ "$(id -u)" = "0" ]; then
    chown -R "${PUID}:${PGID}" "$(dirname "${SYNC_STATE_DB:-/data/state/state.db}")"
    exec gosu "${PUID}:${PGID}" "$@"
fi

exec "$@"
