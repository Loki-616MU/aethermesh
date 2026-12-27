#!/bin/sh
# Stop the daemon on real removal only, so it can tear down its interface and DNS
# rules. deb passes "remove" or "upgrade"; rpm passes 0 (remove) or 1 (upgrade).
set -e

command -v systemctl >/dev/null 2>&1 || exit 0
[ -d "${SYSTEMD_RUN_DIR:-/run/systemd/system}" ] || exit 0

case "$1" in
    remove | 0)
        systemctl disable --now aethermeshd.service || true
        ;;
esac
