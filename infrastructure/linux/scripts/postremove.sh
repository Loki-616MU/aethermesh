#!/bin/sh
# Reload systemd. State in /var/lib/aethermesh survives removal and is deleted
# only by "apt purge".
set -e

if [ "$1" = "purge" ]; then
    rm -rf /var/lib/aethermesh
fi

command -v systemctl >/dev/null 2>&1 || exit 0
[ -d "${SYSTEMD_RUN_DIR:-/run/systemd/system}" ] || exit 0
systemctl daemon-reload
