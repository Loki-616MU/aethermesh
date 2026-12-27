#!/bin/sh
# deb: $1 = "configure", $2 = previous version (empty on first install).
# rpm: $1 = 1 on first install, 2 or more on upgrade.
set -e

command -v systemctl >/dev/null 2>&1 || exit 0
# In a chroot or image build there is no running systemd to talk to.
[ -d "${SYSTEMD_RUN_DIR:-/run/systemd/system}" ] || exit 0

case "$1" in
    configure | [0-9]*)
        systemctl daemon-reload
        if [ "$1" = "1" ] || { [ "$1" = "configure" ] && [ -z "$2" ]; }; then
            systemctl enable --now aethermeshd.service ||
                echo "aethermeshd did not start; see: journalctl -u aethermeshd" >&2
        else
            systemctl try-restart aethermeshd.service
        fi
        ;;
esac
