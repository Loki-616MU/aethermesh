#!/usr/bin/env bash
# Removes the namespaces created by lab-setup.sh and verify-netns.sh. Safe to re-run.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "error: run as root (sudo $0)" >&2; exit 1; }

for ns in ns-site-a ns-site-b ns-core; do
    if grep -qw -- "$ns" <<<"$(ip netns list)"; then
        # Stop anything still running inside; deleting a namespace does not.
        for pid in $(ip netns pids "$ns"); do kill "$pid" 2>/dev/null || true; done
        ip netns del "$ns"
        echo "removed $ns"
    fi
done
echo "lab is down"
