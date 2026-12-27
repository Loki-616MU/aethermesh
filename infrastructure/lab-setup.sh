#!/usr/bin/env bash
# Phase 1: a deliberately broken hybrid network.
#
#   ns-site-a (10.10.1.10/16) --veth-- ns-core --veth-- ns-site-b (10.10.1.20/16)
#
# Both sites claim 10.10.0.0/16. Site A treats 10.10.1.20 as on-link and ARPs for
# it in vain; the core holds two identical routes and cannot tell the sites apart.
#
# Usage: sudo ./lab-setup.sh      (undo with: sudo ./lab-teardown.sh)
set -euo pipefail

NAMESPACES=(ns-site-a ns-site-b ns-core)

die() { echo "error: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo $0)"
command -v ip >/dev/null || die "iproute2 is required"
command -v ping >/dev/null || die "ping is required"
for ns in "${NAMESPACES[@]}"; do
    if grep -qw -- "$ns" <<<"$(ip netns list)"; then
        die "namespace $ns already exists; run lab-teardown.sh first"
    fi
done

cleanup_on_error() {
    echo "setup failed, removing the partial lab" >&2
    for ns in "${NAMESPACES[@]}"; do ip netns del "$ns" 2>/dev/null || true; done
}
trap cleanup_on_error ERR

for ns in "${NAMESPACES[@]}"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
done

# wire <site-ns> <site-if> <core-if> <site-addr>
wire() {
    ip link add "$2" netns "$1" type veth peer name "$3" netns ns-core
    ip -n "$1" addr add "$4" dev "$2"
    ip -n ns-core addr add 10.10.0.1/16 dev "$3"
    ip -n "$1" link set "$2" up
    ip -n ns-core link set "$3" up
    ip -n "$1" route add default via 10.10.0.1
}
wire ns-site-a veth-a core-a 10.10.1.10/16
wire ns-site-b veth-b core-b 10.10.1.20/16

ip netns exec ns-core sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
trap - ERR

echo "== ns-core routing table (two routes for the same prefix) =="
ip -n ns-core route show

echo
echo "== Gate: ping from site A to site B must fail =="
# Five probes outlast the ARP timeout, so ping reports "Destination Host Unreachable".
if out=$(ip netns exec ns-site-a ping -c 5 -W 1 10.10.1.20 2>&1); then
    die "ping succeeded, so the lab is not reproducing the collision"
fi
echo "$out"
grep -q "Destination Host Unreachable" <<<"$out" ||
    echo "note: ping failed without an ICMP unreachable; check 'ip -n ns-site-a neigh'"
echo
echo "PASS: 10.10.1.20 is unreachable from site A. The overlapping /16 blocks routing."
