#!/usr/bin/env bash
# Phase 3: two real aethermeshd instances joining two sites that both use
# 10.10.0.0/16, with the same server address 10.10.1.10 at each.
#
#   ns-site-a ── 192.0.2.0/30 ── ns-core ── 198.51.100.0/30 ── ns-site-b
#
# Passes when site A reaches its own 10.10.1.10 by IPv4 and site B's 10.10.1.10
# through B's NAT64 prefix (and the reverse). Uses the userspace (netstack) data
# plane, so no WireGuard or Jool kernel module is needed, only /dev/net/tun.
#
# Usage (from the repository root):
#   CGO_ENABLED=0 go build -o bin/ ./cmd/...
#   sudo infrastructure/verify-netns.sh            # KEEP=1 leaves the lab up
set -euo pipefail

BIN=${AETHERMESH_BIN:-$(cd "$(dirname "$0")/.." && pwd)/bin}
NAMESPACES=(ns-site-a ns-site-b ns-core)

# The daemon sets split DNS through systemd-resolved, identifying the link by
# index. Indexes from a namespace would hit unrelated links on the host, so cut
# the lab daemons off from the system bus.
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent

die() { echo "FAIL: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo $0)"
for tool in ip curl python3; do command -v "$tool" >/dev/null || die "$tool is required"; done
[[ -x $BIN/aethermeshd && -x $BIN/aethermesh ]] || die "no binaries in $BIN; see the usage comment"
[[ -c /dev/net/tun ]] || die "/dev/net/tun is missing"
for ns in "${NAMESPACES[@]}"; do
    if grep -qw -- "$ns" <<<"$(ip netns list)"; then die "namespace $ns exists; run lab-teardown.sh first"; fi
done

WORK=$(mktemp -d /tmp/aethermesh-lab.XXXXXX)
declare -A DAEMON
PIDS=()

cleanup() {
    status=$?
    if [[ $status -ne 0 ]]; then
        for log in "$WORK"/*.log; do echo "--- $log" >&2; tail -n 20 "$log" >&2; done
    fi
    if [[ ${KEEP:-0} == 1 ]]; then
        echo "lab left running; logs in $WORK; remove with lab-teardown.sh"
        return
    fi
    for pid in "${DAEMON[@]}" "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
    for ns in "${NAMESPACES[@]}"; do ip netns del "$ns" 2>/dev/null || true; done
    rm -rf "$WORK"
}
trap cleanup EXIT

in_ns() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
cli() { local s=$1; shift; in_ns "ns-site-$s" "$BIN/aethermesh" --api http://127.0.0.1:8080 "$@"; }
json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

# retry <seconds> <command...>
retry() {
    local deadline=$((SECONDS + $1)); shift
    until "$@" >/dev/null 2>&1; do
        ((SECONDS < deadline)) || return 1
        sleep 1
    done
}

echo "== building the network"
for ns in "${NAMESPACES[@]}"; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
# underlay <a|b> <site address> <core address>
underlay() {
    ip link add "veth-$1" netns "ns-site-$1" type veth peer name "core-$1" netns ns-core
    ip -n "ns-site-$1" addr add "$2/30" dev "veth-$1"
    ip -n ns-core addr add "$3/30" dev "core-$1"
    ip -n "ns-site-$1" link set "veth-$1" up
    ip -n ns-core link set "core-$1" up
    ip -n "ns-site-$1" route add default via "$3"
    ip -n "ns-site-$1" addr add 10.10.1.10/32 dev lo   # the colliding LAN host
}
underlay a 192.0.2.2 192.0.2.1
underlay b 198.51.100.2 198.51.100.1
in_ns ns-core sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'

declare -A UNDERLAY=([a]=192.0.2.2 [b]=198.51.100.2) PUBKEY

for s in a b; do
    mkdir -p "$WORK/$s/www"
    echo "hello from site-$s" >"$WORK/$s/www/index.html"
    in_ns "ns-site-$s" python3 -I -m http.server 8000 --bind 10.10.1.10 --directory "$WORK/$s/www" \
        >"$WORK/$s-http.log" 2>&1 &
    PIDS+=($!)
    keys=$("$BIN/aethermesh" --json keygen)
    (umask 077; json 'd["private_key"]' <<<"$keys" >"$WORK/$s/private.key")
    PUBKEY[$s]=$(json 'd["public_key"]' <<<"$keys")
done

# Each daemon has its own database. A site's prefixes come from its index, so
# every daemon must be told the same index for the same site.
declare -A INDEX=([a]=1 [b]=2)

echo "== starting both daemons"
for s in a b; do
    in_ns "ns-site-$s" "$BIN/aethermeshd" --db "$WORK/$s/mesh.db" --key-file "$WORK/$s/private.key" \
        --metrics "" --site-name "site-$s" --site-index "${INDEX[$s]}" --ipv4-cidr 10.10.0.0/16 \
        --underlay-ip "${UNDERLAY[$s]}" >"$WORK/$s-daemon.log" 2>&1 &
    DAEMON[$s]=$!
    retry 20 cli "$s" status || die "daemon for site $s did not start"
done

echo "== registering each site's peer"
for pair in "a b" "b a"; do
    read -r s peer <<<"$pair"
    cli "$s" sites add --name "site-$peer" --site-index "${INDEX[$peer]}" --ipv4-cidr 10.10.0.0/16 \
        --underlay-ip "${UNDERLAY[$peer]}" --wg-endpoint "${UNDERLAY[$peer]}:51820" \
        --wg-pubkey "${PUBKEY[$peer]}" >/dev/null
done

# nat64_url <asking site> <target site>
nat64_url() {
    cli "$1" --json sites list | python3 -I -c '
import ipaddress, json, sys
site = next(s for s in json.load(sys.stdin) if s["name"] == "site-" + sys.argv[1])
prefix = ipaddress.ip_network(site["nat64_prefix"])
print("http://[%s]:8000/" % prefix[int(ipaddress.ip_address("10.10.1.10"))])
' "$2"
}

# expect <from site> <url> <site that must answer>
expect() {
    local body=""
    for _ in $(seq 1 30); do
        body=$(in_ns "ns-site-$1" curl -gsS --noproxy '*' --max-time 3 "$2" 2>/dev/null || true)
        [[ $body == "hello from site-$3" ]] && { echo "ok   site-$1 -> $2 answered by site-$3"; return; }
        sleep 1
    done
    die "site-$1 -> $2: expected site-$3, got '${body:-no answer}'"
}

echo "== gate: same IPv4 address, two different servers"
expect a http://10.10.1.10:8000/ a
expect a "$(nat64_url a b)" b
expect b http://10.10.1.10:8000/ b
expect b "$(nat64_url b a)" a

echo "== tunnel health seen by site-a"
cli a tunnels
echo
echo "PASS: both sites keep 10.10.0.0/16 and reach each other."
