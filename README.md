# AetherMesh

Connect sites that use the same IPv4 addresses, without renumbering either one.

An on-premises network and a cloud VPC that both use `10.10.0.0/16` cannot be
joined by an ordinary VPN: a packet for `10.10.1.10` has two possible
destinations. AetherMesh gives every site its own IPv6 prefix, carries only IPv6
between sites over WireGuard, and translates back to IPv4 (NAT64) at the
destination.

| At site *N* | Prefix | Used for |
| --- | --- | --- |
| Mesh subnet | `fd42:8f1c:N:1::/64` | the node's own mesh address |
| NAT64 prefix | `fd42:8f1c:N:64::/96` | every IPv4 host at that site, embedded in the last 32 bits (RFC 6052) |

So site 1's `10.10.1.10` is `fd42:8f1c:1:64::a0a:10a`, and site 2's is
`fd42:8f1c:2:64::a0a:10a`. `N` is written in hexadecimal.

## Architecture

```mermaid
flowchart LR
    subgraph A["Site A, 10.10.0.0/16"]
        appA["Application"] -->|"DNS: db.site-b.aethermesh.internal"| dA["aethermeshd<br/>DNS64, CLAT, WireGuard"]
    end
    subgraph B["Site B, 10.10.0.0/16"]
        dB["aethermeshd<br/>WireGuard, NAT64"] -->|IPv4| db[("10.10.1.10")]
    end
    dA ==>|"WireGuard over IPv4 underlay<br/>carrying IPv6 only"| dB
    ui["Dashboard / CLI / tray"] -->|"REST and SSE on 127.0.0.1:8080"| dA
    prom["Prometheus"] -->|"127.0.0.1:9090/metrics"| dA
```

| Binary | Role |
| --- | --- |
| `aethermeshd` | Daemon: WireGuard, NAT64/CLAT, DNS64, reconciler, API, embedded dashboard. systemd unit or Windows service. |
| `aethermesh` | Command-line client. |
| `aethermesh-tray` | Windows notification-area icon. On Linux it opens the dashboard, or with `--watch` sends desktop notifications. |

## What to know before using it

- **Nodes do not sync with each other.** Each daemon has its own database, so
  you register every site (and each service name you want to resolve) on every
  node that needs it.
- **Give every site the same `--site-index` on every node.** The index decides
  the site's IPv6 prefixes. Use explicit `--site-index` values across nodes so
  all daemons agree on each site's prefixes (automatic allocation skips indices
  already taken explicitly).
- **The API has no authentication.** It listens on loopback. Do not expose it.
- **The default data plane translates TCP and UDP only.** Test reachability with
  a real connection; `ping` to a host behind NAT64 is dropped.
- Sites and services cannot yet be edited or deleted through the API.
- The underlay between sites must be IPv4.

## Install on Linux

Download the `.deb` or `.rpm` from the repository's releases page.

```sh
sudo apt install ./aethermesh_*_amd64.deb      # Debian, Ubuntu
sudo dnf install ./aethermesh_*_amd64.rpm      # Fedora, RHEL

sudoedit /etc/aethermesh/config.yaml           # set site-name, ipv4-cidr, underlay-ip
sudo systemctl restart aethermeshd
journalctl -u aethermeshd -f
```

Open <http://127.0.0.1:8080> for the dashboard. Allow UDP 51820 in from the other
sites. Split DNS for `aethermesh.internal` is set up through systemd-resolved;
without it the daemon logs the DNS server address for you to configure.

The optional `dataplane: jool` mode translates in the kernel and needs the
[Jool](https://nicmx.github.io/Jool/) module and tools. The service is not
allowed to load kernel modules, so load it at boot:

```sh
echo jool | sudo tee /etc/modules-load.d/aethermesh.conf && sudo modprobe jool
```

Removing the package keeps `/var/lib/aethermesh` (database and private key);
`apt purge` deletes it.

## Install on Windows 10 or 11

Run either the `.msi` or the `_setup.exe` from the releases page, not both. They
are not code-signed, so SmartScreen may warn. Both install to
`%ProgramFiles%\AetherMesh`, register the `aethermeshd` service with automatic
restart, and include the signed `wintun.dll`.

Create `%ProgramData%\AetherMesh\config.yaml` from an elevated prompt:

```yaml
site-name: branch
site-index: 3
ipv4-cidr: 10.10.0.0/16
underlay-ip: 203.0.113.30
```

```powershell
Restart-Service aethermeshd
New-NetFirewallRule -DisplayName "AetherMesh WireGuard" -Direction Inbound -Protocol UDP -LocalPort 51820 -Action Allow
Get-Content "$env:ProgramData\AetherMesh\aethermeshd.log" -Tail 30
```

The `.zip` archive works without an installer: keep `wintun.dll` next to the
binaries and run `aethermeshd.exe install --config C:\path\config.yaml`
elevated. Put it in a directory only administrators can write to, so that nobody
can swap the DLL.

## Build from source

You need the Go version in `go.mod` and Node.js 20.19+ or 22.12+.

```sh
sh internal/webui/build-ui.sh                  # build the dashboard and embed it
CGO_ENABLED=0 go build -o bin/ ./cmd/...
```

`build-ui.sh` overwrites the placeholder in `internal/webui/dist`; do not commit
the result.

To try the API and dashboard with no privileges and no traffic:

```sh
bin/aethermeshd --dataplane mock
```

## Join two sites

1. Start each daemon with its own identity, for example on site A:

   ```sh
   sudo bin/aethermeshd --site-name onprem --site-index 1 \
     --ipv4-cidr 10.10.0.0/16 --underlay-ip 203.0.113.10
   ```

   On site B use `--site-name cloud --site-index 2` and its own address.

2. Read each node's WireGuard public key from its startup log (`wg_pubkey=`) or
   from `aethermesh --json sites list`.

3. On each node, register the other site:

   ```sh
   aethermesh sites add --name cloud --site-index 2 --ipv4-cidr 10.10.0.0/16 \
     --underlay-ip 198.51.100.20 --wg-endpoint 198.51.100.20:51820 --wg-pubkey <key>
   ```

4. Name a service that runs at site B, on the node that will use it (and on B):

   ```sh
   aethermesh services add --fqdn db.cloud.aethermesh.internal --site cloud \
     --local-ipv4 10.10.1.10 --port 5432
   ```

On site A, `db.cloud.aethermesh.internal` now resolves to the NAT64 address.
Applications that only speak IPv4 get a synthetic `198.18.0.0/15` address that is
translated for them.

## Command line

`aethermesh [--api URL] [--json] <command>`. The address defaults to
`$AETHERMESH_API`, then `http://127.0.0.1:8080`.

| Command | Does |
| --- | --- |
| `status` | Summary of the mesh |
| `sites list` | Sites and their prefixes |
| `sites add --name --ipv4-cidr --underlay-ip [--site-index] [--wg-pubkey] [--wg-endpoint] [--pool4-cidr]` | Register a site |
| `services list` | Service names |
| `services add --fqdn --site --local-ipv4 [--port]` | Register a service name |
| `collisions` | Overlapping IPv4 ranges |
| `tunnels` | Tunnel health and round-trip time |
| `reconcile` | Reconcile now |
| `events [--follow]` | Recent events, or a live stream |
| `keygen` | Print a new WireGuard key pair |
| `version` | Print the version |

The daemon takes `run` (default), `install`, `uninstall` (Windows service),
`version` and `help`. `aethermeshd help` lists every flag; a config file holds
the same names as `key: value` lines, and command-line flags win. See
[config.yaml.example](infrastructure/linux/config.yaml.example).

## API

JSON over HTTP on `127.0.0.1:8080`. Errors are a plain-text message with a 4xx or
5xx status. Cross-origin browser writes are rejected.

| Method and path | Returns |
| --- | --- |
| `GET /api/v1/health` | `ok`, `local_site_id` |
| `GET /api/v1/sites` | Sites: `id`, `name`, `ipv4_cidr`, `underlay_ip`, `wg_pubkey`, `wg_endpoint`, `ula_subnet`, `nat64_prefix`, `pool4_cidr`, `site_index`, `status`, `created_at` |
| `POST /api/v1/sites` | The new site |
| `GET /api/v1/services` | Services: `id`, `fqdn`, `site_id`, `local_ipv4`, `port`, `nat64_ipv6`, `clat_ipv4`, `created_at` |
| `POST /api/v1/services` | The new service |
| `GET /api/v1/collisions` | `id`, `site_a_id`, `site_b_id`, `overlapping_cidr`, `collision_type` (`EXACT`, `SUPERSET`, `SUBSET`), `resolved`, `detected_at` |
| `GET /api/v1/tunnels` | `id`, `site_a_id`, `site_b_id`, `status`, `rtt_ms`, `last_handshake`, `updated_at` |
| `GET /api/v1/events` | Latest 100: `id`, `severity` (`INFO`, `WARN`, `CRITICAL`), `component`, `message`, `created_at` |
| `GET /api/v1/events/stream` | Server-sent events, one JSON event per message |
| `POST /api/v1/reconcile` | `202 Accepted` |
| `GET /metrics` | Prometheus text (also on `:9090`) |

```sh
curl -X POST http://127.0.0.1:8080/api/v1/sites -d '{
  "name": "cloud", "ipv4_cidr": "10.10.0.0/16", "underlay_ip": "198.51.100.20",
  "site_index": 2, "wg_pubkey": "<key>", "wg_endpoint": "198.51.100.20:51820"
}'

curl -X POST http://127.0.0.1:8080/api/v1/services -d '{
  "fqdn": "db.cloud.aethermesh.internal", "site_id": "<site id>",
  "local_ipv4": "10.10.1.10", "port": 5432
}'
```

Optional site fields: `wg_pubkey`, `wg_endpoint`, `pool4_cidr`, `site_index`.
Tunnel `status` is `HEALTHY`, `UP`, `DEGRADED`, `DOWN` or `RECOVERING`.

## Dashboard

A map of sites and tunnels with collision markers, forms to register sites and
services, a reconcile button and a live event log. For development:

```sh
cd dashboard
npm ci
npm run dev        # proxies /api to 127.0.0.1:8080 (override with AETHERMESH_API)
```

## Monitoring

`monitoring/prometheus.yml` scrapes `localhost:9090`. Import
`monitoring/grafana-dashboard.json` into Grafana and pick the Prometheus data
source. The daemon currently exports site, collision, tunnel and recovery
series; the NAT64 session and byte panels stay empty until it exports those.

## Lab testing

Both labs use Linux network namespaces and need root. Teardown removes
everything.

**The problem**, two sites on one `/16` behind a core router that cannot tell
them apart:

```sh
sudo infrastructure/lab-setup.sh      # passes when the ping fails: Destination Host Unreachable
sudo infrastructure/lab-teardown.sh
```

**The solution**, two real daemons, each with a server at `10.10.1.10`:

```sh
CGO_ENABLED=0 go build -o bin/ ./cmd/...
sudo infrastructure/verify-netns.sh   # KEEP=1 leaves the lab running
```

It passes when each site reaches its own server over IPv4 and the other site's
through NAT64. It uses the userspace data plane, so it needs `/dev/net/tun`,
`curl` and `python3` but no kernel modules. It does not exercise DNS, Jool or
Windows.

Unit tests: `go test ./...`.

## Releases

Pushing a `v*` tag runs `.github/workflows/release.yml`: GoReleaser publishes
Linux archives, `.deb`, `.rpm`, Windows zips and checksums, then a Windows job
attaches the MSI and Inno Setup installers.

## Compared with existing solutions

If you need this in production today, start with one of these.

| Solution | Approach to overlapping IPv4 | Compared with AetherMesh |
| --- | --- | --- |
| [Tailscale 4via6](https://tailscale.com/kb/1201/4via6-subnets) | Numbers each site inside an IPv6 prefix and translates at the subnet router | The closest design, mature and supported; uses Tailscale's coordination service (or Headscale) |
| AWS PrivateLink, GCP Private Service Connect | Publishes individual services into another network, without routing between CIDRs | Simple for service access; one direction and one cloud |
| AWS Private NAT Gateway with Transit Gateway | Translates into a non-overlapping range before routing | Managed, billed per hour and per gigabyte |
| Aviatrix mapped connections | Gateways map real subnets to alias subnets | Commercial multi-cloud platform |
| NetBird or Nebula with masquerading | Overlay addresses are unique; overlapping subnets behind gateways need SNAT or DNS routing | Translation is yours to set up and maintain |
| Isovalent Enterprise for Cilium | eBPF translation between clusters whose pod CIDRs overlap | Commercial, and Kubernetes only |

AetherMesh is a self-hosted, self-contained take on the 4via6 idea, built from
`wireguard-go`, gVisor's network stack and an embedded DNS server.
