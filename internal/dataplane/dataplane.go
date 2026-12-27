// Package dataplane implements types.DataPlaneApplier by combining the host
// adapter, WireGuard, NAT64/CLAT and DNS64.
package dataplane

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Loki-616MU/aethermesh/internal/dns64"
	"github.com/Loki-616MU/aethermesh/internal/nat64"
	"github.com/Loki-616MU/aethermesh/internal/netif"
	"github.com/Loki-616MU/aethermesh/internal/tunnel"
	"github.com/Loki-616MU/aethermesh/internal/types"
)

// Mode selects how packets are translated.
type Mode string

const (
	// ModeNetstack translates in userspace, on Linux and Windows.
	ModeNetstack Mode = "netstack"
	// ModeJool translates mesh traffic in the Linux kernel.
	ModeJool Mode = "jool"
	// ModeMock validates configuration and simulates healthy peers. It needs
	// no privileges and moves no packets.
	ModeMock Mode = "mock"
)

// ParseMode parses a --dataplane flag value.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(s); m {
	case ModeNetstack, ModeJool, ModeMock:
		return m, nil
	}
	return "", fmt.Errorf("dataplane: unknown mode %q (want netstack, jool or mock)", s)
}

const (
	dnsPort      = 53
	probeTimeout = 2 * time.Second
	pingTimeout  = 1200 * time.Millisecond
	// probePort is the discard port. A refusal proves the peer is reachable
	// just as well as a connection does.
	probePort = 9
	mockRTT   = 1.0
)

// ErrClosed is returned after Teardown.
var ErrClosed = errors.New("dataplane: torn down")

var errNotConfigured = errors.New("dataplane: no configuration applied yet")

// Options configures a DataPlane.
type Options struct {
	Mode   Mode // defaults to ModeNetstack
	Domain string
	// DNSListen optionally serves DNS on a host address too. The host's own
	// lookups do not need it: they reach the resolver through the adapter.
	DNSListen    string
	DNSUpstreams []string
	// AllowedIPv4 limits what peers may reach here; see nat64.Config.
	AllowedIPv4 []netip.Prefix
	Log         *slog.Logger
	// Report receives problems an operator should see. Repeats are suppressed.
	Report func(severity types.EventSeverity, message string)

	// Netif and Dialer replace the host's network in tests.
	Netif  netif.Manager
	Dialer nat64.Dialer
}

// DataPlane is safe for concurrent use.
type DataPlane struct {
	opts Options
	log  *slog.Logger
	dns  *dns64.Server

	applyMu   sync.Mutex // serialises ApplyConfig and Teardown; guards the next two
	listening bool
	reported  map[string]bool

	mu     sync.RWMutex // guards the fields below
	live   *instance
	mock   *types.DataPlaneConfig
	closed bool
}

// instance is everything tied to one adapter.
type instance struct {
	name       string
	mtu        int
	dev        netif.Device
	stack      *nat64.Netstack
	tunnel     *tunnel.Manager
	jool       nat64.Backend // nil unless ModeJool
	dnsAddr    netip.Addr    // where the userspace stack serves DNS
	hostDNSSet netip.Addr    // server the host's split DNS points at
}

var _ types.DataPlaneApplier = (*DataPlane)(nil)

// New returns an idle data plane; the first ApplyConfig brings it up.
func New(opts Options) (*DataPlane, error) {
	if opts.Mode == "" {
		opts.Mode = ModeNetstack
	}
	if _, err := ParseMode(string(opts.Mode)); err != nil {
		return nil, err
	}
	if opts.Domain == "" {
		opts.Domain = dns64.DefaultDomain
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.Netif == nil {
		opts.Netif = netif.NewManager()
	}
	d := &DataPlane{opts: opts, log: opts.Log.With("component", "dataplane"), reported: map[string]bool{}}
	var err error
	d.dns, err = dns64.New(dns64.Config{Domain: opts.Domain, Upstreams: opts.DNSUpstreams, Log: opts.Log})
	if err != nil {
		return nil, err
	}
	if opts.Mode == ModeMock {
		d.log.Warn("mock data plane: peer health is simulated and no traffic is carried")
	}
	return d, nil
}

type plan struct {
	name     string
	netif    netif.Config
	nat64    nat64.Config
	tunnel   tunnel.Config
	services []types.ServiceRecord
	skipped  []string
}

// makePlan turns cfg into settings for each layer. Errors in the site's own
// settings are fatal. A bad peer or service is skipped instead, so that one
// broken registration cannot take the whole mesh down.
func (d *DataPlane) makePlan(cfg types.DataPlaneConfig) (plan, error) {
	p := plan{name: cmp.Or(cfg.InterfaceName, "aethermesh0")}
	fail := func(what string, err error) (plan, error) {
		return plan{}, fmt.Errorf("dataplane: %s: %w", what, err)
	}
	if err := netif.ValidateName(p.name); err != nil {
		return fail("interface", err)
	}
	ula, err := netip.ParsePrefix(cfg.LocalULA)
	if err != nil {
		return fail("local ULA", err)
	}
	if ula.Addr() == ula.Masked().Addr() { // a bare subnet: use its first host
		ula = netip.PrefixFrom(ula.Addr().Next(), ula.Bits())
	}
	mesh, err := netip.ParsePrefix(cfg.MeshULA)
	if err != nil {
		return fail("mesh ULA", err)
	}
	local64, err := netip.ParsePrefix(cfg.LocalNAT64)
	if err != nil {
		return fail("local NAT64 prefix", err)
	}
	p.nat64 = nat64.Config{LocalULA: ula, LocalNAT64: local64, CLAT: map[netip.Addr]netip.Addr{}, AllowedIPv4: d.opts.AllowedIPv4}
	if cfg.Pool4CIDR != "" {
		if p.nat64.Pool4, err = netip.ParsePrefix(cfg.Pool4CIDR); err != nil {
			return fail("pool4", err)
		}
	}
	p.netif, err = netif.Config{
		MTU:       cfg.MTU,
		Addresses: []netip.Prefix{ula, netip.PrefixFrom(nat64.HostCLATAddr, 32)},
		Routes:    []netip.Prefix{mesh, nat64.CLATRange},
	}.Normalize()
	if err != nil {
		return fail("adapter", err)
	}
	p.planPeers(cfg)
	p.planServices(cfg, d.opts.Domain)
	return p, nil
}

func (p *plan) skip(format string, args ...any) {
	p.skipped = append(p.skipped, fmt.Sprintf(format, args...))
}

func (p *plan) planPeers(cfg types.DataPlaneConfig) {
	p.tunnel = tunnel.Config{PrivateKey: cfg.PrivateKey, ListenPort: cfg.ListenPort}
	owner := map[netip.Prefix]string{p.nat64.LocalULA.Masked(): "this site", p.nat64.LocalNAT64.Masked(): "this site"}
	keys := map[string]string{}
peers:
	for _, peer := range cfg.Peers {
		peer.PublicKey = strings.TrimSpace(peer.PublicKey)
		if peer.PublicKey == "" {
			continue // registered, but its key is not known yet
		}
		if err := tunnel.ValidatePeer(peer); err != nil {
			p.skip("peer skipped: %v", err)
			continue
		}
		if other, dup := keys[peer.PublicKey]; dup {
			p.skip("peer %s skipped: same public key as %s", peer.SiteID, other)
			continue
		}
		allowed, _ := tunnel.ParseAllowedIPs(peer.AllowedIPs) // checked above
		for _, a := range allowed {
			for o, site := range owner {
				if o.Overlaps(a) {
					p.skip("peer %s skipped: %s overlaps %s of %s", peer.SiteID, a, o, site)
					continue peers
				}
			}
		}
		for _, a := range allowed {
			owner[a] = peer.SiteID
		}
		keys[peer.PublicKey] = peer.SiteID
		p.tunnel.Peers = append(p.tunnel.Peers, peer)
	}
}

func (p *plan) planServices(cfg types.DataPlaneConfig, domain string) {
	services := slices.Clone(cfg.Services)
	// Oldest first, so that a conflict never takes an address away from a
	// service that was already using it.
	slices.SortStableFunc(services, func(a, b types.ServiceRecord) int { return cmp.Compare(a.ID, b.ID) })
	names := map[string]bool{}
	holder := map[netip.Addr]string{}
	for _, svc := range services {
		name, v6, clat, err := dns64.ParseService(domain, svc)
		if err != nil {
			p.skip("service skipped: %v", err)
			continue
		}
		if names[name] {
			p.skip("service %s skipped: registered twice", svc.FQDN)
			continue
		}
		names[name] = true
		if clat.IsValid() {
			problem := ""
			if other, taken := holder[clat]; taken {
				problem = "already used by " + other
			} else if !nat64.CLATRange.Contains(clat) || clat == nat64.HostCLATAddr {
				problem = "outside the usable range"
			} else if !v6.IsPrivate() {
				problem = "NAT64 address is not in the mesh"
			}
			if problem != "" {
				// Sharing the address would connect clients to the wrong site.
				p.skip("service %s has no IPv4 (CLAT) access: %s %s", svc.FQDN, clat, problem)
				svc.CLATIPv4 = ""
			} else {
				holder[clat] = svc.FQDN
				p.nat64.CLAT[clat] = v6
			}
		}
		if p.nat64.LocalNAT64.Contains(v6) {
			if v4, err := netip.ParseAddr(svc.LocalIPv4); err == nil {
				p.nat64.Services = append(p.nat64.Services, v4)
			}
		}
		p.services = append(p.services, svc)
	}
}

// ApplyConfig moves the host to cfg. It is idempotent, and rebuilds the
// adapter if that has disappeared.
func (d *DataPlane) ApplyConfig(ctx context.Context, cfg types.DataPlaneConfig) (err error) {
	d.applyMu.Lock()
	defer d.applyMu.Unlock()
	if d.isClosed() {
		return ErrClosed
	}
	var warnings []string
	defer func() { d.report(warnings, err) }()

	p, err := d.makePlan(cfg)
	if err != nil {
		return err
	}
	warnings = p.skipped
	if err := d.dns.Update(p.services); err != nil {
		return err
	}
	if err := d.listenHostDNS(); err != nil {
		return err
	}
	if d.opts.Mode == ModeMock {
		d.mu.Lock()
		d.mock = &cfg
		d.mu.Unlock()
		return nil
	}

	in := d.instance()
	if in != nil && (in.name != p.name || in.mtu != p.netif.MTU || in.dead()) {
		if in.dead() {
			warnings = append(warnings, "network adapter was lost; rebuilding it")
		}
		d.setInstance(nil)
		if err := in.close(ctx); err != nil {
			d.log.Warn("closing previous adapter", "err", err)
		}
		in = nil
	}
	if in == nil {
		if in, err = d.start(ctx, p); err != nil {
			return err
		}
		d.setInstance(in)
		d.log.Info("adapter up", "interface", in.name, "mtu", in.mtu, "mode", d.opts.Mode)
	}
	dnsWarning, err := in.apply(ctx, d, p)
	if dnsWarning != "" {
		warnings = append(warnings, dnsWarning)
	}
	return err
}

// start creates the adapter and the layers on top of it.
func (d *DataPlane) start(ctx context.Context, p plan) (*instance, error) {
	if err := d.opts.Netif.CleanupStale(ctx); err != nil {
		d.log.Warn("cleaning up after an earlier run", "err", err)
	}
	var jool nat64.Backend
	if d.opts.Mode == ModeJool {
		var err error
		if jool, err = nat64.NewJool(p.name, d.opts.Log); err != nil {
			return nil, err
		}
	}
	dev, err := d.opts.Netif.Create(ctx, p.name, p.netif.MTU)
	if err != nil {
		return nil, err
	}
	stack, err := nat64.NewNetstack(dev.TUN(), nat64.Options{Log: d.opts.Log, Dialer: d.opts.Dialer, KernelNAT64: jool != nil})
	if err != nil {
		dev.TUN().Close()
		return nil, err
	}
	return &instance{name: p.name, mtu: p.netif.MTU, dev: dev, stack: stack, jool: jool, tunnel: tunnel.New(stack, d.opts.Log)}, nil
}

func (in *instance) apply(ctx context.Context, d *DataPlane, p plan) (dnsWarning string, err error) {
	if err := in.stack.Configure(ctx, p.nat64); err != nil {
		return "", err
	}
	if err := in.dev.Configure(ctx, p.netif); err != nil {
		return "", err
	}
	if in.jool != nil {
		if err := in.jool.Configure(ctx, p.nat64); err != nil {
			return "", err
		}
	}
	// DNS comes before the tunnel's result is judged: an unresolvable peer
	// endpoint must not leave the other services without names.
	dnsWarning, dnsErr := in.applyDNS(ctx, d)
	return dnsWarning, errors.Join(in.tunnel.Apply(ctx, p.tunnel), dnsErr)
}

// applyDNS serves the zone on the userspace stack's own address and points the
// host's split DNS there. No host port is used, so nothing on port 53 can
// conflict with it.
func (in *instance) applyDNS(ctx context.Context, d *DataPlane) (warning string, err error) {
	addr := in.stack.ServiceAddr()
	if in.dnsAddr != addr {
		pc, err := in.stack.ListenUDP(dnsPort)
		if err != nil {
			return "", err
		}
		l, err := in.stack.ListenTCP(dnsPort)
		if err != nil {
			pc.Close()
			return "", err
		}
		if err := d.dns.Serve(pc, l); err != nil {
			pc.Close()
			l.Close()
			return "", err
		}
		in.dnsAddr = addr
	}
	if in.hostDNSSet == addr {
		return "", nil
	}
	err = in.dev.ConfigureDNS(ctx, netif.DNSConfig{Domain: d.opts.Domain, Servers: []netip.AddrPort{netip.AddrPortFrom(addr, dnsPort)}})
	if errors.Is(err, netif.ErrDNSUnavailable) {
		// Mesh traffic works without it. The next reconcile tries again.
		d.log.Debug("split DNS unavailable", "err", err)
		return fmt.Sprintf("split DNS is unavailable (is systemd-resolved running?); send %s queries to %s yourself", d.opts.Domain, addr), nil
	}
	if err != nil {
		return "", err
	}
	in.hostDNSSet = addr
	return "", nil
}

func (in *instance) dead() bool {
	select {
	case <-in.stack.Done():
		return true
	default:
		return false
	}
}

// close undoes everything, continuing past errors. Split DNS goes first, while
// the adapter it refers to still exists.
func (in *instance) close(ctx context.Context) error {
	errs := []error{in.dev.CleanupDNS(ctx)}
	if in.jool != nil {
		errs = append(errs, in.jool.Close())
	}
	in.tunnel.Close() // also closes the stack and, through it, the adapter
	return errors.Join(append(errs, in.stack.Close())...)
}

func (d *DataPlane) listenHostDNS() error {
	if d.opts.DNSListen == "" || d.listening {
		return nil
	}
	if err := d.dns.Listen(d.opts.DNSListen); err != nil {
		return err
	}
	d.listening = true
	return nil
}

// ProbePeer measures the round trip to a peer's mesh address in milliseconds,
// by ICMPv6 echo or, failing that, a TCP handshake or refusal. peerULA may be
// an address or a site's subnet.
func (d *DataPlane) ProbePeer(ctx context.Context, peerULA string) (float64, error) {
	addr, err := probeTarget(peerULA)
	if err != nil {
		return 0, err
	}
	if d.opts.Mode == ModeMock {
		return d.probeMock(addr)
	}
	in := d.instance()
	if in == nil {
		return 0, errNotConfigured
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	pingCtx, cancelPing := context.WithTimeout(ctx, pingTimeout)
	rtt, pingErr := in.stack.Ping(pingCtx, addr)
	cancelPing()
	if pingErr == nil {
		return milliseconds(rtt), nil
	}
	start := time.Now()
	conn, tcpErr := in.stack.DialMesh(ctx, "tcp", netip.AddrPortFrom(addr, probePort))
	rtt = time.Since(start)
	if tcpErr == nil {
		conn.Close()
		return milliseconds(rtt), nil
	}
	// gVisor reports a reset in answer to our SYN as "connection was refused".
	if strings.Contains(tcpErr.Error(), "refused") {
		return milliseconds(rtt), nil
	}
	return 0, fmt.Errorf("dataplane: peer %s unreachable: %w", addr, pingErr)
}

func milliseconds(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func probeTarget(s string) (netip.Addr, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr() == p.Masked().Addr() {
			return p.Addr().Next(), nil
		}
		return p.Addr(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is6() || !a.IsPrivate() {
		return netip.Addr{}, fmt.Errorf("dataplane: %q is not a mesh address", s)
	}
	return a, nil
}

func (d *DataPlane) probeMock(addr netip.Addr) (float64, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.mock == nil {
		return 0, errNotConfigured
	}
	for _, peer := range d.mock.Peers {
		for _, a := range peer.AllowedIPs {
			if p, err := netip.ParsePrefix(a); err == nil && p.Contains(addr) {
				return mockRTT, nil
			}
		}
	}
	return 0, fmt.Errorf("dataplane: no peer owns %s", addr)
}

// HandshakeAge returns the seconds since the peer's last handshake; ok is
// false if there has been none.
func (d *DataPlane) HandshakeAge(_ context.Context, pubKey string) (seconds float64, ok bool, err error) {
	if d.opts.Mode == ModeMock {
		d.mu.RLock()
		defer d.mu.RUnlock()
		if d.mock == nil {
			return 0, false, errNotConfigured
		}
		known := slices.ContainsFunc(d.mock.Peers, func(p types.PeerSpec) bool { return pubKey != "" && p.PublicKey == pubKey })
		return 0, known, nil
	}
	in := d.instance()
	if in == nil {
		return 0, false, errNotConfigured
	}
	age, ok, err := in.tunnel.HandshakeAge(pubKey)
	return age.Seconds(), ok, err
}

// Teardown removes everything ApplyConfig set up. It is final: later calls to
// ApplyConfig fail, so a late reconcile cannot bring the adapter back.
func (d *DataPlane) Teardown(ctx context.Context) error {
	d.applyMu.Lock()
	defer d.applyMu.Unlock()
	d.mu.Lock()
	in, wasClosed := d.live, d.closed
	d.live, d.mock, d.closed = nil, nil, true
	d.mu.Unlock()
	if wasClosed {
		return nil
	}
	var errs []error
	if in != nil {
		errs = append(errs, in.close(ctx))
	}
	return errors.Join(append(errs, d.dns.Close())...)
}

func (d *DataPlane) instance() *instance {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.live
}

func (d *DataPlane) setInstance(in *instance) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.live = in
}

func (d *DataPlane) isClosed() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.closed
}

// report logs problems and passes them to Options.Report. Reconciles repeat
// every few seconds, so only problems absent from the previous one are sent.
func (d *DataPlane) report(warnings []string, err error) {
	now := map[string]bool{}
	emit := func(severity types.EventSeverity, msg string) {
		now[msg] = true
		if d.reported[msg] {
			return
		}
		if severity == types.SeverityCritical {
			d.log.Error(msg)
		} else {
			d.log.Warn(msg)
		}
		if d.opts.Report != nil {
			d.opts.Report(severity, msg)
		}
	}
	for _, w := range warnings {
		emit(types.SeverityWarn, w)
	}
	if err != nil {
		emit(types.SeverityCritical, "applying configuration failed: "+err.Error())
	}
	d.reported = now
}
