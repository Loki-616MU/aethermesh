package dataplane

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/tun"
	wgnetstack "golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/Loki-616MU/aethermesh/internal/nat64"
	"github.com/Loki-616MU/aethermesh/internal/netif"
	"github.com/Loki-616MU/aethermesh/internal/tunnel"
	"github.com/Loki-616MU/aethermesh/internal/types"
)

// fakeHost is a netif.Manager whose adapter leads to a userspace stack that
// plays the host OS.
type fakeHost struct {
	addr netip.Addr

	mu       sync.Mutex
	net      *wgnetstack.Net
	tun      tun.Device
	creates  int
	cfg      netif.Config
	dns      netif.DNSConfig
	cleanups int
	fail     error
	dnsErr   error
}

func (h *fakeHost) CleanupStale(context.Context) error { return nil }

func (h *fakeHost) Create(_ context.Context, name string, mtu int) (netif.Device, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fail != nil {
		return nil, h.fail
	}
	dev, host, err := wgnetstack.CreateNetTUN([]netip.Addr{h.addr, nat64.HostCLATAddr}, nil, mtu)
	if err != nil {
		return nil, err
	}
	h.net, h.tun = host, &closeOnceTUN{Device: dev}
	h.creates++
	return &fakeDevice{h, h.tun, name}, nil
}

// closeOnceTUN tolerates a second Close, as the real adapters do.
type closeOnceTUN struct {
	tun.Device
	once sync.Once
}

func (c *closeOnceTUN) Close() (err error) {
	c.once.Do(func() { err = c.Device.Close() })
	return err
}

type fakeDevice struct {
	h    *fakeHost
	tun  tun.Device
	name string
}

func (f *fakeDevice) TUN() tun.Device { return f.tun }
func (f *fakeDevice) Name() string    { return f.name }
func (f *fakeDevice) Configure(_ context.Context, c netif.Config) error {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	f.h.cfg = c
	return nil
}
func (f *fakeDevice) ConfigureDNS(_ context.Context, c netif.DNSConfig) error {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	if f.h.dnsErr != nil {
		return f.h.dnsErr
	}
	f.h.dns = c
	return nil
}
func (f *fakeDevice) CleanupDNS(context.Context) error {
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	f.h.cleanups++
	return nil
}

type dialerFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// lan makes 10.0.0.5:80 lead to a server that announces the given name.
func lan(t *testing.T, name string) nat64.Dialer {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, name)
			c.Close()
		}
	}()
	return dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp4" || address != "10.0.0.5:80" {
			return nil, errors.New("refused")
		}
		return (&net.Dialer{}).DialContext(ctx, network, l.Addr().String())
	})
}

func freePort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

type node struct {
	index     int
	port      int
	priv, pub string
}

func newNode(t *testing.T, index int) node {
	t.Helper()
	priv, pub, err := tunnel.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return node{index, freePort(t), priv, pub}
}

func (n node) gateway() string { return fmt.Sprintf("fd42:8f1c:%x:1::1", n.index) }

// config mirrors store.BuildDataPlaneConfig.
func (n node) config(services []types.ServiceRecord, peers ...node) types.DataPlaneConfig {
	cfg := types.DataPlaneConfig{
		LocalSiteID: fmt.Sprint(n.index), InterfaceName: "aethermesh0", ListenPort: n.port, MTU: 1400,
		LocalULA: n.gateway() + "/64", MeshULA: "fd42:8f1c::/32", LocalNAT64: fmt.Sprintf("fd42:8f1c:%x:64::/96", n.index),
		PrivateKey: n.priv, Services: services,
	}
	for _, p := range peers {
		cfg.Peers = append(cfg.Peers, types.PeerSpec{
			SiteID: fmt.Sprint(p.index), PublicKey: p.pub, Endpoint: fmt.Sprintf("127.0.0.1:%d", p.port), PersistentKeepalive: 15,
			AllowedIPs: []string{fmt.Sprintf("fd42:8f1c:%x:1::/64", p.index), fmt.Sprintf("fd42:8f1c:%x:64::/96", p.index)},
		})
	}
	return cfg
}

func service(id int64, site int, clat string) types.ServiceRecord {
	return types.ServiceRecord{
		ID: id, FQDN: fmt.Sprintf("web%d.aethermesh.internal", site), SiteID: fmt.Sprint(site), LocalIPv4: "10.0.0.5", Port: 80,
		NAT64IPv6: fmt.Sprintf("fd42:8f1c:%x:64::a00:5", site), CLATIPv4: clat,
	}
}

func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// lookup asks the server the host's split DNS was pointed at.
func (h *fakeHost) lookup(t *testing.T, name string, qtype uint16) string {
	t.Helper()
	if len(h.dns.Servers) != 1 {
		t.Fatalf("split DNS servers: %v", h.dns.Servers)
	}
	c, err := h.net.DialUDPAddrPort(netip.AddrPort{}, h.dns.Servers[0])
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	resp, _, err := (&dns.Client{}).ExchangeWithConn(new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype), &dns.Conn{Conn: c})
	if err != nil {
		t.Fatalf("lookup %s: %v", name, err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("lookup %s: %v", name, resp)
	}
	fields := strings.Fields(resp.Answer[0].String())
	return fields[len(fields)-1]
}

func (h *fakeHost) get(t *testing.T, ip string) string {
	t.Helper()
	c, err := h.net.DialContextTCPAddrPort(testCtx(t), netip.AddrPortFrom(netip.MustParseAddr(ip), 80))
	if err != nil {
		t.Fatalf("dial %s: %v", ip, err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestEndToEnd runs two full nodes, with real WireGuard between them, whose
// sites both contain 10.0.0.5.
func TestEndToEnd(t *testing.T) {
	n1, n2 := newNode(t, 1), newNode(t, 2)
	services := []types.ServiceRecord{service(1, 1, "198.18.0.1"), service(2, 2, "198.18.1.1")}
	h1 := &fakeHost{addr: netip.MustParseAddr(n1.gateway())}
	h2 := &fakeHost{addr: netip.MustParseAddr(n2.gateway())}
	start := func(h *fakeHost, d nat64.Dialer, cfg types.DataPlaneConfig) *DataPlane {
		dp, err := New(Options{Netif: h, Dialer: d})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { dp.Teardown(context.Background()) })
		if err := dp.ApplyConfig(testCtx(t), cfg); err != nil {
			t.Fatal(err)
		}
		return dp
	}
	cfg1 := n1.config(services, n2)
	dp1 := start(h1, lan(t, "site1"), cfg1)
	start(h2, lan(t, "site2"), n2.config(services, n1))

	if rtt, err := dp1.ProbePeer(testCtx(t), n2.gateway()); err != nil || rtt <= 0 {
		t.Fatalf("probe: %v ms, %v", rtt, err)
	}
	if age, ok, err := dp1.HandshakeAge(testCtx(t), n2.pub); err != nil || !ok || age > 10 {
		t.Fatalf("handshake: %v %v %v", age, ok, err)
	}
	for site, want := range map[int]string{1: "site1", 2: "site2"} {
		name := fmt.Sprintf("web%d.aethermesh.internal", site)
		for _, qtype := range []uint16{dns.TypeAAAA, dns.TypeA} {
			if got := h1.get(t, h1.lookup(t, name, qtype)); got != want {
				t.Errorf("%s via %s: reached %q", name, dns.TypeToString[qtype], got)
			}
		}
	}
	if len(h1.cfg.Routes) != 2 || h1.cfg.MTU != 1400 {
		t.Errorf("adapter config %+v", h1.cfg)
	}

	// An identical reconcile must not rebuild anything.
	if err := dp1.ApplyConfig(testCtx(t), cfg1); err != nil || h1.creates != 1 {
		t.Fatalf("re-apply: err %v, %d adapters created", err, h1.creates)
	}

	// If the adapter disappears, the next reconcile repairs the node.
	h1.tun.Close()
	deadline := time.Now().Add(5 * time.Second)
	for !dp1.instance().dead() {
		if time.Now().After(deadline) {
			t.Fatal("lost adapter not noticed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := dp1.ApplyConfig(testCtx(t), cfg1); err != nil {
		t.Fatal(err)
	}
	if h1.creates != 2 {
		t.Fatalf("%d adapters created", h1.creates)
	}
	if got := h1.get(t, h1.lookup(t, "web2.aethermesh.internal", dns.TypeA)); got != "site2" {
		t.Errorf("after rebuild: reached %q", got)
	}

	cleanups := h1.cleanups
	if err := dp1.Teardown(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	if h1.cleanups != cleanups+1 {
		t.Error("split DNS not cleaned up")
	}
	if err := dp1.Teardown(testCtx(t)); err != nil {
		t.Errorf("second teardown: %v", err)
	}
	if err := dp1.ApplyConfig(testCtx(t), cfg1); !errors.Is(err, ErrClosed) {
		t.Errorf("apply after teardown: %v", err)
	}
	if _, err := dp1.ProbePeer(testCtx(t), n2.gateway()); err == nil {
		t.Error("probe succeeded after teardown")
	}
}

func TestPlanSkipsOnlyBrokenEntries(t *testing.T) {
	n1, n2, n3 := newNode(t, 1), newNode(t, 2), newNode(t, 3)
	cfg := n1.config(nil, n2, n3)
	badKey, noKey, hijack, ipv4 := cfg.Peers[1], cfg.Peers[1], cfg.Peers[1], cfg.Peers[1]
	badKey.PublicKey = "nonsense"
	noKey.PublicKey = ""
	hijack.AllowedIPs = []string{"fd42:8f1c:1:64::/96"} // this site's own prefix
	ipv4.AllowedIPs = []string{"10.0.0.0/24"}
	cfg.Peers = append(cfg.Peers, badKey, noKey, hijack, ipv4)
	wrong := service(9, 3, "")
	wrong.FQDN, wrong.LocalIPv4 = "wrong.aethermesh.internal", "10.0.0.6"
	// Listed newest first: the older service must keep the shared address.
	cfg.Services = []types.ServiceRecord{service(2, 2, "198.18.0.1"), service(1, 1, "198.18.0.1"), wrong}

	d, err := New(Options{Netif: &fakeHost{}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := d.makePlan(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.tunnel.Peers) != 2 {
		t.Errorf("kept %d peers, want 2", len(p.tunnel.Peers))
	}
	if len(p.skipped) != 5 { // three peers, one service, one CLAT address
		t.Errorf("skipped %d:\n%s", len(p.skipped), strings.Join(p.skipped, "\n"))
	}
	if got := p.nat64.CLAT[netip.MustParseAddr("198.18.0.1")]; got.String() != "fd42:8f1c:1:64::a00:5" {
		t.Errorf("shared CLAT address maps to %s", got)
	}
	if i := slices.IndexFunc(p.services, func(s types.ServiceRecord) bool { return s.SiteID == "2" }); i < 0 || p.services[i].CLATIPv4 != "" {
		t.Errorf("site 2's service should remain, without CLAT: %+v", p.services)
	}

	for name, mutate := range map[string]func(*types.DataPlaneConfig){
		"interface": func(c *types.DataPlaneConfig) { c.InterfaceName = "bad/name" },
		"ula":       func(c *types.DataPlaneConfig) { c.LocalULA = "10.0.0.1/8" },
		"mesh":      func(c *types.DataPlaneConfig) { c.MeshULA = "::/0" },
		"nat64":     func(c *types.DataPlaneConfig) { c.LocalNAT64 = "" },
		"mtu":       func(c *types.DataPlaneConfig) { c.MTU = 500 },
	} {
		c := n1.config(nil)
		mutate(&c)
		if _, err := d.makePlan(c); err == nil {
			t.Errorf("bad %s accepted", name)
		}
	}
}

func TestReportOnlyNewProblems(t *testing.T) {
	var got []string
	h := &fakeHost{fail: errors.New("no permission")}
	d, err := New(Options{Netif: h, Report: func(s types.EventSeverity, m string) { got = append(got, string(s)+" "+m) }})
	if err != nil {
		t.Fatal(err)
	}
	cfg := newNode(t, 1).config(nil)
	for range 3 {
		if err := d.ApplyConfig(testCtx(t), cfg); err == nil {
			t.Fatal("no error")
		}
	}
	if len(got) != 1 || !strings.HasPrefix(got[0], "CRITICAL") || !strings.Contains(got[0], "no permission") {
		t.Errorf("reported %q", got)
	}
}

func TestMissingSplitDNSIsOnlyAWarning(t *testing.T) {
	var got []string
	n := newNode(t, 1)
	h := &fakeHost{addr: netip.MustParseAddr(n.gateway()), dnsErr: fmt.Errorf("%w: no bus", netif.ErrDNSUnavailable)}
	d, err := New(Options{Netif: h, Report: func(s types.EventSeverity, m string) { got = append(got, string(s)) }})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := d.ApplyConfig(testCtx(t), n.config(nil)); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(got, []string{"WARN"}) {
		t.Errorf("reported %q", got)
	}
	h.dnsErr = nil // systemd-resolved came up later
	if err := d.ApplyConfig(testCtx(t), n.config(nil)); err != nil || len(h.dns.Servers) != 1 {
		t.Errorf("not retried: %v, %v", h.dns, err)
	}
	if err := d.Teardown(testCtx(t)); err != nil {
		t.Error(err)
	}
}

func TestMock(t *testing.T) {
	n1, n2 := newNode(t, 1), newNode(t, 2)
	d, err := New(Options{Mode: ModeMock, Netif: &fakeHost{fail: errors.New("mock mode touched the host")}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCtx(t)
	if _, err := d.ProbePeer(ctx, n2.gateway()); err == nil {
		t.Error("probe succeeded before any config")
	}
	if err := d.ApplyConfig(ctx, n1.config(nil, n2)); err != nil {
		t.Fatal(err)
	}
	if rtt, err := d.ProbePeer(ctx, n2.gateway()); err != nil || rtt != mockRTT {
		t.Errorf("probe: %v, %v", rtt, err)
	}
	if _, err := d.ProbePeer(ctx, "fd42:8f1c:9:1::1"); err == nil {
		t.Error("unknown peer is healthy")
	}
	if _, ok, err := d.HandshakeAge(ctx, n2.pub); !ok || err != nil {
		t.Errorf("handshake: %v %v", ok, err)
	}
	bad := n1.config(nil)
	bad.LocalNAT64 = "nonsense"
	if d.ApplyConfig(ctx, bad) == nil {
		t.Error("mock accepted an invalid config")
	}
	if err := d.Teardown(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestProbeTarget(t *testing.T) {
	for in, want := range map[string]string{
		"fd42:8f1c:2:1::1": "fd42:8f1c:2:1::1", "fd42:8f1c:2:1::/64": "fd42:8f1c:2:1::1", "fd42:8f1c:2:1::7/64": "fd42:8f1c:2:1::7",
	} {
		if got, err := probeTarget(in); err != nil || got.String() != want {
			t.Errorf("%s: %s, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "10.0.0.1", "2001:db8::1", "junk"} {
		if _, err := probeTarget(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}
