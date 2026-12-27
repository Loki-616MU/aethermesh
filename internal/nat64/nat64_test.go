package nat64

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	wgnetstack "golang.zx2c4.com/wireguard/tun/netstack"
)

// testConfig is site n of the mesh, numbered the way the allocator does it.
func testConfig(n string) Config {
	return Config{
		LocalULA:   netip.MustParsePrefix("fd42:8f1c:" + n + ":1::1/64"),
		LocalNAT64: netip.MustParsePrefix("fd42:8f1c:" + n + ":64::/96"),
	}
}

func TestSynthesizeExtract(t *testing.T) {
	prefix := netip.MustParsePrefix("fd42:8f1c:2:64::/96")
	v4 := netip.MustParseAddr("192.168.1.10")
	v6, err := Synthesize(prefix, v4)
	if err != nil {
		t.Fatal(err)
	}
	if v6.String() != "fd42:8f1c:2:64::c0a8:10a" {
		t.Fatalf("got %s", v6)
	}
	if back, err := Extract(prefix, v6); err != nil || back != v4 {
		t.Fatalf("got %s, %v", back, err)
	}
	if _, err := Extract(netip.MustParsePrefix("fd42:8f1c:3:64::/96"), v6); err == nil {
		t.Error("address from another site accepted")
	}
	if _, err := Synthesize(netip.MustParsePrefix("fd42::/64"), v4); err == nil {
		t.Error("/64 accepted")
	}
	if _, err := Synthesize(prefix, v6); err == nil {
		t.Error("IPv6 accepted as IPv4")
	}
}

func TestPermitted(t *testing.T) {
	site := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("0.0.0.0/0")}
	never := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("8.8.8.8")}
	for _, a := range []string{"127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1"} {
		if permitted(netip.MustParseAddr(a), site, never) {
			t.Errorf("%s allowed", a)
		}
	}
	if !permitted(netip.MustParseAddr("10.1.2.3"), site[:1], nil) || permitted(netip.MustParseAddr("10.2.0.1"), site[:1], nil) {
		t.Error("site CIDR not enforced")
	}
	if !permitted(netip.MustParseAddr("192.168.1.1"), nil, nil) || permitted(netip.MustParseAddr("8.8.8.8"), nil, nil) {
		t.Error("default policy is not private-only")
	}
	if !permitted(netip.MustParseAddr("8.8.8.8"), site[:1], never) {
		t.Error("registered service blocked")
	}
}

func packet(dst string, proto, icmpType byte) []byte {
	d := netip.MustParseAddr(dst)
	if d.Is4() {
		p := make([]byte, 28)
		p[0], p[9], p[20] = 0x45, proto, icmpType
		copy(p[16:], d.AsSlice())
		return p
	}
	p := make([]byte, 48)
	p[0], p[6], p[40] = 0x60, proto, icmpType
	copy(p[24:], d.AsSlice())
	return p
}

func TestSteering(t *testing.T) {
	cfg := testConfig("1")
	s := &state{cfg: cfg, service: ServiceAddr(cfg.LocalULA)}
	const tcp = 6
	host := map[string]struct {
		pkt  []byte
		want verdict
	}{
		"clat":              {packet("198.18.0.1", tcp, 0), toStack},
		"other ipv4":        {packet("10.0.0.1", tcp, 0), drop},
		"own nat64":         {packet("fd42:8f1c:1:64::a00:1", tcp, 0), toStack},
		"own nat64 ping":    {packet("fd42:8f1c:1:64::a00:1", 58, 128), drop},
		"remote nat64":      {packet("fd42:8f1c:2:64::a00:1", tcp, 0), toMesh},
		"remote gateway":    {packet("fd42:8f1c:2:1::1", 58, 128), toMesh},
		"service address":   {packet("fd42:8f1c:1:1::53", 17, 0), toStack},
		"multicast":         {packet("ff02::2", 58, 133), drop},
		"truncated":         {[]byte{0x60, 0}, drop},
		"empty":             {nil, drop},
		"unknown ip number": {bytes.Repeat([]byte{0x50}, 40), drop},
	}
	for name, c := range host {
		if got := s.fromHost(c.pkt); got != c.want {
			t.Errorf("fromHost %s: got %d, want %d", name, got, c.want)
		}
	}
	mesh := map[string]struct {
		pkt    []byte
		kernel bool
		want   verdict
	}{
		"nat64":             {packet("fd42:8f1c:1:64::a00:1", tcp, 0), false, toStack},
		"nat64 jool":        {packet("fd42:8f1c:1:64::a00:1", tcp, 0), true, toHost},
		"gateway tcp":       {packet("fd42:8f1c:1:1::1", tcp, 0), false, toHost},
		"gateway ping":      {packet("fd42:8f1c:1:1::1", 58, 128), false, toStack},
		"transit to site 3": {packet("fd42:8f1c:3:1::1", tcp, 0), false, drop},
		"ipv4":              {packet("10.0.0.1", tcp, 0), false, drop},
	}
	for name, c := range mesh {
		if got := s.fromMesh(c.pkt, c.kernel); got != c.want {
			t.Errorf("fromMesh %s: got %d, want %d", name, got, c.want)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	bad := map[string]func(*Config){
		"nat64 not /96":        func(c *Config) { c.LocalNAT64 = netip.MustParsePrefix("fd42:8f1c:1:64::/64") },
		"ula is ipv4":          func(c *Config) { c.LocalULA = netip.MustParsePrefix("10.0.0.1/24") },
		"ula is service addr":  func(c *Config) { c.LocalULA = netip.MustParsePrefix("fd42:8f1c:1:1::53/64") },
		"ula inside nat64":     func(c *Config) { c.LocalULA = netip.MustParsePrefix("fd42:8f1c:1:64::1/112") },
		"clat outside range":   func(c *Config) { c.CLAT = clat("10.0.0.1", "fd42:8f1c:2:64::1") },
		"clat reserved":        func(c *Config) { c.CLAT = clat(HostCLATAddr.String(), "fd42:8f1c:2:64::1") },
		"clat target not mesh": func(c *Config) { c.CLAT = clat("198.18.0.1", "2001:db8::1") },
	}
	if err := testConfig("1").validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range bad {
		c := testConfig("1")
		mutate(&c)
		if c.validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func clat(synthetic, target string) map[netip.Addr]netip.Addr {
	return map[netip.Addr]netip.Addr{netip.MustParseAddr(synthetic): netip.MustParseAddr(target)}
}

// redirect stands in for a site's LAN: it accepts only the listed addresses
// and connects each to a local test server.
type redirect map[string]string

func (r redirect) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	target, ok := r[network+" "+address]
	if !ok {
		return nil, errors.New("connection refused: " + network + " " + address)
	}
	return (&net.Dialer{}).DialContext(ctx, network, target)
}

func echoServers(t *testing.T, greeting string) (tcpAddr, udpAddr string) {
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
			go func() {
				defer c.Close()
				io.WriteString(c, greeting)
				io.Copy(c, c)
			}()
		}
	}()
	p, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := p.ReadFrom(buf)
			if err != nil {
				return
			}
			p.WriteTo(append([]byte(greeting), buf[:n]...), from)
		}
	}()
	return l.Addr().String(), p.LocalAddr().String()
}

// site is a Netstack whose "host OS" is another userspace stack.
type site struct {
	*Netstack
	host *wgnetstack.Net
}

func newSite(t *testing.T, cfg Config, d Dialer) site {
	t.Helper()
	dev, host, err := wgnetstack.CreateNetTUN([]netip.Addr{cfg.LocalULA.Addr(), HostCLATAddr}, nil, 1400)
	if err != nil {
		t.Fatal(err)
	}
	n, err := NewNetstack(dev, Options{Dialer: d})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Configure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return site{n, host}
}

// link joins two sites the way a WireGuard tunnel would, without encryption.
func link(a, b site) {
	pump := func(from, to *Netstack) {
		buf := [][]byte{make([]byte, 65535)}
		size := []int{0}
		for {
			if _, err := from.Read(buf, size, headroom); err != nil {
				return
			}
			if _, err := to.Write([][]byte{buf[0][:headroom+size[0]]}, headroom); err != nil {
				return
			}
		}
	}
	go pump(a.Netstack, b.Netstack)
	go pump(b.Netstack, a.Netstack)
}

func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// checkStream sends 256 KiB through an echo connection and compares it.
func checkStream(t *testing.T, c net.Conn, greeting string) {
	t.Helper()
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	data := make([]byte, 256<<10)
	rand.Read(data)
	go func() {
		c.Write(data)
		c.(interface{ CloseWrite() error }).CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.HasPrefix(got, []byte(greeting)) {
		t.Fatalf("reached the wrong server: %q", got[:min(len(got), 20)])
	}
	if !bytes.Equal(got[len(greeting):], data) {
		t.Fatalf("stream corrupted: got %d bytes, want %d", len(got)-len(greeting), len(data))
	}
}

func checkDatagram(t *testing.T, c net.Conn, want string, payload int) {
	t.Helper()
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	msg := bytes.Repeat([]byte("x"), payload)
	buf := make([]byte, 65535)
	for range 3 { // later datagrams must reuse the flow
		if _, err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if string(buf[:n]) != want+string(msg) {
			t.Fatalf("got %d bytes %q...", n, buf[:min(n, 20)])
		}
	}
}

// TestOverlappingSites is the core promise: two sites both own 10.0.0.5, and a
// client reaches the right one by /96 and by CLAT address.
func TestOverlappingSites(t *testing.T) {
	tcp1, _ := echoServers(t, "site1:")
	tcp2, udp2 := echoServers(t, "site2:")

	cfg1 := testConfig("1")
	cfg1.CLAT = clat("198.18.0.1", "fd42:8f1c:2:64::a00:5")
	cfg1.CLAT[netip.MustParseAddr("198.18.0.2")] = netip.MustParseAddr("fd42:8f1c:1:64::a00:5")
	s1 := newSite(t, cfg1, redirect{"tcp4 10.0.0.5:80": tcp1})
	s2 := newSite(t, testConfig("2"), redirect{"tcp4 10.0.0.5:80": tcp2, "udp4 10.0.0.5:90": udp2})
	link(s1, s2)

	for name, c := range map[string]struct{ addr, greeting string }{
		"NAT64 to remote site": {"[fd42:8f1c:2:64::a00:5]:80", "site2:"},
		"NAT64 to own site":    {"[fd42:8f1c:1:64::a00:5]:80", "site1:"},
		"CLAT to remote site":  {"198.18.0.1:80", "site2:"},
		"CLAT to own site":     {"198.18.0.2:80", "site1:"},
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := s1.host.DialContextTCPAddrPort(testCtx(t), netip.MustParseAddrPort(c.addr))
			if err != nil {
				t.Fatal(err)
			}
			checkStream(t, conn, c.greeting)
		})
	}
	for name, addr := range map[string]string{"UDP NAT64": "[fd42:8f1c:2:64::a00:5]:90", "UDP CLAT": "198.18.0.1:90"} {
		t.Run(name, func(t *testing.T) {
			conn, err := s1.host.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(addr))
			if err != nil {
				t.Fatal(err)
			}
			checkDatagram(t, conn, "site2:", 1200)
		})
	}
	for name, addr := range map[string]string{
		"refused by server":  "[fd42:8f1c:2:64::a00:5]:81",
		"loopback blocked":   "[fd42:8f1c:2:64::7f00:1]:80",
		"metadata blocked":   "[fd42:8f1c:2:64::a9fe:a9fe]:80",
		"unknown CLAT":       "198.18.0.9:80",
		"service addr no-op": "[fd42:8f1c:2:1::53]:80",
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			conn, err := s1.host.DialContextTCPAddrPort(testCtx(t), netip.MustParseAddrPort(addr))
			if err == nil {
				// CLAT and NAT64 only accept after the far side did.
				conn.Close()
				t.Fatal("connected")
			}
			if !strings.Contains(err.Error(), "refused") || time.Since(start) > 3*time.Second {
				t.Fatalf("want a prompt refusal, got %v after %v", err, time.Since(start))
			}
		})
	}
}

func TestPing(t *testing.T) {
	s1, s2 := newSite(t, testConfig("1"), nil), newSite(t, testConfig("2"), nil)
	link(s1, s2)
	if rtt, err := s1.Ping(testCtx(t), netip.MustParseAddr("fd42:8f1c:2:1::1")); err != nil || rtt <= 0 {
		t.Fatalf("rtt %v, err %v", rtt, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := s1.Ping(ctx, netip.MustParseAddr("fd42:8f1c:3:1::1")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("absent site: %v", err)
	}
}

func TestReconfigureAndClose(t *testing.T) {
	addr, _ := echoServers(t, "hi:")
	s := newSite(t, testConfig("1"), redirect{"tcp4 10.0.0.5:80": addr})
	dial := func(a string) (net.Conn, error) {
		return s.host.DialContextTCPAddrPort(testCtx(t), netip.MustParseAddrPort(a))
	}
	if c, err := dial("198.18.0.1:80"); err == nil {
		c.Close()
		t.Fatal("CLAT worked before it was configured")
	}
	cfg := testConfig("1")
	cfg.CLAT = clat("198.18.0.1", "fd42:8f1c:1:64::a00:5")
	if err := s.Configure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	c, err := dial("198.18.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	checkStream(t, c, "hi:")

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := s.Read([][]byte{make([]byte, 2000)}, []int{0}, 0); err == nil {
		t.Error("Read after Close succeeded")
	}
}
