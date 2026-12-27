package tunnel

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/Loki-616MU/aethermesh/internal/types"
)

func newKey(t *testing.T) (private, public string) {
	t.Helper()
	private, public, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return private, public
}

func TestParseAllowedIPs(t *testing.T) {
	got, err := ParseAllowedIPs([]string{"fd42:8f1c:2:64::/96", "fd42:8f1c:2:1::1/64", "fd42:8f1c:2:1::/64"})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[fd42:8f1c:2:1::/64 fd42:8f1c:2:64::/96]" {
		t.Fatalf("got %v", got)
	}
	for _, bad := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.1.0/24", "0.0.0.0/0", "::ffff:10.0.0.0/104", "::/0", "2001:db8::/32", "fd42::1", "junk"} {
		if _, err := ParseAllowedIPs([]string{"fd42:8f1c:2:1::/64", bad}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, err := ParseAllowedIPs(nil); err == nil {
		t.Error("empty list accepted")
	}
}

func TestParseRejectsAmbiguousPeers(t *testing.T) {
	priv, _ := newKey(t)
	_, a := newKey(t)
	_, b := newKey(t)
	overlap := Config{PrivateKey: priv, Peers: []types.PeerSpec{
		{SiteID: "a", PublicKey: a, AllowedIPs: []string{"fd42:8f1c:2::/48"}},
		{SiteID: "b", PublicKey: b, AllowedIPs: []string{"fd42:8f1c:2:64::/96"}},
	}}
	if _, err := parse(overlap); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Errorf("overlap: got %v", err)
	}
	overlap.Peers[1] = types.PeerSpec{SiteID: "b", PublicKey: a, AllowedIPs: []string{"fd42:8f1c:3::/48"}}
	if _, err := parse(overlap); err == nil {
		t.Error("duplicate key accepted")
	}
	for _, ep := range []string{"nohost", ":51820", "h:0", "h:99999", "a\nremove=true:1"} {
		if ValidatePeer(types.PeerSpec{PublicKey: a, Endpoint: ep, AllowedIPs: []string{"fd42::/48"}}) == nil {
			t.Errorf("endpoint %q accepted", ep)
		}
	}
}

func TestRenderUAPISendsOnlyChanges(t *testing.T) {
	priv, _ := newKey(t)
	_, a := newKey(t)
	_, b := newKey(t)
	cfg := Config{PrivateKey: priv, ListenPort: 51820, Peers: []types.PeerSpec{
		{SiteID: "a", PublicKey: a, Endpoint: "192.0.2.1:51820", AllowedIPs: []string{"fd42:8f1c:2::/48"}, PersistentKeepalive: 15},
		{SiteID: "b", PublicKey: b, AllowedIPs: []string{"fd42:8f1c:3::/48"}},
	}}
	mustParse := func() desired {
		d, err := parse(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for k, p := range d.peers {
			p.endpoint = p.configured
			d.peers[k] = p
		}
		return d
	}
	first := mustParse()
	full := renderUAPI(desired{}, first)
	for _, want := range []string{"private_key=", "listen_port=51820\n", "replace_peers=true\n", "endpoint=192.0.2.1:51820\n", "allowed_ip=fd42:8f1c:2::/48\n", "persistent_keepalive_interval=15\n"} {
		if !strings.Contains(full, want) {
			t.Errorf("full config lacks %q:\n%s", want, full)
		}
	}
	if got := renderUAPI(first, mustParse()); got != "" {
		t.Errorf("unchanged config produced %q", got)
	}
	cfg.Peers = cfg.Peers[:1]
	cfg.Peers[0].AllowedIPs = []string{"fd42:8f1c:4::/48"}
	got := renderUAPI(first, mustParse())
	raw, _ := base64.StdEncoding.DecodeString(b)
	if !strings.Contains(got, "public_key="+hex.EncodeToString(raw)+"\nremove=true\n") {
		t.Errorf("removed peer not removed:\n%s", got)
	}
	if strings.Contains(got, "endpoint=") || strings.Contains(got, "private_key=") || !strings.Contains(got, "replace_allowed_ips=true\nallowed_ip=fd42:8f1c:4::/48\n") {
		t.Errorf("unexpected diff:\n%s", got)
	}
}

func TestParseStats(t *testing.T) {
	stats, err := parseStats("listen_port=1\npublic_key=" + strings.Repeat("01", 32) +
		"\nendpoint=192.0.2.1:5\nlast_handshake_time_sec=100\nlast_handshake_time_nsec=5\nrx_bytes=7\ntx_bytes=9\nallowed_ip=fd42::/48\npublic_key=" +
		strings.Repeat("02", 32) + "\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 2 || !stats[0].LastHandshake.Equal(time.Unix(100, 5)) || stats[0].RxBytes != 7 || stats[0].TxBytes != 9 || len(stats[0].AllowedIPs) != 1 {
		t.Fatalf("got %+v", stats)
	}
	if !stats[1].LastHandshake.IsZero() {
		t.Error("missing handshake reported as completed")
	}
	if _, err := parseStats("public_key=" + strings.Repeat("01", 32) + "\nrx_bytes=x\n"); err == nil {
		t.Error("malformed counter accepted")
	}
}

func TestLoadOrCreateKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "private.key")
	first, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := LoadOrCreateKey(path); err != nil || second != first {
		t.Fatalf("reload: %q, %v", second, err)
	}
	if st, _ := os.Stat(path); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	if err := os.WriteFile(path, []byte("secret-garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(path); err == nil {
		t.Error("corrupt key silently replaced")
	} else if strings.Contains(err.Error(), "secret-garbage") {
		t.Error("error leaks key file content")
	}
}

func TestRenderConfig(t *testing.T) {
	priv, _ := newKey(t)
	_, pub := newKey(t)
	cfg := Config{PrivateKey: priv, ListenPort: 51820, Peers: []types.PeerSpec{{SiteID: "b\nPostUp = evil", PublicKey: pub, Endpoint: "192.0.2.1:51820", AllowedIPs: []string{"fd42:8f1c:2::/48"}, PersistentKeepalive: 15}}}
	text, err := RenderConfig(cfg, []netip.Prefix{netip.MustParsePrefix("fd42:8f1c:1:1::1/64")}, 1400, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, priv) || strings.Contains(text, "\nPostUp") {
		t.Fatalf("unsafe output:\n%s", text)
	}
	for _, want := range []string{"Address = fd42:8f1c:1:1::1/64\n", "MTU = 1400\n", "PublicKey = " + pub, "AllowedIPs = fd42:8f1c:2::/48\n", "PersistentKeepalive = 15\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks %q:\n%s", want, text)
		}
	}
	if text, _ = RenderConfig(cfg, nil, 0, true); !strings.Contains(text, priv) {
		t.Error("private key missing when requested")
	}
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

// TestHandshake runs two real devices over loopback UDP.
func TestHandshake(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	privA, pubA := newKey(t)
	privB, pubB := newKey(t)
	portA, portB := freePort(t), freePort(t)
	tunA, tunB := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	a, b := New(tunA.TUN(), log), New(tunB.TUN(), log)
	defer a.Close()
	defer b.Close()

	cfgA := Config{PrivateKey: privA, ListenPort: portA, Peers: []types.PeerSpec{{SiteID: "b", PublicKey: pubB, Endpoint: fmt.Sprintf("127.0.0.1:%d", portB), AllowedIPs: []string{"fd42:8f1c:2::/48"}}}}
	cfgB := Config{PrivateKey: privB, ListenPort: portB, Peers: []types.PeerSpec{{SiteID: "a", PublicKey: pubA, AllowedIPs: []string{"fd42:8f1c:1::/48"}}}}
	for range 2 { // the second Apply must be harmless
		if err := a.Apply(context.Background(), cfgA); err != nil {
			t.Fatal(err)
		}
		if err := b.Apply(context.Background(), cfgB); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, err := a.HandshakeAge(pubB); ok || err != nil {
		t.Fatalf("before traffic: ok=%v err=%v", ok, err)
	}
	ping := make([]byte, 48) // IPv6 header, next header 59 (none), 8 bytes of payload
	ping[0], ping[5], ping[6], ping[7] = 6<<4, 8, 59, 64
	src, dst := netip.MustParseAddr("fd42:8f1c:1::1").As16(), netip.MustParseAddr("fd42:8f1c:2::1").As16()
	copy(ping[8:], src[:])
	copy(ping[24:], dst[:])
	tunA.Outbound <- ping
	select {
	case got := <-tunB.Inbound:
		if string(got) != string(ping) {
			t.Error("packet changed in transit")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("packet did not arrive")
	}
	age, ok, err := a.HandshakeAge(pubB)
	if err != nil || !ok || age > 5*time.Second {
		t.Fatalf("age=%v ok=%v err=%v", age, ok, err)
	}
	a.Close()
	a.Close()
	if _, err := a.Stats(); err == nil {
		t.Error("Stats succeeded after Close")
	}
}
