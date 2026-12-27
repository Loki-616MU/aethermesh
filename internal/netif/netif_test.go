package netif

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, v := range s {
		out[i] = netip.MustParsePrefix(v)
	}
	return out
}

func TestPlanRoutes(t *testing.T) {
	got, err := PlanRoutes(prefixes("fd42:8f1c:2:64::/96", "198.18.0.0/15", "fd42:8f1c::1/32", "fd42:8f1c::/32", "198.18.3.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	if want := prefixes("198.18.0.0/15", "fd42:8f1c::/32"); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestPlanRoutesNeverCapturesHostTraffic(t *testing.T) {
	for _, s := range []string{"0.0.0.0/0", "::/0", "10.0.0.0/8", "192.168.1.0/24", "172.16.0.0/12", "198.0.0.0/8", "2001:db8::/32", "fe80::/64", "::ffff:10.0.0.0/104", "f000::/4"} {
		if got, err := PlanRoutes(prefixes(s)); err == nil {
			t.Errorf("%s accepted as %v", s, got)
		}
	}
	if _, err := PlanRoutes([]netip.Prefix{{}}); err == nil {
		t.Error("zero prefix accepted")
	}
}

func TestConfigNormalize(t *testing.T) {
	c, err := Config{Addresses: prefixes("fd42:8f1c:1:1::1/64", "fd42:8f1c:1:1::1/64", "198.19.255.254/32")}.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if c.MTU != DefaultMTU || len(c.Addresses) != 2 {
		t.Fatalf("unexpected %+v", c)
	}
	if c.Addresses[0].String() != "fd42:8f1c:1:1::1/64" {
		t.Fatalf("host bits lost: %s", c.Addresses[0])
	}
	if _, err := (Config{MTU: 1279}).Normalize(); err == nil {
		t.Error("MTU below the IPv6 minimum accepted")
	}
	if _, err := (Config{Addresses: prefixes("10.0.0.1/24")}).Normalize(); err == nil {
		t.Error("RFC1918 address accepted")
	}
}

func TestPlanNRPT(t *testing.T) {
	got, err := PlanNRPT(DNSConfig{Domain: "AetherMesh.Internal.", Servers: []netip.AddrPort{
		netip.MustParseAddrPort("[fd42:8f1c:1:1::53]:53"), netip.MustParseAddrPort("127.0.0.1:53"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := NRPTRule{ID: NRPTRuleID, Name: []string{".aethermesh.internal"}, Servers: "fd42:8f1c:1:1::53;127.0.0.1", ConfigOptions: 8, Version: 1}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for name, bad := range map[string]DNSConfig{
		"port":       {Domain: DefaultDomain, Servers: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:5353")}},
		"no servers": {Domain: DefaultDomain},
		"root zone":  {Domain: ".", Servers: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:53")}},
	} {
		if _, err := PlanNRPT(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPlanResolvectl(t *testing.T) {
	got, err := PlanResolvectl("aethermesh0", DNSConfig{Domain: DefaultDomain, Servers: []netip.AddrPort{
		netip.MustParseAddrPort("[fd42::53]:53"), netip.MustParseAddrPort("127.0.0.1:5353"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"dns", "aethermesh0", "fd42::53", "127.0.0.1:5353"}; !slices.Equal(got[0], want) {
		t.Errorf("got %v, want %v", got[0], want)
	}
	if want := []string{"domain", "aethermesh0", "~aethermesh.internal"}; !slices.Equal(got[1], want) {
		t.Errorf("got %v, want %v", got[1], want)
	}
	if _, err := PlanResolvectl("--help me", DNSConfig{Domain: DefaultDomain}); err == nil {
		t.Error("bad interface name accepted")
	}
}

func TestValidateName(t *testing.T) {
	for _, n := range []string{"wg0", "aethermesh0"} {
		if err := ValidateName(n); err != nil {
			t.Error(err)
		}
	}
	for _, n := range []string{"", "..", "a/b", "has space", "sixteen-chars-xx"} {
		if ValidateName(n) == nil {
			t.Errorf("%q accepted", n)
		}
	}
}
