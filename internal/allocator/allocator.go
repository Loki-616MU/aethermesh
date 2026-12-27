package allocator

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const DefaultMeshPrefix = "fd42:8f1c::/32"

type Allocation struct {
	SitePrefix  netip.Prefix
	ULAPrefix   netip.Prefix
	NAT64Prefix netip.Prefix
	Gateway     netip.Prefix
}

func Allocate(siteIndex int) (Allocation, error) {
	if siteIndex < 1 || siteIndex > 65534 {
		return Allocation{}, fmt.Errorf("site index out of range")
	}
	h := fmt.Sprintf("%04x", siteIndex)
	p := func(s string) netip.Prefix { return netip.MustParsePrefix(s) }
	return Allocation{p("fd42:8f1c:" + h + "::/48"), p("fd42:8f1c:" + h + ":0001::/64"), p("fd42:8f1c:" + h + ":0064::/96"), p("fd42:8f1c:" + h + ":0001::1/64")}, nil
}
func SiteULA(siteIndex int) (netip.Prefix, error) { a, e := Allocate(siteIndex); return a.ULAPrefix, e }
func SiteNAT64(siteIndex int) (netip.Prefix, error) {
	a, e := Allocate(siteIndex)
	return a.NAT64Prefix, e
}
func SynthesizeNAT64(nat64Prefix, ipv4 string) (netip.Addr, error) {
	p, e := netip.ParsePrefix(nat64Prefix)
	if e != nil {
		return netip.Addr{}, e
	}
	v, e := netip.ParseAddr(ipv4)
	if e != nil || !v.Is4() {
		return netip.Addr{}, fmt.Errorf("invalid IPv4 address")
	}
	if p.Bits() != 96 || !p.Addr().Is6() {
		return netip.Addr{}, fmt.Errorf("NAT64 prefix must be IPv6 /96")
	}
	b := p.Masked().Addr().As16()
	v4 := v.As4()
	copy(b[12:], v4[:])
	return netip.AddrFrom16(b), nil
}
func ExtractIPv4FromNAT64(nat64Prefix string, ipv6 netip.Addr) (netip.Addr, error) {
	p, e := netip.ParsePrefix(nat64Prefix)
	if e != nil {
		return netip.Addr{}, e
	}
	if p.Bits() != 96 || !ipv6.Is6() || !p.Contains(ipv6) {
		return netip.Addr{}, fmt.Errorf("IPv6 address outside NAT64 /96")
	}
	b := ipv6.As16()
	var v [4]byte
	copy(v[:], b[12:])
	return netip.AddrFrom4(v), nil
}
func AllocateCLAT(siteIndex, host int) (netip.Addr, error) {
	if siteIndex < 1 || siteIndex > 512 || host < 1 || host > 254 {
		return netip.Addr{}, fmt.Errorf("CLAT index/host out of range")
	}
	n := siteIndex - 1
	return netip.ParseAddr(fmt.Sprintf("198.%d.%d.%d", 18+n/256, n%256, host))
}
func ParseSiteIndex(prefix netip.Prefix) (int, error) {
	parts := strings.Split(prefix.Addr().String(), ":")
	if len(parts) < 3 {
		return 0, fmt.Errorf("invalid prefix")
	}
	v, e := strconv.ParseUint(parts[2], 16, 16)
	return int(v), e
}
