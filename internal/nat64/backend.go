// Package nat64 translates between the IPv6 mesh and the IPv4 networks behind
// each site.
//
// A site's /96 prefix embeds an IPv4 address in its low 32 bits (RFC 6052), so
// two sites that both use 10.0.0.0/24 stay distinguishable by prefix. CLAT is
// the reverse aid for IPv4-only applications: each remote service also gets a
// unique synthetic address in 198.18.0.0/15.
package nat64

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// CLATRange is the address space synthetic service addresses come from.
var CLATRange = netip.MustParsePrefix("198.18.0.0/15")

// HostCLATAddr is the host's own IPv4 address on the mesh adapter: the source
// of connections to synthetic addresses, and never allocated to a service.
var HostCLATAddr = netip.MustParseAddr("198.19.255.254")

// Backend translates traffic that arrives from the mesh for the local /96.
type Backend interface {
	BackendName() string
	Configure(ctx context.Context, cfg Config) error
	Close() error
}

// Config is the desired translation state.
type Config struct {
	// LocalULA is the host's mesh address with its on-link prefix length.
	LocalULA netip.Prefix
	// LocalNAT64 is this site's /96.
	LocalNAT64 netip.Prefix
	// CLAT maps a synthetic IPv4 address to a service's NAT64 address.
	CLAT map[netip.Addr]netip.Addr
	// AllowedIPv4 limits which IPv4 destinations mesh peers can reach through
	// this site. When empty, private (RFC1918 and CGNAT) space is allowed.
	AllowedIPv4 []netip.Prefix
	// Services are this site's registered services, reachable even if outside
	// AllowedIPv4. Loopback and link-local addresses stay blocked regardless.
	Services []netip.Addr
	// Pool4 is the IPv4 source pool; only Jool uses it.
	Pool4 netip.Prefix
}

func (c Config) validate() error {
	if !c.LocalULA.IsValid() || !c.LocalULA.Addr().IsPrivate() || !c.LocalULA.Addr().Is6() || c.LocalULA.Bits() > 120 {
		return fmt.Errorf("nat64: local ULA %s must be a ULA prefix of /120 or shorter", c.LocalULA)
	}
	if err := checkPrefix(c.LocalNAT64); err != nil {
		return err
	}
	if c.LocalNAT64.Contains(c.LocalULA.Addr()) || c.LocalNAT64.Contains(ServiceAddr(c.LocalULA)) {
		return fmt.Errorf("nat64: local ULA %s lies inside NAT64 prefix %s", c.LocalULA, c.LocalNAT64)
	}
	if ServiceAddr(c.LocalULA) == c.LocalULA.Addr() {
		return fmt.Errorf("nat64: local ULA %s uses the reserved service address", c.LocalULA)
	}
	for synthetic, target := range c.CLAT {
		if !CLATRange.Contains(synthetic) || synthetic == HostCLATAddr {
			return fmt.Errorf("nat64: CLAT address %s is outside %s or reserved", synthetic, CLATRange)
		}
		if !target.Is6() || target.Is4In6() || !target.IsPrivate() {
			return fmt.Errorf("nat64: CLAT address %s maps to %s, which is not a ULA", synthetic, target)
		}
	}
	return nil
}

func checkPrefix(p netip.Prefix) error {
	if !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 96 {
		return fmt.Errorf("nat64: prefix %s must be an IPv6 /96", p)
	}
	return nil
}

// ServiceAddr is the address of AetherMesh's own userspace stack: host part
// ::53 in the local ULA prefix. It serves DNS and originates CLAT connections
// and probes, so it needs no socket or privilege on the host.
func ServiceAddr(localULA netip.Prefix) netip.Addr {
	b := localULA.Masked().Addr().As16()
	b[15] |= 0x53
	return netip.AddrFrom16(b)
}

// Synthesize embeds v4 in a /96 prefix.
func Synthesize(prefix netip.Prefix, v4 netip.Addr) (netip.Addr, error) {
	if err := checkPrefix(prefix); err != nil {
		return netip.Addr{}, err
	}
	if !v4.Is4() {
		return netip.Addr{}, fmt.Errorf("nat64: %s is not IPv4", v4)
	}
	b, low := prefix.Masked().Addr().As16(), v4.As4()
	copy(b[12:], low[:])
	return netip.AddrFrom16(b), nil
}

// Extract returns the IPv4 address embedded in v6, which must be inside prefix.
func Extract(prefix netip.Prefix, v6 netip.Addr) (netip.Addr, error) {
	if err := checkPrefix(prefix); err != nil {
		return netip.Addr{}, err
	}
	if !prefix.Contains(v6) {
		return netip.Addr{}, fmt.Errorf("nat64: %s is outside %s", v6, prefix)
	}
	b := v6.As16()
	return netip.AddrFrom4([4]byte(b[12:])), nil
}

var (
	errForbidden = errors.New("nat64: destination not permitted")

	neverAllowed = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"), // includes cloud metadata services
		netip.MustParsePrefix("224.0.0.0/3"),    // multicast, reserved, broadcast
		CLATRange,                               // would loop back into the mesh
	}
	defaultAllowed = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
	}
)

// permitted decides whether a mesh peer may reach v4 through this host.
func permitted(v4 netip.Addr, allowed []netip.Prefix, services []netip.Addr) bool {
	contains := func(p netip.Prefix) bool { return p.Contains(v4) }
	if !v4.Is4() || slices.ContainsFunc(neverAllowed, contains) {
		return false
	}
	if slices.Contains(services, v4) {
		return true
	}
	if len(allowed) == 0 {
		allowed = defaultAllowed
	}
	return slices.ContainsFunc(allowed, contains)
}
