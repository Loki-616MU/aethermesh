// Package netif creates and configures the host-facing TUN/Wintun adapter:
// addresses, MTU, routes and split DNS for the mesh domain.
//
// Everything that decides *what* to configure lives in this file as pure
// functions; the per-OS files only carry the decisions out.
package netif

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	// DefaultMTU leaves room for WireGuard's 80-byte IPv6 overhead on a 1480-byte path.
	DefaultMTU = 1400
	// MinMTU is the smallest link MTU IPv6 permits (RFC 8200).
	MinMTU = 1280
	// DefaultDomain is the mesh's private DNS zone.
	DefaultDomain = "aethermesh.internal"
)

// CLATRange is the only IPv4 space the adapter may carry (RFC 2544 benchmarking space).
var CLATRange = netip.MustParsePrefix("198.18.0.0/15")

var (
	// ErrUnsupported is returned on platforms without an adapter implementation.
	ErrUnsupported = errors.New("netif: platform not supported")
	// ErrDNSUnavailable means the host has no split-DNS mechanism we can drive.
	ErrDNSUnavailable = errors.New("netif: no supported split-DNS mechanism on this host")
)

// Config is the desired adapter state. Configure replaces earlier state.
type Config struct {
	MTU       int
	Addresses []netip.Prefix
	Routes    []netip.Prefix
}

// DNSConfig routes one domain, and nothing else, to the mesh resolver.
type DNSConfig struct {
	Domain  string
	Servers []netip.AddrPort
}

// Device is a live adapter. Closing the tun.Device removes the adapter, so
// CleanupDNS must be called first.
type Device interface {
	TUN() tun.Device
	Name() string
	Configure(ctx context.Context, cfg Config) error
	ConfigureDNS(ctx context.Context, cfg DNSConfig) error
	CleanupDNS(ctx context.Context) error
}

// Manager creates adapters and removes system state left by a crashed run.
type Manager interface {
	Create(ctx context.Context, name string, mtu int) (Device, error)
	CleanupStale(ctx context.Context) error
}

// NewManager returns the implementation for the current OS.
func NewManager() Manager { return newManager() }

// ValidateName rejects names that either Linux or Windows would refuse.
func ValidateName(name string) error {
	if name == "" || len(name) > 15 || name[0] == '-' {
		return fmt.Errorf("netif: interface name %q must be 1-15 characters", name)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("netif: invalid interface name %q", name)
	}
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.'
		if !ok {
			return fmt.Errorf("netif: interface name %q contains %q", name, r)
		}
	}
	return nil
}

// Normalize validates cfg and returns it with routes minimised.
func (c Config) Normalize() (Config, error) {
	if c.MTU == 0 {
		c.MTU = DefaultMTU
	}
	if c.MTU < MinMTU || c.MTU > 65535 {
		return Config{}, fmt.Errorf("netif: MTU %d outside %d-65535", c.MTU, MinMTU)
	}
	addrs := make([]netip.Prefix, 0, len(c.Addresses))
	for _, a := range c.Addresses {
		if err := checkMeshPrefix(a); err != nil {
			return Config{}, fmt.Errorf("address: %w", err)
		}
		if !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	routes, err := PlanRoutes(c.Routes)
	if err != nil {
		return Config{}, err
	}
	c.Addresses, c.Routes = addrs, routes
	return c, nil
}

// PlanRoutes masks, de-duplicates and sorts routes, dropping any already
// covered by a wider one.
func PlanRoutes(in []netip.Prefix) ([]netip.Prefix, error) {
	routes := make([]netip.Prefix, 0, len(in))
	for _, r := range in {
		if err := checkMeshPrefix(r); err != nil {
			return nil, fmt.Errorf("route: %w", err)
		}
		routes = append(routes, r.Masked())
	}
	slices.SortFunc(routes, func(a, b netip.Prefix) int {
		if d := a.Bits() - b.Bits(); d != 0 {
			return d
		}
		return a.Addr().Compare(b.Addr())
	})
	out := routes[:0]
	for _, r := range routes {
		if !slices.ContainsFunc(out, func(wide netip.Prefix) bool { return wide.Contains(r.Addr()) }) {
			out = append(out, r)
		}
	}
	return out, nil
}

// checkMeshPrefix keeps the adapter from ever capturing the host's own
// traffic: only ULA IPv6 and the CLAT range are allowed, so real (and possibly
// overlapping) RFC1918 networks can never be routed into the mesh.
func checkMeshPrefix(p netip.Prefix) error {
	if !p.IsValid() || p.Addr().Is4In6() {
		return fmt.Errorf("netif: invalid prefix %q", p)
	}
	if p.Addr().Is4() {
		if p.Bits() < CLATRange.Bits() || !CLATRange.Contains(p.Addr()) {
			return fmt.Errorf("netif: IPv4 prefix %s is outside CLAT range %s", p, CLATRange)
		}
		return nil
	}
	if p.Bits() < 7 || !p.Addr().IsPrivate() {
		return fmt.Errorf("netif: IPv6 prefix %s is not a ULA", p)
	}
	return nil
}

// normalizeDomain returns the lower-case domain without surrounding dots.
func normalizeDomain(domain string) (string, error) {
	d := strings.ToLower(strings.Trim(domain, "."))
	if d == "" || len(d) > 253 {
		return "", fmt.Errorf("netif: invalid DNS domain %q", domain)
	}
	for label := range strings.SplitSeq(d, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("netif: invalid DNS domain %q", domain)
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", fmt.Errorf("netif: invalid DNS domain %q", domain)
			}
		}
	}
	return d, nil
}

// NRPTRuleID identifies our Name Resolution Policy Table rule. It is fixed so
// that a new run replaces, and can clean up, what a crashed run left behind.
const NRPTRuleID = "{6B1C1F0E-7A3D-4C52-9E64-AE7E4E5D0064}"

const (
	// NRPTLocalPath holds locally configured NRPT rules.
	NRPTLocalPath = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	// NRPTGroupPolicyPath holds rules pushed by Group Policy. When it has any
	// rule Windows ignores NRPTLocalPath completely.
	NRPTGroupPolicyPath = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`
)

// NRPTRule is the registry content of one split-DNS rule.
type NRPTRule struct {
	ID            string
	Name          []string // REG_MULTI_SZ; a leading dot makes it a suffix match
	Servers       string   // REG_SZ GenericDNSServers, separated by ';'
	ConfigOptions uint32   // 0x8: only GenericDNSServers is configured
	Version       uint32
}

// PlanNRPT builds the rule sending cfg.Domain to cfg.Servers. NRPT cannot
// express a port, so any server not on port 53 is an error.
func PlanNRPT(cfg DNSConfig) (NRPTRule, error) {
	domain, err := normalizeDomain(cfg.Domain)
	if err != nil {
		return NRPTRule{}, err
	}
	if len(cfg.Servers) == 0 {
		return NRPTRule{}, errors.New("netif: NRPT rule needs at least one DNS server")
	}
	servers := make([]string, 0, len(cfg.Servers))
	for _, s := range cfg.Servers {
		if !s.IsValid() || s.Port() != 53 {
			return NRPTRule{}, fmt.Errorf("netif: NRPT server %s must use port 53", s)
		}
		servers = append(servers, s.Addr().String())
	}
	return NRPTRule{
		ID:            NRPTRuleID,
		Name:          []string{"." + domain},
		Servers:       strings.Join(servers, ";"),
		ConfigOptions: 0x8,
		Version:       1,
	}, nil
}

// PlanResolvectl returns the resolvectl argument lists equivalent to our
// systemd-resolved D-Bus calls. The "~" prefix marks a route-only domain.
func PlanResolvectl(ifname string, cfg DNSConfig) ([][]string, error) {
	if err := ValidateName(ifname); err != nil {
		return nil, err
	}
	domain, err := normalizeDomain(cfg.Domain)
	if err != nil {
		return nil, err
	}
	if len(cfg.Servers) == 0 {
		return nil, errors.New("netif: split DNS needs at least one server")
	}
	dns := []string{"dns", ifname}
	for _, s := range cfg.Servers {
		if s.Port() == 53 {
			dns = append(dns, s.Addr().String())
		} else {
			dns = append(dns, s.String())
		}
	}
	return [][]string{
		dns,
		{"domain", ifname, "~" + domain},
		{"default-route", ifname, "no"},
		{"dnssec", ifname, "no"},
		{"dnsovertls", ifname, "no"},
	}, nil
}
