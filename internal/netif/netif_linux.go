//go:build linux

package netif

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"github.com/godbus/dbus/v5"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// routeProto tags routes we own so that stale ones can be told apart from
// routes an administrator added to the same link.
const routeProto = 0x61

type linuxManager struct{}

func newManager() Manager { return linuxManager{} }

// CleanupStale is a no-op: a non-persistent TUN, its routes and its
// systemd-resolved link settings all vanish with the process that owned them.
func (linuxManager) CleanupStale(context.Context) error { return nil }

func (linuxManager) Create(_ context.Context, name string, mtu int) (Device, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	dev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("netif: creating TUN %s needs CAP_NET_ADMIN (run as root or use --dataplane=mock): %w", name, err)
		}
		return nil, fmt.Errorf("netif: create TUN %s: %w", name, err)
	}
	actual, err := dev.Name()
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("netif: TUN name: %w", err)
	}
	return &linuxDevice{tun: dev, name: actual}, nil
}

type linuxDevice struct {
	tun  tun.Device
	name string

	mu     sync.Mutex
	dnsSet bool
}

func (d *linuxDevice) TUN() tun.Device { return d.tun }
func (d *linuxDevice) Name() string    { return d.name }

func (d *linuxDevice) Configure(_ context.Context, cfg Config) error {
	cfg, err := cfg.Normalize()
	if err != nil {
		return err
	}
	link, err := netlink.LinkByName(d.name)
	if err != nil {
		return fmt.Errorf("netif: find %s: %w", d.name, err)
	}
	if link.Attrs().MTU != cfg.MTU {
		if err := netlink.LinkSetMTU(link, cfg.MTU); err != nil {
			return fmt.Errorf("netif: set MTU %d on %s: %w", cfg.MTU, d.name, err)
		}
	}
	// Hosts hardened with net.ipv6.conf.default.disable_ipv6=1 pass that on to
	// new links. Lift it for this link only.
	knob := "/proc/sys/net/ipv6/conf/" + d.name + "/disable_ipv6"
	if v, err := os.ReadFile(knob); err == nil && strings.TrimSpace(string(v)) == "1" {
		if err := os.WriteFile(knob, []byte("0"), 0o644); err != nil {
			return fmt.Errorf("netif: IPv6 is disabled on %s and cannot be enabled: %w", d.name, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("netif: bring up %s: %w", d.name, err)
	}
	if err := d.syncAddresses(link, cfg.Addresses); err != nil {
		return err
	}
	return d.syncRoutes(link, cfg.Routes)
}

func (d *linuxDevice) syncAddresses(link netlink.Link, want []netip.Prefix) error {
	have, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("netif: list addresses on %s: %w", d.name, err)
	}
	var present []netip.Prefix
	for _, a := range have {
		p, ok := fromIPNet(a.IPNet)
		if !ok || p.Addr().IsLinkLocalUnicast() {
			continue
		}
		if slices.Contains(want, p) {
			present = append(present, p)
			continue
		}
		if err := netlink.AddrDel(link, &a); err != nil {
			return fmt.Errorf("netif: remove address %s: %w", p, err)
		}
	}
	for _, p := range want {
		if slices.Contains(present, p) {
			continue
		}
		addr := &netlink.Addr{IPNet: toIPNet(p)}
		if p.Addr().Is6() {
			addr.Flags = unix.IFA_F_NODAD // point-to-point link; usable immediately
		}
		if err := netlink.AddrAdd(link, addr); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("netif: add address %s: %w", p, err)
		}
	}
	return nil
}

func (d *linuxDevice) syncRoutes(link netlink.Link, want []netip.Prefix) error {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		have, err := netlink.RouteList(link, family)
		if err != nil {
			return fmt.Errorf("netif: list routes on %s: %w", d.name, err)
		}
		for _, r := range have {
			p, ok := fromIPNet(r.Dst)
			if !ok || r.Protocol != routeProto || slices.Contains(want, p) {
				continue
			}
			if err := netlink.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) {
				return fmt.Errorf("netif: remove route %s: %w", p, err)
			}
		}
	}
	for _, p := range want {
		r := &netlink.Route{LinkIndex: link.Attrs().Index, Dst: toIPNet(p), Protocol: routeProto}
		if p.Addr().Is4() {
			r.Scope = netlink.SCOPE_LINK
		}
		// RouteAdd, not RouteReplace: replacing could take over an identical
		// route on another interface.
		if err := netlink.RouteAdd(r); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("netif: add route %s dev %s: %w", p, d.name, err)
		}
	}
	return nil
}

const (
	resolvedDest  = "org.freedesktop.resolve1"
	resolvedPath  = "/org/freedesktop/resolve1"
	resolvedIface = "org.freedesktop.resolve1.Manager."
)

// These mirror the D-Bus signatures a(iayqs) and a(sb).
type linkDNSEx struct {
	Family  int32
	Address []byte
	Port    uint16
	SNI     string
}
type linkDomain struct {
	Name      string
	RouteOnly bool
}

// ConfigureDNS returns ErrDNSUnavailable if systemd-resolved cannot be used,
// for instance because it is not running.
func (d *linuxDevice) ConfigureDNS(ctx context.Context, cfg DNSConfig) error {
	plan, err := PlanResolvectl(d.name, cfg) // also validates cfg
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	dbusErr := d.resolvedDBus(ctx, cfg)
	if dbusErr == nil {
		d.dnsSet = true
		return nil
	}
	for _, args := range plan {
		if err := runResolvectl(ctx, args...); err != nil {
			_ = d.revertDNS(ctx) // best effort: the first step may have worked
			return fmt.Errorf("%w: systemd-resolved: %v; %v", ErrDNSUnavailable, dbusErr, err)
		}
	}
	d.dnsSet = true
	return nil
}

func (d *linuxDevice) resolvedDBus(ctx context.Context, cfg DNSConfig) error {
	domain, err := normalizeDomain(cfg.Domain)
	if err != nil {
		return err
	}
	servers := make([]linkDNSEx, 0, len(cfg.Servers))
	for _, s := range cfg.Servers {
		family := int32(unix.AF_INET6)
		if s.Addr().Is4() {
			family = unix.AF_INET
		}
		servers = append(servers, linkDNSEx{Family: family, Address: s.Addr().AsSlice(), Port: s.Port()})
	}
	return d.withResolved(ctx, func(call func(method string, args ...any) error) error {
		if err := call("SetLinkDNSEx", servers); err != nil {
			return err
		}
		if err := call("SetLinkDomains", []linkDomain{{Name: domain, RouteOnly: true}}); err != nil {
			return err
		}
		if err := call("SetLinkDefaultRoute", false); err != nil {
			return err
		}
		// Our zone is private and unsigned, and reached over WireGuard.
		if err := call("SetLinkDNSSEC", "no"); err != nil {
			return err
		}
		return call("SetLinkDNSOverTLS", "no")
	})
}

func (d *linuxDevice) withResolved(ctx context.Context, fn func(call func(string, ...any) error) error) error {
	ifi, err := net.InterfaceByName(d.name)
	if err != nil {
		return err
	}
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return err
	}
	defer conn.Close()
	obj := conn.Object(resolvedDest, resolvedPath)
	return fn(func(method string, args ...any) error {
		args = append([]any{int32(ifi.Index)}, args...)
		if err := obj.CallWithContext(ctx, resolvedIface+method, 0, args...).Err; err != nil {
			return fmt.Errorf("%s: %w", method, err)
		}
		return nil
	})
}

func (d *linuxDevice) CleanupDNS(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.dnsSet {
		return nil
	}
	if _, err := net.InterfaceByName(d.name); err != nil {
		return nil // the link's settings went with it
	}
	if err := d.revertDNS(ctx); err != nil {
		return err
	}
	d.dnsSet = false
	return nil
}

func (d *linuxDevice) revertDNS(ctx context.Context) error {
	if d.withResolved(ctx, func(call func(string, ...any) error) error { return call("RevertLink") }) == nil {
		return nil
	}
	return runResolvectl(ctx, "revert", d.name)
}

func runResolvectl(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, "resolvectl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("netif: resolvectl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func toIPNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

func fromIPNet(n *net.IPNet) (netip.Prefix, bool) {
	if n == nil {
		return netip.Prefix{}, false
	}
	addr, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(addr.Unmap(), ones), true
}
