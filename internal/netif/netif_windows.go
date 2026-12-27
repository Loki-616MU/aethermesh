//go:build windows

package netif

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// adapterGUID is fixed so that Windows recognises the adapter, and keeps its
// network profile, across restarts.
var adapterGUID = windows.GUID{
	Data1: 0x6b1c1f0e, Data2: 0x7a3d, Data3: 0x4c52,
	Data4: [8]byte{0x9e, 0x64, 0xae, 0x7e, 0x4e, 0x5d, 0x00, 0x01},
}

type windowsManager struct{}

func newManager() Manager { return windowsManager{} }

// CleanupStale removes the NRPT rule, which outlives the process and would
// otherwise blackhole mesh names after a crash.
func (windowsManager) CleanupStale(context.Context) error { return removeNRPT() }

func (windowsManager) Create(_ context.Context, name string, mtu int) (Device, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	if err := checkWintunDLL(); err != nil {
		return nil, err
	}
	tun.WintunTunnelType = "AetherMesh"
	dev, err := tun.CreateTUNWithRequestedGUID(name, &adapterGUID, mtu)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("netif: creating the Wintun adapter needs Administrator rights: %w", err)
		}
		return nil, fmt.Errorf("netif: create Wintun adapter %s: %w", name, err)
	}
	native, ok := dev.(*tun.NativeTun)
	if !ok {
		dev.Close()
		return nil, fmt.Errorf("netif: unexpected TUN type %T", dev)
	}
	return &windowsDevice{tun: native, name: name, luid: winipcfg.LUID(native.LUID())}, nil
}

// checkWintunDLL gives a useful error before the loader's generic one. The
// wintun package itself only searches the executable's directory and System32,
// never the working directory or PATH, so a planted DLL cannot be loaded.
func checkWintunDLL() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("netif: locate executable: %w", err)
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return fmt.Errorf("netif: locate System32: %w", err)
	}
	for _, dir := range []string{filepath.Dir(exe), sys} {
		if st, err := os.Stat(filepath.Join(dir, "wintun.dll")); err == nil && st.Mode().IsRegular() {
			return nil
		}
	}
	return fmt.Errorf("netif: wintun.dll not found; install it next to %s", exe)
}

type windowsDevice struct {
	tun  *tun.NativeTun
	name string
	luid winipcfg.LUID

	mu      sync.Mutex
	applied *Config
}

func (d *windowsDevice) TUN() tun.Device { return d.tun }
func (d *windowsDevice) Name() string    { return d.name }

func (d *windowsDevice) Configure(ctx context.Context, cfg Config) error {
	cfg, err := cfg.Normalize()
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// winipcfg removes and re-adds addresses, which resets the host's open
	// connections, so do nothing on an unchanged periodic reconcile.
	if d.applied != nil && reflect.DeepEqual(*d.applied, cfg) {
		return nil
	}
	d.applied = nil
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET6, windows.AF_INET} {
		is4 := family == windows.AF_INET
		var addrs []netip.Prefix
		for _, a := range cfg.Addresses {
			if a.Addr().Is4() == is4 {
				addrs = append(addrs, a)
			}
		}
		var routes []*winipcfg.RouteData
		for _, r := range cfg.Routes {
			if r.Addr().Is4() != is4 {
				continue
			}
			onLink := netip.IPv6Unspecified()
			if is4 {
				onLink = netip.IPv4Unspecified()
			}
			routes = append(routes, &winipcfg.RouteData{Destination: r, NextHop: onLink})
		}
		// A protocol can be unbound from the host; that only matters if used.
		if err := d.setInterface(ctx, family, cfg.MTU); err != nil {
			if len(addrs) == 0 && len(routes) == 0 {
				continue
			}
			return err
		}
		if err := d.luid.SetIPAddressesForFamily(family, addrs); err != nil {
			return fmt.Errorf("netif: set addresses %v: %w", addrs, err)
		}
		if err := d.luid.SetRoutesForFamily(family, routes); err != nil {
			return fmt.Errorf("netif: set routes %v: %w", cfg.Routes, err)
		}
	}
	d.tun.ForceMTU(cfg.MTU)
	d.applied = &cfg
	return nil
}

func (d *windowsDevice) setInterface(ctx context.Context, family winipcfg.AddressFamily, mtu int) error {
	var row *winipcfg.MibIPInterfaceRow
	var err error
	// The IP interface appears shortly after the adapter does.
	for range 50 {
		if row, err = d.luid.IPInterface(family); !errors.Is(err, windows.ERROR_NOT_FOUND) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err != nil {
		return fmt.Errorf("netif: IP interface (family %d): %w", family, err)
	}
	row.NLMTU = uint32(mtu)
	row.DadTransmits = 0 // addresses are usable immediately
	row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	row.ManagedAddressConfigurationSupported = false
	row.OtherStatefulConfigurationSupported = false
	if err := row.Set(); err != nil {
		return fmt.Errorf("netif: set MTU %d (family %d): %w", mtu, family, err)
	}
	return nil
}

func (d *windowsDevice) ConfigureDNS(_ context.Context, cfg DNSConfig) error {
	rule, err := PlanNRPT(cfg)
	if err != nil {
		return err
	}
	// Servers set on the adapter would also be asked for every other name on
	// the machine (smart multi-homed resolution), so clear them and let the
	// NRPT rule alone steer our zone.
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		if err := d.luid.SetDNS(family, nil, nil); err != nil {
			return fmt.Errorf("netif: clear adapter DNS: %w", err)
		}
	}
	if err := writeNRPT(NRPTLocalPath, rule); err != nil {
		return err
	}
	if groupPolicyNRPTActive() {
		if err := writeNRPT(NRPTGroupPolicyPath, rule); err != nil {
			return errors.Join(err, removeNRPT())
		}
	}
	notifyDNSClient()
	return nil
}

func (d *windowsDevice) CleanupDNS(context.Context) error { return removeNRPT() }

func writeNRPT(base string, r NRPTRule) error {
	path := base + `\` + r.ID
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("netif: create NRPT rule: %w", err)
	}
	defer k.Close()
	if err := errors.Join(
		k.SetStringsValue("Name", r.Name),
		k.SetStringValue("GenericDNSServers", r.Servers),
		k.SetDWordValue("ConfigOptions", r.ConfigOptions),
		k.SetDWordValue("Version", r.Version),
	); err != nil {
		return fmt.Errorf("netif: write NRPT rule: %w", err)
	}
	return nil
}

func removeNRPT() error {
	var errs []error
	removed := false
	for _, base := range []string{NRPTLocalPath, NRPTGroupPolicyPath} {
		switch err := registry.DeleteKey(registry.LOCAL_MACHINE, base+`\`+NRPTRuleID); {
		case err == nil:
			removed = true
		case errors.Is(err, registry.ErrNotExist), errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		default:
			errs = append(errs, fmt.Errorf("netif: remove NRPT rule: %w", err))
		}
	}
	if removed {
		notifyDNSClient()
	}
	return errors.Join(errs...)
}

// groupPolicyNRPTActive reports whether Group Policy defines rules of its own.
func groupPolicyNRPTActive() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, NRPTGroupPolicyPath, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return false
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return false
	}
	for _, n := range names {
		if n != NRPTRuleID {
			return true
		}
	}
	return false
}

var (
	dnsapi               = windows.NewLazySystemDLL("dnsapi.dll")
	procFlushResolver    = dnsapi.NewProc("DnsFlushResolverCache")
	userenv              = windows.NewLazySystemDLL("userenv.dll")
	procRefreshPolicyEx  = userenv.NewProc("RefreshPolicyEx")
	refreshPolicyForce   = uintptr(1)
	refreshMachinePolicy = uintptr(1)
)

// notifyDNSClient makes Dnscache reload the NRPT. It is best effort: without
// it the rule still takes effect, only later.
func notifyDNSClient() {
	if groupPolicyNRPTActive() && procRefreshPolicyEx.Find() == nil {
		procRefreshPolicyEx.Call(refreshMachinePolicy, refreshPolicyForce)
	}
	if scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT); err == nil {
		m := &mgr.Mgr{Handle: scm}
		defer m.Disconnect()
		name, _ := windows.UTF16PtrFromString("Dnscache")
		if h, err := windows.OpenService(scm, name, windows.SERVICE_PAUSE_CONTINUE); err == nil {
			s := &mgr.Service{Name: "Dnscache", Handle: h}
			_, _ = s.Control(svc.ParamChange)
			s.Close()
		}
	}
	if procFlushResolver.Find() == nil {
		procFlushResolver.Call()
	}
}
