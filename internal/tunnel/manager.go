// Package tunnel drives an in-process wireguard-go device.
package tunnel

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/Loki-616MU/aethermesh/internal/types"
)

// Config is the desired WireGuard state.
type Config struct {
	PrivateKey string
	ListenPort int
	Peers      []types.PeerSpec
}

// PeerStats is the live state of one peer.
type PeerStats struct {
	PublicKey     string
	Endpoint      string
	LastHandshake time.Time // zero if none has completed
	RxBytes       uint64
	TxBytes       uint64
	AllowedIPs    []netip.Prefix
}

type peer struct {
	key        string // hex, as UAPI wants it
	endpoint   string // resolved ip:port, or empty
	configured string // endpoint as written in the config
	allowed    []netip.Prefix
	keepalive  int
}

func (p peer) equal(o peer) bool {
	return p.key == o.key && p.endpoint == o.endpoint && p.keepalive == o.keepalive && slices.Equal(p.allowed, o.allowed)
}

type desired struct {
	privateKey string // hex
	port       int
	peers      map[string]peer
}

// Manager owns a wireguard-go device. It is safe for concurrent use.
type Manager struct {
	mu      sync.Mutex
	dev     *device.Device
	applied desired
	closed  bool
}

// New starts a WireGuard device on tunDev, which it then owns and closes.
// The device stays silent until Apply is called.
func New(tunDev tun.Device, log *slog.Logger) *Manager {
	logger := &device.Logger{
		Verbosef: func(f string, a ...any) { log.Debug(fmt.Sprintf(f, a...), "component", "wireguard") },
		Errorf:   func(f string, a ...any) { log.Error(fmt.Sprintf(f, a...), "component", "wireguard") },
	}
	return &Manager{dev: device.NewDevice(tunDev, conn.NewDefaultBind(), logger)}
}

// Apply moves the device to cfg, touching only what changed so that running
// sessions survive repeated reconciliation. An invalid cfg changes nothing.
func (m *Manager) Apply(ctx context.Context, cfg Config) error {
	next, err := parse(cfg)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("tunnel: closed")
	}
	var resolveErrs []error
	for key, p := range next.peers {
		if p.configured == "" {
			continue
		}
		ep, err := resolveEndpoint(ctx, p.configured)
		if err != nil {
			// Keep the last known address; one bad name must not stop the others.
			resolveErrs = append(resolveErrs, err)
			if old, ok := m.applied.peers[key]; ok && old.configured == p.configured {
				ep = old.endpoint
			}
		}
		p.endpoint = ep
		next.peers[key] = p
	}
	if uapi := renderUAPI(m.applied, next); uapi != "" {
		if err := m.dev.IpcSet(uapi); err != nil {
			m.applied = desired{} // unknown state: send everything next time
			return fmt.Errorf("tunnel: configure device: %w", err)
		}
	}
	m.applied = next
	if err := m.dev.Up(); err != nil {
		return fmt.Errorf("tunnel: bring up device: %w", err)
	}
	return errors.Join(resolveErrs...)
}

// ValidatePeer checks a single peer specification.
func ValidatePeer(p types.PeerSpec) error {
	_, err := parsePeer(p)
	return err
}

func parse(cfg Config) (desired, error) {
	key, err := parseKey(cfg.PrivateKey)
	if err != nil {
		return desired{}, fmt.Errorf("tunnel: private key: %w", err)
	}
	if cfg.ListenPort < 0 || cfg.ListenPort > 65535 {
		return desired{}, fmt.Errorf("tunnel: listen port %d out of range", cfg.ListenPort)
	}
	d := desired{privateKey: hex.EncodeToString(key[:]), port: cfg.ListenPort, peers: map[string]peer{}}
	type owned struct {
		prefix netip.Prefix
		site   string
	}
	var all []owned
	for _, spec := range cfg.Peers {
		p, err := parsePeer(spec)
		if err != nil {
			return desired{}, err
		}
		if _, dup := d.peers[p.key]; dup {
			return desired{}, fmt.Errorf("tunnel: peer %s: public key already used by another peer", spec.SiteID)
		}
		// WireGuard would silently move an overlapping prefix to the last peer
		// configured, misdelivering the first peer's traffic.
		for _, a := range p.allowed {
			for _, o := range all {
				if o.prefix.Overlaps(a) {
					return desired{}, fmt.Errorf("tunnel: AllowedIPs %s of peer %s overlaps %s of peer %s", a, spec.SiteID, o.prefix, o.site)
				}
			}
		}
		for _, a := range p.allowed {
			all = append(all, owned{a, spec.SiteID})
		}
		d.peers[p.key] = p
	}
	return d, nil
}

func parsePeer(spec types.PeerSpec) (peer, error) {
	key, err := parseKey(spec.PublicKey)
	if err != nil {
		return peer{}, fmt.Errorf("tunnel: peer %s: public key: %w", spec.SiteID, err)
	}
	if spec.PersistentKeepalive < 0 || spec.PersistentKeepalive > 65535 {
		return peer{}, fmt.Errorf("tunnel: peer %s: keepalive %d out of range", spec.SiteID, spec.PersistentKeepalive)
	}
	if spec.Endpoint != "" {
		host, port, err := net.SplitHostPort(spec.Endpoint)
		if err != nil || host == "" || strings.ContainsAny(host, " \t\r\n=") {
			return peer{}, fmt.Errorf("tunnel: peer %s: endpoint %q is not host:port", spec.SiteID, spec.Endpoint)
		}
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return peer{}, fmt.Errorf("tunnel: peer %s: endpoint port %q invalid", spec.SiteID, port)
		}
	}
	allowed, err := ParseAllowedIPs(spec.AllowedIPs)
	if err != nil {
		return peer{}, fmt.Errorf("tunnel: peer %s: %w", spec.SiteID, err)
	}
	return peer{key: hex.EncodeToString(key[:]), configured: spec.Endpoint, allowed: allowed, keepalive: spec.PersistentKeepalive}, nil
}

// ParseAllowedIPs accepts only IPv6 ULA prefixes. Sites may use the same
// RFC1918 network, so an IPv4 entry would make cryptokey routing ambiguous;
// overlapping sites are told apart by their /96 NAT64 prefixes instead.
func ParseAllowedIPs(in []string) ([]netip.Prefix, error) {
	if len(in) == 0 {
		return nil, errors.New("AllowedIPs is empty")
	}
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("AllowedIPs entry %q: %w", s, err)
		}
		switch {
		case p.Addr().Is4() || p.Addr().Is4In6():
			return nil, fmt.Errorf("AllowedIPs entry %s is IPv4; only IPv6 mesh prefixes are allowed", s)
		case p.Bits() < 7 || !p.Addr().IsPrivate():
			return nil, fmt.Errorf("AllowedIPs entry %s is not an IPv6 ULA prefix", s)
		}
		if p = p.Masked(); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out, nil
}

func resolveEndpoint(ctx context.Context, endpoint string) (string, error) {
	if ap, err := netip.ParseAddrPort(endpoint); err == nil {
		return ap.String(), nil
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", fmt.Errorf("tunnel: endpoint %q: %w", endpoint, err)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", fmt.Errorf("tunnel: resolve endpoint: %w", err)
	}
	// Stable choice, or every reconcile could move the endpoint.
	slices.SortFunc(addrs, netip.Addr.Compare)
	return net.JoinHostPort(addrs[0].Unmap().String(), port), nil
}

// renderUAPI returns the UAPI "set" request that turns old into next, or "" if
// they are the same.
func renderUAPI(old, next desired) string {
	var b strings.Builder
	if old.privateKey != next.privateKey {
		fmt.Fprintf(&b, "private_key=%s\n", next.privateKey)
	}
	if old.privateKey == "" || old.port != next.port {
		fmt.Fprintf(&b, "listen_port=%d\n", next.port)
	}
	if old.privateKey == "" {
		b.WriteString("replace_peers=true\n")
	}
	for _, key := range sortedKeys(old.peers) {
		if _, keep := next.peers[key]; !keep {
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", key)
		}
	}
	for _, key := range sortedKeys(next.peers) {
		p := next.peers[key]
		was, existed := old.peers[key]
		if existed && was.equal(p) {
			continue
		}
		fmt.Fprintf(&b, "public_key=%s\n", key)
		// Only on change: a rewrite would undo WireGuard's roaming.
		if p.endpoint != "" && p.endpoint != was.endpoint {
			fmt.Fprintf(&b, "endpoint=%s\n", p.endpoint)
		}
		if !existed || was.keepalive != p.keepalive {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.keepalive)
		}
		if !slices.Equal(was.allowed, p.allowed) {
			b.WriteString("replace_allowed_ips=true\n")
			for _, a := range p.allowed {
				fmt.Fprintf(&b, "allowed_ip=%s\n", a)
			}
		}
	}
	return b.String()
}

func sortedKeys(m map[string]peer) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// Stats returns the live state of every peer.
func (m *Manager) Stats() ([]PeerStats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, errors.New("tunnel: closed")
	}
	raw, err := m.dev.IpcGet()
	if err != nil {
		return nil, fmt.Errorf("tunnel: read device state: %w", err)
	}
	return parseStats(raw)
}

func parseStats(raw string) ([]PeerStats, error) {
	var out []PeerStats
	var cur *PeerStats
	var sec, nsec int64
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		key, value, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		if key == "public_key" {
			b, err := hex.DecodeString(value)
			if err != nil {
				return nil, errors.New("tunnel: malformed public key in device state")
			}
			out = append(out, PeerStats{PublicKey: base64.StdEncoding.EncodeToString(b)})
			cur, sec, nsec = &out[len(out)-1], 0, 0
			continue
		}
		if cur == nil {
			continue
		}
		var err error
		switch key {
		case "endpoint":
			cur.Endpoint = value
		case "last_handshake_time_sec":
			sec, err = strconv.ParseInt(value, 10, 64)
		case "last_handshake_time_nsec":
			nsec, err = strconv.ParseInt(value, 10, 64)
		case "rx_bytes":
			cur.RxBytes, err = strconv.ParseUint(value, 10, 64)
		case "tx_bytes":
			cur.TxBytes, err = strconv.ParseUint(value, 10, 64)
		case "allowed_ip":
			var p netip.Prefix
			p, err = netip.ParsePrefix(value)
			cur.AllowedIPs = append(cur.AllowedIPs, p)
		}
		if err != nil {
			return nil, fmt.Errorf("tunnel: device state %s: %w", key, err)
		}
		if sec != 0 || nsec != 0 {
			cur.LastHandshake = time.Unix(sec, nsec)
		}
	}
	return out, sc.Err()
}

// HandshakeAge returns how long ago the peer last completed a handshake. ok is
// false if the peer is unknown or has never completed one.
func (m *Manager) HandshakeAge(publicKey string) (age time.Duration, ok bool, err error) {
	stats, err := m.Stats()
	if err != nil {
		return 0, false, err
	}
	for _, s := range stats {
		if s.PublicKey == strings.TrimSpace(publicKey) && !s.LastHandshake.IsZero() {
			return max(time.Since(s.LastHandshake), 0), true, nil
		}
	}
	return 0, false, nil
}

// Close stops the device and closes its TUN. It is safe to call twice.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.closed = true
		m.dev.Close()
	}
}

// RenderConfig returns cfg as wg-quick text. The private key is replaced by a
// placeholder unless includePrivateKey is set.
func RenderConfig(cfg Config, addresses []netip.Prefix, mtu int, includePrivateKey bool) (string, error) {
	if _, err := parse(cfg); err != nil {
		return "", err
	}
	key := "(hidden)"
	if includePrivateKey {
		key = cfg.PrivateKey
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nListenPort = %d\n", key, cfg.ListenPort)
	if len(addresses) > 0 {
		s := make([]string, len(addresses))
		for i, a := range addresses {
			s[i] = a.String()
		}
		fmt.Fprintf(&b, "Address = %s\n", strings.Join(s, ", "))
	}
	if mtu > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", mtu)
	}
	for _, p := range cfg.Peers {
		allowed, err := ParseAllowedIPs(p.AllowedIPs)
		if err != nil {
			return "", err
		}
		s := make([]string, len(allowed))
		for i, a := range allowed {
			s[i] = a.String()
		}
		// SiteID ends up in a comment; keep it on one line.
		fmt.Fprintf(&b, "\n[Peer]\n# %s\nPublicKey = %s\n", strings.Join(strings.Fields(p.SiteID), " "), p.PublicKey)
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "Endpoint = %s\n", p.Endpoint)
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(s, ", "))
		if p.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", p.PersistentKeepalive)
		}
	}
	return b.String(), nil
}
