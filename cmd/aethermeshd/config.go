package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/Loki-616MU/aethermesh/internal/dataplane"
	"github.com/Loki-616MU/aethermesh/internal/netif"
)

type config struct {
	configFile  string
	db          string
	keyFile     string
	listen      string
	metrics     string
	dnsListen   string
	dnsUpstream string
	dataplane   string
	siteName    string
	siteIndex   int
	ipv4CIDR    string
	underlayIP  string
	wgEndpoint  string
	wgPort      int
	iface       string
	mtu         int
	verbose     bool

	mode dataplane.Mode
}

func (c *config) flags(stderr io.Writer) *flag.FlagSet {
	state := defaultStateDir()
	fs := flag.NewFlagSet("aethermeshd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&c.configFile, "config", "", "YAML file of `key: value` lines named like these flags; flags win")
	fs.StringVar(&c.db, "db", filepath.Join(state, "aethermesh.db"), "SQLite database")
	fs.StringVar(&c.keyFile, "key-file", filepath.Join(state, "private.key"), "WireGuard private key, created if missing")
	fs.StringVar(&c.listen, "listen", "127.0.0.1:8080", "API and dashboard address; the API has no authentication")
	fs.StringVar(&c.metrics, "metrics", "127.0.0.1:9090", "Prometheus address, or empty to disable")
	fs.StringVar(&c.dnsListen, "dns-listen", "", "extra host address to serve mesh DNS on; not needed by this host itself")
	fs.StringVar(&c.dnsUpstream, "dns-upstream", "", "comma-separated ip:port resolvers for names outside the mesh")
	fs.StringVar(&c.dataplane, "dataplane", string(dataplane.ModeNetstack), "netstack, jool (Linux) or mock (simulated, unprivileged)")
	fs.StringVar(&c.siteName, "site-name", "", "name of this site")
	fs.IntVar(&c.siteIndex, "site-index", 0, "optional fixed site index (1..65534) for multi-node deployments; 0 auto-allocates")
	fs.StringVar(&c.ipv4CIDR, "ipv4-cidr", "", "this site's IPv4 network")
	fs.StringVar(&c.underlayIP, "underlay-ip", "", "address other sites reach this host at")
	fs.StringVar(&c.wgEndpoint, "wg-endpoint", "", "WireGuard host:port to advertise (default underlay-ip:wg-port)")
	fs.IntVar(&c.wgPort, "wg-port", 51820, "WireGuard UDP port")
	fs.StringVar(&c.iface, "interface", "aethermesh0", "network adapter name")
	fs.IntVar(&c.mtu, "mtu", netif.DefaultMTU, "adapter MTU")
	fs.BoolVar(&c.verbose, "verbose", false, "log debug messages")
	return fs
}

// parseConfig combines defaults, the config file and args, in rising priority.
// warning is set when the config file does not exist.
func parseConfig(args []string, stderr io.Writer) (c config, warning string, err error) {
	fs := c.flags(stderr)
	if err := fs.Parse(args); err != nil {
		return c, "", err
	}
	if fs.NArg() > 0 {
		return c, "", fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if c.configFile != "" {
		b, err := os.ReadFile(c.configFile)
		switch {
		case errors.Is(err, os.ErrNotExist):
			// The packaged services always pass --config, but no file is
			// installed; the daemon must still start and serve the dashboard.
			warning = fmt.Sprintf("config file %s does not exist; using defaults", c.configFile)
		case err != nil:
			return c, "", err
		default:
			if err := applyFile(fs, string(b)); err != nil {
				return c, "", fmt.Errorf("%s: %w", c.configFile, err)
			}
		}
	}
	if c.mode, err = dataplane.ParseMode(c.dataplane); err != nil {
		return c, "", err
	}
	if err := netif.ValidateName(c.iface); err != nil {
		return c, "", err
	}
	if c.wgPort < 1 || c.wgPort > 65535 {
		return c, "", fmt.Errorf("wg-port %d out of range", c.wgPort)
	}
	if c.siteIndex < 0 || c.siteIndex > 65534 {
		return c, "", fmt.Errorf("site-index %d out of range (0..65534)", c.siteIndex)
	}
	if c.mode == dataplane.ModeMock && c.siteName == "" {
		c.siteName = "local"
	}
	if c.mode == dataplane.ModeMock {
		if c.ipv4CIDR == "" {
			c.ipv4CIDR = "10.0.0.0/24"
		}
		if c.underlayIP == "" {
			c.underlayIP = "127.0.0.1"
		}
	}
	if c.ipv4CIDR != "" {
		if p, err := netip.ParsePrefix(c.ipv4CIDR); err != nil || !p.Addr().Is4() {
			return c, "", fmt.Errorf("ipv4-cidr %q is not an IPv4 network", c.ipv4CIDR)
		}
	}
	return c, warning, nil
}

// applyFile sets every flag that is not already set from "key: value" lines.
// This is the flat subset of YAML; nesting is rejected, not ignored.
func applyFile(fs *flag.FlagSet, text string) error {
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	seen := map[string]bool{}
	for i, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		line = strings.TrimRight(line, " \t\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed[0] == '#' || trimmed == "---" {
			continue
		}
		fail := func(format string, args ...any) error {
			return fmt.Errorf("line %d: %s", i+1, fmt.Sprintf(format, args...))
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok || line != trimmed || value != "" && value[0] != ' ' && value[0] != '\t' {
			return fail("want an unindented \"key: value\"")
		}
		value, err := scalar(strings.TrimSpace(value))
		if err != nil {
			return fail("%v", err)
		}
		name := strings.ReplaceAll(strings.TrimSpace(key), "_", "-")
		if fs.Lookup(name) == nil || name == "config" {
			return fail("unknown setting %q", key)
		}
		if seen[name] {
			return fail("%q is set twice", key)
		}
		seen[name] = true
		if given[name] {
			continue
		}
		if err := fs.Set(name, value); err != nil {
			return fail("%s: %v", key, err)
		}
	}
	return nil
}

func scalar(v string) (string, error) {
	if v == "" || v[0] == '#' {
		return "", nil
	}
	if q := v[0]; q == '"' || q == '\'' {
		inner, rest, ok := strings.Cut(v[1:], string(q))
		rest = strings.TrimSpace(rest)
		// Escapes are not interpreted, so C:\paths work in either quote style.
		if !ok || rest != "" && rest[0] != '#' {
			return "", errors.New("malformed quoted value")
		}
		return inner, nil
	}
	if strings.ContainsRune("[{|>&*!", rune(v[0])) {
		return "", errors.New("only plain values are supported")
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v, nil
}
