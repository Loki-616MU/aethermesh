//go:build linux

package nat64

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	joolInstance = "aethermesh"
	// joolPorts stays above the ephemeral range the host itself uses.
	joolPorts = "61001-65535"
	// clampMSS fits a TCP segment in a 1400-byte IPv6 packet (40 + 20 bytes of headers).
	clampMSS = 1340
)

// runner executes a command and returns its combined output.
type runner func(ctx context.Context, name string, args ...string) ([]byte, error)

func execRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// Jool programs the Jool kernel module, so that NAT64 for traffic arriving
// from the mesh happens in the kernel instead of in Netstack.
type Jool struct {
	ifname string
	log    *slog.Logger
	run    runner

	mu      sync.Mutex
	active  bool
	applied Config
}

// NewJool checks that the needed tools exist and returns an idle backend.
func NewJool(ifname string, log *slog.Logger) (Backend, error) {
	for _, tool := range []string{"jool", "ip6tables"} {
		if _, err := exec.LookPath(tool); err != nil {
			return nil, fmt.Errorf("nat64: --dataplane=jool needs %q: %w", tool, err)
		}
	}
	return newJool(ifname, log, execRunner), nil
}

func newJool(ifname string, log *slog.Logger, run runner) *Jool {
	return &Jool{ifname: ifname, log: log.With("component", "jool"), run: run}
}

// BackendName implements Backend.
func (j *Jool) BackendName() string { return "jool" }

func mssRules(action, ifname string) [][]string {
	var rules [][]string
	for _, dir := range []string{"-i", "-o"} {
		rules = append(rules, []string{"ip6tables", "-t", "mangle", action, "FORWARD", dir, ifname,
			"-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", strconv.Itoa(clampMSS)})
	}
	return rules
}

// joolUp lists the commands that create the instance, in order.
func joolUp(nat64, pool4 netip.Prefix, ifname string) [][]string {
	cmds := [][]string{{"jool", "instance", "add", joolInstance, "--netfilter", "--pool6", nat64.Masked().String()}}
	if pool4.IsValid() {
		for _, proto := range []string{"--tcp", "--udp", "--icmp"} {
			ports := joolPorts
			if proto == "--icmp" {
				ports = "0-65535" // ICMP identifiers, not ports
			}
			cmds = append(cmds, []string{"jool", "-i", joolInstance, "pool4", "add", proto, pool4.Masked().String(), ports})
		}
	}
	return append(cmds, mssRules("-A", ifname)...)
}

// joolDown lists the commands that undo joolUp.
func joolDown(ifname string) [][]string {
	return append(mssRules("-D", ifname), []string{"jool", "instance", "remove", joolInstance})
}

// Configure implements Backend. The instance is only rebuilt when the prefix
// or pool changed, because rebuilding drops its sessions.
func (j *Jool) Configure(ctx context.Context, cfg Config) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	if cfg.Pool4.IsValid() && !cfg.Pool4.Addr().Is4() {
		return fmt.Errorf("nat64: pool4 %s is not IPv4", cfg.Pool4)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.active && j.applied.LocalNAT64 == cfg.LocalNAT64 && j.applied.Pool4 == cfg.Pool4 {
		return nil
	}
	// Failures are expected here when nothing was left from an earlier run.
	for _, c := range joolDown(j.ifname) {
		_, _ = j.run(ctx, c[0], c[1:]...)
	}
	j.active = false
	if out, err := j.run(ctx, "modprobe", "jool"); err != nil {
		return fmt.Errorf("nat64: load jool kernel module: %w: %s", err, strings.TrimSpace(string(out)))
	}
	for _, c := range joolUp(cfg.LocalNAT64, cfg.Pool4, j.ifname) {
		if out, err := j.run(ctx, c[0], c[1:]...); err != nil {
			err = fmt.Errorf("nat64: %s: %w: %s", strings.Join(c, " "), err, strings.TrimSpace(string(out)))
			for _, d := range joolDown(j.ifname) {
				_, _ = j.run(ctx, d[0], d[1:]...)
			}
			return err
		}
	}
	j.active, j.applied = true, cfg
	j.warnForwarding()
	return nil
}

// warnForwarding reports missing sysctls instead of setting them: turning on
// forwarding changes host-wide behaviour, such as accepting router adverts.
func (j *Jool) warnForwarding() {
	for _, key := range []string{"net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"} {
		if b, err := os.ReadFile("/proc/sys/" + key); err == nil && strings.TrimSpace(string(b)) == "0" {
			j.log.Warn("Jool cannot forward translated packets until this sysctl is 1", "sysctl", strings.ReplaceAll(key, "/", "."))
		}
	}
}

// Close implements Backend.
func (j *Jool) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.active {
		return nil
	}
	j.active = false
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var errs []error
	for _, c := range joolDown(j.ifname) {
		if out, err := j.run(ctx, c[0], c[1:]...); err != nil {
			errs = append(errs, fmt.Errorf("nat64: %s: %w: %s", strings.Join(c, " "), err, strings.TrimSpace(string(out))))
		}
	}
	return errors.Join(errs...)
}
