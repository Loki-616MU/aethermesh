// Command aethermesh is the command-line client for aethermeshd.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Loki-616MU/aethermesh/cmd/internal/api"
	"github.com/Loki-616MU/aethermesh/internal/tunnel"
	"github.com/Loki-616MU/aethermesh/internal/types"
)

var version = "dev"

const usage = `Usage: aethermesh [--api URL] [--json] <command>

Commands:
  status                    summary of the mesh
  sites list
  sites add                 --name --ipv4-cidr --underlay-ip [--site-index] [--wg-pubkey] [--wg-endpoint] [--pool4-cidr]
  services list
  services add              --fqdn --site <name or id> --local-ipv4 [--port]
  collisions                overlapping IPv4 ranges
  tunnels                   tunnel health
  reconcile                 reconcile now
  events [--follow]         recent events, or a live stream
  keygen                    print a new WireGuard key pair
  version

The daemon's address defaults to $AETHERMESH_API or ` + api.DefaultURL + `.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	switch err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); {
	case err == nil, errors.Is(err, flag.ErrHelp):
	case errors.As(err, new(usageError)):
		fmt.Fprintf(os.Stderr, "aethermesh: %v\n\n%s", err, usage)
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "aethermesh:", err)
		os.Exit(1)
	}
}

type usageError string

func (e usageError) Error() string { return string(e) }

type app struct {
	*api.Client
	out  io.Writer
	err  io.Writer
	json bool
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("aethermesh", stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	url := fs.String("api", api.URLFromEnv(), "")
	asJSON := fs.Bool("json", false, "")
	if err := parse(fs, args); err != nil {
		return err
	}
	args = fs.Args()
	if len(args) == 0 {
		return usageError("no command given")
	}
	client, err := api.New(*url)
	if err != nil {
		return err
	}
	a := &app{Client: client, out: stdout, err: stderr, json: *asJSON}

	command, rest := args[0], args[1:]
	if command == "sites" || command == "services" {
		if len(rest) == 0 {
			rest = []string{"list"}
		}
		command, rest = command+" "+rest[0], rest[1:]
	}
	commands := map[string]func(context.Context, []string) error{
		"status": a.status, "collisions": a.collisions, "tunnels": a.tunnels, "reconcile": a.reconcile,
		"events": a.events, "keygen": a.keygen,
		"sites list": a.sitesList, "sites add": a.sitesAdd,
		"services list": a.servicesList, "services add": a.servicesAdd,
		"version": func(context.Context, []string) error { _, err := fmt.Fprintln(stdout, version); return err },
	}
	fn, ok := commands[command]
	if !ok {
		return usageError(fmt.Sprintf("unknown command %q", command))
	}
	return fn(ctx, rest)
}

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	err := fs.Parse(args)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		return usageError(err.Error())
	}
	return err
}

// parseAll parses flags for a command that takes no positional arguments, and
// checks that the required ones were given.
func parseAll(fs *flag.FlagSet, args []string, required ...string) error {
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageError(fmt.Sprintf("%s: unexpected argument %q", fs.Name(), fs.Arg(0)))
	}
	for _, name := range required {
		if fs.Lookup(name).Value.String() == "" {
			return usageError(fmt.Sprintf("%s: --%s is required", fs.Name(), name))
		}
	}
	return nil
}

func (a *app) noArgs(name string, args []string) error { return parseAll(newFlags(name, a.err), args) }

// print writes v as JSON or, by default, as a table.
func (a *app) print(v any, header string, rows func(row func(cells ...any))) error {
	if a.json {
		enc := json.NewEncoder(a.out)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, header)
	rows(func(cells ...any) {
		s := make([]string, len(cells))
		for i, c := range cells {
			if s[i] = printable(fmt.Sprint(c)); s[i] == "" {
				s[i] = "-"
			}
		}
		fmt.Fprintln(w, strings.Join(s, "\t"))
	})
	return w.Flush()
}

// printable strips control characters, which could otherwise drive the
// terminal: names and events come from other sites.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f && r < 0xa0 {
			return -1
		}
		return r
	}, s)
}

// siteNames maps IDs to names, so that tables do not show UUIDs.
func (a *app) siteNames(ctx context.Context) (func(id string) string, error) {
	sites, err := a.Sites(ctx)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, s := range sites {
		names[s.ID] = s.Name
	}
	return func(id string) string {
		if n := names[id]; n != "" {
			return n
		}
		return id
	}, nil
}

func (a *app) status(ctx context.Context, args []string) error {
	if err := a.noArgs("status", args); err != nil {
		return err
	}
	s, err := a.Summary(ctx)
	if err != nil {
		return err
	}
	name, err := a.siteNames(ctx)
	if err != nil {
		return err
	}
	return a.print(s, "LOCAL SITE\tSITES\tSERVICES\tCOLLISIONS\tTUNNELS HEALTHY", func(row func(...any)) {
		row(name(s.LocalSiteID), s.Sites, s.Services, s.Collisions, fmt.Sprintf("%d/%d", s.Healthy, s.Tunnels))
	})
}

func (a *app) sitesList(ctx context.Context, args []string) error {
	if err := a.noArgs("sites list", args); err != nil {
		return err
	}
	sites, err := a.Sites(ctx)
	if err != nil {
		return err
	}
	return a.printSites(sites, sites)
}

func (a *app) printSites(v any, sites []types.Site) error {
	return a.print(v, "NAME\tIPV4 CIDR\tUNDERLAY\tULA\tNAT64 PREFIX\tSTATUS\tID", func(row func(...any)) {
		for _, s := range sites {
			row(s.Name, s.IPv4CIDR, s.UnderlayIP, s.ULASubnet, s.NAT64Prefix, s.Status, s.ID)
		}
	})
}

func (a *app) sitesAdd(ctx context.Context, args []string) error {
	var r types.RegisterSiteRequest
	fs := newFlags("sites add", a.err)
	fs.StringVar(&r.Name, "name", "", "site name")
	fs.StringVar(&r.IPv4CIDR, "ipv4-cidr", "", "the site's IPv4 network")
	fs.StringVar(&r.UnderlayIP, "underlay-ip", "", "address other sites can reach")
	fs.StringVar(&r.WGPubKey, "wg-pubkey", "", "WireGuard public key")
	fs.StringVar(&r.WGEndpoint, "wg-endpoint", "", "WireGuard host:port")
	fs.StringVar(&r.Pool4CIDR, "pool4-cidr", "", "NAT64 source pool (Jool only)")
	fs.IntVar(&r.SiteIndex, "site-index", 0, "optional fixed site index (1..65534)")
	if err := parseAll(fs, args, "name", "ipv4-cidr", "underlay-ip"); err != nil {
		return err
	}
	site, err := a.AddSite(ctx, r)
	if err != nil {
		return err
	}
	return a.printSites(site, []types.Site{site})
}

func (a *app) servicesList(ctx context.Context, args []string) error {
	if err := a.noArgs("services list", args); err != nil {
		return err
	}
	services, err := a.Services(ctx)
	if err != nil {
		return err
	}
	return a.printServices(ctx, services, services)
}

func (a *app) printServices(ctx context.Context, v any, services []types.ServiceRecord) error {
	name, err := a.siteNames(ctx)
	if err != nil {
		return err
	}
	return a.print(v, "FQDN\tSITE\tLOCAL IPV4\tPORT\tNAT64 IPV6\tCLAT IPV4", func(row func(...any)) {
		for _, s := range services {
			port := "any"
			if s.Port != 0 {
				port = fmt.Sprint(s.Port)
			}
			row(s.FQDN, name(s.SiteID), s.LocalIPv4, port, s.NAT64IPv6, s.CLATIPv4)
		}
	})
}

func (a *app) servicesAdd(ctx context.Context, args []string) error {
	var r types.RegisterServiceRequest
	fs := newFlags("services add", a.err)
	fs.StringVar(&r.FQDN, "fqdn", "", "name below aethermesh.internal")
	site := fs.String("site", "", "site name or ID")
	fs.StringVar(&r.LocalIPv4, "local-ipv4", "", "the service's address at its site")
	fs.IntVar(&r.Port, "port", 0, "port (informational)")
	if err := parseAll(fs, args, "fqdn", "site", "local-ipv4"); err != nil {
		return err
	}
	sites, err := a.Sites(ctx)
	if err != nil {
		return err
	}
	var matches []string
	for _, s := range sites {
		if s.ID == *site || s.Name == *site {
			matches = append(matches, s.ID)
		}
	}
	switch len(matches) {
	case 0:
		return fmt.Errorf("no site named %q", *site)
	case 1:
		r.SiteID = matches[0]
	default:
		return fmt.Errorf("%d sites are named %q; use the ID", len(matches), *site)
	}
	svc, err := a.AddService(ctx, r)
	if err != nil {
		return err
	}
	return a.printServices(ctx, svc, []types.ServiceRecord{svc})
}

func (a *app) collisions(ctx context.Context, args []string) error {
	if err := a.noArgs("collisions", args); err != nil {
		return err
	}
	collisions, err := a.Collisions(ctx)
	if err != nil {
		return err
	}
	name, err := a.siteNames(ctx)
	if err != nil {
		return err
	}
	return a.print(collisions, "SITE A\tSITE B\tOVERLAP\tTYPE\tRESOLVED", func(row func(...any)) {
		for _, c := range collisions {
			row(name(c.SiteAID), name(c.SiteBID), c.OverlappingCIDR, c.CollisionType, c.Resolved)
		}
	})
}

func (a *app) tunnels(ctx context.Context, args []string) error {
	if err := a.noArgs("tunnels", args); err != nil {
		return err
	}
	tunnels, err := a.Tunnels(ctx)
	if err != nil {
		return err
	}
	name, err := a.siteNames(ctx)
	if err != nil {
		return err
	}
	return a.print(tunnels, "SITE A\tSITE B\tSTATUS\tRTT\tUPDATED", func(row func(...any)) {
		for _, t := range tunnels {
			row(name(t.SiteAID), name(t.SiteBID), t.Status, fmt.Sprintf("%.2f ms", t.RTTMs), t.UpdatedAt.Local().Format(time.DateTime))
		}
	})
}

func (a *app) reconcile(ctx context.Context, args []string) error {
	if err := a.noArgs("reconcile", args); err != nil {
		return err
	}
	return a.Reconcile(ctx)
}

func (a *app) events(ctx context.Context, args []string) error {
	fs := newFlags("events", a.err)
	follow := fs.Bool("follow", false, "stream new events")
	if err := parseAll(fs, args); err != nil {
		return err
	}
	if *follow {
		return a.Follow(ctx, func(e types.Event) {
			if a.json {
				json.NewEncoder(a.out).Encode(e)
				return
			}
			fmt.Fprintf(a.out, "%s  %-8s  %-16s  %s\n", e.CreatedAt.Local().Format(time.DateTime), printable(string(e.Severity)), printable(e.Component), printable(e.Message))
		})
	}
	events, err := a.Events(ctx)
	if err != nil {
		return err
	}
	return a.print(events, "TIME\tSEVERITY\tCOMPONENT\tMESSAGE", func(row func(...any)) {
		for _, e := range events {
			row(e.CreatedAt.Local().Format(time.DateTime), e.Severity, e.Component, e.Message)
		}
	})
}

func (a *app) keygen(_ context.Context, args []string) error {
	if err := a.noArgs("keygen", args); err != nil {
		return err
	}
	private, public, err := tunnel.GenerateKey()
	if err != nil {
		return err
	}
	return a.print(map[string]string{"private_key": private, "public_key": public}, "PRIVATE KEY\tPUBLIC KEY", func(row func(...any)) {
		row(private, public)
	})
}
