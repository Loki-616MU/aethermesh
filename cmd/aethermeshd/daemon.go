package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Loki-616MU/aethermesh/internal/controlplane"
	"github.com/Loki-616MU/aethermesh/internal/dataplane"
	"github.com/Loki-616MU/aethermesh/internal/reconciler"
	"github.com/Loki-616MU/aethermesh/internal/store"
	"github.com/Loki-616MU/aethermesh/internal/tunnel"
	"github.com/Loki-616MU/aethermesh/internal/types"
	"github.com/Loki-616MU/aethermesh/internal/webui"
)

const (
	// handshakeMaxAge must exceed WireGuard's own cycle: a healthy session only
	// renews its handshake every two minutes and is rejected after three.
	handshakeMaxAge  = 195 * time.Second
	shutdownTimeout  = 15 * time.Second
	httpDrainTimeout = 3 * time.Second
)

// serve runs the daemon until ctx ends, then undoes every host change. ready
// is called once the API accepts connections.
func serve(ctx context.Context, c config, log *slog.Logger, ready func()) (err error) {
	for _, dir := range []string{filepath.Dir(c.db), filepath.Dir(c.keyFile)} {
		if err := ensureStateDir(dir); err != nil {
			return fmt.Errorf("state directory %s: %w", dir, err)
		}
	}
	privateKey, err := tunnel.LoadOrCreateKey(c.keyFile)
	if err != nil {
		return err
	}
	st, err := store.Open(c.db)
	if err != nil {
		return fmt.Errorf("open database %s: %w", c.db, err)
	}
	defer st.Close()
	broker := controlplane.NewSSEBroker(st)

	site, err := localSite(ctx, st, broker, c, privateKey)
	if err != nil {
		return err
	}
	var allowed []netip.Prefix
	if site.ID == "" {
		log.Warn("no local site configured: serving the API only; set site-name, ipv4-cidr and underlay-ip to join the mesh")
	} else {
		log.Info("local site", "name", site.Name, "id", site.ID, "ula", site.ULASubnet, "nat64", site.NAT64Prefix, "wg_pubkey", site.WGPubKey)
		cidr, err := netip.ParsePrefix(site.IPv4CIDR)
		if err != nil {
			return fmt.Errorf("site %s: %w", site.Name, err)
		}
		allowed = []netip.Prefix{cidr}
	}

	dp, err := dataplane.New(dataplane.Options{
		Mode: c.mode, DNSListen: c.dnsListen, DNSUpstreams: splitList(c.dnsUpstream), AllowedIPv4: allowed, Log: log,
		Report: func(severity types.EventSeverity, msg string) { broker.PublishEvent(severity, "dataplane", msg) },
	})
	if err != nil {
		return err
	}
	defer func() {
		// ctx is already cancelled here, and cleanup must still run.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		if tearErr := dp.Teardown(ctx); tearErr != nil {
			err = errors.Join(err, fmt.Errorf("teardown: %w", tearErr))
		}
	}()

	rec := reconciler.New(st, dp, broker, reconciler.Config{
		HandshakeMaxAge: handshakeMaxAge, LocalSiteID: site.ID, InterfaceName: c.iface, PrivateKey: privateKey, ListenPort: c.wgPort, MTU: c.mtu,
	})
	api := controlplane.NewServer(st, rec, broker, webui.FS(), controlplane.Config{
		LocalSiteID: site.ID, InterfaceName: c.iface, PrivateKey: privateKey, ListenPort: c.wgPort, MTU: c.mtu,
	})

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	failed := make(chan error, 2)
	// The API has no authentication, so at least stop web pages the user visits
	// from posting to it.
	stopAPI, addr, err := startHTTP(runCtx, c.listen, http.NewCrossOriginProtection().Handler(api), failed)
	if err != nil {
		return err
	}
	defer stopAPI()
	log.Info("API and dashboard listening", "address", "http://"+addr)
	if host, _, err := net.SplitHostPort(addr); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil && !ip.IsLoopback() {
			log.Warn("the API has no authentication and is reachable from other machines", "address", addr)
		}
	}
	if c.metrics != "" {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", api)
		stopMetrics, addr, err := startHTTP(runCtx, c.metrics, mux, failed)
		if err != nil {
			return fmt.Errorf("metrics: %w", err)
		}
		defer stopMetrics()
		log.Info("metrics listening", "address", "http://"+addr+"/metrics")
	}
	ready()

	reconciled := make(chan struct{})
	go func() {
		defer close(reconciled)
		if err := rec.ReconcileNow(runCtx); err != nil && runCtx.Err() == nil {
			log.Error("first reconcile", "err", err)
		}
		rec.Start(runCtx)
	}()
	defer func() { cancel(); <-reconciled }()

	select {
	case <-ctx.Done():
		log.Info("shutting down")
		return nil
	case err := <-failed:
		return err
	}
}

func startHTTP(ctx context.Context, addr string, h http.Handler, failed chan<- error) (stop func(), actual string, err error) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, "", err
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// Ends event streams on shutdown; Shutdown alone would wait for them.
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	go func() {
		if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			failed <- fmt.Errorf("serve %s: %w", addr, err)
		}
	}()
	return func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), httpDrainTimeout)
		defer cancel()
		if srv.Shutdown(ctx) != nil {
			srv.Close()
		}
	}, l.Addr().String(), nil
}

// localSite finds this host's site by name, registering it on first run. It
// returns the zero Site if none is configured.
func localSite(ctx context.Context, st *store.Store, broker *controlplane.SSEBroker, c config, privateKey string) (types.Site, error) {
	if c.siteName == "" {
		return types.Site{}, nil
	}
	pub, err := tunnel.PublicKey(privateKey)
	if err != nil {
		return types.Site{}, err
	}
	sites, err := st.ListSites(ctx)
	if err != nil {
		return types.Site{}, err
	}
	for _, s := range sites {
		if s.Name != c.siteName {
			continue
		}
		if c.ipv4CIDR != "" && c.mode != dataplane.ModeMock {
			if want := netip.MustParsePrefix(c.ipv4CIDR).Masked().String(); want != s.IPv4CIDR {
				return types.Site{}, fmt.Errorf("site %q is registered with %s, not %s; its CIDR cannot be changed", s.Name, s.IPv4CIDR, want)
			}
		}
		if s.WGPubKey != pub {
			if s.WGPubKey != "" {
				return types.Site{}, fmt.Errorf("site %q is registered with public key %s, but %s holds the key for %s", s.Name, s.WGPubKey, c.keyFile, pub)
			}
			if _, err := st.DB().ExecContext(ctx, "UPDATE sites SET wg_pubkey=? WHERE id=?", pub, s.ID); err != nil {
				return types.Site{}, fmt.Errorf("record public key: %w", err)
			}
			s.WGPubKey = pub
		}
		return s, nil
	}
	if c.ipv4CIDR == "" || c.underlayIP == "" {
		return types.Site{}, fmt.Errorf("site %q is not registered yet: ipv4-cidr and underlay-ip are required", c.siteName)
	}
	endpoint := c.wgEndpoint
	if endpoint == "" {
		endpoint = net.JoinHostPort(c.underlayIP, strconv.Itoa(c.wgPort))
	}
	return registerSite(ctx, st, broker, types.RegisterSiteRequest{
		Name: c.siteName, IPv4CIDR: c.ipv4CIDR, UnderlayIP: c.underlayIP, WGPubKey: pub, WGEndpoint: endpoint, SiteIndex: c.siteIndex,
	})
}

// registerSite goes through the API handler, in process, so that the local
// site gets the same allocation and collision checks as any other. The handler
// has no reconciler: the real one needs the ID this call produces.
func registerSite(ctx context.Context, st *store.Store, broker *controlplane.SSEBroker, r types.RegisterSiteRequest) (site types.Site, err error) {
	body, err := json.Marshal(r)
	if err != nil {
		return site, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/sites", bytes.NewReader(body))
	if err != nil {
		return site, err
	}
	w := &memoryResponse{header: http.Header{}, status: http.StatusOK}
	controlplane.NewServer(st, nil, broker, nil, controlplane.Config{}).ServeHTTP(w, req)
	if w.status >= 300 {
		return site, fmt.Errorf("register site %q: %s", r.Name, strings.TrimSpace(w.body.String()))
	}
	if err := json.Unmarshal(w.body.Bytes(), &site); err != nil {
		return site, fmt.Errorf("register site %q: %w", r.Name, err)
	}
	return site, nil
}

type memoryResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (m *memoryResponse) Header() http.Header         { return m.header }
func (m *memoryResponse) WriteHeader(status int)      { m.status = status }
func (m *memoryResponse) Write(b []byte) (int, error) { return m.body.Write(b) }

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}
