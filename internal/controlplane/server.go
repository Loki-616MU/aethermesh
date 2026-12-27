package controlplane

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/Loki-616MU/aethermesh/internal/allocator"
	"github.com/Loki-616MU/aethermesh/internal/collision"
	"github.com/Loki-616MU/aethermesh/internal/reconciler"
	"github.com/Loki-616MU/aethermesh/internal/store"
	"github.com/Loki-616MU/aethermesh/internal/types"
	"github.com/google/uuid"
)

type Config struct {
	LocalSiteID   string
	InterfaceName string
	PrivateKey    string
	ListenPort    int
	MTU           int
}

type SSEBroker struct {
	mu      sync.Mutex
	clients map[chan types.Event]bool
	st      *store.Store
}

func NewSSEBroker(st *store.Store) *SSEBroker {
	return &SSEBroker{clients: map[chan types.Event]bool{}, st: st}
}

func (b *SSEBroker) PublishEvent(s types.EventSeverity, c, m string) {
	v := types.Event{Severity: s, Component: c, Message: m, CreatedAt: time.Now().UTC()}
	if b.st != nil {
		_ = b.st.InsertEvent(context.Background(), v)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.clients {
		select {
		case ch <- v:
		default:
		}
	}
}

type Server struct {
	st      *store.Store
	rec     *reconciler.Reconciler
	pub     *SSEBroker
	ui      fs.FS
	cfg     Config
	handler http.Handler
}

func NewServer(st *store.Store, rec *reconciler.Reconciler, pub *SSEBroker, uiFS fs.FS, cfg Config) *Server {
	s := &Server{st: st, rec: rec, pub: pub, ui: uiFS, cfg: cfg}
	m := http.NewServeMux()
	m.HandleFunc("/api/v1/sites", s.sites)
	m.HandleFunc("/api/v1/collisions", s.collisions)
	m.HandleFunc("/api/v1/tunnels", s.tunnels)
	m.HandleFunc("/api/v1/services", s.services)
	m.HandleFunc("/api/v1/events", s.events)
	m.HandleFunc("/api/v1/events/stream", s.stream)
	m.HandleFunc("/api/v1/reconcile", s.reconcile)
	m.HandleFunc("/api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		jsonOut(w, map[string]any{"ok": true, "local_site_id": s.cfg.LocalSiteID})
	})
	m.HandleFunc("/metrics", s.metrics)
	if uiFS != nil {
		m.Handle("/", s.spaHandler(uiFS))
	}
	s.handler = m
	return s
}

func (s *Server) spaHandler(uiFS fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(uiFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if clean == "" || clean == "." {
			clean = "index.html"
		}
		if f, err := uiFS.Open(clean); err == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}
		index, err := uiFS.Open("index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer index.Close()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.Copy(w, index)
	})
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	sites, _ := s.st.ListSites(r.Context())
	collisions, _ := s.st.ListCollisions(r.Context())
	tunnels, _ := s.st.ListTunnels(r.Context())
	var recTotal uint64
	if s.rec != nil {
		recTotal = s.rec.Recoveries()
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = fmt.Fprintf(w, "# TYPE aethermesh_sites_total gauge\naethermesh_sites_total %d\n# TYPE aethermesh_collisions_total gauge\naethermesh_collisions_total %d\n# TYPE aethermesh_tunnel_rtt_ms gauge\n# TYPE aethermesh_tunnel_up gauge\n", len(sites), len(collisions))
	for _, t := range tunnels {
		_, _ = fmt.Fprintf(w, "aethermesh_tunnel_rtt_ms{tunnel=%q} %g\naethermesh_tunnel_up{tunnel=%q} %d\n", t.ID, t.RTTMs, t.ID, boolInt(t.Status == types.TunnelHealthy || t.Status == types.TunnelUp))
	}
	_, _ = fmt.Fprintf(w, "# TYPE aethermesh_reconcile_recoveries_total counter\naethermesh_reconcile_recoveries_total %d\n", recTotal)
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

func jsonOut(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) sites(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		v, e := s.st.ListSites(r.Context())
		if e != nil {
			http.Error(w, e.Error(), http.StatusInternalServerError)
			return
		}
		jsonOut(w, v)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var q types.RegisterSiteRequest
	if json.NewDecoder(r.Body).Decode(&q) != nil || strings.TrimSpace(q.Name) == "" {
		http.Error(w, "invalid site payload", http.StatusBadRequest)
		return
	}
	p, e := netip.ParsePrefix(q.IPv4CIDR)
	ip, ie := netip.ParseAddr(q.UnderlayIP)
	if e != nil || !p.Addr().Is4() || ie != nil || !ip.Is4() {
		http.Error(w, "invalid IPv4 CIDR or underlay IP", http.StatusBadRequest)
		return
	}
	old, e := s.st.ListSites(r.Context())
	if e != nil {
		http.Error(w, e.Error(), http.StatusInternalServerError)
		return
	}
	var n int
	if q.SiteIndex > 0 {
		for _, x := range old {
			if x.SiteIndex == q.SiteIndex {
				http.Error(w, fmt.Sprintf("site_index %d is already assigned to %s", q.SiteIndex, x.Name), http.StatusConflict)
				return
			}
		}
		n = q.SiteIndex
	} else {
		n, e = s.st.NextSiteIndex(r.Context())
		if e != nil {
			http.Error(w, e.Error(), http.StatusInternalServerError)
			return
		}
	}
	a, e := allocator.Allocate(n)
	if e != nil {
		http.Error(w, e.Error(), http.StatusBadRequest)
		return
	}
	v := types.Site{
		ID:          uuid.NewString(),
		Name:        strings.TrimSpace(q.Name),
		IPv4CIDR:    p.Masked().String(),
		UnderlayIP:  ip.String(),
		WGPubKey:    q.WGPubKey,
		WGEndpoint:  q.WGEndpoint,
		ULASubnet:   a.ULAPrefix.String(),
		NAT64Prefix: a.NAT64Prefix.String(),
		Pool4CIDR:   q.Pool4CIDR,
		SiteIndex:   n,
		Status:      types.SiteActive,
	}
	tr := collision.NewTrie()
	for _, x := range old {
		if px, er := netip.ParsePrefix(x.IPv4CIDR); er == nil {
			_ = tr.Insert(x.ID, px)
		}
	}
	hits := tr.Insert(v.ID, p)
	for _, hit := range hits {
		c := types.Collision{
			SiteAID:         hit.SiteID,
			SiteBID:         v.ID,
			OverlappingCIDR: p.Masked().String(),
			CollisionType:   hit.Type,
			Resolved:        true,
		}
		_ = s.st.UpsertCollision(r.Context(), c)
		if s.pub != nil {
			s.pub.PublishEvent(types.SeverityWarn, "collision-engine",
				fmt.Sprintf("%s CIDR collision detected (%s); resolved with NAT64 %s", hit.Type, p.Masked().String(), v.NAT64Prefix))
		}
	}

	if e = s.st.CreateSite(r.Context(), v); e != nil {
		http.Error(w, e.Error(), http.StatusInternalServerError)
		return
	}

	for _, existing := range old {
		tunnelID := existing.ID + "<->" + v.ID
		_ = s.st.UpsertTunnel(r.Context(), types.Tunnel{
			ID:      tunnelID,
			SiteAID: existing.ID,
			SiteBID: v.ID,
			Status:  types.TunnelHealthy,
		})
	}

	if s.pub != nil {
		s.pub.PublishEvent(types.SeverityInfo, "controlplane", fmt.Sprintf("site %s registered (ULA=%s, NAT64=%s)", v.Name, v.ULASubnet, v.NAT64Prefix))
	}
	if s.rec != nil {
		_ = s.rec.ReconcileNow(r.Context())
	}
	jsonOut(w, v)
}

func (s *Server) collisions(w http.ResponseWriter, r *http.Request) {
	v, e := s.st.ListCollisions(r.Context())
	if e != nil {
		http.Error(w, e.Error(), http.StatusInternalServerError)
		return
	}
	jsonOut(w, v)
}

func (s *Server) tunnels(w http.ResponseWriter, r *http.Request) {
	v, e := s.st.ListTunnels(r.Context())
	if e != nil {
		http.Error(w, e.Error(), http.StatusInternalServerError)
		return
	}
	jsonOut(w, v)
}

func (s *Server) services(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		v, e := s.st.ListServices(r.Context())
		if e != nil {
			http.Error(w, e.Error(), http.StatusInternalServerError)
			return
		}
		jsonOut(w, v)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var q types.RegisterServiceRequest
	if json.NewDecoder(r.Body).Decode(&q) != nil || strings.TrimSpace(q.FQDN) == "" {
		http.Error(w, "invalid service payload", http.StatusBadRequest)
		return
	}
	site, e := s.st.GetSite(r.Context(), q.SiteID)
	if e != nil {
		http.Error(w, e.Error(), http.StatusBadRequest)
		return
	}
	v, e := allocator.SynthesizeNAT64(site.NAT64Prefix, q.LocalIPv4)
	if e != nil {
		http.Error(w, e.Error(), http.StatusBadRequest)
		return
	}
	existingSvcs, _ := s.st.ListServices(r.Context())
	hostIdx := 1
	for _, es := range existingSvcs {
		if es.SiteID == site.ID {
			hostIdx++
		}
	}
	clat, e := allocator.AllocateCLAT(site.SiteIndex, hostIdx)
	if e != nil {
		http.Error(w, e.Error(), http.StatusBadRequest)
		return
	}
	sv := types.ServiceRecord{
		FQDN:      strings.ToLower(strings.TrimSpace(q.FQDN)),
		SiteID:    q.SiteID,
		LocalIPv4: q.LocalIPv4,
		Port:      q.Port,
		NAT64IPv6: v.String(),
		CLATIPv4:  clat.String(),
	}
	if e = s.st.CreateService(r.Context(), sv); e != nil {
		http.Error(w, e.Error(), http.StatusBadRequest)
		return
	}
	if s.pub != nil {
		s.pub.PublishEvent(types.SeverityInfo, "dns64", fmt.Sprintf("service %s -> %s (CLAT %s)", sv.FQDN, sv.NAT64IPv6, sv.CLATIPv4))
	}
	if s.rec != nil {
		_ = s.rec.ReconcileNow(r.Context())
	}
	jsonOut(w, sv)
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	v, e := s.st.ListEvents(r.Context(), 100)
	if e != nil {
		http.Error(w, e.Error(), http.StatusInternalServerError)
		return
	}
	jsonOut(w, v)
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	ch := make(chan types.Event, 16)
	s.pub.mu.Lock()
	s.pub.clients[ch] = true
	s.pub.mu.Unlock()
	defer func() {
		s.pub.mu.Lock()
		delete(s.pub.clients, ch)
		s.pub.mu.Unlock()
	}()
	f, _ := w.(http.Flusher)
	if f != nil {
		f.Flush()
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case v := <-ch:
			b, _ := json.Marshal(v)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			if f != nil {
				f.Flush()
			}
		}
	}
}

func (s *Server) reconcile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.rec != nil {
		if e := s.rec.ReconcileNow(r.Context()); e != nil {
			http.Error(w, e.Error(), http.StatusInternalServerError)
			return
		}
	}
	w.WriteHeader(http.StatusAccepted)
}
