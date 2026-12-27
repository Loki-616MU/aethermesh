package reconciler

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Loki-616MU/aethermesh/internal/allocator"
	"github.com/Loki-616MU/aethermesh/internal/store"
	"github.com/Loki-616MU/aethermesh/internal/types"
)

type mockDP struct {
	mu           sync.Mutex
	probeErr     error
	probeRTT     float64
	hsAge        float64
	hsOK         bool
	applyCalls   int
	appliedCfgs  []types.DataPlaneConfig
}

func (m *mockDP) ApplyConfig(_ context.Context, cfg types.DataPlaneConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applyCalls++
	m.appliedCfgs = append(m.appliedCfgs, cfg)
	return nil
}

func (m *mockDP) ProbePeer(_ context.Context, _ string) (float64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.probeRTT, m.probeErr
}

func (m *mockDP) HandshakeAge(_ context.Context, _ string) (float64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hsAge, m.hsOK, nil
}

func (m *mockDP) Teardown(_ context.Context) error { return nil }

type mockPub struct {
	mu     sync.Mutex
	events []types.Event
}

func (p *mockPub) PublishEvent(sev types.EventSeverity, comp, msg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, types.Event{Severity: sev, Component: comp, Message: msg})
}

func TestReconcilerFSMTransitions(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/reconcile.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	a1, _ := allocator.Allocate(1)
	a2, _ := allocator.Allocate(2)

	if err := st.CreateSite(ctx, types.Site{
		ID: "site-a", Name: "Site A", IPv4CIDR: "10.10.0.0/16", UnderlayIP: "192.0.2.1",
		ULASubnet: a1.ULAPrefix.String(), NAT64Prefix: a1.NAT64Prefix.String(), SiteIndex: 1, Status: types.SiteActive,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSite(ctx, types.Site{
		ID: "site-b", Name: "Site B", IPv4CIDR: "10.10.0.0/16", UnderlayIP: "192.0.2.2",
		WGPubKey: "peer-key-b", ULASubnet: a2.ULAPrefix.String(), NAT64Prefix: a2.NAT64Prefix.String(), SiteIndex: 2, Status: types.SiteActive,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertTunnel(ctx, types.Tunnel{
		ID: "tun-ab", SiteAID: "site-a", SiteBID: "site-b", Status: types.TunnelHealthy,
	}); err != nil {
		t.Fatal(err)
	}

	dp := &mockDP{probeRTT: 4.2, hsAge: 2.0, hsOK: true}
	pub := &mockPub{}
	rec := New(st, dp, pub, Config{
		Interval:        time.Second,
		HandshakeMaxAge: 15 * time.Second,
		LocalSiteID:     "site-a",
		InterfaceName:   "wg0",
		ListenPort:      51820,
		MTU:             1400,
	})

	getStatus := func() types.TunnelStatus {
		ts, err := st.ListTunnels(ctx)
		if err != nil || len(ts) != 1 {
			t.Fatalf("unexpected tunnels: %v, err=%v", ts, err)
		}
		return ts[0].Status
	}

	// Healthy baseline
	if err := rec.ReconcileNow(ctx); err != nil {
		t.Fatal(err)
	}
	if got := getStatus(); got != types.TunnelHealthy {
		t.Fatalf("expected HEALTHY, got %s", got)
	}

	// 1st failure stays HEALTHY
	dp.mu.Lock()
	dp.probeErr = errors.New("timeout")
	dp.mu.Unlock()
	_ = rec.ReconcileNow(ctx)
	if got := getStatus(); got != types.TunnelHealthy {
		t.Fatalf("expected HEALTHY on 1st miss, got %s", got)
	}

	// 2nd failure -> DEGRADED
	_ = rec.ReconcileNow(ctx)
	if got := getStatus(); got != types.TunnelDegraded {
		t.Fatalf("expected DEGRADED on 2nd miss, got %s", got)
	}

	// 3rd failure -> DOWN -> triggers ApplyConfig -> RECOVERING
	_ = rec.ReconcileNow(ctx)
	if got := getStatus(); got != types.TunnelRecovering {
		t.Fatalf("expected RECOVERING on 3rd miss after ApplyConfig, got %s", got)
	}

	// Probe succeeds once -> still RECOVERING (needs 2 consecutive successes)
	dp.mu.Lock()
	dp.probeErr = nil
	dp.probeRTT = 3.1
	dp.mu.Unlock()
	_ = rec.ReconcileNow(ctx)
	if got := getStatus(); got != types.TunnelRecovering {
		t.Fatalf("expected RECOVERING after 1 success, got %s", got)
	}

	// Probe succeeds twice -> HEALTHY + recovery incremented
	_ = rec.ReconcileNow(ctx)
	if got := getStatus(); got != types.TunnelHealthy {
		t.Fatalf("expected HEALTHY after 2 successes, got %s", got)
	}
	if rec.Recoveries() != 1 {
		t.Fatalf("expected 1 recovery, got %d", rec.Recoveries())
	}
}
