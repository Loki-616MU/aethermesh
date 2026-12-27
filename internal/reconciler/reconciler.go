package reconciler

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Loki-616MU/aethermesh/internal/allocator"
	"github.com/Loki-616MU/aethermesh/internal/store"
	"github.com/Loki-616MU/aethermesh/internal/types"
)

type Config struct {
	Interval         time.Duration
	HandshakeMaxAge  time.Duration
	LocalSiteID      string
	InterfaceName    string
	PrivateKey       string
	ListenPort       int
	MTU              int
}

type Reconciler struct {
	st         *store.Store
	dp         types.DataPlaneApplier
	pub        types.EventPublisher
	cfg        Config
	mu         sync.Mutex
	fails      map[string]int
	success    map[string]int
	recoveries atomic.Uint64
}

func New(st *store.Store, dp types.DataPlaneApplier, pub types.EventPublisher, cfg Config) *Reconciler {
	if cfg.Interval <= 0 {
		cfg.Interval = 5 * time.Second
	}
	if cfg.HandshakeMaxAge <= 0 {
		cfg.HandshakeMaxAge = 15 * time.Second
	}
	if cfg.MTU <= 0 {
		cfg.MTU = 1400
	}
	if cfg.ListenPort <= 0 {
		cfg.ListenPort = 51820
	}
	if cfg.InterfaceName == "" {
		cfg.InterfaceName = "wg0"
	}
	return &Reconciler{
		st:      st,
		dp:      dp,
		pub:     pub,
		cfg:     cfg,
		fails:   map[string]int{},
		success: map[string]int{},
	}
}

func (r *Reconciler) Recoveries() uint64 {
	return r.recoveries.Load()
}

func (r *Reconciler) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(r.cfg.Interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = r.ReconcileNow(ctx)
			}
		}
	}()
}

func (r *Reconciler) emit(sev types.EventSeverity, msg string) {
	if r.pub != nil {
		r.pub.PublishEvent(sev, "reconciler", msg)
	}
}

func (r *Reconciler) ReconcileNow(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.dp != nil && r.cfg.LocalSiteID != "" {
		if cfg, err := r.st.BuildDataPlaneConfig(r.cfg.LocalSiteID, r.cfg.InterfaceName, r.cfg.PrivateKey, r.cfg.ListenPort, r.cfg.MTU); err == nil {
			_ = r.dp.ApplyConfig(ctx, cfg)
		}
	}

	ts, err := r.st.ListTunnels(ctx)
	if err != nil {
		return err
	}

	for _, t := range ts {
		targetID := t.SiteBID
		if targetID == r.cfg.LocalSiteID && t.SiteAID != "" {
			targetID = t.SiteAID
		}
		peer, err := r.st.GetSite(ctx, targetID)
		if err != nil {
			peer, err = r.st.GetSite(ctx, t.SiteAID)
		}
		if err != nil {
			continue
		}

		targetAddr := peer.ULASubnet
		if alloc, allocErr := allocator.Allocate(peer.SiteIndex); allocErr == nil {
			targetAddr = alloc.Gateway.Addr().String()
		}

		var rtt float64
		var probeErr error
		if r.dp != nil {
			rtt, probeErr = r.dp.ProbePeer(ctx, targetAddr)
			if probeErr == nil && peer.WGPubKey != "" {
				if age, ok, hsErr := r.dp.HandshakeAge(ctx, peer.WGPubKey); hsErr == nil && ok && age > r.cfg.HandshakeMaxAge.Seconds() {
					probeErr = fmt.Errorf("wireguard handshake stale (%.1fs)", age)
				}
			}
		}

		if probeErr == nil {
			r.fails[t.ID] = 0
			t.RTTMs = rtt
			now := time.Now().UTC()
			t.LastHandshake = &now

			if t.Status == types.TunnelRecovering || t.Status == types.TunnelDown {
				r.success[t.ID]++
				if r.success[t.ID] >= 2 {
					t.Status = types.TunnelHealthy
					r.success[t.ID] = 0
					r.recoveries.Add(1)
					r.emit(types.SeverityInfo, fmt.Sprintf("tunnel %s recovered to HEALTHY (rtt=%.2fms)", t.ID, rtt))
				} else {
					t.Status = types.TunnelRecovering
				}
			} else {
				t.Status = types.TunnelHealthy
			}
		} else {
			r.success[t.ID] = 0
			r.fails[t.ID]++
			fail := r.fails[t.ID]

			switch {
			case fail >= 3:
				t.Status = types.TunnelDown
				r.emit(types.SeverityCritical, fmt.Sprintf("tunnel %s is DOWN (%v); applying recovery", t.ID, probeErr))
				if r.dp != nil && r.cfg.LocalSiteID != "" {
					if cfg, cfgErr := r.st.BuildDataPlaneConfig(r.cfg.LocalSiteID, r.cfg.InterfaceName, r.cfg.PrivateKey, r.cfg.ListenPort, r.cfg.MTU); cfgErr == nil {
						if applyErr := r.dp.ApplyConfig(ctx, cfg); applyErr == nil {
							t.Status = types.TunnelRecovering
							r.emit(types.SeverityWarn, fmt.Sprintf("tunnel %s re-applied config; state=RECOVERING", t.ID))
						}
					}
				}
			case fail == 2:
				t.Status = types.TunnelDegraded
				r.emit(types.SeverityWarn, fmt.Sprintf("tunnel %s DEGRADED (2 missed probes)", t.ID))
			default:
				if t.Status == "" || t.Status == types.TunnelUp {
					t.Status = types.TunnelHealthy
				}
			}
		}

		if err := r.st.UpsertTunnel(ctx, t); err != nil {
			return err
		}
	}
	return nil
}
