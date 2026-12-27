package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"time"

	"github.com/Loki-616MU/aethermesh/internal/allocator"
	"github.com/Loki-616MU/aethermesh/internal/types"
	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaFS embed.FS

type Store struct{ db *sql.DB }

func Open(dbPath string) (*Store, error) {
	db, e := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	schema, e := schemaFS.ReadFile("schema.sql")
	if e == nil {
		_, e = db.Exec(string(schema))
	}
	if e != nil {
		db.Close()
		return nil, e
	}
	return &Store{db}, nil
}
func (s *Store) Close() error { return s.db.Close() }
func (s *Store) DB() *sql.DB  { return s.db }
func (s *Store) NextSiteIndex(ctx context.Context) (int, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return 0, e
	}
	defer tx.Rollback()
	var n int
	if e = tx.QueryRowContext(ctx, "SELECT next_index FROM allocator_seq WHERE id=1").Scan(&n); e != nil {
		return 0, e
	}
	for n <= 65534 {
		var exists int
		if e = tx.QueryRowContext(ctx, "SELECT COUNT(1) FROM sites WHERE site_index=?", n).Scan(&exists); e != nil {
			return 0, e
		}
		if exists == 0 {
			break
		}
		n++
	}
	if n > 65534 {
		return 0, fmt.Errorf("site index space exhausted")
	}
	if _, e = tx.ExecContext(ctx, "UPDATE allocator_seq SET next_index=? WHERE id=1", n+1); e != nil {
		return 0, e
	}
	return n, tx.Commit()
}
func (s *Store) CreateSite(ctx context.Context, v types.Site) error {
	_, e := s.db.ExecContext(ctx, `INSERT INTO sites(id,name,ipv4_cidr,underlay_ip,wg_pubkey,wg_endpoint,ula_subnet,nat64_prefix,pool4_cidr,site_index,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, v.ID, v.Name, v.IPv4CIDR, v.UnderlayIP, v.WGPubKey, v.WGEndpoint, v.ULASubnet, v.NAT64Prefix, v.Pool4CIDR, v.SiteIndex, v.Status)
	return e
}

const siteCols = "id,name,ipv4_cidr,underlay_ip,wg_pubkey,wg_endpoint,ula_subnet,nat64_prefix,pool4_cidr,site_index,status,created_at"

func scanSite(r interface{ Scan(...any) error }) (v types.Site, e error) {
	e = r.Scan(&v.ID, &v.Name, &v.IPv4CIDR, &v.UnderlayIP, &v.WGPubKey, &v.WGEndpoint, &v.ULASubnet, &v.NAT64Prefix, &v.Pool4CIDR, &v.SiteIndex, &v.Status, &v.CreatedAt)
	return
}
func (s *Store) GetSite(ctx context.Context, id string) (types.Site, error) {
	return scanSite(s.db.QueryRowContext(ctx, "SELECT "+siteCols+" FROM sites WHERE id=?", id))
}
func (s *Store) ListSites(ctx context.Context) ([]types.Site, error) {
	rows, e := s.db.QueryContext(ctx, "SELECT "+siteCols+" FROM sites ORDER BY site_index")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []types.Site{}
	for rows.Next() {
		v, e := scanSite(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (s *Store) UpdateSiteStatus(ctx context.Context, id string, st types.SiteStatus) error {
	_, e := s.db.ExecContext(ctx, "UPDATE sites SET status=? WHERE id=?", st, id)
	return e
}
func (s *Store) UpsertCollision(ctx context.Context, v types.Collision) error {
	_, e := s.db.ExecContext(ctx, `INSERT INTO collisions(site_a_id,site_b_id,overlapping_cidr,collision_type,resolved) VALUES(?,?,?,?,?) ON CONFLICT(site_a_id,site_b_id,overlapping_cidr) DO UPDATE SET collision_type=excluded.collision_type,resolved=excluded.resolved`, v.SiteAID, v.SiteBID, v.OverlappingCIDR, v.CollisionType, v.Resolved)
	return e
}
func (s *Store) ListCollisions(ctx context.Context) ([]types.Collision, error) {
	r, e := s.db.QueryContext(ctx, "SELECT id,site_a_id,site_b_id,overlapping_cidr,collision_type,resolved,detected_at FROM collisions ORDER BY id DESC")
	if e != nil {
		return nil, e
	}
	defer r.Close()
	o := []types.Collision{}
	for r.Next() {
		var v types.Collision
		if e = r.Scan(&v.ID, &v.SiteAID, &v.SiteBID, &v.OverlappingCIDR, &v.CollisionType, &v.Resolved, &v.DetectedAt); e != nil {
			return nil, e
		}
		o = append(o, v)
	}
	return o, r.Err()
}
func (s *Store) UpsertTunnel(ctx context.Context, v types.Tunnel) error {
	_, e := s.db.ExecContext(ctx, `INSERT INTO tunnels(id,site_a_id,site_b_id,status,rtt_ms,last_handshake) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,rtt_ms=excluded.rtt_ms,last_handshake=excluded.last_handshake,updated_at=CURRENT_TIMESTAMP`, v.ID, v.SiteAID, v.SiteBID, v.Status, v.RTTMs, v.LastHandshake)
	return e
}
func (s *Store) ListTunnels(ctx context.Context) ([]types.Tunnel, error) {
	r, e := s.db.QueryContext(ctx, "SELECT id,site_a_id,site_b_id,status,rtt_ms,last_handshake,updated_at FROM tunnels")
	if e != nil {
		return nil, e
	}
	defer r.Close()
	o := []types.Tunnel{}
	for r.Next() {
		var v types.Tunnel
		var h sql.NullTime
		if e = r.Scan(&v.ID, &v.SiteAID, &v.SiteBID, &v.Status, &v.RTTMs, &h, &v.UpdatedAt); e != nil {
			return nil, e
		}
		if h.Valid {
			v.LastHandshake = &h.Time
		}
		o = append(o, v)
	}
	return o, r.Err()
}
func (s *Store) InsertEvent(ctx context.Context, v types.Event) error {
	_, e := s.db.ExecContext(ctx, "INSERT INTO events(severity,component,message) VALUES(?,?,?)", v.Severity, v.Component, v.Message)
	return e
}
func (s *Store) ListEvents(ctx context.Context, limit int) ([]types.Event, error) {
	if limit <= 0 {
		limit = 100
	}
	r, e := s.db.QueryContext(ctx, "SELECT id,severity,component,message,created_at FROM events ORDER BY id DESC LIMIT ?", limit)
	if e != nil {
		return nil, e
	}
	defer r.Close()
	o := []types.Event{}
	for r.Next() {
		var v types.Event
		if e = r.Scan(&v.ID, &v.Severity, &v.Component, &v.Message, &v.CreatedAt); e != nil {
			return nil, e
		}
		o = append(o, v)
	}
	return o, r.Err()
}
func (s *Store) CreateService(ctx context.Context, v types.ServiceRecord) error {
	_, e := s.db.ExecContext(ctx, "INSERT INTO services(fqdn,site_id,local_ipv4,port,nat64_ipv6,clat_ipv4) VALUES(?,?,?,?,?,?)", v.FQDN, v.SiteID, v.LocalIPv4, v.Port, v.NAT64IPv6, v.CLATIPv4)
	return e
}
func (s *Store) ListServices(ctx context.Context) ([]types.ServiceRecord, error) {
	r, e := s.db.QueryContext(ctx, "SELECT id,fqdn,site_id,local_ipv4,port,nat64_ipv6,clat_ipv4,created_at FROM services ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer r.Close()
	o := []types.ServiceRecord{}
	for r.Next() {
		var v types.ServiceRecord
		if e = r.Scan(&v.ID, &v.FQDN, &v.SiteID, &v.LocalIPv4, &v.Port, &v.NAT64IPv6, &v.CLATIPv4, &v.CreatedAt); e != nil {
			return nil, e
		}
		o = append(o, v)
	}
	return o, r.Err()
}
func (s *Store) GetServiceByFQDN(ctx context.Context, f string) (types.ServiceRecord, error) {
	var v types.ServiceRecord
	e := s.db.QueryRowContext(ctx, "SELECT id,fqdn,site_id,local_ipv4,port,nat64_ipv6,clat_ipv4,created_at FROM services WHERE fqdn=?", f).Scan(&v.ID, &v.FQDN, &v.SiteID, &v.LocalIPv4, &v.Port, &v.NAT64IPv6, &v.CLATIPv4, &v.CreatedAt)
	return v, e
}
func (s *Store) BuildDataPlaneConfig(localSiteID, ifaceName, privKey string, listenPort, mtu int) (types.DataPlaneConfig, error) {
	ctx := context.Background()
	local, e := s.GetSite(ctx, localSiteID)
	if e != nil {
		return types.DataPlaneConfig{}, e
	}
	sites, e := s.ListSites(ctx)
	if e != nil {
		return types.DataPlaneConfig{}, e
	}
	svcs, e := s.ListServices(ctx)
	if e != nil {
		return types.DataPlaneConfig{}, e
	}
	localULA := local.ULASubnet
	if alloc, err := allocator.Allocate(local.SiteIndex); err == nil {
		localULA = alloc.Gateway.String()
	}
	cfg := types.DataPlaneConfig{LocalSiteID: localSiteID, InterfaceName: ifaceName, PrivateKey: privKey, ListenPort: listenPort, MTU: mtu, LocalULA: localULA, MeshULA: allocator.DefaultMeshPrefix, LocalNAT64: local.NAT64Prefix, Pool4CIDR: local.Pool4CIDR, Services: svcs}
	for _, site := range sites {
		if site.ID == localSiteID {
			continue
		}
		allowed := []string{}
		if site.ULASubnet != "" {
			allowed = append(allowed, site.ULASubnet)
		}
		if site.NAT64Prefix != "" {
			allowed = append(allowed, site.NAT64Prefix)
		}
		cfg.Peers = append(cfg.Peers, types.PeerSpec{
			SiteID:              site.ID,
			PublicKey:           site.WGPubKey,
			Endpoint:            site.WGEndpoint,
			AllowedIPs:          allowed,
			PersistentKeepalive: 15,
		})
	}
	return cfg, nil
}

var _ = time.Now
