package types

import "time"

// SiteStatus represents the provisioning state of a registered site.
type SiteStatus string

const (
	SitePending  SiteStatus = "PENDING"
	SiteActive   SiteStatus = "ACTIVE"
	SiteDegraded SiteStatus = "DEGRADED"
)

// CollisionType classifies IPv4 CIDR overlap relationships.
type CollisionType string

const (
	CollisionExact    CollisionType = "EXACT"
	CollisionSuperset CollisionType = "SUPERSET"
	CollisionSubset   CollisionType = "SUBSET"
)

// TunnelStatus represents the 4-state finite state machine for tunnel health.
type TunnelStatus string

const (
	TunnelUp         TunnelStatus = "UP"
	TunnelHealthy    TunnelStatus = "HEALTHY"
	TunnelDegraded   TunnelStatus = "DEGRADED"
	TunnelDown       TunnelStatus = "DOWN"
	TunnelRecovering TunnelStatus = "RECOVERING"
)

// EventSeverity categorizes SSE and audit log entries.
type EventSeverity string

const (
	SeverityInfo     EventSeverity = "INFO"
	SeverityWarn     EventSeverity = "WARN"
	SeverityCritical EventSeverity = "CRITICAL"
)

// Site models a hybrid-cloud or on-premises site registered in AetherMesh.
type Site struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	IPv4CIDR    string     `json:"ipv4_cidr"`
	UnderlayIP  string     `json:"underlay_ip"`
	WGPubKey    string     `json:"wg_pubkey"`
	WGEndpoint  string     `json:"wg_endpoint"`
	ULASubnet   string     `json:"ula_subnet"`
	NAT64Prefix string     `json:"nat64_prefix"`
	Pool4CIDR   string     `json:"pool4_cidr"`
	SiteIndex   int        `json:"site_index"`
	Status      SiteStatus `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
}

// RegisterSiteRequest is the payload for POST /api/v1/sites.
type RegisterSiteRequest struct {
	Name       string `json:"name"`
	IPv4CIDR   string `json:"ipv4_cidr"`
	UnderlayIP string `json:"underlay_ip"`
	WGPubKey   string `json:"wg_pubkey,omitempty"`
	WGEndpoint string `json:"wg_endpoint,omitempty"`
	Pool4CIDR  string `json:"pool4_cidr,omitempty"`
	SiteIndex  int    `json:"site_index,omitempty"`
}

// ServiceRecord maps a virtual FQDN (*.aethermesh.internal) to a site's local IPv4.
type ServiceRecord struct {
	ID        int64     `json:"id"`
	FQDN      string    `json:"fqdn"`
	SiteID    string    `json:"site_id"`
	LocalIPv4 string    `json:"local_ipv4"`
	Port      int       `json:"port,omitempty"`
	NAT64IPv6 string    `json:"nat64_ipv6"`
	CLATIPv4  string    `json:"clat_ipv4,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// RegisterServiceRequest registers a virtual service FQDN on a site.
type RegisterServiceRequest struct {
	FQDN      string `json:"fqdn"`
	SiteID    string `json:"site_id"`
	LocalIPv4 string `json:"local_ipv4"`
	Port      int    `json:"port,omitempty"`
}

// Collision records a detected IPv4 CIDR overlap between two sites.
type Collision struct {
	ID              int64         `json:"id"`
	SiteAID         string        `json:"site_a_id"`
	SiteBID         string        `json:"site_b_id"`
	OverlappingCIDR string        `json:"overlapping_cidr"`
	CollisionType   CollisionType `json:"collision_type"`
	Resolved        bool          `json:"resolved"`
	DetectedAt      time.Time     `json:"detected_at"`
}

// Tunnel tracks health and telemetry for a WireGuard peer link.
type Tunnel struct {
	ID            string       `json:"id"`
	SiteAID       string       `json:"site_a_id"`
	SiteBID       string       `json:"site_b_id"`
	Status        TunnelStatus `json:"status"`
	RTTMs         float64      `json:"rtt_ms"`
	LastHandshake *time.Time   `json:"last_handshake,omitempty"`
	UpdatedAt     time.Time    `json:"updated_at"`
}

// Event represents an observable control-plane or self-healing action.
type Event struct {
	ID        int64         `json:"id"`
	Severity  EventSeverity `json:"severity"`
	Component string        `json:"component"`
	Message   string        `json:"message"`
	CreatedAt time.Time     `json:"created_at"`
}

// PeerSpec describes desired WireGuard peer configuration passed to the data plane.
type PeerSpec struct {
	SiteID              string
	PublicKey           string
	Endpoint            string
	AllowedIPs          []string
	PersistentKeepalive int
}

// DataPlaneConfig holds full desired state for WireGuard, NAT64, and DNS64 reconciliation.
type DataPlaneConfig struct {
	LocalSiteID   string
	InterfaceName string
	ListenPort    int
	MTU           int
	LocalULA      string
	MeshULA       string
	LocalNAT64    string
	Pool4CIDR     string
	PrivateKey    string
	Peers         []PeerSpec
	Services      []ServiceRecord
}
