// Mirrors internal/types/types.go. Field names must match the Go JSON tags exactly.

export type SiteStatus = 'PENDING' | 'ACTIVE' | 'DEGRADED';
export type CollisionType = 'EXACT' | 'SUPERSET' | 'SUBSET';
export type TunnelStatus = 'UP' | 'HEALTHY' | 'DEGRADED' | 'DOWN' | 'RECOVERING';
export type EventSeverity = 'INFO' | 'WARN' | 'CRITICAL';

export interface Site {
  id: string;
  name: string;
  ipv4_cidr: string;
  underlay_ip: string;
  wg_pubkey: string;
  wg_endpoint: string;
  ula_subnet: string;
  nat64_prefix: string;
  pool4_cidr: string;
  site_index: number;
  status: SiteStatus;
  created_at: string;
}

export interface RegisterSiteRequest {
  name: string;
  ipv4_cidr: string;
  underlay_ip: string;
  wg_pubkey?: string;
  wg_endpoint?: string;
  pool4_cidr?: string;
  site_index?: number;
}

export interface ServiceRecord {
  id: number;
  fqdn: string;
  site_id: string;
  local_ipv4: string;
  port?: number;
  nat64_ipv6: string;
  clat_ipv4?: string;
  created_at: string;
}

export interface RegisterServiceRequest {
  fqdn: string;
  site_id: string;
  local_ipv4: string;
  port?: number;
}

export interface Collision {
  id: number;
  site_a_id: string;
  site_b_id: string;
  overlapping_cidr: string;
  collision_type: CollisionType;
  resolved: boolean;
  detected_at: string;
}

export interface Tunnel {
  id: string;
  site_a_id: string;
  site_b_id: string;
  status: TunnelStatus;
  rtt_ms: number;
  last_handshake?: string;
  updated_at: string;
}

export interface MeshEvent {
  id: number;
  severity: EventSeverity;
  component: string;
  message: string;
  created_at: string;
}
