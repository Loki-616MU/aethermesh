import type { ReactNode } from 'react';
import { formatRtt, formatTime, tunnelColor, IDLE, WARN } from '../lib/status';
import type { Collision, ServiceRecord, Site, Tunnel } from '../lib/types';
import Pill from './Pill';

function Table({ columns, rows, empty }: { columns: string[]; rows: ReactNode[]; empty: string }) {
  if (rows.length === 0) return <p className="text-dim p-4">{empty}</p>;
  return (
    <table className="w-full text-left whitespace-nowrap [&_td]:px-3 [&_td]:py-1.5 [&_th]:px-3 [&_th]:py-1.5">
      <thead className="bg-panel text-dim sticky top-0 text-xs">
        <tr>
          {columns.map((c) => (
            <th key={c} scope="col" className="font-medium">
              {c}
            </th>
          ))}
        </tr>
      </thead>
      <tbody className="[&_tr]:border-rule [&_tr]:border-t">{rows}</tbody>
    </table>
  );
}

const names = (sites: Site[]) => {
  const byId = new Map(sites.map((s) => [s.id, s.name]));
  return (id: string) => byId.get(id) ?? id;
};

export function CollisionTable({ collisions, sites }: { collisions: Collision[]; sites: Site[] }) {
  const name = names(sites);
  return (
    <Table
      columns={['Overlapping range', 'Type', 'Site A', 'Site B', 'State', 'Detected']}
      empty="No overlapping ranges detected."
      rows={collisions.map((c) => (
        <tr key={c.id}>
          <td className="contested font-mono">{c.overlapping_cidr}</td>
          <td>
            <Pill label={c.collision_type} color={WARN} />
          </td>
          <td>{name(c.site_a_id)}</td>
          <td>{name(c.site_b_id)}</td>
          <td>{c.resolved ? 'Resolved' : 'Unresolved'}</td>
          <td className="text-dim">{formatTime(c.detected_at)}</td>
        </tr>
      ))}
    />
  );
}

export function TunnelTable({ tunnels, sites }: { tunnels: Tunnel[]; sites: Site[] }) {
  const name = names(sites);
  return (
    <Table
      columns={['Link', 'State', 'Round trip', 'Last handshake', 'Updated']}
      empty="No tunnels yet. They appear once two sites are registered."
      rows={tunnels.map((t) => (
        <tr key={t.id}>
          <td>
            {name(t.site_a_id)} to {name(t.site_b_id)}
          </td>
          <td>
            <Pill label={t.status} color={tunnelColor[t.status] ?? IDLE} />
          </td>
          <td className="font-mono">{formatRtt(t.rtt_ms)}</td>
          <td className="text-dim">{formatTime(t.last_handshake)}</td>
          <td className="text-dim">{formatTime(t.updated_at)}</td>
        </tr>
      ))}
    />
  );
}

export function ServiceTable({ services, sites }: { services: ServiceRecord[]; sites: Site[] }) {
  const name = names(sites);
  return (
    <Table
      columns={['Service name', 'Site', 'Local address', 'NAT64 address', 'CLAT IPv4']}
      empty="No services yet. Register one to give a host a mesh-wide name."
      rows={services.map((s) => (
        <tr key={s.id}>
          <td className="font-mono">{s.fqdn}</td>
          <td>{name(s.site_id)}</td>
          <td className="font-mono">
            {s.local_ipv4}
            {s.port ? `:${s.port}` : ''}
          </td>
          <td className="font-mono">{s.nat64_ipv6}</td>
          <td className="font-mono">{s.clat_ipv4 || 'none'}</td>
        </tr>
      ))}
    />
  );
}
