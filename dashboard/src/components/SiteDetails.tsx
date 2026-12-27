import { formatTime } from '../lib/status';
import type { ServiceRecord, Site } from '../lib/types';

export default function SiteDetails({ site, services }: { site?: Site; services: ServiceRecord[] }) {
  if (!site) return <p className="text-dim p-4">Select a site on the map to see its addresses and keys.</p>;

  const rows: [string, string][] = [
    ['ID', site.id],
    ['Index', String(site.site_index)],
    ['Status', site.status],
    ['IPv4 CIDR', site.ipv4_cidr],
    ['ULA subnet', site.ula_subnet],
    ['NAT64 prefix', site.nat64_prefix],
    ['pool4 CIDR', site.pool4_cidr || 'not set'],
    ['Underlay IP', site.underlay_ip],
    ['WireGuard endpoint', site.wg_endpoint || 'not set'],
    ['WireGuard public key', site.wg_pubkey || 'not set'],
    ['Registered', formatTime(site.created_at)],
  ];
  const own = services.filter((s) => s.site_id === site.id);

  return (
    <div className="p-4">
      <h2 className="text-base font-semibold">{site.name}</h2>
      <dl className="mt-2">
        {rows.map(([label, value]) => (
          <div key={label} className="border-rule border-b py-1.5">
            <dt className="text-dim text-xs">{label}</dt>
            <dd className="font-mono text-[12px] break-all">{value}</dd>
          </div>
        ))}
      </dl>
      <h3 className="mt-4 font-semibold">Services</h3>
      {own.length === 0 ? (
        <p className="text-dim">No service names point at this site.</p>
      ) : (
        <ul className="mt-1 space-y-1">
          {own.map((s) => (
            <li key={s.id} className="font-mono text-[12px] break-all">
              {s.fqdn}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
