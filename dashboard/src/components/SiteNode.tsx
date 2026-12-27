import { Handle, Position, type Node, type NodeProps } from '@xyflow/react';
import { siteColor, IDLE, WARN } from '../lib/status';
import type { Site } from '../lib/types';
import Pill from './Pill';

export type SiteNodeType = Node<{ site: Site; contested: boolean }, 'site'>;

function Row({ label, value, className = '' }: { label: string; value: string; className?: string }) {
  return (
    <div className={`border-rule flex items-baseline gap-2 border-t px-3 py-1.5 ${className}`}>
      <dt className="text-dim w-12 shrink-0 text-[11px]">{label}</dt>
      <dd className="font-mono text-[12px] break-all">{value || 'not allocated'}</dd>
    </div>
  );
}

export default function SiteNode({ data: { site, contested }, selected }: NodeProps<SiteNodeType>) {
  return (
    <div
      className={`bg-panel w-72 overflow-hidden rounded-md border ${selected ? 'border-action' : 'border-rule'}`}
    >
      {/* Edges are drawn between node borders; the handles only satisfy React Flow. */}
      <Handle type="target" position={Position.Top} className="invisible" />
      <Handle type="source" position={Position.Bottom} className="invisible" />
      <div className="flex items-center justify-between gap-2 px-3 py-2">
        <span className="truncate font-semibold">{site.name}</span>
        <Pill label={site.status} color={siteColor[site.status] ?? IDLE} />
      </div>
      <dl>
        <Row label="IPv4" value={site.ipv4_cidr} className={contested ? 'contested' : ''} />
        <Row label="ULA" value={site.ula_subnet} />
        <Row label="NAT64" value={site.nat64_prefix} />
      </dl>
      {contested && (
        <p className="border-rule border-t px-3 py-1 text-[11px]" style={{ color: WARN }}>
          Another site uses this range
        </p>
      )}
    </div>
  );
}
