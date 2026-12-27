import {
  BaseEdge,
  EdgeLabelRenderer,
  getStraightPath,
  useInternalNode,
  type Edge,
  type EdgeProps,
  type InternalNode,
} from '@xyflow/react';
import { formatRtt, tunnelColor, IDLE, WARN } from '../lib/status';
import type { Collision, Tunnel } from '../lib/types';

export type LinkEdgeType = Edge<{ tunnel?: Tunnel; collisions: Collision[] }, 'link'>;

function center(node: InternalNode) {
  return {
    x: node.internals.positionAbsolute.x + (node.measured.width ?? 0) / 2,
    y: node.internals.positionAbsolute.y + (node.measured.height ?? 0) / 2,
  };
}

/** Where the line from this node's center toward `to` leaves the node's rectangle. */
function borderPoint(node: InternalNode, to: { x: number; y: number }) {
  const from = center(node);
  const dx = to.x - from.x;
  const dy = to.y - from.y;
  const scale = Math.min(
    (node.measured.width ?? 0) / 2 / (Math.abs(dx) || 1e-6),
    (node.measured.height ?? 0) / 2 / (Math.abs(dy) || 1e-6),
    1,
  );
  return { x: from.x + dx * scale, y: from.y + dy * scale };
}

export default function LinkEdge({ id, source, target, data }: EdgeProps<LinkEdgeType>) {
  const sourceNode = useInternalNode(source);
  const targetNode = useInternalNode(target);
  if (!sourceNode || !targetNode) return null;

  const a = borderPoint(sourceNode, center(targetNode));
  const b = borderPoint(targetNode, center(sourceNode));
  const [path, labelX, labelY] = getStraightPath({ sourceX: a.x, sourceY: a.y, targetX: b.x, targetY: b.y });

  const tunnel = data?.tunnel;
  const color = tunnel ? (tunnelColor[tunnel.status] ?? IDLE) : WARN;
  const flowing = tunnel && tunnel.status !== 'DOWN';

  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        className={`link-path ${flowing ? 'link-flow' : ''}`}
        style={{ stroke: color, strokeDasharray: flowing ? undefined : '3 5' }}
      />
      <EdgeLabelRenderer>
        <div
          className="nopan pointer-events-none absolute flex flex-col items-center gap-1"
          style={{ transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)` }}
        >
          {tunnel && (
            <span
              className="bg-deck rounded border px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap"
              style={{ color, borderColor: color }}
            >
              {tunnel.status} <span className="text-ink font-mono font-normal">{formatRtt(tunnel.rtt_ms)}</span>
            </span>
          )}
          {data?.collisions.map((c) => (
            <span
              key={c.id}
              className={`rounded px-1.5 py-0.5 text-[10px] font-semibold whitespace-nowrap ${
                c.resolved ? 'bg-deck text-warn border-warn/60 border' : 'bg-warn text-deck'
              }`}
              title={`${c.overlapping_cidr} (${c.resolved ? 'resolved' : 'unresolved'})`}
            >
              {c.collision_type} overlap
            </span>
          ))}
        </div>
      </EdgeLabelRenderer>
    </>
  );
}
