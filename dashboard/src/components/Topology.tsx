import {
  Background,
  Controls,
  ReactFlow,
  ReactFlowProvider,
  useNodesInitialized,
  useNodesState,
  useReactFlow,
  type OnSelectionChangeParams,
} from '@xyflow/react';
import { useCallback, useEffect, useMemo, useRef } from 'react';
import { tunnelRank } from '../lib/status';
import type { Collision, Site, Tunnel } from '../lib/types';
import LinkEdge, { type LinkEdgeType } from './LinkEdge';
import SiteNode, { type SiteNodeType } from './SiteNode';

const nodeTypes = { site: SiteNode };
const edgeTypes = { link: LinkEdge };

/** Sites sit on an ellipse so every pair gets its own unobstructed line. */
function ringPosition(index: number, count: number) {
  const radius = Math.max(270, count * 85);
  const angle = Math.PI + (2 * Math.PI * index) / count;
  return { x: Math.cos(angle) * radius * 1.25, y: Math.sin(angle) * radius * 0.75 };
}

function buildEdges(sites: Site[], tunnels: Tunnel[], collisions: Collision[]): LinkEdgeType[] {
  const known = new Set(sites.map((s) => s.id));
  const edges = new Map<string, LinkEdgeType>();

  const edgeFor = (a: string, b: string) => {
    if (a === b || !known.has(a) || !known.has(b)) return undefined;
    const [source, target] = a < b ? [a, b] : [b, a];
    const id = `${source}|${target}`;
    let edge = edges.get(id);
    if (!edge) {
      edge = { id, source, target, type: 'link', data: { collisions: [] } };
      edges.set(id, edge);
    }
    return edge;
  };

  for (const t of tunnels) {
    const edge = edgeFor(t.site_a_id, t.site_b_id);
    const current = edge?.data?.tunnel;
    if (edge?.data && (!current || tunnelRank[t.status] > tunnelRank[current.status])) edge.data.tunnel = t;
  }
  for (const c of collisions) edgeFor(c.site_a_id, c.site_b_id)?.data?.collisions.push(c);

  return [...edges.values()];
}

interface Props {
  sites: Site[];
  tunnels: Tunnel[];
  collisions: Collision[];
  onSelectSite: (id: string | null) => void;
}

function Graph({ sites, tunnels, collisions, onSelectSite }: Props) {
  const [nodes, setNodes, onNodesChange] = useNodesState<SiteNodeType>([]);
  const moved = useRef(new Set<string>());
  const fitted = useRef('');
  const initialized = useNodesInitialized();
  const { fitView } = useReactFlow();

  const ids = useMemo(() => sites.map((s) => s.id).sort().join(), [sites]);
  const edges = useMemo(() => buildEdges(sites, tunnels, collisions), [sites, tunnels, collisions]);

  useEffect(() => {
    const contested = new Set(collisions.flatMap((c) => [c.site_a_id, c.site_b_id]));
    const ordered = [...sites].sort((a, b) => a.site_index - b.site_index);
    setNodes((previous) => {
      const before = new Map(previous.map((n) => [n.id, n]));
      return ordered.map((site, i) => {
        const old = before.get(site.id);
        return {
          ...old,
          id: site.id,
          type: 'site' as const,
          position: old && moved.current.has(site.id) ? old.position : ringPosition(i, ordered.length),
          data: { site, contested: contested.has(site.id) },
          ariaLabel: `Site ${site.name}, ${site.ipv4_cidr}, ${site.status}`,
        };
      });
    });
  }, [sites, collisions, setNodes]);

  // Re-frame only when sites are added or removed, never on a status refresh.
  useEffect(() => {
    if (!initialized || !ids || fitted.current === ids) return;
    fitted.current = ids;
    void fitView({ padding: 0.12, maxZoom: 1.1 });
  }, [initialized, ids, fitView]);

  const onSelectionChange = useCallback(
    ({ nodes: selected }: OnSelectionChangeParams) => onSelectSite(selected[0]?.id ?? null),
    [onSelectSite],
  );

  return (
    <ReactFlow
      nodes={nodes}
      edges={edges}
      nodeTypes={nodeTypes}
      edgeTypes={edgeTypes}
      onNodesChange={onNodesChange}
      onNodeDragStop={(_, node) => moved.current.add(node.id)}
      onSelectionChange={onSelectionChange}
      nodesConnectable={false}
      deleteKeyCode={null}
      minZoom={0.2}
      colorMode="dark"
    >
      <Background color="#31485b" gap={24} />
      <Controls showInteractive={false} />
    </ReactFlow>
  );
}

export default function Topology(props: Props) {
  return (
    <ReactFlowProvider>
      <Graph {...props} />
    </ReactFlowProvider>
  );
}
