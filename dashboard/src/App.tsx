import { useCallback, useState } from 'react';
import EventLog from './components/EventLog';
import { ServiceForm, SiteForm } from './components/Forms';
import SiteDetails from './components/SiteDetails';
import { CollisionTable, ServiceTable, TunnelTable } from './components/Tables';
import Topology from './components/Topology';
import { reconcile } from './lib/api';
import { useMeshData } from './lib/useMeshData';

const PANELS = { site: 'Add site', service: 'Add service', details: 'Details' } as const;
const LISTS = { collisions: 'Collisions', tunnels: 'Tunnels', services: 'Services' } as const;

function Tabs<K extends string>({
  label,
  items,
  value,
  onChange,
}: {
  label: string;
  items: Record<K, string>;
  value: K;
  onChange: (key: K) => void;
}) {
  return (
    <div role="tablist" aria-label={label} className="border-rule flex overflow-x-auto border-b px-1">
      {(Object.keys(items) as K[]).map((key) => (
        <button key={key} role="tab" aria-selected={key === value} className="tab" onClick={() => onChange(key)}>
          {items[key]}
        </button>
      ))}
    </div>
  );
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;

export default function App() {
  const { sites, collisions, tunnels, services, events, failed, loaded, stream, refresh } = useMeshData();
  const [panel, setPanel] = useState<keyof typeof PANELS>('site');
  const [list, setList] = useState<keyof typeof LISTS>('collisions');
  const [selected, setSelected] = useState<string | null>(null);
  const [reconciling, setReconciling] = useState(false);
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);

  const onSelectSite = useCallback((id: string | null) => {
    setSelected(id);
    if (id) setPanel('details');
  }, []);

  const onReconcile = async () => {
    setReconciling(true);
    setNotice(null);
    try {
      await reconcile();
      setNotice({ ok: true, text: 'Reconcile triggered.' });
      await refresh();
    } catch (err) {
      setNotice({ ok: false, text: `Reconcile failed: ${err instanceof Error ? err.message : String(err)}` });
    } finally {
      setReconciling(false);
    }
  };

  const up = tunnels.filter((t) => t.status === 'UP' || t.status === 'HEALTHY').length;
  const open = collisions.filter((c) => !c.resolved).length;

  return (
    <div className="flex min-h-screen flex-col lg:h-screen lg:min-h-[640px]">
      <header className="border-rule bg-panel flex flex-wrap items-center gap-x-6 gap-y-2 border-b px-4 py-2.5">
        <h1 className="text-lg font-semibold">AetherMesh</h1>
        <p className="text-dim">
          {loaded ? (
            <>
              {plural(sites.length, 'site')}, {up} of {plural(tunnels.length, 'tunnel')} up,{' '}
              <span className={collisions.length ? 'text-warn font-medium' : ''}>
                {plural(collisions.length, 'address collision')}
                {open > 0 && ` (${open} unresolved)`}
              </span>
            </>
          ) : (
            'Loading mesh state…'
          )}
        </p>
        <div className="ml-auto flex items-center gap-3">
          <span role="status" className={`text-xs ${notice?.ok ? 'text-up' : 'text-down'}`}>
            {notice?.text}
          </span>
          <button className="btn" onClick={onReconcile} disabled={reconciling}>
            {reconciling ? 'Reconciling…' : 'Trigger reconcile'}
          </button>
        </div>
      </header>

      {failed.length > 0 && (
        <p role="alert" className="bg-down/15 border-down/40 border-b px-4 py-2">
          Could not load {failed.join(', ')} from the control plane. Check that aethermeshd is running; the dashboard
          retries every 10 seconds.
        </p>
      )}

      <main className="grid min-h-0 flex-1 grid-cols-[minmax(0,1fr)] lg:grid-cols-[minmax(0,1fr)_22rem] lg:grid-rows-[minmax(0,1fr)_17rem]">
        <section aria-label="Topology map" className="relative h-[60vh] lg:h-auto">
          <Topology sites={sites} tunnels={tunnels} collisions={collisions} onSelectSite={onSelectSite} />
          {loaded && sites.length === 0 && (
            <p className="text-dim pointer-events-none absolute inset-0 flex items-center justify-center p-6 text-center">
              No sites yet. Register the first site to draw the mesh.
            </p>
          )}
        </section>

        <aside className="border-rule bg-panel min-h-0 overflow-auto border-t lg:border-t-0 lg:border-l">
          <Tabs label="Actions" items={PANELS} value={panel} onChange={setPanel} />
          {/* Forms stay mounted so a half-typed entry survives a tab switch. */}
          <div hidden={panel !== 'site'}>
            <SiteForm onDone={refresh} />
          </div>
          <div hidden={panel !== 'service'}>
            <ServiceForm sites={sites} onDone={refresh} />
          </div>
          {panel === 'details' && (
            <SiteDetails site={sites.find((s) => s.id === selected)} services={services} />
          )}
        </aside>

        <section aria-label="Mesh records" className="border-rule flex min-h-0 flex-col border-t max-lg:h-72">
          <Tabs label="Records" items={LISTS} value={list} onChange={setList} />
          <div className="min-h-0 flex-1 overflow-auto">
            {list === 'collisions' && <CollisionTable collisions={collisions} sites={sites} />}
            {list === 'tunnels' && <TunnelTable tunnels={tunnels} sites={sites} />}
            {list === 'services' && <ServiceTable services={services} sites={sites} />}
          </div>
        </section>

        <div className="border-rule grid min-h-0 grid-cols-[minmax(0,1fr)] border-t">
          <EventLog events={events} stream={stream} />
        </div>
      </main>
    </div>
  );
}
