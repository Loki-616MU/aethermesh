import { useCallback, useEffect, useRef, useState } from 'react';
import { API, getList } from './api';
import type { Collision, MeshEvent, ServiceRecord, Site, Tunnel } from './types';

export interface MeshData {
  sites: Site[];
  collisions: Collision[];
  tunnels: Tunnel[];
  services: ServiceRecord[];
}

export type StreamState = 'connecting' | 'live' | 'offline';

const POLL_MS = 10_000;
const RETRY_MS = 5_000;
const MAX_EVENTS = 500;
const RESOURCES = ['sites', 'collisions', 'tunnels', 'services', 'events'] as const;

/**
 * The stream publishes events before the database assigns an id and timestamp, so the
 * same event arrives twice: id-less over SSE, then stored (second precision) over REST.
 */
function sameEvent(a: MeshEvent, b: MeshEvent): boolean {
  if (a.id && b.id) return a.id === b.id;
  return (
    a.message === b.message &&
    a.component === b.component &&
    a.severity === b.severity &&
    Math.abs(Date.parse(a.created_at) - Date.parse(b.created_at)) < 2000
  );
}

/** Returns the log newest first, preferring the stored copy of each event. */
function mergeEvents(current: MeshEvent[], incoming: MeshEvent[]): MeshEvent[] {
  const merged = [...current];
  for (const event of incoming) {
    const i = merged.findIndex((e) => sameEvent(e, event));
    if (i === -1) merged.push(event);
    else if (event.id) merged[i] = event;
  }
  return merged
    .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at) || (b.id || 0) - (a.id || 0))
    .slice(0, MAX_EVENTS);
}

export function useMeshData() {
  const [data, setData] = useState<MeshData>({ sites: [], collisions: [], tunnels: [], services: [] });
  const [events, setEvents] = useState<MeshEvent[]>([]);
  const [failed, setFailed] = useState<string[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [stream, setStream] = useState<StreamState>('connecting');
  const sequence = useRef(0);

  const refresh = useCallback(async () => {
    const seq = ++sequence.current;
    const results = await Promise.allSettled(RESOURCES.map((name) => getList<unknown>(name)));
    if (seq !== sequence.current) return; // a newer refresh superseded this one

    const next: Partial<Record<(typeof RESOURCES)[number], unknown[]>> = {};
    const broken: string[] = [];
    results.forEach((result, i) => {
      if (result.status === 'fulfilled') next[RESOURCES[i]] = result.value;
      else broken.push(RESOURCES[i]);
    });

    // A failed resource keeps its last good value instead of blanking the view.
    const { events: newEvents, ...rest } = next;
    setData((prev) => ({ ...prev, ...(rest as Partial<MeshData>) }));
    if (newEvents) setEvents((prev) => mergeEvents(prev, newEvents as MeshEvent[]));
    setFailed(broken);
    setLoaded(true);
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), POLL_MS);
    return () => window.clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    let source: EventSource | null = null;
    let retry: number | undefined;
    let debounce: number | undefined;

    const onEvent = (msg: MessageEvent<string>) => {
      try {
        const event = JSON.parse(msg.data) as MeshEvent;
        if (event?.message) setEvents((prev) => mergeEvents(prev, [event]));
      } catch {
        return; // keep-alive or non-JSON frame
      }
      // Events usually mean state changed; coalesce bursts into one refetch.
      window.clearTimeout(debounce);
      debounce = window.setTimeout(() => void refresh(), 500);
    };

    const connect = () => {
      source = new EventSource(`${API}/events/stream`);
      source.onopen = () => setStream('live');
      source.onmessage = onEvent;
      source.addEventListener('event', onEvent as EventListener);
      source.onerror = () => {
        setStream('offline');
        // The browser retries dropped connections itself, but gives up on HTTP errors.
        if (source?.readyState === EventSource.CLOSED) {
          window.clearTimeout(retry);
          retry = window.setTimeout(connect, RETRY_MS);
        }
      };
    };
    connect();

    return () => {
      source?.close();
      window.clearTimeout(retry);
      window.clearTimeout(debounce);
    };
  }, [refresh]);

  return { ...data, events, failed, loaded, stream, refresh };
}
