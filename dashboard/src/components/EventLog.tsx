import { useState } from 'react';
import type { StreamState } from '../lib/useMeshData';
import type { EventSeverity, MeshEvent } from '../lib/types';

const severityClass: Record<EventSeverity, string> = {
  INFO: 'text-dim',
  WARN: 'text-warn',
  CRITICAL: 'text-down',
};

const streamLabel: Record<StreamState, [string, string]> = {
  live: ['Live', 'bg-up'],
  connecting: ['Connecting', 'bg-dim'],
  offline: ['Stream offline, retrying', 'bg-down'],
};

export default function EventLog({ events, stream }: { events: MeshEvent[]; stream: StreamState }) {
  const [severity, setSeverity] = useState<EventSeverity | ''>('');
  const shown = severity ? events.filter((e) => e.severity === severity) : events;
  const [label, dot] = streamLabel[stream];

  return (
    <section aria-label="Event log" className="border-rule flex min-h-0 flex-col max-lg:h-80 lg:border-l">
      <div className="border-rule flex items-center gap-3 border-b px-4 py-2">
        <h2 className="font-semibold">Event log</h2>
        <span className="text-dim flex items-center gap-1.5 text-xs" role="status">
          <span className={`size-2 rounded-full ${dot}`} />
          {label}
        </span>
        <select
          aria-label="Filter by severity"
          className="bg-deck border-rule ml-auto rounded border px-2 py-0.5 text-xs"
          value={severity}
          onChange={(e) => setSeverity(e.target.value as EventSeverity | '')}
        >
          <option value="">All severities</option>
          <option value="INFO">Info</option>
          <option value="WARN">Warnings</option>
          <option value="CRITICAL">Critical</option>
        </select>
      </div>
      {shown.length === 0 ? (
        <p className="text-dim p-4">No events to show.</p>
      ) : (
        <ol className="min-h-0 flex-1 overflow-auto font-mono text-[12px]" tabIndex={0}>
          {shown.map((e) => (
            <li key={e.id || `${e.created_at} ${e.message}`} className="border-rule/60 flex gap-2 border-b px-4 py-1">
              <time className="text-dim shrink-0" dateTime={e.created_at}>
                {new Date(e.created_at).toLocaleTimeString(undefined, { hour12: false })}
              </time>
              <span className={`w-16 shrink-0 ${severityClass[e.severity] ?? 'text-dim'}`}>{e.severity}</span>
              <span className="min-w-0 wrap-anywhere">
                <span className="text-action">{e.component}</span> {e.message}
              </span>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
