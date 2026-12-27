import type { SiteStatus, TunnelStatus } from './types';

export const UP = '#34d399';
export const WARN = '#fbbf24';
export const DOWN = '#f87171';
export const IDLE = '#9ab0c1';

export const tunnelColor: Record<TunnelStatus, string> = {
  HEALTHY: UP,
  UP,
  DEGRADED: WARN,
  RECOVERING: DOWN,
  DOWN,
};

export const siteColor: Record<SiteStatus, string> = {
  ACTIVE: UP,
  DEGRADED: WARN,
  PENDING: IDLE,
};

/** Higher is worse. Used when two records describe the same site pair. */
export const tunnelRank: Record<TunnelStatus, number> = {
  HEALTHY: 0,
  UP: 1,
  DEGRADED: 2,
  RECOVERING: 3,
  DOWN: 4,
};

export const formatRtt = (ms: number) => (ms > 0 ? `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms` : 'no RTT');

export function formatTime(iso: string | undefined): string {
  if (!iso || iso.startsWith('0001-')) return 'never';
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString(undefined, { hour12: false });
}
