import type { RegisterServiceRequest, RegisterSiteRequest, ServiceRecord, Site } from './types';

export const API = '/api/v1';

async function request(path: string, init?: RequestInit): Promise<unknown> {
  const res = await fetch(`${API}${path}`, {
    ...init,
    headers: { Accept: 'application/json', ...init?.headers },
    signal: AbortSignal.timeout(8000),
  });
  const text = await res.text();
  let body: unknown = null;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      // An HTML page or plain-text error is not API data.
      if (res.ok) throw new Error(`${path} did not return JSON`);
      body = text.trim();
    }
  }
  if (!res.ok) throw new Error(errorText(body) || `${res.status} ${res.statusText}`);
  return body;
}

function errorText(body: unknown): string {
  if (typeof body === 'string') return body;
  if (body && typeof body === 'object') {
    const { error, message } = body as { error?: unknown; message?: unknown };
    if (typeof error === 'string') return error;
    if (typeof message === 'string') return message;
  }
  return '';
}

/** Lists arrive as a bare array (Go sends `null` when empty) or wrapped in an object. */
export async function getList<T>(name: string): Promise<T[]> {
  const body = await request(`/${name}`);
  if (body === null) return [];
  if (Array.isArray(body)) return body as T[];
  const wrapped = body as Record<string, unknown>;
  for (const key of [name, 'data', 'items']) {
    if (Array.isArray(wrapped[key])) return wrapped[key] as T[];
    if (wrapped[key] === null) return [];
  }
  throw new Error(`/${name} returned an unexpected shape`);
}

const post = (path: string, payload?: unknown) =>
  request(path, {
    method: 'POST',
    ...(payload === undefined
      ? {}
      : { body: JSON.stringify(payload), headers: { 'Content-Type': 'application/json' } }),
  });

export const registerSite = (req: RegisterSiteRequest) => post('/sites', req) as Promise<Site | null>;
export const registerService = (req: RegisterServiceRequest) =>
  post('/services', req) as Promise<ServiceRecord | null>;
export const reconcile = () => post('/reconcile');
