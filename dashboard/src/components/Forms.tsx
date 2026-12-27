import { useState, type FormEvent, type InputHTMLAttributes, type ReactNode } from 'react';
import { registerService, registerSite } from '../lib/api';
import type { Site } from '../lib/types';

function Field({ label, hint, ...input }: { label: string; hint?: string } & InputHTMLAttributes<HTMLInputElement>) {
  return (
    <label className="block">
      <span className="font-medium">{label}</span>
      {hint && <span className="text-dim"> ({hint})</span>}
      <input className="field" autoComplete="off" spellCheck={false} {...input} />
    </label>
  );
}

type Result = { ok: boolean; text: string } | null;

function Form({
  action,
  onSubmit,
  children,
}: {
  action: string;
  onSubmit: (values: Record<string, string>) => Promise<string>;
  children: ReactNode;
}) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result>(null);

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const values = Object.fromEntries(
      [...new FormData(form)].map(([key, value]) => [key, String(value).trim()]),
    );
    setBusy(true);
    setResult(null);
    try {
      setResult({ ok: true, text: await onSubmit(values) });
      form.reset();
    } catch (err) {
      setResult({ ok: false, text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-3 p-4">
      {children}
      <button type="submit" className="btn-primary w-full" disabled={busy}>
        {busy ? 'Registering…' : action}
      </button>
      <p role="status" className={result?.ok ? 'text-up' : 'text-down'}>
        {result?.text}
      </p>
    </form>
  );
}

export function SiteForm({ onDone }: { onDone: () => void }) {
  return (
    <Form
      action="Register site"
      onSubmit={async (v) => {
        const site = await registerSite({
          name: v.name,
          ipv4_cidr: v.ipv4_cidr,
          underlay_ip: v.underlay_ip,
          wg_pubkey: v.wg_pubkey || undefined,
          wg_endpoint: v.wg_endpoint || undefined,
          pool4_cidr: v.pool4_cidr || undefined,
          site_index: v.site_index ? Number(v.site_index) : undefined,
        });
        onDone();
        return `Registered ${site?.name ?? v.name}.`;
      }}
    >
      <Field label="Site name" name="name" required placeholder="site-a" />
      <Field label="IPv4 CIDR" hint="may overlap" name="ipv4_cidr" required placeholder="10.10.0.0/16" />
      <Field label="Underlay IP" name="underlay_ip" required placeholder="203.0.113.10" />
      <Field
        label="Site index"
        hint="same on every node"
        name="site_index"
        type="number"
        min={1}
        max={65534}
        placeholder="automatic"
      />
      <Field label="WireGuard public key" hint="optional" name="wg_pubkey" />
      <Field label="WireGuard endpoint" hint="optional" name="wg_endpoint" placeholder="203.0.113.10:51820" />
      <Field label="NAT64 pool4 CIDR" hint="optional" name="pool4_cidr" placeholder="10.10.254.1/32" />
    </Form>
  );
}

export function ServiceForm({ sites, onDone }: { sites: Site[]; onDone: () => void }) {
  if (sites.length === 0) {
    return <p className="text-dim p-4">Register a site first. A service name always points at one site.</p>;
  }
  return (
    <Form
      action="Register service"
      onSubmit={async (v) => {
        const service = await registerService({
          fqdn: v.fqdn,
          site_id: v.site_id,
          local_ipv4: v.local_ipv4,
          port: v.port ? Number(v.port) : undefined,
        });
        onDone();
        return `Registered ${service?.fqdn ?? v.fqdn}.`;
      }}
    >
      <Field label="Service name" name="fqdn" required placeholder="db.site-a.aethermesh.internal" />
      <label className="block">
        <span className="font-medium">Site</span>
        <select name="site_id" className="field" required>
          {sites.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name} ({s.ipv4_cidr})
            </option>
          ))}
        </select>
      </label>
      <Field label="Local IPv4" hint="inside that site" name="local_ipv4" required placeholder="10.10.1.10" />
      <Field label="Port" hint="optional" name="port" type="number" min={1} max={65535} placeholder="5432" />
    </Form>
  );
}
