import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { useState } from "react";
import { api } from "../api/client";
import { canWrite } from "../api/rbac";
import type { FirewallConnection, Scope, Finding, Firewall, Organization, Rule, User } from "../api/types";
import { useEnv } from "../components/env";
import { FindingDrawer } from "../components/FindingDrawer";
import { Badge, Button, Card, ErrorText, fmtDate, Input, Label, PageHeader, Select, SeverityBadge, StatusBadge, Table, Td } from "../components/ui";

export default function Firewalls() {
  const { envId } = useEnv();
  const qc = useQueryClient();
  const fws = useQuery({ queryKey: ["firewalls", envId], queryFn: () => api.get<Firewall[]>("/firewalls", { environment_id: envId }), enabled: !!envId });
  const vendors = useQuery({ queryKey: ["vendors"], queryFn: () => api.get<{ vendor: string; name: string }[]>("/firewalls/vendors") });
  const [selected, setSelected] = useState<string | null>(null);
  const [form, setForm] = useState({ hostname: "", vendor: "cisco_asa" });
  // Same query key as the header, so this is served from cache.
  const me = useQuery({ queryKey: ["me"], queryFn: () => api.get<{ user: User; organization: Organization }>("/auth/me") });
  const writable = canWrite(me.data?.user.role);
  const [confirmId, setConfirmId] = useState<string | null>(null);
  const fwId = selected ?? fws.data?.[0]?.id ?? null;
  const create = useMutation({ mutationFn: () => api.post<Firewall>("/firewalls", { ...form, environment_id: envId }), onSuccess: (f) => { setSelected(f.id); void qc.invalidateQueries({ queryKey: ["firewalls"] }); } });
  return (
    <>
      <PageHeader title="Firewall assessment" subtitle="Vendor-neutral, read-only analysis of imported configurations. Nothing is ever pushed to a firewall." />
      <div className="grid gap-4 xl:grid-cols-4">
        <div className="min-w-0 space-y-4">
          <Card title="Firewalls">
            <ul className="space-y-1">
              {fws.data?.map((f) => (
                <li key={f.id} className="flex items-center gap-1"><button onClick={() => setSelected(f.id)} className={`min-w-0 flex-1 rounded px-2 py-1.5 text-left text-sm ${fwId === f.id ? "bg-cyan-500/10 text-cyan-500" : "hover:bg-slate-100 dark:hover:bg-navy-800"}`}>
                  {f.hostname} <span className="text-xs text-slate-500">{f.vendor} · v{f.configuration_version}</span>
                </button>
                {writable && <button aria-label={`Delete ${f.hostname}`} title="Delete firewall" onClick={() => { setSelected(f.id); setConfirmId(f.id); }}
                  className="rounded p-1.5 text-slate-400 hover:bg-red-500/10 hover:text-red-500"><Trash2 className="h-4 w-4" /></button>}</li>
              ))}
            </ul>
          </Card>
          <Card title="Register firewall">
            <div className="grid grid-cols-1 gap-2">
              <Label text="Hostname"><Input value={form.hostname} onChange={(e) => setForm({ ...form, hostname: e.target.value })} /></Label>
              <Label text="Vendor"><Select className="w-full" value={form.vendor} onChange={(e) => setForm({ ...form, vendor: e.target.value })}>{vendors.data?.map((v) => <option key={v.vendor} value={v.vendor}>{v.name}</option>)}</Select></Label>
              <ErrorText error={create.error} />
              <Button onClick={() => create.mutate()} disabled={!form.hostname}>Register</Button>
            </div>
          </Card>
        </div>
        <div className="min-w-0 xl:col-span-3">{fwId ? <FirewallDetail key={fwId} id={fwId} canDelete={writable} confirming={confirmId === fwId} setConfirming={(on) => setConfirmId(on ? fwId : null)} onDeleted={() => { setSelected(null); setConfirmId(null); void qc.invalidateQueries({ queryKey: ["firewalls"] }); }} /> : <Card><p className="text-sm text-slate-500">Register a firewall and upload its configuration export.</p></Card>}</div>
      </div>
    </>
  );
}

export function FirewallDetail({ id, canDelete, confirming: confirmDelete, setConfirming: setConfirmDelete, onDeleted }: {
  id: string; canDelete: boolean; confirming: boolean; setConfirming: (on: boolean) => void; onDeleted: () => void;
}) {
  const qc = useQueryClient();
  const del = useMutation({ mutationFn: () => api.del(`/firewalls/${id}`), onSuccess: onDeleted });
  const fw = useQuery({ queryKey: ["firewall", id], queryFn: () => api.get<Firewall>(`/firewalls/${id}`) });
  const rules = useQuery({ queryKey: ["rules", id], queryFn: () => api.get<Rule[]>(`/firewalls/${id}/rules`) });
  const findings = useQuery({ queryKey: ["fw-findings", id], queryFn: () => api.get<Finding[]>(`/firewalls/${id}/findings`) });
  const [sel, setSel] = useState<string | null>(null);
  const [tab, setTab] = useState<"findings" | "rules" | "connection">("findings");
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["rules", id] }); void qc.invalidateQueries({ queryKey: ["fw-findings", id] }); void qc.invalidateQueries({ queryKey: ["firewall", id] }); void qc.invalidateQueries({ queryKey: ["firewalls"] }); };
  const conn = useQuery({ queryKey: ["fw-conn", id], queryFn: () => api.get<FirewallConnection>(`/firewalls/${id}/connection`) });
  const pull = useMutation({
    mutationFn: () => api.post<{ task_id: string; result: { version?: number; rules?: number; unchanged?: boolean; drift?: Record<string, string[]> | null; error?: string } | null }>(`/firewalls/${id}/collect`),
    onSuccess: () => { refresh(); setTimeout(refresh, 4000); },
  });
  const upload = useMutation({
    mutationFn: (file: File) => { const fd = new FormData(); fd.append("file", file); return api.upload<{ version: number; rules: number; warnings: string[]; drift: Record<string, string[]> | null }>(`/firewalls/${id}/configurations`, fd); },
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["rules", id] }); void qc.invalidateQueries({ queryKey: ["fw-findings", id] }); void qc.invalidateQueries({ queryKey: ["firewall", id] }); },
  });
  const open = findings.data?.filter((f) => !["resolved", "mitigated", "false_positive"].includes(f.status)) ?? [];
  return (
    <Card title={`${fw.data?.hostname ?? ""} · ${fw.data?.vendor ?? ""} · imported ${fmtDate(fw.data?.last_imported_at)}`}
      actions={<>
        {conn.data?.url && <Button onClick={() => pull.mutate()} disabled={pull.isPending}>{pull.isPending ? "Pulling…" : "Pull live config"}</Button>}
        <label className="cursor-pointer rounded-md border border-slate-300 px-3 py-1.5 text-sm dark:border-navy-600">Upload configuration
          <input type="file" hidden onChange={(e) => e.target.files?.[0] && upload.mutate(e.target.files[0])} /></label>
        {canDelete && <Button variant="danger" onClick={() => setConfirmDelete(true)}>Delete firewall</Button>}</>}>
      {canDelete && confirmDelete && (
        <div role="alertdialog" ref={(el) => el?.scrollIntoView?.({ block: "nearest", behavior: "smooth" })} aria-label="Confirm firewall deletion" className="mb-3 rounded-md border border-red-500/50 bg-red-500/10 p-3 text-sm">
          <p>Delete <strong>{fw.data?.hostname}</strong>? This removes its stored configurations, {rules.data?.length ?? 0} rules, its findings and its live connection settings. It cannot be undone, and the deletion is recorded in the audit log.</p>
          <div className="mt-2 flex gap-2">
            <Button variant="danger" onClick={() => del.mutate()} disabled={del.isPending}>{del.isPending ? "Deleting…" : "Yes, delete it"}</Button>
            <Button variant="secondary" onClick={() => setConfirmDelete(false)}>Cancel</Button>
          </div>
        </div>
      )}
      <ErrorText error={upload.error ?? pull.error ?? del.error} />
      {fw.data?.last_collected_at && <p className="mb-2 text-xs text-slate-500">Last pulled live {fmtDate(fw.data.last_collected_at)} from {conn.data?.url}</p>}
      {fw.data?.last_collection_error && <p className="mb-2 text-sm text-red-500">Last live pull failed: {fw.data.last_collection_error}</p>}
      {pull.data && (pull.data.result?.version
        ? pull.data.result.unchanged ? <p className="mb-3 text-sm text-emerald-500">Pulled: configuration unchanged (version {pull.data.result.version}).</p>
        : <p className="mb-3 text-sm text-emerald-500">Pulled version {pull.data.result.version}: {pull.data.result.rules} rules.{pull.data.result.drift ? " Configuration drift detected since the previous version." : ""}</p>
        : !pull.data.result && <p className="mb-3 text-sm">Pull queued on the scanner worker.</p>)}
      {upload.data && (
        <p className="mb-3 text-sm">Imported version {upload.data.version}: {upload.data.rules} rules.
          {upload.data.drift && ` Drift: +${upload.data.drift.added?.length ?? 0} / -${upload.data.drift.removed?.length ?? 0} / ~${upload.data.drift.modified?.length ?? 0}.`}
          {upload.data.warnings.map((w) => <span key={w} className="block text-amber-500">{w}</span>)}</p>
      )}
      <div className="mb-3 flex gap-2">
        <Button variant={tab === "findings" ? "primary" : "secondary"} onClick={() => setTab("findings")}>Findings ({open.length})</Button>
        <Button variant={tab === "rules" ? "primary" : "secondary"} onClick={() => setTab("rules")}>Normalized rules ({rules.data?.length ?? 0})</Button>
        <Button variant={tab === "connection" ? "primary" : "secondary"} onClick={() => setTab("connection")}>Live connection{conn.data?.url ? " ✓" : ""}</Button>
      </div>
      {tab === "connection" ? (
        conn.data ? <ConnectionForm key={`${id}-${conn.dataUpdatedAt}`} id={id} vendor={fw.data?.vendor ?? ""} current={conn.data} /> : <p className="text-sm text-slate-500">Loading…</p>
      ) : tab === "findings" ? (
        <Table head={["Severity", "Check", "Finding", "Rule", "Confidence", "Status"]} empty={open.length === 0}>
          {open.map((f) => (
            <tr key={f.id} className="cursor-pointer hover:bg-slate-50 dark:hover:bg-navy-800" onClick={() => setSel(f.id)}>
              <Td><SeverityBadge severity={f.severity} /></Td><Td className="font-mono">{f.check_id}</Td><Td>{f.title.replace(/^[^:]+: /, "")}</Td>
              <Td className="font-mono text-xs">{String(f.evidence.rule_id ?? "")}</Td><Td>{f.confidence}</Td><Td><StatusBadge status={f.status} /></Td>
            </tr>
          ))}
        </Table>
      ) : (
        <Table head={["#", "Rule", "Action", "Source", "Destination", "Services", "Zones", "Log"]} empty={rules.data?.length === 0}>
          {rules.data?.map((r) => (
            <tr key={r.id} className={r.enabled ? "" : "opacity-50"}>
              <Td>{r.sequence}</Td><Td className="font-mono text-xs">{r.rule_identifier}<div className="text-slate-500">{r.description}</div></Td>
              <Td><Badge tone={r.action === "allow" ? "green" : "red"}>{r.action}</Badge></Td>
              <Td className="font-mono text-xs">{r.source.join(", ")}</Td><Td className="font-mono text-xs">{r.destination.join(", ")}</Td>
              <Td className="font-mono text-xs">{r.ports.join(", ")}</Td><Td className="text-xs">{r.source_zones.join(",") || "*"} → {r.destination_zones.join(",") || "*"}</Td>
              <Td>{r.logging_enabled ? "yes" : "no"}</Td>
            </tr>
          ))}
        </Table>
      )}
      <FindingDrawer id={sel} onClose={() => setSel(null)} />
    </Card>
  );
}

const HINT: Record<string, string> = {
  paloalto: "PAN-OS XML API. URL: https://<mgmt-ip>. Username and password of a read-only admin (or leave the username empty and put an API key in the secret).",
  fortigate: "FortiOS REST API. URL: https://<mgmt-ip>. Secret: a REST API administrator token with a read-only profile.",
  checkpoint: "Management API on the management server. URL: https://<mgmt-server>. Read-only administrator username and password. The session is opened read-only.",
  cisco_asa: "ASA REST API agent. URL: https://<mgmt-ip>. A user allowed to run 'show running-config'.",
  opnsense: "OPNsense API. URL: https://<mgmt-ip>. Username: API key. Secret: API secret (privilege: Diagnostics: Configuration History).",
};

function ConnectionForm({ id, vendor, current }: { id: string; vendor: string; current?: FirewallConnection }) {
  const { envId } = useEnv();
  const qc = useQueryClient();
  const scopes = useQuery({ queryKey: ["scopes", envId], queryFn: () => api.get<Scope[]>("/scopes", { environment_id: envId }), enabled: !!envId });
  const [f, setF] = useState({ url: current?.url ?? "", username: current?.username ?? "", secret: "", method: current?.method ?? current?.methods[0] ?? "http", verify_tls: current?.verify_tls ?? true, scope_id: current?.scope_id ?? "" });
  const save = useMutation({
    mutationFn: () => api.put(`/firewalls/${id}/connection`, { ...f, secret: f.secret === "" ? undefined : f.secret }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["fw-conn", id] }),
  });
  const remove = useMutation({ mutationFn: () => api.del(`/firewalls/${id}/connection`), onSuccess: () => void qc.invalidateQueries({ queryKey: ["fw-conn", id] }) });
  return (
    <div className="max-w-2xl space-y-3">
      <p className="text-xs text-slate-500">
        The platform only reads configuration. It never changes a firewall. Use a read-only account. The secret is stored encrypted and never shown again.
        The management address must be inside an approved scope, and pulls run from the scanner worker.
      </p>
      <p className="text-xs text-slate-500">{f.method === "http" ? "Plain HTTP(S) GET of a URL that returns the configuration text (for example an agent printing iptables-save), with optional basic authentication." : HINT[vendor]}</p>
      <div className="grid gap-2 sm:grid-cols-2">
        <Label text="URL"><Input placeholder="https://10.99.0.11" value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} /></Label>
        <Label text="Method"><Select value={f.method} onChange={(e) => setF({ ...f, method: e.target.value })}>{(current?.methods ?? ["http"]).map((m) => <option key={m} value={m}>{m === "auto" ? "Vendor API" : "HTTP(S) URL"}</option>)}</Select></Label>
        <Label text="Username / API key"><Input autoComplete="off" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} /></Label>
        <Label text={current?.has_secret ? "Secret (stored; leave blank to keep)" : "Password / token / API secret"}><Input type="password" autoComplete="new-password" value={f.secret} onChange={(e) => setF({ ...f, secret: e.target.value })} /></Label>
        <Label text="Approved scope containing the management address"><Select value={f.scope_id} onChange={(e) => setF({ ...f, scope_id: e.target.value })}><option value="" />{scopes.data?.filter((s) => s.is_active).map((s) => <option key={s.id} value={s.id}>{s.name}{s.approved_at ? "" : " (not approved)"}</option>)}</Select></Label>
        <Label text="TLS certificate"><Select value={String(f.verify_tls)} onChange={(e) => setF({ ...f, verify_tls: e.target.value === "true" })}><option value="true">Verify (recommended)</option><option value="false">Do not verify (self-signed lab device)</option></Select></Label>
      </div>
      <ErrorText error={save.error ?? remove.error} />
      {save.isSuccess && <p className="text-sm text-emerald-500">Connection saved. Use “Pull live config”.</p>}
      <div className="flex gap-2">
        <Button onClick={() => save.mutate()} disabled={!f.url || !f.scope_id}>Save connection</Button>
        {current?.url && <Button variant="danger" onClick={() => remove.mutate()}>Remove</Button>}
      </div>
    </div>
  );
}
