import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api, download } from "../api/client";
import { canWrite } from "../api/rbac";
import type { Assessment, Asset, Organization, Page, Scope, User, Zone } from "../api/types";
import { useEnv } from "../components/env";
import { Badge, Button, Card, ErrorText, fmtDate, Input, Label, PageHeader, Select, StatusBadge, Table, Td } from "../components/ui";

export default function Assets() {
  const { envId } = useEnv();
  const qc = useQueryClient();
  const [q, setQ] = useState("");
  const [zone, setZone] = useState("");
  const [exposed, setExposed] = useState("");
  const [offset, setOffset] = useState(0);
  const zones = useQuery({ queryKey: ["zones", envId], queryFn: () => api.get<Zone[]>("/zones", { environment_id: envId }), enabled: !!envId });
  const assets = useQuery({
    queryKey: ["assets", envId, q, zone, exposed, offset],
    queryFn: () => api.get<Page<Asset>>("/assets", { environment_id: envId, q, zone_id: zone, internet_exposed: exposed || undefined, limit: 50, offset }),
    enabled: !!envId,
  });
  const zoneName = (id: string | null) => zones.data?.find((z) => z.id === id)?.name ?? "Unassigned";
  const [form, setForm] = useState({ hostname: "", ip_address: "", asset_type: "web_server", business_criticality: 3, internet_exposed: false });
  const create = useMutation({
    mutationFn: () => api.post("/assets", { ...form, environment_id: envId }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["assets"] }); setForm({ ...form, hostname: "", ip_address: "" }); },
  });
  const importCsv = useMutation({
    mutationFn: (file: File) => { const fd = new FormData(); fd.append("environment_id", envId!); fd.append("file", file); return api.upload<{ created: number; updated: number; errors: string[] }>("/assets/import", fd); },
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["assets"] }),
  });
  return (
    <>
      <PageHeader title="DMZ assets" subtitle="Inventory of discovered and confirmed assets"
        actions={<>
          <label className="cursor-pointer rounded-md border border-slate-300 px-3 py-1.5 text-sm dark:border-navy-600">Import CSV
            <input type="file" accept=".csv" hidden onChange={(e) => e.target.files?.[0] && importCsv.mutate(e.target.files[0])} />
          </label>
          <Button variant="secondary" onClick={() => void download(`/assets/export?environment_id=${envId}`, "assets.csv")}>Export CSV</Button>
        </>} />
      {importCsv.data && <p className="mb-3 text-sm">Imported: {importCsv.data.created} created, {importCsv.data.updated} updated, {importCsv.data.errors.length} errors.</p>}
      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2" title={`Assets (${assets.data?.total ?? 0})`}
          actions={<>
            <Input placeholder="Search hostname, IP, owner" value={q} onChange={(e) => { setQ(e.target.value); setOffset(0); }} className="w-56" />
            <Select value={zone} onChange={(e) => setZone(e.target.value)} aria-label="Zone"><option value="">All zones</option>{zones.data?.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}</Select>
            <Select value={exposed} onChange={(e) => setExposed(e.target.value)} aria-label="Exposure"><option value="">Any exposure</option><option value="true">Internet-facing</option><option value="false">Internal</option></Select>
          </>}>
          <Table head={["Hostname", "IP", "Type", "Zone", "Criticality", "Status", "Last seen"]} empty={assets.data?.items.length === 0}>
            {assets.data?.items.map((a) => (
              <tr key={a.id}>
                <Td><Link className="text-cyan-600 hover:underline dark:text-cyan-400" to={`/assets/${a.id}`}>{a.hostname || "—"}</Link> {a.internet_exposed && <Badge tone="red">internet</Badge>}</Td>
                <Td className="font-mono">{a.ip_address}</Td><Td>{a.asset_type.replace(/_/g, " ")}</Td><Td>{zoneName(a.network_zone_id)}</Td>
                <Td>{a.business_criticality}/5</Td>
                <Td>{a.authorized ? <Badge tone="green">confirmed</Badge> : <Badge tone="amber">discovered, unconfirmed</Badge>}</Td>
                <Td>{fmtDate(a.last_seen_at)}</Td>
              </tr>
            ))}
          </Table>
          <div className="mt-2 flex justify-end gap-2">
            <Button variant="secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 50))}>Previous</Button>
            <Button variant="secondary" disabled={(assets.data?.total ?? 0) <= offset + 50} onClick={() => setOffset(offset + 50)}>Next</Button>
          </div>
        </Card>
        <div className="space-y-4">
          <Card title="Add asset">
            <div className="grid gap-2">
              <Label text="Hostname"><Input value={form.hostname} onChange={(e) => setForm({ ...form, hostname: e.target.value })} /></Label>
              <Label text="IP address"><Input value={form.ip_address} onChange={(e) => setForm({ ...form, ip_address: e.target.value })} /></Label>
              <Label text="Category"><Select value={form.asset_type} onChange={(e) => setForm({ ...form, asset_type: e.target.value })}>
                {["web_server", "application_server", "reverse_proxy", "waf", "dns_server", "mail_gateway", "load_balancer", "vpn_gateway", "file_transfer", "api_gateway", "network_appliance", "other"].map((c) => <option key={c} value={c}>{c.replace(/_/g, " ")}</option>)}
              </Select></Label>
              <Label text="Business criticality (1-5)"><Input type="number" min={1} max={5} value={form.business_criticality} onChange={(e) => setForm({ ...form, business_criticality: Number(e.target.value) })} /></Label>
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.internet_exposed} onChange={(e) => setForm({ ...form, internet_exposed: e.target.checked })} /> Internet-facing</label>
              <ErrorText error={create.error} />
              <Button onClick={() => create.mutate()} disabled={!form.ip_address || create.isPending}>Add asset</Button>
            </div>
          </Card>
          <Discovery />
        </div>
      </div>
    </>
  );
}

function Discovery() {
  const { envId } = useEnv();
  const qc = useQueryClient();
  const scopes = useQuery({ queryKey: ["scopes", envId], queryFn: () => api.get<Scope[]>("/scopes", { environment_id: envId }), enabled: !!envId });
  const jobs = useQuery({ queryKey: ["jobs", envId], queryFn: () => api.get<Page<Assessment>>("/discovery/jobs", { environment_id: envId, limit: 50 }), enabled: !!envId, refetchInterval: 5000 });
  const [scopeId, setScopeId] = useState("");
  const [targets, setTargets] = useState("");
  const [wholeScope, setWholeScope] = useState(false);
  const [profile, setProfile] = useState("standard");
  const approved = scopes.data?.filter((s) => s.approved_at && s.is_active) ?? [];
  const run = useMutation({
    mutationFn: () => api.post("/discovery/jobs", { environment_id: envId, scope_id: scopeId, plugin: "nmap", targets: wholeScope ? [] : [targets], whole_scope: wholeScope, options: { profile } }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["jobs"] }),
  });
  // Same query key as the header, so this is served from cache.
  const me = useQuery({ queryKey: ["me"], queryFn: () => api.get<{ user: User; organization: Organization }>("/auth/me") });
  const writable = canWrite(me.data?.user.role);
  return (
    <Card title="Authorized discovery">
      <div className="grid gap-2">
        <Label text="Approved scope"><Select value={scopeId} onChange={(e) => setScopeId(e.target.value)}>
          <option value="">Select an approved scope</option>
          {approved.map((s) => <option key={s.id} value={s.id}>{s.name} ({s.allowed_cidrs.join(", ")})</option>)}
        </Select></Label>
        {approved.length === 0 && <p className="text-xs text-slate-500">No approved scope. An administrator creates and approves scopes under Administration.</p>}
        <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
          <input type="checkbox" checked={wholeScope} onChange={(e) => setWholeScope(e.target.checked)} />
          Scan the entire approved scope
        </label>
        {!wholeScope && (
          <Label text="Targets (inside the scope)">
            <textarea
              rows={3}
              className="w-full min-w-0 rounded-md border border-slate-300 bg-white px-2 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-900"
              placeholder={"172.20.10.0/24\n172.20.20.10-172.20.20.60\n10.20.0.5, 10.20.0.9"}
              value={targets}
              onChange={(e) => setTargets(e.target.value)}
            />
          </Label>
        )}
        <p className="text-xs text-slate-500">
          Networks (CIDR), ranges (a.b.c.d-a.b.c.e or a.b.c.d-e), single addresses and approved hostnames, separated by commas, spaces or new lines.
          Large ranges are split into several jobs automatically. Anything outside the approved scope rejects the whole request.
        </p>
        <Label text="Profile"><Select value={profile} onChange={(e) => setProfile(e.target.value)}>
          <option value="discovery">Host discovery only</option><option value="quick">Top 100 TCP ports (fast, large ranges)</option><option value="standard">Top 1000 TCP ports + versions</option><option value="thorough">All TCP ports + versions</option>
        </Select></Label>
        <ErrorText error={run.error} />
        <Button onClick={() => run.mutate()} disabled={!scopeId || (!wholeScope && !targets.trim()) || run.isPending}>Start scan</Button>
      </div>
      <DiscoveryJobs jobs={jobs.data?.items ?? []} canCancel={writable} />
    </Card>
  );
}

const ACTIVE = ["pending", "running"];
const isActive = (j: Assessment) => ACTIVE.includes(j.status);
type Pending = { kind: "job"; job: Assessment } | { kind: "batch"; id: string; jobs: Assessment[] };

/** Discovery jobs, with jobs of one split request grouped together. Each
 * pending or running job can be cancelled, and so can the whole request;
 * both ask for confirmation first. Hidden for read-only roles. */
export function DiscoveryJobs({ jobs, canCancel }: { jobs: Assessment[]; canCancel: boolean }) {
  const qc = useQueryClient();
  const [confirm, setConfirm] = useState<Pending | null>(null);
  const done = () => { setConfirm(null); void qc.invalidateQueries({ queryKey: ["jobs"] }); };
  const cancelJob = useMutation({ mutationFn: (id: string) => api.post(`/discovery/jobs/${id}/cancel`), onSuccess: done });
  const cancelBatch = useMutation({ mutationFn: (id: string) => api.post(`/discovery/batches/${id}/cancel`), onSuccess: done });
  const busy = cancelJob.isPending || cancelBatch.isPending;

  // Keep list order; a batch is shown where its first job appears.
  const groups: { id: string; batch: boolean; jobs: Assessment[] }[] = [];
  const byBatch = new Map<string, { id: string; batch: boolean; jobs: Assessment[] }>();
  for (const j of jobs) {
    const b = j.configuration?.batch?.id;
    if (!b) { groups.push({ id: j.id, batch: false, jobs: [j] }); continue; }
    let g = byBatch.get(b);
    if (!g) { g = { id: b, batch: true, jobs: [] }; byBatch.set(b, g); groups.push(g); }
    g.jobs.push(j);
  }
  for (const g of groups) g.jobs.sort((a, b) => (a.configuration?.batch?.index ?? 0) - (b.configuration?.batch?.index ?? 0));

  const row = (j: Assessment) => (
    <li key={j.id} className="flex items-center justify-between gap-2">
      <span className="min-w-0 break-all">
        <StatusBadge status={j.status} /> {j.configuration?.batch ? `job ${j.configuration.batch.index}/${j.configuration.batch.count} · ` : ""}{j.assessment_type} {j.targets.slice(0, 4).join(", ")}{j.targets.length > 4 ? ` +${j.targets.length - 4} more` : ""}
      </span>
      <span className="flex shrink-0 items-center gap-2">
        {j.error && <span className="text-red-500" title={j.error}>error</span>}
        {canCancel && isActive(j) && (
          <Button variant="secondary" className="px-2 py-0.5 text-xs" onClick={() => setConfirm({ kind: "job", job: j })} disabled={busy}>Cancel</Button>
        )}
      </span>
    </li>
  );

  return (
    <div className="mt-3 space-y-2 text-xs">
      {confirm && (
        <div role="alertdialog" aria-label="Confirm cancelling discovery" className="rounded-md border border-red-500/50 bg-red-500/10 p-3 text-sm">
          {confirm.kind === "job" ? (
            <p>Cancel this {confirm.job.status} job ({confirm.job.targets.slice(0, 2).join(", ")}{confirm.job.targets.length > 2 ? "…" : ""})? A running scan is stopped within a few seconds and its partial results are discarded. The other jobs of the request keep running.</p>
          ) : (
            <p>Cancel the whole discovery request? {confirm.jobs.filter(isActive).length} of {confirm.jobs.length} jobs are still pending or running and will be stopped. Jobs that already finished keep their results.</p>
          )}
          <p className="mt-1 text-xs text-slate-500">The cancellation is recorded in the audit log.</p>
          <ErrorText error={cancelJob.error ?? cancelBatch.error} />
          <div className="mt-2 flex gap-2">
            <Button variant="danger" disabled={busy} onClick={() => (confirm.kind === "job" ? cancelJob.mutate(confirm.job.id) : cancelBatch.mutate(confirm.id))}>
              {busy ? "Cancelling…" : confirm.kind === "job" ? "Yes, cancel job" : "Yes, cancel request"}
            </Button>
            <Button variant="secondary" disabled={busy} onClick={() => setConfirm(null)}>Keep scanning</Button>
          </div>
        </div>
      )}
      {groups.map((g) =>
        g.batch ? (
          <div key={g.id} className="rounded-md border border-slate-200 p-2 dark:border-navy-700">
            <div className="mb-1 flex items-center justify-between gap-2">
              <span className="font-medium">Request split into {g.jobs[0]?.configuration?.batch?.count ?? g.jobs.length} jobs · {g.jobs.filter(isActive).length} active</span>
              {canCancel && g.jobs.some(isActive) && (
                <Button variant="danger" className="px-2 py-0.5 text-xs" onClick={() => setConfirm({ kind: "batch", id: g.id, jobs: g.jobs })} disabled={busy}>Cancel request</Button>
              )}
            </div>
            <ul className="space-y-1">{g.jobs.map(row)}</ul>
          </div>
        ) : (
          <ul key={g.id}>{g.jobs.map(row)}</ul>
        ),
      )}
    </div>
  );
}
