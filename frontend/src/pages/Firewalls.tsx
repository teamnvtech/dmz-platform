import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../api/client";
import type { Finding, Firewall, Rule } from "../api/types";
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
                <li key={f.id}><button onClick={() => setSelected(f.id)} className={`w-full rounded px-2 py-1.5 text-left text-sm ${fwId === f.id ? "bg-cyan-500/10 text-cyan-500" : "hover:bg-slate-100 dark:hover:bg-navy-800"}`}>
                  {f.hostname} <span className="text-xs text-slate-500">{f.vendor} · v{f.configuration_version}</span>
                </button></li>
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
        <div className="min-w-0 xl:col-span-3">{fwId ? <FirewallDetail id={fwId} /> : <Card><p className="text-sm text-slate-500">Register a firewall and upload its configuration export.</p></Card>}</div>
      </div>
    </>
  );
}

function FirewallDetail({ id }: { id: string }) {
  const qc = useQueryClient();
  const fw = useQuery({ queryKey: ["firewall", id], queryFn: () => api.get<Firewall>(`/firewalls/${id}`) });
  const rules = useQuery({ queryKey: ["rules", id], queryFn: () => api.get<Rule[]>(`/firewalls/${id}/rules`) });
  const findings = useQuery({ queryKey: ["fw-findings", id], queryFn: () => api.get<Finding[]>(`/firewalls/${id}/findings`) });
  const [sel, setSel] = useState<string | null>(null);
  const [tab, setTab] = useState<"findings" | "rules">("findings");
  const upload = useMutation({
    mutationFn: (file: File) => { const fd = new FormData(); fd.append("file", file); return api.upload<{ version: number; rules: number; warnings: string[]; drift: Record<string, string[]> | null }>(`/firewalls/${id}/configurations`, fd); },
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["rules", id] }); void qc.invalidateQueries({ queryKey: ["fw-findings", id] }); void qc.invalidateQueries({ queryKey: ["firewall", id] }); },
  });
  const open = findings.data?.filter((f) => !["resolved", "mitigated", "false_positive"].includes(f.status)) ?? [];
  return (
    <Card title={`${fw.data?.hostname ?? ""} · ${fw.data?.vendor ?? ""} · imported ${fmtDate(fw.data?.last_imported_at)}`}
      actions={<label className="cursor-pointer rounded-md bg-cyan-600 px-3 py-1.5 text-sm text-white">Upload configuration
        <input type="file" hidden onChange={(e) => e.target.files?.[0] && upload.mutate(e.target.files[0])} /></label>}>
      <ErrorText error={upload.error} />
      {upload.data && (
        <p className="mb-3 text-sm">Imported version {upload.data.version}: {upload.data.rules} rules.
          {upload.data.drift && ` Drift: +${upload.data.drift.added?.length ?? 0} / -${upload.data.drift.removed?.length ?? 0} / ~${upload.data.drift.modified?.length ?? 0}.`}
          {upload.data.warnings.map((w) => <span key={w} className="block text-amber-500">{w}</span>)}</p>
      )}
      <div className="mb-3 flex gap-2">
        <Button variant={tab === "findings" ? "primary" : "secondary"} onClick={() => setTab("findings")}>Findings ({open.length})</Button>
        <Button variant={tab === "rules" ? "primary" : "secondary"} onClick={() => setTab("rules")}>Normalized rules ({rules.data?.length ?? 0})</Button>
      </div>
      {tab === "findings" ? (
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
