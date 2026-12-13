import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useParams } from "react-router-dom";
import { api } from "../api/client";
import type { Asset, Finding, Service, Zone } from "../api/types";
import { FindingDrawer } from "../components/FindingDrawer";
import { Badge, Button, Card, fmtDate, Input, Label, PageHeader, Select, SeverityBadge, StatusBadge, Table, Td } from "../components/ui";

export default function AssetDetail() {
  const { id } = useParams();
  const qc = useQueryClient();
  const a = useQuery({ queryKey: ["asset", id], queryFn: () => api.get<Asset>(`/assets/${id}`) });
  const svcs = useQuery({ queryKey: ["asset-svcs", id], queryFn: () => api.get<Service[]>(`/assets/${id}/services`) });
  const fs = useQuery({ queryKey: ["asset-findings", id], queryFn: () => api.get<Finding[]>(`/assets/${id}/vulnerabilities`) });
  const zones = useQuery({ queryKey: ["zones", a.data?.environment_id], queryFn: () => api.get<Zone[]>("/zones", { environment_id: a.data?.environment_id }), enabled: !!a.data });
  const [sel, setSel] = useState<string | null>(null);
  const [edit, setEdit] = useState<Partial<Asset>>({});
  const save = useMutation({
    mutationFn: (body: Partial<Asset>) => api.patch(`/assets/${id}`, body),
    onSuccess: () => { setEdit({}); void qc.invalidateQueries({ queryKey: ["asset", id] }); },
  });
  if (!a.data) return null;
  const v = { ...a.data, ...edit };
  return (
    <>
      <PageHeader title={a.data.hostname || a.data.ip_address} subtitle={`${a.data.ip_address} · ${a.data.operating_system || "OS unknown"}`}
        actions={!a.data.authorized ? <Button onClick={() => save.mutate({ authorized: true })}>Confirm as authorized asset</Button> : <Badge tone="green">Authorized</Badge>} />
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Profile">
          <div className="grid gap-2">
            <Label text="Zone"><Select value={v.network_zone_id ?? ""} onChange={(e) => setEdit({ ...edit, network_zone_id: e.target.value || null })}>
              <option value="">Unassigned</option>{zones.data?.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}
            </Select></Label>
            <Label text="Business owner"><Input value={v.business_owner} onChange={(e) => setEdit({ ...edit, business_owner: e.target.value })} /></Label>
            <Label text="Technical owner"><Input value={v.technical_owner} onChange={(e) => setEdit({ ...edit, technical_owner: e.target.value })} /></Label>
            <Label text="Business criticality"><Input type="number" min={1} max={5} value={v.business_criticality} onChange={(e) => setEdit({ ...edit, business_criticality: Number(e.target.value) })} /></Label>
            <Label text="Tags (comma separated; compensating:waf lowers contextual risk)"><Input value={v.tags.join(",")} onChange={(e) => setEdit({ ...edit, tags: e.target.value.split(",").map((t) => t.trim()).filter(Boolean) })} /></Label>
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={v.internet_exposed} onChange={(e) => setEdit({ ...edit, internet_exposed: e.target.checked })} /> Internet-facing</label>
            <Label text="Lifecycle"><Select value={v.lifecycle_status} onChange={(e) => setEdit({ ...edit, lifecycle_status: e.target.value })}>{["discovered", "confirmed", "retired"].map((s) => <option key={s}>{s}</option>)}</Select></Label>
            <Button onClick={() => save.mutate(edit)} disabled={!Object.keys(edit).length}>Save</Button>
            <p className="text-xs text-slate-500">First discovered {fmtDate(a.data.first_discovered_at)} · last seen {fmtDate(a.data.last_seen_at)} · last assessed {fmtDate(a.data.last_assessed_at)}</p>
          </div>
        </Card>
        <Card title="Services" className="lg:col-span-2">
          <Table head={["Port", "Service", "Product / version", "CPE", "Source"]} empty={svcs.data?.length === 0}>
            {svcs.data?.map((s) => <tr key={s.id}><Td className="font-mono">{s.port}/{s.protocol}</Td><Td>{s.service_name}</Td><Td>{s.product} {s.service_version}</Td><Td className="font-mono text-xs">{s.cpe}</Td><Td>{s.detection_source}</Td></tr>)}
          </Table>
        </Card>
        <Card title="Findings" className="lg:col-span-3">
          <Table head={["Severity", "Title", "Risk", "Type", "Status", "Last detected"]} empty={fs.data?.length === 0}>
            {fs.data?.map((f) => (
              <tr key={f.id} className="cursor-pointer hover:bg-slate-50 dark:hover:bg-navy-800" onClick={() => setSel(f.id)}>
                <Td><SeverityBadge severity={f.severity} /></Td><Td>{f.title}</Td><Td>{f.contextual_risk_score ?? "—"}</Td><Td>{f.finding_type}</Td><Td><StatusBadge status={f.status} /></Td><Td>{fmtDate(f.last_detected_at)}</Td>
              </tr>
            ))}
          </Table>
        </Card>
      </div>
      <FindingDrawer id={sel} onClose={() => setSel(null)} />
    </>
  );
}
