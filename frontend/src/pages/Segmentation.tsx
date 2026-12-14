import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Background, Controls, MarkerType, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMemo, useState } from "react";
import { api } from "../api/client";
import type { Asset, Page, Scope, Zone } from "../api/types";
import { useEnv } from "../components/env";
import { Button, Card, ErrorText, Input, Label, PageHeader, Select, Table, Td, Badge } from "../components/ui";
import { FindingsTable } from "./Vulnerabilities";

interface Topology {
  zones: { id: string; name: string; zone_type: string; cidrs: string[]; trust_level: number; asset_count?: number }[];
  assets: { id: string; label: string; ip: string; zone_id: string | null; internet_exposed: boolean }[];
  graph: { edges: { source: string; target: string; ports: number[]; evidence_type: string; reference: Record<string, string> }[] };
  relationships: { source: string; target: string; services: string[]; evidence: { type: string; status: string }[] }[];
}

const EVIDENCE_COLOR: Record<string, string> = { observed: "#10b981", configured: "#22d3ee", documented: "#a78bfa", inferred: "#fbbf24" };
const ZONE_COLOR: Record<string, string> = { internet: "#ef4444", external_dmz: "#f97316", application_dmz: "#f59e0b", internal_dmz: "#eab308", corporate_lan: "#3b82f6", database: "#8b5cf6", management: "#ec4899", restricted: "#6366f1" };

export function TopologyView({ topo }: { topo: Topology }) {
  const { nodes, edges } = useMemo(() => {
    const zs = [...topo.zones].sort((a, b) => a.trust_level - b.trust_level);
    const nodes: Node[] = [];
    const colW = 230;
    const byZone = new Map<string, Topology["assets"]>();
    topo.assets.forEach((a) => { const k = a.zone_id ?? "none"; byZone.set(k, [...(byZone.get(k) ?? []), a]); });
    const zoneNodeByName = new Map<string, string>();
    zs.forEach((z, i) => {
      const members = byZone.get(z.id) ?? [];
      const h = Math.max(110, 76 + members.length * 52);
      const hidden = (z.asset_count ?? members.length) - members.length;
      nodes.push({ id: `z-${z.id}`, position: { x: i * colW, y: 0 }, data: { label: `${z.name}\n${z.cidrs.join(", ")}${hidden > 0 ? `\n${members.length} of ${(z.asset_count ?? 0).toLocaleString()} assets shown` : ""}` },
        style: { width: colW - 30, height: h, background: `${ZONE_COLOR[z.zone_type] ?? "#64748b"}14`, border: `1px solid ${ZONE_COLOR[z.zone_type] ?? "#64748b"}`, color: "#cbd5e1", fontSize: 11, whiteSpace: "pre-line", textAlign: "left", padding: 6, borderRadius: 10 } });
      zoneNodeByName.set(z.name, `z-${z.id}`);
      members.forEach((a, j) => nodes.push({ id: `asset:${a.id}`, parentId: `z-${z.id}`, extent: "parent", position: { x: 10, y: 60 + j * 52 },
        data: { label: `${a.label}\n${a.ip}` }, style: { width: colW - 50, fontSize: 11, whiteSpace: "pre-line", background: "#111d36", color: "#e2e8f0", border: a.internet_exposed ? "1px solid #ef4444" : "1px solid #26385e", borderRadius: 6, padding: 4 } }));
    });
    if (!zs.some((z) => z.zone_type === "internet")) nodes.push({ id: "internet", position: { x: -colW, y: 0 }, data: { label: "Internet" }, style: { background: "#ef444422", color: "#fecaca", border: "1px solid #ef4444" } });
    const internetId = zs.find((z) => z.zone_type === "internet");
    const map = (id: string) => (id === "internet" ? (internetId ? `z-${internetId.id}` : "internet") : id.startsWith("zone:") ? zoneNodeByName.get(id.slice(5)) ?? id : id);
    const seen = new Set<string>();
    const edges: Edge[] = [];
    topo.graph.edges.forEach((e, i) => {
      const s = map(e.source), t = map(e.target);
      const key = `${s}-${t}`;
      if (seen.has(key)) return;
      seen.add(key);
      edges.push({ id: `g${i}`, source: s, target: t, label: e.ports.length ? e.ports.slice(0, 4).join(",") : "any", animated: e.source === "internet",
        style: { stroke: EVIDENCE_COLOR[e.evidence_type] ?? "#94a3b8" }, labelStyle: { fontSize: 10, fill: "#94a3b8" }, markerEnd: { type: MarkerType.ArrowClosed } });
    });
    topo.relationships.forEach((r, i) => edges.push({ id: `r${i}`, source: `z-${r.source}`, target: `z-${r.target}`, label: r.services.join(","), style: { stroke: EVIDENCE_COLOR[r.evidence[0]?.type ?? "documented"], strokeDasharray: "4 3" }, markerEnd: { type: MarkerType.ArrowClosed } }));
    return { nodes, edges };
  }, [topo]);
  return (
    <div className="h-[520px] rounded-lg border border-slate-200 dark:border-navy-700">
      <ReactFlow nodes={nodes} edges={edges} fitView minZoom={0.2}>
        <Background /><Controls />
      </ReactFlow>
    </div>
  );
}

export default function Segmentation() {
  const { envId } = useEnv();
  const qc = useQueryClient();
  const topo = useQuery({ queryKey: ["topology", envId], queryFn: () => api.get<Topology>("/topology", { environment_id: envId }), enabled: !!envId });
  const zones = useQuery({ queryKey: ["zones", envId], queryFn: () => api.get<Zone[]>("/zones", { environment_id: envId }), enabled: !!envId });
  const scopes = useQuery({ queryKey: ["scopes", envId], queryFn: () => api.get<Scope[]>("/scopes", { environment_id: envId }), enabled: !!envId });
  const assets = useQuery({ queryKey: ["assets-all", envId], queryFn: () => api.get<Page<Asset>>("/assets", { environment_id: envId, limit: 500 }), enabled: !!envId });
  const [rel, setRel] = useState({ source_zone_id: "", destination_zone_id: "", protocol: "tcp", port: "any", business_justification: "" });
  const [val, setVal] = useState({ scope_id: "", source_zone_id: "", asset_id: "", port: "443" });
  const addRel = useMutation({ mutationFn: () => api.post("/connectivity", { ...rel, environment_id: envId, evidence_type: "documented" }), onSuccess: () => void qc.invalidateQueries({ queryKey: ["topology"] }) });
  const validate = useMutation({ mutationFn: () => api.post("/connectivity/validate", { environment_id: envId, scope_id: val.scope_id, source_zone_id: val.source_zone_id, checks: [{ asset_id: val.asset_id, port: Number(val.port) }] }) });
  const analyze = useMutation({ mutationFn: () => api.post<Record<string, number>>("/analysis/run", { environment_id: envId }), onSuccess: () => void qc.invalidateQueries() });
  return (
    <>
      <PageHeader title="Network segmentation" subtitle="Intended zone architecture versus configured, observed and documented connectivity"
        actions={<Button onClick={() => analyze.mutate()} disabled={analyze.isPending}>{analyze.isPending ? "Analyzing…" : "Re-run segmentation analysis"}</Button>} />
      {analyze.data && <p className="mb-3 text-sm">Analysis complete: {analyze.data.segmentation_findings} segmentation findings, {analyze.data.scenarios} exposure scenarios.</p>}
      <Card title="Topology" actions={<div className="flex gap-2 text-xs">{Object.entries(EVIDENCE_COLOR).map(([k, c]) => <span key={k} className="flex items-center gap-1"><span className="h-2 w-4 rounded" style={{ background: c }} />{k}</span>)}</div>}>
        {topo.data ? <TopologyView topo={topo.data} /> : <p className="text-sm text-slate-500">Loading…</p>}
      </Card>
      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card title="Document a connection">
          <div className="grid grid-cols-2 gap-2">
            <Label text="From zone"><Select value={rel.source_zone_id} onChange={(e) => setRel({ ...rel, source_zone_id: e.target.value })}><option value="" />{zones.data?.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}</Select></Label>
            <Label text="To zone"><Select value={rel.destination_zone_id} onChange={(e) => setRel({ ...rel, destination_zone_id: e.target.value })}><option value="" />{zones.data?.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}</Select></Label>
            <Label text="Protocol"><Select value={rel.protocol} onChange={(e) => setRel({ ...rel, protocol: e.target.value })}>{["tcp", "udp", "any"].map((p) => <option key={p}>{p}</option>)}</Select></Label>
            <Label text="Port"><Input value={rel.port} onChange={(e) => setRel({ ...rel, port: e.target.value })} /></Label>
            <div className="col-span-2"><Label text="Business justification"><Input value={rel.business_justification} onChange={(e) => setRel({ ...rel, business_justification: e.target.value })} /></Label></div>
          </div>
          <ErrorText error={addRel.error} />
          <Button className="mt-2" onClick={() => addRel.mutate()} disabled={!rel.source_zone_id || !rel.destination_zone_id}>Add</Button>
        </Card>
        <Card title="Validate connectivity (authorized, non-destructive)">
          <p className="mb-2 text-xs text-slate-500">Runs a single TCP connect from the scanner worker to an approved endpoint. An unreachable result does not prove the absence of exposure.</p>
          <div className="grid grid-cols-2 gap-2">
            <Label text="Approved scope"><Select value={val.scope_id} onChange={(e) => setVal({ ...val, scope_id: e.target.value })}><option value="" />{scopes.data?.filter((s) => s.approved_at).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</Select></Label>
            <Label text="Scanner sits in zone"><Select value={val.source_zone_id} onChange={(e) => setVal({ ...val, source_zone_id: e.target.value })}><option value="" />{zones.data?.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}</Select></Label>
            <Label text="Destination asset"><Select value={val.asset_id} onChange={(e) => setVal({ ...val, asset_id: e.target.value })}><option value="" />{assets.data?.items.map((a) => <option key={a.id} value={a.id}>{a.hostname || a.ip_address}</option>)}</Select></Label>
            <Label text="Port"><Input value={val.port} onChange={(e) => setVal({ ...val, port: e.target.value })} /></Label>
          </div>
          <ErrorText error={validate.error} />
          {validate.isSuccess && <p className="text-sm text-emerald-500">Check queued.</p>}
          <Button className="mt-2" onClick={() => validate.mutate()} disabled={!val.scope_id || !val.source_zone_id || !val.asset_id}>Run check</Button>
        </Card>
      </div>
      <div className="mt-4"><FindingsTable types={["segmentation"]} title="Segmentation findings" /></div>
      <ZonePolicies zones={zones.data ?? []} />
    </>
  );
}

function ZonePolicies({ zones }: { zones: Zone[] }) {
  const { envId } = useEnv();
  const qc = useQueryClient();
  const pols = useQuery({ queryKey: ["policies", envId], queryFn: () => api.get<{ id: string; source_zone_id: string; destination_zone_id: string; allowed: boolean; allowed_ports: string[]; business_justification: string }[]>("/zone-policies", { environment_id: envId }), enabled: !!envId });
  const [p, setP] = useState({ source_zone_id: "", destination_zone_id: "", allowed: true, allowed_ports: "", business_justification: "" });
  const save = useMutation({ mutationFn: () => api.put("/zone-policies", { ...p, environment_id: envId, allowed_ports: p.allowed_ports.split(",").map((x) => x.trim()).filter(Boolean) }), onSuccess: () => void qc.invalidateQueries({ queryKey: ["policies"] }) });
  const name = (id: string) => zones.find((z) => z.id === id)?.name ?? id;
  return (
    <Card title="Intended zone policy (exceptions to the reference architecture)" className="mt-4">
      <Table head={["From", "To", "Allowed", "Ports", "Justification"]} empty={pols.data?.length === 0}>
        {pols.data?.map((x) => <tr key={x.id}><Td>{name(x.source_zone_id)}</Td><Td>{name(x.destination_zone_id)}</Td><Td>{x.allowed ? <Badge tone="green">allowed</Badge> : <Badge tone="red">denied</Badge>}</Td><Td>{x.allowed_ports.join(", ") || "any"}</Td><Td>{x.business_justification}</Td></tr>)}
      </Table>
      <div className="mt-3 flex flex-wrap items-end gap-2">
        <Label text="From"><Select value={p.source_zone_id} onChange={(e) => setP({ ...p, source_zone_id: e.target.value })}><option value="" />{zones.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}</Select></Label>
        <Label text="To"><Select value={p.destination_zone_id} onChange={(e) => setP({ ...p, destination_zone_id: e.target.value })}><option value="" />{zones.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}</Select></Label>
        <Label text="Allowed"><Select value={String(p.allowed)} onChange={(e) => setP({ ...p, allowed: e.target.value === "true" })}><option value="true">allowed</option><option value="false">denied</option></Select></Label>
        <Label text="Ports (tcp/443, tcp/8000-8100)"><Input value={p.allowed_ports} onChange={(e) => setP({ ...p, allowed_ports: e.target.value })} /></Label>
        <Label text="Justification"><Input value={p.business_justification} onChange={(e) => setP({ ...p, business_justification: e.target.value })} /></Label>
        <Button onClick={() => save.mutate()} disabled={!p.source_zone_id || !p.destination_zone_id}>Save policy</Button>
      </div>
      <ErrorText error={save.error} />
    </Card>
  );
}
