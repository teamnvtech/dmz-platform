import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api/client";
import type { Finding, Page, Summary, Zone } from "../api/types";
import { useEnv } from "../components/env";
import { Button, Card, PageHeader, Select, SEV_COLOR, SEV_ORDER, SeverityBadge, Stat } from "../components/ui";
import { useState } from "react";

export default function Dashboard() {
  const { envId } = useEnv();
  const [zoneId, setZoneId] = useState("");
  const [days, setDays] = useState(30);
  const q = { environment_id: envId };
  const summary = useQuery({ queryKey: ["summary", envId, zoneId], queryFn: () => api.get<Summary>("/dashboard/summary", { ...q, zone_id: zoneId }), enabled: !!envId });
  const sev = useQuery({ queryKey: ["severity", envId], queryFn: () => api.get<{ by_type: Record<string, Record<string, number>>; top_recurring: [string, number][] }>("/dashboard/severity", q), enabled: !!envId });
  const trends = useQuery({ queryKey: ["trends", envId, days], queryFn: () => api.get<{ date: string; opened: number; resolved: number; open_total: number }[]>("/dashboard/trends", { ...q, days }), enabled: !!envId });
  const exposure = useQuery({ queryKey: ["exposure", envId], queryFn: () => api.get<{ zone: string; assets: number; internet_facing: number; open_findings: number; critical_findings: number; critical_business_assets: number }[]>("/dashboard/exposure", q), enabled: !!envId });
  const zones = useQuery({ queryKey: ["zones", envId], queryFn: () => api.get<Zone[]>("/zones", q), enabled: !!envId });
  const scen = useQuery({ queryKey: ["scenarios", envId], queryFn: () => api.get<Finding[]>("/risk/scenarios", q), enabled: !!envId });
  const top = useQuery({ queryKey: ["topfindings", envId], queryFn: () => api.get<Page<Finding>>("/findings", { ...q, open_only: true, sort: "risk", limit: 8, finding_type: ["vulnerability", "web", "firewall", "segmentation"] }), enabled: !!envId });

  if (!envId) return <Card><p>Create an environment under <Link className="text-cyan-500" to="/admin">Administration</Link> to get started.</p></Card>;
  const s = summary.data;
  const vulnPie = s ? (["critical", "high", "medium", "low"] as const).map((k) => ({ name: k, value: s[k] })) : [];
  const fwDist = SEV_ORDER.filter((k) => sev.data?.by_type.firewall?.[k] !== undefined).map((k) => ({ name: k, value: sev.data?.by_type.firewall?.[k] ?? 0 }));
  const exportJson = () => {
    const blob = new Blob([JSON.stringify({ summary: s, severity: sev.data, exposure: exposure.data, trends: trends.data }, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "dashboard.json";
    a.click();
  };
  return (
    <>
      <PageHeader title="Security posture overview" subtitle="Live data from the assessment database"
        actions={<>
          <Select value={zoneId} onChange={(e) => setZoneId(e.target.value)} aria-label="Zone filter">
            <option value="">All zones</option>
            {zones.data?.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}
          </Select>
          <Select value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Date range">
            {[7, 30, 90, 180].map((d) => <option key={d} value={d}>Last {d} days</option>)}
          </Select>
          <Button variant="secondary" onClick={exportJson}>Export data</Button>
        </>} />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-6">
        <Stat label="Posture score" value={s?.posture_score ?? "—"} hint={s?.posture_score_note} tone={s && s.posture_score < 50 ? "text-red-500" : "text-cyan-500"} />
        <Stat label="Assets" value={s?.total_assets ?? "—"} />
        <Stat label="Internet-facing" value={s?.internet_facing_assets ?? "—"} />
        <Stat label="Open vulnerabilities" value={s?.open_vulnerabilities ?? "—"} />
        <Stat label="Critical / High" value={s ? `${s.critical} / ${s.high}` : "—"} tone="text-red-500" />
        <Stat label="Exposure paths" value={s?.unresolved_exposure_paths ?? "—"} tone="text-orange-500" />
        <Stat label="Active assets" value={s?.active_assets ?? "—"} />
        <Stat label="Medium / Low" value={s ? `${s.medium} / ${s.low}` : "—"} />
        <Stat label="Firewall findings" value={s?.firewall_findings ?? "—"} />
        <Stat label="Segmentation findings" value={s?.segmentation_findings ?? "—"} />
        <Stat label="Authorized assets" value={s?.authorized_assets ?? "—"} />
      </div>
      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card title="Vulnerability severity">
          <ResponsiveContainer width="100%" height={220}>
            <PieChart>
              <Pie data={vulnPie} dataKey="value" nameKey="name" innerRadius={50} outerRadius={85}>
                {vulnPie.map((d) => <Cell key={d.name} fill={SEV_COLOR[d.name]} />)}
              </Pie>
              <Tooltip /><Legend />
            </PieChart>
          </ResponsiveContainer>
        </Card>
        <Card title="Findings trend" className="lg:col-span-2">
          <ResponsiveContainer width="100%" height={220}>
            <AreaChart data={trends.data ?? []}>
              <CartesianGrid strokeDasharray="3 3" stroke="#26385e" />
              <XAxis dataKey="date" tick={{ fontSize: 11 }} /><YAxis tick={{ fontSize: 11 }} />
              <Tooltip /><Legend />
              <Area type="monotone" dataKey="open_total" name="Open" stroke="#22d3ee" fill="#22d3ee33" />
              <Area type="monotone" dataKey="resolved" name="Resolved" stroke="#10b981" fill="#10b98133" />
            </AreaChart>
          </ResponsiveContainer>
        </Card>
        <Card title="Exposure by network zone" className="lg:col-span-2">
          <ResponsiveContainer width="100%" height={240}>
            <BarChart data={exposure.data ?? []}>
              <CartesianGrid strokeDasharray="3 3" stroke="#26385e" />
              <XAxis dataKey="zone" tick={{ fontSize: 11 }} /><YAxis tick={{ fontSize: 11 }} />
              <Tooltip /><Legend />
              <Bar dataKey="open_findings" name="Open findings" fill="#f97316" />
              <Bar dataKey="critical_findings" name="Critical" fill="#dc2626" />
              <Bar dataKey="internet_facing" name="Internet-facing assets" fill="#22d3ee" />
              <Bar dataKey="critical_business_assets" name="Business-critical assets" fill="#a78bfa" />
            </BarChart>
          </ResponsiveContainer>
        </Card>
        <Card title="Firewall policy risk">
          <ResponsiveContainer width="100%" height={240}>
            <BarChart data={fwDist} layout="vertical">
              <XAxis type="number" tick={{ fontSize: 11 }} /><YAxis type="category" dataKey="name" tick={{ fontSize: 11 }} width={60} />
              <Tooltip />
              <Bar dataKey="value" name="Findings">{fwDist.map((d) => <Cell key={d.name} fill={SEV_COLOR[d.name as keyof typeof SEV_COLOR]} />)}</Bar>
            </BarChart>
          </ResponsiveContainer>
        </Card>
        <Card title="Correlated exposure scenarios" className="lg:col-span-2" actions={<Link className="text-sm text-cyan-500" to="/risk">View all</Link>}>
          <ul className="space-y-2">
            {(scen.data ?? []).slice(0, 5).map((f) => (
              <li key={f.id} className="flex items-start justify-between gap-3 text-sm">
                <Link to={`/risk?id=${f.id}`} className="hover:text-cyan-400">{f.title}</Link>
                <span className="flex shrink-0 items-center gap-2"><span className="text-slate-500">{f.contextual_risk_score}</span><SeverityBadge severity={f.severity} /></span>
              </li>
            ))}
            {scen.data?.length === 0 && <li className="text-sm text-slate-500">No correlated scenarios. Import firewall configurations and scan results to enable correlation.</li>}
          </ul>
        </Card>
        <Card title="Top recurring findings">
          <ul className="space-y-1 text-sm">
            {sev.data?.top_recurring.map(([id, n]) => <li key={id} className="flex justify-between"><span className="font-mono">{id}</span><span>{n}</span></li>)}
          </ul>
        </Card>
        <Card title="Highest contextual risk" className="lg:col-span-3">
          <ul className="divide-y divide-slate-100 dark:divide-navy-800">
            {top.data?.items.map((f) => (
              <li key={f.id} className="flex items-center justify-between gap-3 py-1.5 text-sm">
                <Link to={`/vulnerabilities?id=${f.id}`} className="truncate hover:text-cyan-400">{f.title}</Link>
                <span className="flex shrink-0 items-center gap-2"><span className="text-slate-500">{f.contextual_risk_score ?? "—"}</span><SeverityBadge severity={f.severity} /></span>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </>
  );
}
