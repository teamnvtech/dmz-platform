import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import type { Finding } from "../api/types";
import { AttackPath } from "../components/AttackPath";
import { useEnv } from "../components/env";
import { FindingDrawer } from "../components/FindingDrawer";
import { Badge, Button, Card, PageHeader, SeverityBadge, StatusBadge, cn } from "../components/ui";

const DISCLAIMER =
  "Risk scores are explainable prioritization values (0-100) built from the listed factors. They are not probabilities of compromise, and a path is evidence of possible reachability, not proof of exploitability.";

export default function Risk() {
  const { envId } = useEnv();
  const [params, setParams] = useSearchParams();
  const selected = params.get("id");
  const detail = params.get("finding");
  const q = useQuery({ queryKey: ["scenarios", envId], queryFn: () => api.get<Finding[]>("/risk/scenarios", { environment_id: envId }), enabled: !!envId });
  const list = q.data ?? [];
  const current = list.find((s) => s.id === selected) ?? list[0];
  const select = (id: string) => setParams((p) => { p.set("id", id); return p; });
  return (
    <>
      <PageHeader title="Risk intelligence" subtitle="Exposure scenarios correlating vulnerabilities, firewall policy and segmentation" />
      <p className="mb-4 rounded-lg border border-amber-300/40 bg-amber-50 p-3 text-xs text-amber-900 dark:bg-amber-900/20 dark:text-amber-200">{DISCLAIMER}</p>
      <div className="grid gap-4 lg:grid-cols-[360px_1fr]">
        <Card title={`Scenarios (${list.length})`}>
          {q.isLoading && <p className="text-sm text-slate-500">Loading…</p>}
          {!q.isLoading && list.length === 0 && <p className="text-sm text-slate-500">No exposure scenarios. Import assets, firewall configurations and scanner results, then run analysis from Network Segmentation.</p>}
          <ul className="space-y-2">
            {list.map((s) => (
              <li key={s.id}>
                <button onClick={() => select(s.id)} className={cn("w-full rounded-lg border p-3 text-left text-sm transition", current?.id === s.id ? "border-cyan-500 bg-cyan-50 dark:bg-cyan-900/20" : "border-slate-200 hover:border-slate-400 dark:border-navy-700")}>
                  <div className="flex items-center justify-between gap-2"><SeverityBadge severity={s.severity} /><span className="font-mono text-xs">{s.contextual_risk_score ?? "—"}</span></div>
                  <div className="mt-1 font-medium">{s.title}</div>
                  <div className="mt-1"><StatusBadge status={s.status} /></div>
                </button>
              </li>
            ))}
          </ul>
        </Card>
        {current && (
          <div className="space-y-4">
            <Card title={current.title} actions={<Button variant="secondary" onClick={() => setParams((p) => { p.set("finding", current.id); return p; })}>Details & lifecycle</Button>}>
              <p className="mb-3 text-sm text-slate-600 dark:text-slate-300">{current.description}</p>
              <AttackPath steps={current.evidence.path ?? []} />
              {(current.evidence.affected_count ?? 1) > 1 && (
                <details className="mt-3 text-xs text-slate-500">
                  <summary className="cursor-pointer font-semibold">Same path on {current.evidence.affected_count} assets (one fix covers all)</summary>
                  <ul className="mt-1 max-h-48 list-disc overflow-auto pl-5">
                    {current.evidence.affected_assets?.map((a) => <li key={a.id}><Link className="hover:underline" to={`/assets/${a.id}`}>{a.name}</Link> <span className="font-mono">{a.ip}</span></li>)}
                  </ul>
                </details>
              )}
              {(current.evidence.alternate_paths?.length ?? 0) > 0 && (
                <div className="mt-3 text-xs text-slate-500">
                  <div className="font-semibold">Alternate paths</div>
                  <ul className="list-disc pl-5">{current.evidence.alternate_paths?.map((a) => <li key={a}>{a}</li>)}</ul>
                </div>
              )}
            </Card>
            <Card title="Why this score">
              <table className="w-full text-sm">
                <tbody>
                  {current.risk_factors.map((f) => (
                    <tr key={f.factor} className="border-b border-slate-100 dark:border-navy-800">
                      <td className="py-1 pr-2 font-medium">{f.factor}</td>
                      <td className="py-1 pr-2 font-mono text-xs">{String(f.value)}</td>
                      <td className="py-1 pr-2"><Badge tone={f.contribution > 0 ? "red" : f.contribution < 0 ? "green" : "slate"}>{f.contribution > 0 ? "+" : ""}{f.contribution}</Badge></td>
                      <td className="py-1 text-xs text-slate-500">{f.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
            <Card title="Recommended remediation"><p className="whitespace-pre-line text-sm">{current.remediation}</p></Card>
          </div>
        )}
      </div>
      <FindingDrawer id={detail} onClose={() => setParams((p) => { p.delete("finding"); return p; })} />
    </>
  );
}
