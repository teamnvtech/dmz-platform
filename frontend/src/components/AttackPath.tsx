import { ArrowRight } from "lucide-react";
import type { PathStep } from "../api/types";
import { Badge, SeverityBadge } from "./ui";

export function AttackPath({ steps }: { steps: PathStep[] }) {
  if (!steps.length) return null;
  const nodes = [steps[0]!.from, ...steps.map((s) => s.to)];
  return (
    <div className="rounded-lg border border-orange-500/30 bg-orange-500/5 p-3">
      <h3 className="mb-2 text-sm font-semibold">Attack path</h3>
      <div className="flex flex-wrap items-center gap-1.5 text-sm">
        {nodes.map((n, i) => (
          <span key={i} className="flex items-center gap-1.5">
            <span className="rounded-md bg-slate-200 px-2 py-1 font-medium dark:bg-navy-700">{n}</span>
            {i < steps.length && (
              <span className="flex items-center gap-1 text-xs text-slate-500">
                <ArrowRight className="h-3 w-3" />{steps[i]!.ports.length ? steps[i]!.ports.join(",") : "any"}
              </span>
            )}
          </span>
        ))}
      </div>
      <ol className="mt-3 space-y-1.5 text-xs">
        {steps.map((s, i) => (
          <li key={i}>
            <b>{s.from} → {s.to}</b>{" "}
            <Badge tone={s.evidence_type === "observed" ? "green" : s.evidence_type === "configured" ? "cyan" : "amber"}>{s.evidence_type}</Badge>{" "}
            <span className="text-slate-500">rule {s.reference.rule_id ?? s.reference.relationship_id ?? "n/a"}{s.reference.device ? ` on ${s.reference.device}` : ""}</span>
            {s.vulnerabilities?.map((v) => <div key={v.finding_id} className="ml-4 mt-0.5"><SeverityBadge severity={v.severity} /> {v.cve ?? v.title}</div>)}
          </li>
        ))}
      </ol>
      <p className="mt-2 text-xs text-slate-500">Configured hops show what policy permits, not proof that a connection works.</p>
    </div>
  );
}
