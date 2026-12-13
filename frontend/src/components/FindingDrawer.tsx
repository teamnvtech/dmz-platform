import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../api/client";
import type { FindingDetail, FindingStatus, User } from "../api/types";
import { AttackPath } from "./AttackPath";
import { Badge, Button, Drawer, ErrorText, fmtDate, Input, Label, Select, SeverityBadge, StatusBadge } from "./ui";

const STATUSES: FindingStatus[] = ["open", "acknowledged", "in_progress", "mitigated", "resolved", "accepted_risk", "false_positive"];

export function FindingDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const qc = useQueryClient();
  const d = useQuery({ queryKey: ["finding", id], queryFn: () => api.get<FindingDetail>(`/findings/${id}`), enabled: !!id });
  const users = useQuery({ queryKey: ["users"], queryFn: () => api.get<User[]>("/users"), retry: false });
  const [status, setStatus] = useState<FindingStatus | "">("");
  const [comment, setComment] = useState("");
  const [assignee, setAssignee] = useState("");
  const [due, setDue] = useState("");
  const [explanation, setExplanation] = useState<string | null>(null);
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["finding", id] });
    void qc.invalidateQueries({ queryKey: ["findings"] });
  };
  const update = useMutation({ mutationFn: () => api.patch(`/findings/${id}`, { status: status || undefined, comment }), onSuccess: () => { setComment(""); refresh(); } });
  const task = useMutation({
    mutationFn: () => api.post(`/findings/${id}/remediation`, { assigned_to_id: assignee || null, due_date: due || null, remediation_description: d.data?.finding.remediation ?? "" }),
    onSuccess: refresh,
  });
  const explain = useMutation({ mutationFn: () => api.get<{ explanation: string }>(`/findings/${id}/explain`), onSuccess: (r) => setExplanation(r.explanation) });
  const f = d.data?.finding;
  return (
    <Drawer open={!!id} onClose={() => { setExplanation(null); onClose(); }} title={f?.title ?? "Finding"}>
      {f && (
        <div className="space-y-4 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={f.severity} /><StatusBadge status={f.status} />
            <Badge>{f.finding_type.replace("_", " ")}</Badge>{f.check_id && <Badge tone="cyan">{f.check_id}</Badge>}
            <Badge>confidence: {f.confidence}</Badge>
            {f.contextual_risk_score !== null && <Badge tone="amber">contextual risk {f.contextual_risk_score}/100</Badge>}
          </div>
          <p className="whitespace-pre-line">{f.description}</p>
          {d.data?.vulnerability && (
            <div className="flex flex-wrap gap-2 text-xs">
              {d.data.vulnerability.cve_id && <a className="text-cyan-500" target="_blank" rel="noreferrer" href={`https://nvd.nist.gov/vuln/detail/${d.data.vulnerability.cve_id}`}>{d.data.vulnerability.cve_id}</a>}
              <span>CVSS {d.data.vulnerability.cvss_score ?? "n/a"}</span>
              <span>EPSS {d.data.vulnerability.epss_score ?? "n/a"}</span>
              {d.data.vulnerability.kev_status && <Badge tone="red">CISA KEV</Badge>}
            </div>
          )}
          {f.evidence.path && <AttackPath steps={f.evidence.path} />}
          {f.risk_factors.length > 0 && (
            <div>
              <h3 className="mb-1 font-semibold">Why this score</h3>
              <ul className="space-y-0.5 text-xs">
                {f.risk_factors.map((r) => <li key={r.factor} className="flex justify-between gap-2"><span>{r.factor.replace(/_/g, " ")} <span className="text-slate-500">({r.note})</span></span><span className="font-mono">{r.contribution > 0 ? "+" : ""}{r.contribution}</span></li>)}
              </ul>
              <p className="mt-1 text-xs text-slate-500">Scores rank remediation priority; they are not probabilities of exploitation.</p>
            </div>
          )}
          {f.remediation && <div><h3 className="mb-1 font-semibold">Remediation</h3><p className="whitespace-pre-line">{f.remediation}</p></div>}
          <details>
            <summary className="cursor-pointer font-semibold">Evidence</summary>
            <pre className="mt-2 max-h-72 overflow-auto rounded bg-slate-100 p-2 text-xs dark:bg-navy-950">{JSON.stringify(f.evidence, null, 2)}</pre>
          </details>
          <div>
            <Button variant="secondary" onClick={() => explain.mutate()} disabled={explain.isPending}>Explain this finding</Button>
            {explanation && <p className="mt-2 rounded border border-cyan-700/40 bg-cyan-500/5 p-3 text-sm">{explanation}</p>}
          </div>
          <div className="grid gap-2 rounded-lg border border-slate-200 p-3 dark:border-navy-700">
            <h3 className="font-semibold">Update status</h3>
            <div className="flex flex-wrap gap-2">
              <Select value={status} onChange={(e) => setStatus(e.target.value as FindingStatus)} aria-label="Status">
                <option value="">(keep {f.status.replace("_", " ")})</option>
                {STATUSES.map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
              </Select>
              <Input placeholder="Comment / justification" value={comment} onChange={(e) => setComment(e.target.value)} className="flex-1" />
              <Button onClick={() => update.mutate()} disabled={update.isPending || (!status && !comment)}>Save</Button>
            </div>
            <ErrorText error={update.error} />
          </div>
          <div className="grid gap-2 rounded-lg border border-slate-200 p-3 dark:border-navy-700">
            <h3 className="font-semibold">Remediation task</h3>
            {d.data?.remediation_tasks.map((t) => <div key={t.id} className="text-xs"><StatusBadge status={t.status} /> due {t.due_date ?? "—"}</div>)}
            <div className="flex flex-wrap items-end gap-2">
              <Label text="Assignee"><Select value={assignee} onChange={(e) => setAssignee(e.target.value)}>
                <option value="">Unassigned</option>{users.data?.map((u) => <option key={u.id} value={u.id}>{u.email}</option>)}
              </Select></Label>
              <Label text="Due date"><Input type="date" value={due} onChange={(e) => setDue(e.target.value)} /></Label>
              <Button variant="secondary" onClick={() => task.mutate()} disabled={task.isPending}>Create task</Button>
            </div>
            <ErrorText error={task.error} />
          </div>
          {d.data && d.data.controls.length > 0 && (
            <div><h3 className="mb-1 font-semibold">Related controls</h3>
              <ul className="text-xs">{d.data.controls.map((c) => <li key={c.mapping_id}>{c.framework} <b>{c.control_id}</b> {c.title}</li>)}</ul>
              <p className="mt-1 text-xs text-slate-500">Mappings show relevance of evidence, not a compliance determination.</p>
            </div>
          )}
          <div><h3 className="mb-1 font-semibold">History</h3>
            <ul className="space-y-0.5 text-xs">{d.data?.history.map((h, i) => <li key={i}>{fmtDate(h.at)}: {h.from ?? "new"} → {h.to} {h.comment && <span className="text-slate-500">({h.comment})</span>}</li>)}</ul>
          </div>
        </div>
      )}
    </Drawer>
  );
}
