import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import type { Finding, Page } from "../api/types";
import { useEnv } from "../components/env";
import { FindingDrawer } from "../components/FindingDrawer";
import { Badge, Button, Card, fmtDate, Input, PageHeader, Select, SeverityBadge, StatusBadge, Table, Td } from "../components/ui";

export function FindingsTable({ types, title }: { types: string[]; title: string }) {
  const { envId } = useEnv();
  const [params, setParams] = useSearchParams();
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [q, setQ] = useState("");
  const [sort, setSort] = useState("risk");
  const [openOnly, setOpenOnly] = useState(true);
  const [offset, setOffset] = useState(0);
  const data = useQuery({
    queryKey: ["findings", envId, types, severity, status, q, sort, openOnly, offset],
    queryFn: () => api.get<Page<Finding>>("/findings", { environment_id: envId, finding_type: types, severity: severity ? [severity] : undefined, status: status ? [status] : undefined, q, sort, open_only: openOnly && !status, limit: 50, offset }),
    enabled: !!envId,
  });
  const sel = params.get("id");
  return (
    <>
      <Card title={`${title} (${data.data?.total ?? 0})`} actions={<>
        <Input placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} className="w-48" />
        <Select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity"><option value="">All severities</option>{["critical", "high", "medium", "low", "info"].map((s) => <option key={s}>{s}</option>)}</Select>
        <Select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status"><option value="">Any status</option>{["open", "acknowledged", "in_progress", "mitigated", "resolved", "accepted_risk", "false_positive"].map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}</Select>
        <Select value={sort} onChange={(e) => setSort(e.target.value)} aria-label="Sort"><option value="risk">Contextual risk</option><option value="severity">Severity</option><option value="newest">Newest</option><option value="updated">Recently detected</option></Select>
        <label className="flex items-center gap-1 text-xs"><input type="checkbox" checked={openOnly} onChange={(e) => setOpenOnly(e.target.checked)} /> open only</label>
      </>}>
        <Table head={["Severity", "Contextual risk", "Title", "Type", "Confidence", "Status", "Last detected"]} empty={data.data?.items.length === 0}>
          {data.data?.items.map((f) => (
            <tr key={f.id} className="cursor-pointer hover:bg-slate-50 dark:hover:bg-navy-800" onClick={() => setParams({ id: f.id })}>
              <Td><SeverityBadge severity={f.severity} /></Td>
              <Td>{f.contextual_risk_score !== null ? <span className="font-mono">{f.contextual_risk_score}</span> : "—"}</Td>
              <Td>{f.title} {f.check_id && <Badge>{f.check_id}</Badge>}</Td>
              <Td>{f.finding_type.replace("_", " ")}</Td><Td>{f.confidence}</Td><Td><StatusBadge status={f.status} /></Td><Td>{fmtDate(f.last_detected_at)}</Td>
            </tr>
          ))}
        </Table>
        <div className="mt-2 flex justify-end gap-2">
          <Button variant="secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 50))}>Previous</Button>
          <Button variant="secondary" disabled={(data.data?.total ?? 0) <= offset + 50} onClick={() => setOffset(offset + 50)}>Next</Button>
        </div>
      </Card>
      <FindingDrawer id={sel} onClose={() => setParams({})} />
    </>
  );
}

export default function Vulnerabilities() {
  return (
    <>
      <PageHeader title="Vulnerability management" subtitle="Prioritized by contextual risk (exposure, exploitability, reachability, criticality), not CVSS alone" />
      <FindingsTable types={["vulnerability", "web", "configuration"]} title="Vulnerability findings" />
    </>
  );
}
