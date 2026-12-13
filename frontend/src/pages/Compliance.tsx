import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { api } from "../api/client";
import type { Severity } from "../api/types";
import { useEnv } from "../components/env";
import { Card, PageHeader, Select, SeverityBadge, Table, Td } from "../components/ui";

interface Row { framework: string; control_id: string; title: string; open_findings: number; closed_findings: number; highest_open_severity: Severity | null }
interface Framework { key: string; name: string; version: string; controls: { id: string; control_id: string; title: string }[] }

export default function Compliance() {
  const { envId } = useEnv();
  const [fw, setFw] = useState("");
  const summary = useQuery({ queryKey: ["compliance", envId], queryFn: () => api.get<Row[]>("/compliance/summary", { environment_id: envId }), enabled: !!envId });
  const frameworks = useQuery({ queryKey: ["frameworks"], queryFn: () => api.get<Framework[]>("/compliance/frameworks") });
  const rows = useMemo(() => (summary.data ?? []).filter((r) => !fw || r.framework === fw), [summary.data, fw]);
  return (
    <>
      <PageHeader title="Compliance mapping" subtitle="Findings mapped to controls as supporting evidence for an assessor" />
      <p className="mb-4 rounded-lg border border-slate-200 p-3 text-xs text-slate-500 dark:border-navy-700">
        Mappings show which controls each finding is relevant to. They are not a compliance verdict: an open finding is evidence for review, and a control with no findings is not certified as passing.
      </p>
      <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {frameworks.data?.map((f) => {
          const r = (summary.data ?? []).filter((x) => x.framework === f.name);
          return (
            <Card key={f.key}>
              <div className="text-sm font-semibold">{f.name}</div>
              <div className="text-xs text-slate-500">{f.version} · {f.controls.length} controls in catalog</div>
              <div className="mt-2 text-2xl font-bold">{r.filter((x) => x.open_findings > 0).length}</div>
              <div className="text-xs text-slate-500">controls with open related findings</div>
            </Card>
          );
        })}
      </div>
      <Card title="Controls with related findings" actions={
        <Select value={fw} onChange={(e) => setFw(e.target.value)}><option value="">All frameworks</option>{frameworks.data?.map((f) => <option key={f.key} value={f.name}>{f.name}</option>)}</Select>
      }>
        <Table head={["Framework", "Control", "Title", "Open", "Closed", "Highest open"]} empty={!summary.isLoading && rows.length === 0}>
          {rows.map((r) => (
            <tr key={`${r.framework}-${r.control_id}`}>
              <Td>{r.framework}</Td><Td className="font-mono">{r.control_id}</Td><Td>{r.title}</Td>
              <Td>{r.open_findings}</Td><Td>{r.closed_findings}</Td>
              <Td>{r.highest_open_severity ? <SeverityBadge severity={r.highest_open_severity} /> : "—"}</Td>
            </tr>
          ))}
        </Table>
      </Card>
    </>
  );
}
