import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, download } from "../api/client";
import type { Report } from "../api/types";
import { useEnv } from "../components/env";
import { Button, Card, ErrorText, Label, PageHeader, Select, Table, Td, fmtDate } from "../components/ui";

export default function Reports() {
  const { envId } = useEnv();
  const qc = useQueryClient();
  const types = useQuery({ queryKey: ["report-types"], queryFn: () => api.get<{ types: Record<string, string>; formats: string[] }>("/reports/types") });
  const reports = useQuery({ queryKey: ["reports", envId], queryFn: () => api.get<Report[]>("/reports", { environment_id: envId }), enabled: !!envId });
  const [type, setType] = useState("executive");
  const [format, setFormat] = useState("pdf");
  const gen = useMutation({
    mutationFn: () => api.post<Report>("/reports", { environment_id: envId, report_type: type, format }),
    onSuccess: (r) => { void qc.invalidateQueries({ queryKey: ["reports"] }); void download(`/reports/${r.id}/download`, `${r.report_type}-report.${r.format}`); },
  });
  return (
    <>
      <PageHeader title="Reports" subtitle="Executive and technical reports with evidence, limitations and remediation" />
      <Card title="Generate a report">
        <div className="flex flex-wrap items-end gap-3">
          <Label text="Report"><Select value={type} onChange={(e) => setType(e.target.value)}>{Object.entries(types.data?.types ?? {}).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select></Label>
          <Label text="Format"><Select value={format} onChange={(e) => setFormat(e.target.value)}>{(types.data?.formats ?? ["pdf"]).map((f) => <option key={f}>{f}</option>)}</Select></Label>
          <Button onClick={() => gen.mutate()} disabled={!envId || gen.isPending}>{gen.isPending ? "Generating…" : "Generate and download"}</Button>
        </div>
        <ErrorText error={gen.error} />
      </Card>
      <Card title="Generated reports" className="mt-4">
        <Table head={["Title", "Type", "Format", "Generated", ""]} empty={reports.data?.length === 0}>
          {reports.data?.map((r) => (
            <tr key={r.id}>
              <Td>{r.title}</Td><Td>{r.report_type}</Td><Td className="uppercase">{r.format}</Td><Td>{fmtDate(r.generated_at)}</Td>
              <Td><Button variant="secondary" onClick={() => void download(`/reports/${r.id}/download`, `${r.report_type}-report.${r.format}`)}>Download</Button></Td>
            </tr>
          ))}
        </Table>
      </Card>
    </>
  );
}
