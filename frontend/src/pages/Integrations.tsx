import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../api/client";
import { useEnv } from "../components/env";
import { Badge, Button, Card, ErrorText, Input, Label, PageHeader, Select, Table, Td } from "../components/ui";

interface Plugin { plugin: string; version: string; status: string; binary?: string | null; executes_network_traffic: boolean; accepted_formats: string[] }
interface Integration { id: string; plugin: string; name: string; enabled: boolean; config: Record<string, unknown>; has_secrets: boolean }

export default function Integrations() {
  const { envId } = useEnv();
  const qc = useQueryClient();
  const plugins = useQuery({ queryKey: ["plugins"], queryFn: () => api.get<Plugin[]>("/integrations/plugins") });
  const integrations = useQuery({ queryKey: ["integrations"], queryFn: () => api.get<Integration[]>("/integrations") });
  const [imp, setImp] = useState<{ plugin: string; asset_ip: string; file: File | null }>({ plugin: "nmap", asset_ip: "", file: null });
  const upload = useMutation({
    mutationFn: () => {
      const f = new FormData();
      f.append("environment_id", envId ?? "");
      f.append("plugin", imp.plugin);
      if (imp.asset_ip) f.append("asset_ip", imp.asset_ip);
      if (imp.file) f.append("file", imp.file);
      return api.upload<Record<string, unknown>>("/imports", f);
    },
    onSuccess: () => void qc.invalidateQueries(),
  });
  const [feed, setFeed] = useState<{ feed: string; file: File | null }>({ feed: "kev", file: null });
  const intel = useMutation({
    mutationFn: () => { const f = new FormData(); f.append("feed", feed.feed); if (feed.file) f.append("file", feed.file); return api.upload<{ records_applied: number }>("/intel/import", f); },
  });
  const sync = useMutation({ mutationFn: () => api.post("/intel/sync") });
  const [integ, setInteg] = useState({ plugin: "nmap", name: "", config: "{}", secrets: "{}" });
  const addInteg = useMutation({
    mutationFn: () => api.post("/integrations", { plugin: integ.plugin, name: integ.name, config: JSON.parse(integ.config) as unknown, secrets: JSON.parse(integ.secrets) as unknown }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["integrations"] }),
  });
  const delInteg = useMutation({ mutationFn: (id: string) => api.del(`/integrations/${id}`), onSuccess: () => void qc.invalidateQueries({ queryKey: ["integrations"] }) });
  return (
    <>
      <PageHeader title="Integrations" subtitle="Scanner plugins, result imports, vulnerability intelligence and outbound notifications" />
      <Card title="Scanner plugins">
        <Table head={["Plugin", "Status", "Sends network traffic", "Accepts"]}>
          {plugins.data?.map((p) => (
            <tr key={p.plugin}>
              <Td className="font-medium">{p.plugin} <span className="text-xs text-slate-500">v{p.version}</span></Td>
              <Td>{p.status === "ok" ? <Badge tone="green">ready</Badge> : <Badge tone="amber">binary missing, import only</Badge>}</Td>
              <Td>{p.executes_network_traffic ? <Badge tone="red">yes, scope enforced</Badge> : <Badge>no</Badge>}</Td>
              <Td className="text-xs">{p.accepted_formats.join(", ")}</Td>
            </tr>
          ))}
        </Table>
      </Card>
      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card title="Import scanner results">
          <p className="mb-2 text-xs text-slate-500">Imported hosts are added as discovered and unauthorized until confirmed on the asset page.</p>
          <div className="grid grid-cols-2 gap-2">
            <Label text="Format"><Select value={imp.plugin} onChange={(e) => setImp({ ...imp, plugin: e.target.value })}>{plugins.data?.map((p) => <option key={p.plugin} value={p.plugin}>{p.plugin}</option>)}</Select></Label>
            <Label text="Asset IP (Trivy only)"><Input value={imp.asset_ip} onChange={(e) => setImp({ ...imp, asset_ip: e.target.value })} /></Label>
            <div className="col-span-2"><Label text="File"><Input type="file" onChange={(e) => setImp({ ...imp, file: e.target.files?.[0] ?? null })} /></Label></div>
          </div>
          <ErrorText error={upload.error} />
          {upload.data && <pre className="mt-2 overflow-x-auto rounded bg-slate-100 p-2 text-xs dark:bg-navy-800">{JSON.stringify(upload.data, null, 2)}</pre>}
          <Button className="mt-2" onClick={() => upload.mutate()} disabled={!imp.file || !envId || upload.isPending}>Import</Button>
        </Card>
        <Card title="Vulnerability intelligence (NVD, CISA KEV, FIRST EPSS)">
          <div className="flex flex-wrap items-end gap-2">
            <Button variant="secondary" onClick={() => sync.mutate()}>Sync online feeds</Button>
            {sync.isSuccess && <span className="text-xs text-emerald-500">Sync queued</span>}
          </div>
          <ErrorText error={sync.error} />
          <p className="my-2 text-xs text-slate-500">Air-gapped deployments can upload feed files instead.</p>
          <div className="flex flex-wrap items-end gap-2">
            <Label text="Feed"><Select value={feed.feed} onChange={(e) => setFeed({ ...feed, feed: e.target.value })}><option value="nvd">NVD JSON</option><option value="kev">KEV JSON</option><option value="epss">EPSS CSV(.gz)</option></Select></Label>
            <Label text="File"><Input type="file" onChange={(e) => setFeed({ ...feed, file: e.target.files?.[0] ?? null })} /></Label>
            <Button onClick={() => intel.mutate()} disabled={!feed.file}>Upload</Button>
          </div>
          <ErrorText error={intel.error} />
          {intel.data && <p className="mt-2 text-sm">{intel.data.records_applied} records applied.</p>}
        </Card>
      </div>
      <Card title="Plugin configurations" className="mt-4">
        <p className="mb-2 text-xs text-slate-500">Per-plugin settings (for example scan profiles). High and critical alerts are sent to the webhook set in DMZ_NOTIFICATION_WEBHOOK_URL.</p>
        <Table head={["Name", "Type", "Enabled", "Secret stored", ""]} empty={integrations.data?.length === 0}>
          {integrations.data?.map((i) => (
            <tr key={i.id}><Td>{i.name}</Td><Td>{i.plugin}</Td><Td>{i.enabled ? "yes" : "no"}</Td><Td>{i.has_secrets ? "encrypted" : "—"}</Td>
              <Td><Button variant="danger" onClick={() => delInteg.mutate(i.id)}>Remove</Button></Td></tr>
          ))}
        </Table>
        <div className="mt-3 flex flex-wrap items-end gap-2">
          <Label text="Plugin"><Select value={integ.plugin} onChange={(e) => setInteg({ ...integ, plugin: e.target.value })}>{plugins.data?.map((p) => <option key={p.plugin} value={p.plugin}>{p.plugin}</option>)}</Select></Label>
          <Label text="Name"><Input value={integ.name} onChange={(e) => setInteg({ ...integ, name: e.target.value })} /></Label>
          <Label text="Config (JSON)"><Input value={integ.config} onChange={(e) => setInteg({ ...integ, config: e.target.value })} /></Label>
          <Label text="Secrets (JSON, stored encrypted)"><Input type="password" value={integ.secrets} onChange={(e) => setInteg({ ...integ, secrets: e.target.value })} /></Label>
          <Button onClick={() => addInteg.mutate()} disabled={!integ.name}>Add</Button>
        </div>
        <ErrorText error={addInteg.error} />
      </Card>
    </>
  );
}
