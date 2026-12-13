import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../api/client";
import type { Page, Scope, User, Zone } from "../api/types";
import { useEnv } from "../components/env";
import { Badge, Button, Card, ErrorText, Input, Label, PageHeader, Select, Table, Td, cn, fmtDate } from "../components/ui";

const TABS = ["Environments & zones", "Scan scopes", "Users", "Audit log", "Notifications"] as const;
const ZONE_TYPES = ["internet", "external_dmz", "application_dmz", "internal_dmz", "corporate_lan", "database", "management", "restricted", "cloud", "third_party", "custom"];
const ROLES = ["org_admin", "security_admin", "security_analyst", "auditor", "viewer"];
const csv = (s: string) => s.split(",").map((x) => x.trim()).filter(Boolean);

export default function Admin() {
  const [tab, setTab] = useState<(typeof TABS)[number]>(TABS[0]);
  return (
    <>
      <PageHeader title="Administration" />
      <div className="mb-4 flex flex-wrap gap-1 border-b border-slate-200 dark:border-navy-700">
        {TABS.map((t) => (
          <button key={t} onClick={() => setTab(t)} className={cn("px-3 py-2 text-sm", tab === t ? "border-b-2 border-cyan-500 font-semibold" : "text-slate-500")}>{t}</button>
        ))}
      </div>
      {tab === "Environments & zones" && <EnvZones />}
      {tab === "Scan scopes" && <Scopes />}
      {tab === "Users" && <Users />}
      {tab === "Audit log" && <Audit />}
      {tab === "Notifications" && <Notifications />}
    </>
  );
}

function EnvZones() {
  const { envs, envId, refetch } = useEnv();
  const qc = useQueryClient();
  const [env, setEnv] = useState({ name: "", environment_type: "production", description: "" });
  const createEnv = useMutation({ mutationFn: () => api.post("/environments", env), onSuccess: () => refetch() });
  const zones = useQuery({ queryKey: ["zones", envId], queryFn: () => api.get<Zone[]>("/zones", { environment_id: envId }), enabled: !!envId });
  const [z, setZ] = useState({ name: "", zone_type: "external_dmz", cidr_ranges: "", firewall_aliases: "", trust_level: 30 });
  const createZone = useMutation({
    mutationFn: () => api.post("/zones", { ...z, environment_id: envId, cidr_ranges: csv(z.cidr_ranges), firewall_aliases: csv(z.firewall_aliases) }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["zones"] }),
  });
  const delZone = useMutation({ mutationFn: (id: string) => api.del(`/zones/${id}`), onSuccess: () => void qc.invalidateQueries({ queryKey: ["zones"] }) });
  return (
    <div className="space-y-4">
      <Card title="Environments">
        <Table head={["Name", "Type", "Description"]}>{envs.map((e) => <tr key={e.id}><Td>{e.name}</Td><Td>{e.environment_type}</Td><Td>{e.description}</Td></tr>)}</Table>
        <div className="mt-3 flex flex-wrap items-end gap-2">
          <Label text="Name"><Input value={env.name} onChange={(e) => setEnv({ ...env, name: e.target.value })} /></Label>
          <Label text="Type"><Select value={env.environment_type} onChange={(e) => setEnv({ ...env, environment_type: e.target.value })}>{["production", "staging", "lab", "cloud"].map((t) => <option key={t}>{t}</option>)}</Select></Label>
          <Label text="Description"><Input value={env.description} onChange={(e) => setEnv({ ...env, description: e.target.value })} /></Label>
          <Button onClick={() => createEnv.mutate()} disabled={!env.name}>Create environment</Button>
        </div>
        <ErrorText error={createEnv.error} />
      </Card>
      <Card title="Network zones (current environment)">
        <Table head={["Name", "Type", "CIDRs", "Firewall aliases", "Trust", ""]} empty={zones.data?.length === 0}>
          {zones.data?.map((x) => (
            <tr key={x.id}><Td>{x.name}</Td><Td>{x.zone_type}</Td><Td className="font-mono text-xs">{x.cidr_ranges.join(", ")}</Td><Td>{x.firewall_aliases.join(", ")}</Td><Td>{x.trust_level}</Td>
              <Td><Button variant="ghost" onClick={() => delZone.mutate(x.id)}>Delete</Button></Td></tr>
          ))}
        </Table>
        <div className="mt-3 flex flex-wrap items-end gap-2">
          <Label text="Name"><Input value={z.name} onChange={(e) => setZ({ ...z, name: e.target.value })} /></Label>
          <Label text="Type"><Select value={z.zone_type} onChange={(e) => setZ({ ...z, zone_type: e.target.value })}>{ZONE_TYPES.map((t) => <option key={t}>{t}</option>)}</Select></Label>
          <Label text="CIDRs (comma separated)"><Input value={z.cidr_ranges} onChange={(e) => setZ({ ...z, cidr_ranges: e.target.value })} /></Label>
          <Label text="Firewall aliases"><Input value={z.firewall_aliases} onChange={(e) => setZ({ ...z, firewall_aliases: e.target.value })} /></Label>
          <Label text="Trust (0-100)"><Input type="number" min={0} max={100} value={z.trust_level} onChange={(e) => setZ({ ...z, trust_level: Number(e.target.value) })} /></Label>
          <Button onClick={() => createZone.mutate()} disabled={!z.name || !envId}>Add zone</Button>
        </div>
        <ErrorText error={createZone.error ?? delZone.error} />
      </Card>
    </div>
  );
}

function Scopes() {
  const { envId } = useEnv();
  const qc = useQueryClient();
  const scopes = useQuery({ queryKey: ["scopes", envId], queryFn: () => api.get<Scope[]>("/scopes", { environment_id: envId }), enabled: !!envId });
  const [s, setS] = useState({ name: "", allowed_cidrs: "", allowed_hostnames: "", excluded_cidrs: "", allow_public_ips: false, max_rate: 100, authorization_reference: "", valid_until: "" });
  const create = useMutation({
    mutationFn: () => api.post("/scopes", {
      ...s, environment_id: envId, allowed_cidrs: csv(s.allowed_cidrs), allowed_hostnames: csv(s.allowed_hostnames), excluded_cidrs: csv(s.excluded_cidrs),
      valid_until: s.valid_until ? new Date(s.valid_until).toISOString() : null,
    }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["scopes"] }),
  });
  const act = useMutation({ mutationFn: ({ id, action }: { id: string; action: "approve" | "revoke" }) => api.post(`/scopes/${id}/${action}`), onSuccess: () => void qc.invalidateQueries({ queryKey: ["scopes"] }) });
  return (
    <div className="space-y-4">
      <p className="rounded-lg border border-amber-300/40 bg-amber-50 p-3 text-xs text-amber-900 dark:bg-amber-900/20 dark:text-amber-200">
        Active scanning only runs against an approved, unexpired scope. Only scan networks you own or have written permission to test, and record that permission as the authorization reference. Every approval and revocation is audit-logged.
      </p>
      <Card title="Authorized scan scopes">
        <Table head={["Name", "Allowed", "Excluded", "Public IPs", "Rate", "Authorization", "Valid until", "Status", ""]} empty={scopes.data?.length === 0}>
          {scopes.data?.map((x) => (
            <tr key={x.id}>
              <Td>{x.name}</Td><Td className="font-mono text-xs">{[...x.allowed_cidrs, ...x.allowed_hostnames].join(", ")}</Td>
              <Td className="font-mono text-xs">{x.excluded_cidrs.join(", ") || "—"}</Td><Td>{x.allow_public_ips ? "yes" : "no"}</Td><Td>{x.max_rate}/s</Td>
              <Td>{x.authorization_reference || "—"}</Td><Td>{fmtDate(x.valid_until)}</Td>
              <Td>{!x.is_active ? <Badge tone="red">revoked</Badge> : x.approved_at ? <Badge tone="green">approved</Badge> : <Badge tone="amber">pending</Badge>}</Td>
              <Td className="space-x-1 whitespace-nowrap">
                {x.is_active && !x.approved_at && <Button onClick={() => act.mutate({ id: x.id, action: "approve" })}>Approve</Button>}
                {x.is_active && <Button variant="danger" onClick={() => act.mutate({ id: x.id, action: "revoke" })}>Revoke</Button>}
              </Td>
            </tr>
          ))}
        </Table>
        <ErrorText error={act.error} />
      </Card>
      <Card title="New scope">
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <Label text="Name"><Input value={s.name} onChange={(e) => setS({ ...s, name: e.target.value })} /></Label>
          <Label text="Allowed CIDRs"><Input placeholder="172.20.10.0/24" value={s.allowed_cidrs} onChange={(e) => setS({ ...s, allowed_cidrs: e.target.value })} /></Label>
          <Label text="Allowed hostnames"><Input value={s.allowed_hostnames} onChange={(e) => setS({ ...s, allowed_hostnames: e.target.value })} /></Label>
          <Label text="Excluded CIDRs"><Input value={s.excluded_cidrs} onChange={(e) => setS({ ...s, excluded_cidrs: e.target.value })} /></Label>
          <Label text="Max packets/second"><Input type="number" value={s.max_rate} onChange={(e) => setS({ ...s, max_rate: Number(e.target.value) })} /></Label>
          <Label text="Authorization reference"><Input placeholder="Change ticket / signed approval" value={s.authorization_reference} onChange={(e) => setS({ ...s, authorization_reference: e.target.value })} /></Label>
          <Label text="Valid until"><Input type="datetime-local" value={s.valid_until} onChange={(e) => setS({ ...s, valid_until: e.target.value })} /></Label>
          <Label text="Allow public IPs"><Select value={String(s.allow_public_ips)} onChange={(e) => setS({ ...s, allow_public_ips: e.target.value === "true" })}><option value="false">no</option><option value="true">yes (you own them)</option></Select></Label>
        </div>
        <ErrorText error={create.error} />
        <Button className="mt-2" onClick={() => create.mutate()} disabled={!s.name || !envId}>Create scope</Button>
      </Card>
    </div>
  );
}

function Users() {
  const qc = useQueryClient();
  const users = useQuery({ queryKey: ["users"], queryFn: () => api.get<User[]>("/users") });
  const [u, setU] = useState({ email: "", full_name: "", role: "viewer", password: "" });
  const create = useMutation({ mutationFn: () => api.post("/users", { ...u, password: u.password || null }), onSuccess: () => void qc.invalidateQueries({ queryKey: ["users"] }) });
  const patch = useMutation({ mutationFn: ({ id, body }: { id: string; body: Partial<User> }) => api.patch(`/users/${id}`, body), onSuccess: () => void qc.invalidateQueries({ queryKey: ["users"] }) });
  return (
    <Card title="Users">
      <Table head={["Email", "Name", "Role", "Active", "Created"]}>
        {users.data?.map((x) => (
          <tr key={x.id}>
            <Td>{x.email}</Td><Td>{x.full_name}</Td>
            <Td><Select value={x.role} onChange={(e) => patch.mutate({ id: x.id, body: { role: e.target.value } })}>{[x.role, ...ROLES.filter((r) => r !== x.role)].map((r) => <option key={r}>{r}</option>)}</Select></Td>
            <Td><Button variant="ghost" onClick={() => patch.mutate({ id: x.id, body: { is_active: !x.is_active } })}>{x.is_active ? "Disable" : "Enable"}</Button></Td>
            <Td>{fmtDate(x.created_at)}</Td>
          </tr>
        ))}
      </Table>
      <ErrorText error={patch.error} />
      <div className="mt-3 flex flex-wrap items-end gap-2">
        <Label text="Email"><Input type="email" value={u.email} onChange={(e) => setU({ ...u, email: e.target.value })} /></Label>
        <Label text="Name"><Input value={u.full_name} onChange={(e) => setU({ ...u, full_name: e.target.value })} /></Label>
        <Label text="Role"><Select value={u.role} onChange={(e) => setU({ ...u, role: e.target.value })}>{ROLES.map((r) => <option key={r}>{r}</option>)}</Select></Label>
        <Label text="Initial password (12+ chars, blank for SSO)"><Input type="password" value={u.password} onChange={(e) => setU({ ...u, password: e.target.value })} /></Label>
        <Button onClick={() => create.mutate()} disabled={!u.email}>Add user</Button>
      </div>
      <ErrorText error={create.error} />
    </Card>
  );
}

interface AuditRow { id: string; timestamp: string; user_id: string | null; action: string; resource_type: string; resource_id: string | null; source_ip: string | null; metadata: Record<string, unknown> }

function Audit() {
  const [offset, setOffset] = useState(0);
  const [action, setAction] = useState("");
  const q = useQuery({ queryKey: ["audit", offset, action], queryFn: () => api.get<Page<AuditRow>>("/audit-logs", { limit: 50, offset, action: action || undefined }) });
  return (
    <Card title="Audit log (append-only)" actions={<Input placeholder="Filter by action, e.g. scope.approve" value={action} onChange={(e) => { setAction(e.target.value); setOffset(0); }} />}>
      <Table head={["Time", "Action", "Resource", "User", "Source IP", "Details"]} empty={q.data?.items.length === 0}>
        {q.data?.items.map((r) => (
          <tr key={r.id}><Td>{fmtDate(r.timestamp)}</Td><Td className="font-mono text-xs">{r.action}</Td><Td>{r.resource_type}</Td><Td className="font-mono text-xs">{r.user_id?.slice(0, 8) ?? "system"}</Td><Td>{r.source_ip ?? "—"}</Td>
            <Td className="max-w-md truncate font-mono text-xs">{JSON.stringify(r.metadata)}</Td></tr>
        ))}
      </Table>
      <div className="mt-2 flex items-center gap-2 text-sm">
        <Button variant="secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 50))}>Previous</Button>
        <Button variant="secondary" disabled={!q.data || offset + 50 >= q.data.total} onClick={() => setOffset(offset + 50)}>Next</Button>
        <span className="text-slate-500">{q.data?.total ?? 0} entries</span>
      </div>
    </Card>
  );
}

function Notifications() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["notifications"], queryFn: () => api.get<{ id: string; kind: string; title: string; body: string; severity: string; read: boolean; created_at: string }[]>("/notifications") });
  const read = useMutation({ mutationFn: (id: string) => api.post(`/notifications/${id}/read`), onSuccess: () => void qc.invalidateQueries({ queryKey: ["notifications"] }) });
  return (
    <Card title="Notifications">
      <Table head={["Time", "Severity", "Title", ""]} empty={q.data?.length === 0}>
        {q.data?.map((n) => (
          <tr key={n.id} className={n.read ? "opacity-60" : ""}><Td>{fmtDate(n.created_at)}</Td><Td>{n.severity}</Td><Td><div className="font-medium">{n.title}</div><div className="text-xs text-slate-500">{n.body}</div></Td>
            <Td>{!n.read && <Button variant="ghost" onClick={() => read.mutate(n.id)}>Mark read</Button>}</Td></tr>
        ))}
      </Table>
    </Card>
  );
}
