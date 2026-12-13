import { useQuery } from "@tanstack/react-query";
import {
  Activity, BarChart3, Boxes, Bug, FileText, Flame, Moon, Network, Plug, ScrollText, Settings, Shield, Sun,
} from "lucide-react";
import { useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { api, logout } from "../api/client";
import type { Organization, User } from "../api/types";
import { useEnv } from "./env";
import { cn, Select } from "./ui";

export const NAV = [
  { to: "/", label: "Overview", icon: BarChart3 },
  { to: "/assets", label: "DMZ Assets", icon: Boxes },
  { to: "/vulnerabilities", label: "Vulnerabilities", icon: Bug },
  { to: "/firewalls", label: "Firewall Rules", icon: Flame },
  { to: "/segmentation", label: "Network Segmentation", icon: Network },
  { to: "/risk", label: "Risk Intelligence", icon: Activity },
  { to: "/compliance", label: "Compliance", icon: ScrollText },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/integrations", label: "Integrations", icon: Plug },
  { to: "/admin", label: "Administration", icon: Settings },
];

export function Layout() {
  const { envs, envId, setEnvId } = useEnv();
  const me = useQuery({ queryKey: ["me"], queryFn: () => api.get<{ user: User; organization: Organization }>("/auth/me") });
  const [dark, setDark] = useState(document.documentElement.classList.contains("dark"));
  const nav = useNavigate();
  const toggle = () => {
    document.documentElement.classList.toggle("dark", !dark);
    localStorage.setItem("dmz.theme", dark ? "light" : "dark");
    setDark(!dark);
  };
  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-slate-200 bg-white md:flex dark:border-navy-800 dark:bg-navy-900">
        <div className="flex items-center gap-2 px-4 py-4">
          <Shield className="h-6 w-6 text-cyan-400" />
          <div>
            <div className="text-sm font-semibold">NV Tech DMZ</div>
            <div className="text-xs text-slate-500">Exposure Intelligence</div>
          </div>
        </div>
        <nav className="flex-1 space-y-0.5 px-2">
          {NAV.map(({ to, label, icon: Icon }) => (
            <NavLink key={to} to={to} end={to === "/"} className={({ isActive }) => cn(
              "flex items-center gap-2.5 rounded-md px-3 py-2 text-sm",
              isActive ? "bg-cyan-50 font-medium text-cyan-700 dark:bg-cyan-500/10 dark:text-cyan-300" : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-navy-800",
            )}>
              <Icon className="h-4 w-4" /> {label}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-slate-200 p-3 text-xs text-slate-500 dark:border-navy-800">Community Edition · Apache-2.0</div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between gap-3 border-b border-slate-200 bg-white px-5 py-2.5 dark:border-navy-800 dark:bg-navy-900">
          <div className="flex items-center gap-2 text-sm">
            <span className="text-slate-500">Environment</span>
            <Select value={envId ?? ""} onChange={(e) => setEnvId(e.target.value)} aria-label="Environment">
              {envs.length === 0 && <option value="">No environments</option>}
              {envs.map((e) => <option key={e.id} value={e.id}>{e.name}</option>)}
            </Select>
          </div>
          <div className="flex items-center gap-3 text-sm">
            <button onClick={toggle} aria-label="Toggle theme" className="rounded p-1.5 hover:bg-slate-100 dark:hover:bg-navy-800">
              {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            <span className="hidden text-slate-500 sm:inline">{me.data?.organization.name}</span>
            <span>{me.data?.user.email}</span>
            <button className="text-cyan-600 hover:underline dark:text-cyan-400" onClick={() => void logout().then(() => nav("/login"))}>Sign out</button>
          </div>
        </header>
        <main className="flex-1 p-5"><Outlet /></main>
      </div>
    </div>
  );
}
