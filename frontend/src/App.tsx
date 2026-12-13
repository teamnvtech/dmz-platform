import { lazy, Suspense, useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { isAuthenticated, onAuthChange } from "./api/client";
import { EnvProvider } from "./components/env";
import { Layout } from "./components/Layout";
import Login from "./pages/Login";

const Dashboard = lazy(() => import("./pages/Dashboard"));
const Assets = lazy(() => import("./pages/Assets"));
const AssetDetail = lazy(() => import("./pages/AssetDetail"));
const Vulnerabilities = lazy(() => import("./pages/Vulnerabilities"));
const Firewalls = lazy(() => import("./pages/Firewalls"));
const Segmentation = lazy(() => import("./pages/Segmentation"));
const Risk = lazy(() => import("./pages/Risk"));
const Compliance = lazy(() => import("./pages/Compliance"));
const Reports = lazy(() => import("./pages/Reports"));
const Integrations = lazy(() => import("./pages/Integrations"));
const Admin = lazy(() => import("./pages/Admin"));

export function useAuthed(): boolean {
  const [authed, setAuthed] = useState(isAuthenticated());
  useEffect(() => onAuthChange(() => setAuthed(isAuthenticated())), []);
  return authed;
}

export default function App() {
  const authed = useAuthed();
  if (!authed) {
    return (
      <Routes>
        <Route path="*" element={<Login />} />
      </Routes>
    );
  }
  return (
    <EnvProvider>
      <Suspense fallback={<div className="p-8 text-sm text-slate-500">Loading…</div>}>
        <Routes>
          <Route element={<Layout />}>
            <Route index element={<Dashboard />} />
            <Route path="assets" element={<Assets />} />
            <Route path="assets/:id" element={<AssetDetail />} />
            <Route path="vulnerabilities" element={<Vulnerabilities />} />
            <Route path="firewalls" element={<Firewalls />} />
            <Route path="segmentation" element={<Segmentation />} />
            <Route path="risk" element={<Risk />} />
            <Route path="compliance" element={<Compliance />} />
            <Route path="reports" element={<Reports />} />
            <Route path="integrations" element={<Integrations />} />
            <Route path="admin" element={<Admin />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </Suspense>
    </EnvProvider>
  );
}
