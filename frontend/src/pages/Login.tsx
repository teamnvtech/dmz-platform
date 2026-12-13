import { Shield } from "lucide-react";
import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { login } from "../api/client";
import { Button, ErrorText, Input, Label } from "../components/ui";

export default function Login() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const nav = useNavigate();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(email, password);
      nav("/");
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="flex min-h-screen items-center justify-center bg-gradient-to-br from-navy-950 via-navy-900 to-navy-800 p-4">
      <form onSubmit={(e) => void submit(e)} className="w-full max-w-sm space-y-4 rounded-2xl border border-navy-700 bg-navy-900/80 p-6 text-slate-100 shadow-2xl">
        <div className="flex items-center gap-2">
          <Shield className="h-7 w-7 text-cyan-400" />
          <div>
            <h1 className="text-lg font-semibold">NV Tech DMZ Security Platform</h1>
            <p className="text-xs text-slate-400">Sign in to your organization</p>
          </div>
        </div>
        <Label text="Email"><Input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} /></Label>
        <Label text="Password"><Input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></Label>
        <ErrorText error={error} />
        <Button type="submit" className="w-full justify-center" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</Button>
        <p className="text-center text-xs text-slate-500">Single sign-on and MFA are provided by your OIDC identity provider when configured.</p>
      </form>
    </div>
  );
}
