/** Typed fetch wrapper with access-token refresh. Tokens live in memory and
 * sessionStorage (cleared when the tab closes); no cookies are used, so CSRF
 * does not apply. */
const BASE = "/api/v1";
const KEY = "dmz.tokens";

interface Tokens { access_token: string; refresh_token: string }

export class ApiError extends Error {
  constructor(public status: number, message: string, public details?: unknown) {
    super(message);
  }
}

let tokens: Tokens | null = JSON.parse(sessionStorage.getItem(KEY) ?? "null") as Tokens | null;
const listeners = new Set<() => void>();

export function setTokens(t: Tokens | null): void {
  tokens = t;
  if (t) sessionStorage.setItem(KEY, JSON.stringify(t));
  else sessionStorage.removeItem(KEY);
  listeners.forEach((l) => l());
}
export const isAuthenticated = (): boolean => tokens !== null;
export const onAuthChange = (l: () => void): (() => void) => {
  listeners.add(l);
  return () => listeners.delete(l);
};

async function refresh(): Promise<boolean> {
  if (!tokens) return false;
  const r = await fetch(`${BASE}/auth/refresh`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: tokens.refresh_token }),
  });
  if (!r.ok) {
    setTokens(null);
    return false;
  }
  setTokens((await r.json()) as Tokens);
  return true;
}

type Query = Record<string, string | number | boolean | string[] | undefined | null>;

function qs(query?: Query): string {
  if (!query) return "";
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => p.append(k, x));
    else p.append(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

export async function request<T>(method: string, path: string, opts: { query?: Query; body?: unknown; form?: FormData; raw?: boolean } = {}, retry = true): Promise<T> {
  const headers: Record<string, string> = {};
  if (tokens) headers.Authorization = `Bearer ${tokens.access_token}`;
  let body: BodyInit | undefined;
  if (opts.form) body = opts.form;
  else if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }
  const r = await fetch(`${BASE}${path}${qs(opts.query)}`, { method, headers, body });
  if (r.status === 401 && retry && tokens && (await refresh())) return request<T>(method, path, opts, false);
  if (!r.ok) {
    const err = (await r.json().catch(() => ({}))) as { error?: { message?: string; details?: unknown } };
    throw new ApiError(r.status, err.error?.message ?? r.statusText, err.error?.details);
  }
  if (opts.raw) return (await r.blob()) as T;
  if (r.status === 204) return undefined as T;
  return (await r.json()) as T;
}

export const api = {
  get: <T,>(path: string, query?: Query) => request<T>("GET", path, { query }),
  post: <T,>(path: string, body?: unknown, query?: Query) => request<T>("POST", path, { body, query }),
  put: <T,>(path: string, body?: unknown) => request<T>("PUT", path, { body }),
  patch: <T,>(path: string, body?: unknown, query?: Query) => request<T>("PATCH", path, { body, query }),
  del: <T,>(path: string) => request<T>("DELETE", path),
  upload: <T,>(path: string, form: FormData) => request<T>("POST", path, { form }),
  blob: (path: string, query?: Query) => request<Blob>("GET", path, { query, raw: true }),
};

export async function login(email: string, password: string): Promise<void> {
  const r = await fetch(`${BASE}/auth/login`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password }),
  });
  if (!r.ok) {
    const err = (await r.json().catch(() => ({}))) as { error?: { message?: string } };
    throw new ApiError(r.status, err.error?.message ?? "Login failed");
  }
  setTokens((await r.json()) as Tokens);
}

export async function logout(): Promise<void> {
  if (tokens) await request("POST", "/auth/logout", { body: { refresh_token: tokens.refresh_token } }).catch(() => undefined);
  setTokens(null);
}

export async function download(path: string, filename: string): Promise<void> {
  const blob = await api.blob(path);
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
