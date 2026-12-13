import { useQuery } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { api } from "../api/client";
import type { Environment } from "../api/types";

interface EnvCtx { envs: Environment[]; envId: string | undefined; setEnvId: (id: string) => void; refetch: () => void }
const Ctx = createContext<EnvCtx>({ envs: [], envId: undefined, setEnvId: () => undefined, refetch: () => undefined });

export function EnvProvider({ children }: { children: ReactNode }) {
  const q = useQuery({ queryKey: ["environments"], queryFn: () => api.get<Environment[]>("/environments") });
  const [envId, setEnvIdState] = useState<string | undefined>(localStorage.getItem("dmz.env") ?? undefined);
  const envs = q.data ?? [];
  useEffect(() => {
    if (envs.length && !envs.some((e) => e.id === envId)) setEnvIdState(envs[0]?.id);
  }, [envs, envId]);
  const setEnvId = (id: string) => {
    localStorage.setItem("dmz.env", id);
    setEnvIdState(id);
  };
  return <Ctx.Provider value={{ envs, envId, setEnvId, refetch: () => void q.refetch() }}>{children}</Ctx.Provider>;
}

export const useEnv = () => useContext(Ctx);
