import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Assessment } from "../api/types";
import { DiscoveryJobs } from "../pages/Assets";

afterEach(() => vi.restoreAllMocks());

const job = (id: string, status: string, index?: number): Assessment => ({
  id, status, assessment_type: "discovery", targets: [`172.20.${index ?? 0}.0/24`], result_summary: {}, error: "",
  started_at: null, completed_at: null, created_at: "2026-12-14T00:00:00Z",
  configuration: index ? { plugin: "nmap", batch: { id: "b1", index, count: 3 } } : { plugin: "nmap" },
});
const JOBS = [job("j1", "completed", 1), job("j2", "running", 2), job("j3", "pending", 3), job("solo", "running")];

const wrap = (ui: ReactNode) =>
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })}>{ui}</QueryClientProvider>);
const mockApi = () => vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json({}));
const posts = (m: ReturnType<typeof mockApi>) => m.mock.calls.filter(([, i]) => i?.method === "POST").map(([u]) => String(u));

describe("discovery cancel", () => {
  it("cancels one job after confirmation", async () => {
    const m = mockApi();
    wrap(<DiscoveryJobs jobs={JOBS} canCancel />);
    // finished jobs have no Cancel button: j2, j3 and solo do
    expect(screen.getAllByRole("button", { name: "Cancel" })).toHaveLength(3);
    await userEvent.click(screen.getAllByRole("button", { name: "Cancel" })[0]!);
    expect(screen.getByRole("alertdialog")).toHaveTextContent("Cancel this running job");
    await userEvent.click(screen.getByRole("button", { name: "Keep scanning" }));
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(posts(m)).toHaveLength(0);

    await userEvent.click(screen.getAllByRole("button", { name: "Cancel" })[0]!);
    await userEvent.click(screen.getByRole("button", { name: "Yes, cancel job" }));
    await waitFor(() => expect(posts(m)).toEqual(["/api/v1/discovery/jobs/j2/cancel"]));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
  });

  it("cancels the whole request after confirmation", async () => {
    const m = mockApi();
    wrap(<DiscoveryJobs jobs={JOBS} canCancel />);
    await userEvent.click(screen.getByRole("button", { name: "Cancel request" }));
    expect(screen.getByRole("alertdialog")).toHaveTextContent("2 of 3 jobs");
    await userEvent.click(screen.getByRole("button", { name: "Yes, cancel request" }));
    await waitFor(() => expect(posts(m)).toEqual(["/api/v1/discovery/batches/b1/cancel"]));
  });

  it("hides cancel for read-only roles", () => {
    mockApi();
    wrap(<DiscoveryJobs jobs={JOBS} canCancel={false} />);
    expect(screen.queryByRole("button", { name: /Cancel/ })).not.toBeInTheDocument();
  });
});
