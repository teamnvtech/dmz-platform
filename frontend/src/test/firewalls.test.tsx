import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { canWrite } from "../api/rbac";
import { FirewallDetail } from "../pages/Firewalls";

afterEach(() => vi.restoreAllMocks());

const FW = { id: "fw1", hostname: "wrong-fw", vendor: "cisco_asa", configuration_version: 1, last_imported_at: null };

function mockApi() {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    if (init?.method === "DELETE") return new Response(null, { status: 204 });
    if (url.endsWith("/firewalls/fw1")) return Response.json(FW);
    if (url.endsWith("/connection")) return Response.json({ url: "", methods: ["http"], has_secret: false });
    return Response.json([]);
  });
}

const wrap = (ui: ReactNode) =>
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })}>{ui}</QueryClientProvider>);

const deleteCalls = (m: ReturnType<typeof mockApi>) => m.mock.calls.filter(([, init]) => init?.method === "DELETE");

describe("firewall delete", () => {
  it("asks for confirmation before deleting", async () => {
    const fetchMock = mockApi();
    const onDeleted = vi.fn();
    wrap(<FirewallDetail id="fw1" canDelete onDeleted={onDeleted} />);

    await userEvent.click(await screen.findByRole("button", { name: "Delete firewall" }));
    expect(await screen.findByRole("alertdialog")).toHaveTextContent("wrong-fw");
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(deleteCalls(fetchMock)).toHaveLength(0);

    await userEvent.click(screen.getByRole("button", { name: "Delete firewall" }));
    await userEvent.click(screen.getByRole("button", { name: "Yes, delete it" }));
    await waitFor(() => expect(onDeleted).toHaveBeenCalled());
    expect(deleteCalls(fetchMock).map(([u]) => String(u))).toEqual(["/api/v1/firewalls/fw1"]);
  });

  it("hides the button for read-only roles", async () => {
    mockApi();
    wrap(<FirewallDetail id="fw1" canDelete={false} onDeleted={() => undefined} />);
    await screen.findByText(/wrong-fw/);
    expect(screen.queryByRole("button", { name: "Delete firewall" })).not.toBeInTheDocument();
  });

  it("only write roles can delete, matching the backend role matrix", () => {
    for (const r of ["super_admin", "org_admin", "security_admin", "security_analyst"]) expect(canWrite(r)).toBe(true);
    for (const r of ["auditor", "viewer", undefined]) expect(canWrite(r)).toBe(false);
  });
});
