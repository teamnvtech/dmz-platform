import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, isAuthenticated, setTokens } from "../api/client";

afterEach(() => { vi.restoreAllMocks(); setTokens(null); });

describe("api client", () => {
  it("sends bearer token and surfaces API error messages", async () => {
    setTokens({ access_token: "a", refresh_token: "r" });
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ error: { code: "scope_violation", message: "Target outside approved scope" } }), { status: 422 }),
    );
    await expect(api.post("/discovery/jobs", {})).rejects.toBeInstanceOf(ApiError);
    const init = fetchMock.mock.calls[0]?.[1];
    expect((init?.headers as Record<string, string>).Authorization).toBe("Bearer a");
  });
  it("clears auth state", () => {
    setTokens(null);
    expect(isAuthenticated()).toBe(false);
  });
});
