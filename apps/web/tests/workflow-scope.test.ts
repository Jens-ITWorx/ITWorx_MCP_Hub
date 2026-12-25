import { describe, expect, it, vi } from "vitest";
import type { ManagementApiClient } from "../src/contracts";
import { clearProjectCache, getProjectCache } from "../src/hooks";

describe("workflow option lists", () => {
  it("shares all project pages between consumers and isolates subsequent sessions", async () => {
    const resource = vi.fn()
      .mockResolvedValueOnce({ rows: Array.from({ length: 100 }, (_, id) => ({ id: String(id), name: String(id) })), page: { nextCursor: "next" } })
      .mockResolvedValueOnce({ rows: [{ id: "last", name: "Last project" }], page: {} });
    const api = { resource } as unknown as ManagementApiClient;
    const projects = getProjectCache(api).projects;
    const unsubscribe = projects.subscribe(vi.fn());
    const second = getProjectCache(api).projects.subscribe(vi.fn());
    await vi.waitFor(() => expect(projects.snapshot().loading).toBe(false));
    expect(projects.snapshot().options).toHaveLength(101);
    expect(resource).toHaveBeenCalledTimes(2);
    expect(resource).toHaveBeenLastCalledWith("projects", { cursor: "next", limit: 100, filter: "" });
    unsubscribe();
    second();
    const cached = projects.subscribe(vi.fn());
    expect(resource).toHaveBeenCalledTimes(2);
    cached();
    clearProjectCache(api);
    expect(getProjectCache(api).projects.snapshot().options).toEqual([]);
  });

  it("separates environment lookups by project and lets all subscribers recover together", async () => {
    const projectDetail = vi.fn().mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValueOnce({ environments: [{ name: "test" }] });
    const cache = getProjectCache({ projectDetail } as unknown as ManagementApiClient);
    const environments = cache.environments("one");
    const unsubscribe = environments.subscribe(vi.fn());
    await vi.waitFor(() => expect(environments.snapshot().error).toBeTruthy());
    expect(environments.snapshot().loading).toBe(false);
    environments.retry();
    expect(environments.snapshot().loading).toBe(true);
    await vi.waitFor(() => expect(cache.environments("one").snapshot()).toEqual({ loading: false, error: "", options: ["test"] }));
    expect(cache.environments("two").snapshot().options).toEqual([]);
    expect(cache.environments("").snapshot().loading).toBe(false);
    expect(projectDetail).toHaveBeenCalledTimes(2);
    unsubscribe();
  });
});
