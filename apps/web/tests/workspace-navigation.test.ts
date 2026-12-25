import { describe, expect, it } from "vitest";
import { scopeForList, workspaceLink } from "../src/routing";

describe("workspace navigation", () => {
  it("preserves only the project and environment between scoped lists", () => {
    const scope = scopeForList("/clients?project=two&environment=test&q=example&onboard=123");
    expect(scope).toBe("project=two&environment=test");
    expect(workspaceLink("/policies", scope!)).toBe("/policies?project=two&environment=test");
    for (const link of ["/", "/settings", "/projects", "/operations", "/tools?project=one", "/connectors/details"]) {
      expect(workspaceLink(link, scope!)).toBe(link);
    }
  });
  it("distinguishes clearing a filter from inspecting an unscoped page", () => {
    expect(scopeForList("/projects")).toBeNull();
    expect(scopeForList("/clients")).toBe("");
    expect(scopeForList("/audit?environment=prod")).toBe("");
  });
});
