import { describe, expect, it } from "vitest";
import { bootstrapMessage, workspaceName } from "../src/bootstrap";

describe("web workspace bootstrap", () => {
  it("exposes a deterministic placeholder contract", () => {
    expect(workspaceName).toBe("ITWorx MCP Hub");
    expect(bootstrapMessage()).toContain("WP-120");
  });
});
