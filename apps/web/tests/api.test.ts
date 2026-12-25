import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, createApiClient, errorDetail, logoutSession, onUnauthorized } from "../src/api";

afterEach(() => vi.unstubAllGlobals());

describe("management API safety contracts", () => {
  it("uses same-origin server pagination and URL-addressable filters", async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ kind: "tools", generatedAt: "2026-08-01T18:00:00Z", rows: [], page: { total: 0 } }) });
    vi.stubGlobal("fetch", fetchMock);
    await createApiClient().resource("tools", { filter: "risk:R1", limit: 25 });
    expect(fetchMock).toHaveBeenCalledWith("/api/tools?q=risk%3AR1&limit=25", expect.objectContaining({ credentials: "same-origin", headers: { Accept: "application/json" } }));
  });
  it("projects only safe client profile fields from the generated configuration", async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({
      clientId: "client-1",
      kind: "stdio-bridge",
      protocolVersion: "2026-07-28",
      endpoint: "https://mcp.example.test/mcp/ludarium/prod",
      transport: "stdio",
      scopes: ["tools:read"],
      credentialReference: "authentik://mcp-client/private-reference",
      environmentVariable: "ITWORX_MCP_ACCESS_TOKEN",
      bridgeCommand: "itworx-mcp-bridge",
    }) });
    vi.stubGlobal("fetch", fetchMock);
    const config = await createApiClient().generatedConfig("client-1");
    expect(config).toEqual({
      clientId: "client-1",
      kind: "stdio-bridge",
      protocolVersion: "2026-07-28",
      endpoint: "https://mcp.example.test/mcp/ludarium/prod",
      transport: "stdio",
      scopes: ["tools:read"],
      environmentVariable: "ITWORX_MCP_ACCESS_TOKEN",
      bridgeCommand: "itworx-mcp-bridge",
    });
    expect(config).not.toHaveProperty("credentialReference");
    expect(JSON.stringify(config)).not.toContain("authentik://mcp-client/private-reference");
    expect(fetchMock.mock.calls[0]?.[1]).toEqual(expect.objectContaining({ credentials: "same-origin" }));
  });
  it("fails closed without CSRF and sends the session-bound token on writes", async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ authenticated: true, csrf_token: "csrf-fixture" }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ decision: "deny", matchedPolicies: [], reasons: [], traceId: "trace" }) });
    vi.stubGlobal("fetch", fetchMock);
    const api = createApiClient();
    await expect(api.simulatePolicy({ project: "p", environment: "prod", tool: "t" })).rejects.toBeInstanceOf(ApiError);
    await api.session();
    await api.simulatePolicy({ project: "p", environment: "prod", tool: "t" });
    expect(fetchMock.mock.calls[1]?.[1]).toEqual(expect.objectContaining({ headers: expect.objectContaining({ "X-CSRF-Token": "csrf-fixture" }) }));
  });
  it("logs out through the same-origin CSRF-protected BFF route", async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ authenticated: true, csrf_token: "csrf-logout" }) })
      .mockResolvedValueOnce({ ok: true, status: 204 });
    vi.stubGlobal("fetch", fetchMock);
    await logoutSession();
    expect(fetchMock.mock.calls[1]?.[0]).toBe("/auth/logout");
    expect(fetchMock.mock.calls[1]?.[1]).toEqual(expect.objectContaining({ method: "POST", headers: expect.objectContaining({ "X-CSRF-Token": "csrf-logout" }) }));
  });
  it("keeps resource listing separate from persistent client management routes", async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ authenticated: true, csrf_token: "csrf-1" }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ status: "revoked" }) });
    vi.stubGlobal("fetch", fetchMock);
    const api = createApiClient();
    await api.session();
    expect(await api.clientAction("client-1", "revoke")).toEqual({ accepted: true, message: "Client revoke completed." });
    expect(fetchMock.mock.calls[1]?.[0]).toBe("/api/client-management/client-1/revoke");
  });
  it("posts bounded tool readiness input to the dedicated endpoint", async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ authenticated: true, csrf_token: "csrf-ready" }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ ready: false, checks: {} }) });
    vi.stubGlobal("fetch", fetchMock);
    const api = createApiClient();
    await api.session();
    await api.testTool({ project: "mobilityops", environment: "prod", tool: "mobilityops.vehicle.get", arguments: { vehicleRef: "V-42" } });
    expect(fetchMock.mock.calls[1]?.[0]).toBe("/api/tools/test");
    expect(fetchMock.mock.calls[1]?.[1]).toEqual(expect.objectContaining({ method: "POST", body: JSON.stringify({ project: "mobilityops", environment: "prod", tool: "mobilityops.vehicle.get", arguments: { vehicleRef: "V-42" } }) }));
  });
  it("invokes tools and operations checks only through CSRF-protected routes", async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ authenticated: true, csrf_token: "csrf-live" }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ ok: true, traceId: "trace-1" }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ healthy: true, connectors: {} }) });
    vi.stubGlobal("fetch", fetchMock);
    const api = createApiClient();
    await api.session();
    const payload = { project: "mobilityops", environment: "prod", tool: "mobilityops.operations.summary", arguments: {} };
    await api.invokeTool(payload);
    await api.runOperationsCheck();
    expect(fetchMock.mock.calls[1]?.[0]).toBe("/api/tools/invoke");
    expect(fetchMock.mock.calls[2]?.[0]).toBe("/api/operations/check");
    expect(fetchMock.mock.calls[1]?.[1]).toEqual(expect.objectContaining({ headers: expect.objectContaining({ "X-CSRF-Token": "csrf-live" }) }));
    expect(fetchMock.mock.calls[2]?.[1]).toEqual(expect.objectContaining({ headers: expect.objectContaining({ "X-CSRF-Token": "csrf-live" }) }));
  });
  it("converts non-success responses to typed safe errors", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 403 }));
    await expect(createApiClient().dashboard()).rejects.toBeInstanceOf(ApiError);
  });
  it("binds catalog apply to the selected project and reviewed hash with CSRF", async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ authenticated: true, csrf_token: "csrf-catalog" }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ valid: true, scope: "project", planHash: "a".repeat(64) }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ accepted: true, message: "Verified" }) });
    vi.stubGlobal("fetch", fetchMock);
    const api = createApiClient();
    await api.session();
    const preview = await api.previewCatalog({ project: "server-ops" });
    await api.applyCatalog({ project: "server-ops", planHash: preview.planHash });
    expect(fetchMock.mock.calls[1]?.[0]).toBe("/api/catalog/projects/server-ops/preview");
    expect(fetchMock.mock.calls[2]?.[0]).toBe("/api/catalog/projects/server-ops/apply");
    expect(fetchMock.mock.calls[2]?.[1]).toEqual(expect.objectContaining({ body: JSON.stringify({ planHash: "a".repeat(64) }), headers: expect.objectContaining({ "X-CSRF-Token": "csrf-catalog" }) }));
  });
  it("shows the server's 4xx detail but keeps generic text for 5xx and auth failures", async () => {
    const respond = (status: number, body: unknown) => vi.fn().mockResolvedValue({ ok: false, status, json: async () => body });
    vi.stubGlobal("fetch", respond(404, { detail: "project is not registered" }));
    await expect(createApiClient().projectDetail("nope")).rejects.toMatchObject({ status: 404, message: "project is not registered" });
    vi.stubGlobal("fetch", respond(422, { detail: [{ loc: ["query", "limit"], msg: "Input should be less than or equal to 100" }] }));
    await expect(createApiClient().dashboard()).rejects.toMatchObject({ message: "limit: Input should be less than or equal to 100" });
    vi.stubGlobal("fetch", respond(409, { unrelated: true }));
    await expect(createApiClient().dashboard()).rejects.toMatchObject({ message: "The request was rejected (409)." });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 400, json: async () => { throw new SyntaxError("not json"); } }));
    await expect(createApiClient().dashboard()).rejects.toMatchObject({ message: "The request was rejected (400)." });
    vi.stubGlobal("fetch", respond(500, { detail: "PRIVATE-STACK-TRACE" }));
    await expect(createApiClient().dashboard()).rejects.toMatchObject({ message: "The control API is unavailable." });
    vi.stubGlobal("fetch", respond(403, { detail: "PRIVATE-POLICY-DETAIL" }));
    await expect(createApiClient().dashboard()).rejects.toMatchObject({ message: "Your current account is not permitted to perform this action." });
    expect(errorDetail({ detail: "x".repeat(400) })?.length).toBe(300);
    expect(errorDetail("plain")).toBeUndefined();
  });
  it("asks for a new login when an action finds the session gone", async () => {
    const listener = vi.fn();
    const unsubscribe = onUnauthorized(listener);
    vi.stubGlobal("fetch", vi.fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ authenticated: true, csrf_token: "csrf-old" }) })
      .mockResolvedValueOnce({ ok: false, status: 401 }));
    const client = createApiClient();
    await client.session();
    await expect(client.runOperationsCheck()).rejects.toMatchObject({ status: 401, message: "Your management session has expired." });
    expect(listener).toHaveBeenCalledTimes(1);
    // Without a CSRF token there is no session to act in; that is not a missing permission.
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => ({ authenticated: false }) }));
    await client.session();
    await expect(client.runOperationsCheck()).rejects.toMatchObject({ status: 401 });
    await expect(logoutSession()).rejects.toMatchObject({ status: 401 });
    expect(listener).toHaveBeenCalledTimes(3);
    unsubscribe();
  });
  it("notifies registered listeners on any 401 so the shell can show the expired state", async () => {
    const listener = vi.fn();
    const unsubscribe = onUnauthorized(listener);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 401 }));
    await expect(createApiClient().resource("tools", { filter: "", limit: 25 })).rejects.toMatchObject({ status: 401, message: "Your management session has expired." });
    expect(listener).toHaveBeenCalledTimes(1);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 404 }));
    await expect(createApiClient().dashboard()).rejects.toBeInstanceOf(ApiError);
    expect(listener).toHaveBeenCalledTimes(1);
    unsubscribe();
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 401 }));
    await expect(createApiClient().dashboard()).rejects.toBeInstanceOf(ApiError);
    expect(listener).toHaveBeenCalledTimes(1);
  });
});
