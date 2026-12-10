import { expect, loginAs, test } from "./fixtures";

function projectDetailFixture(slug: string) {
  return {
    slug,
    name: `Project ${slug.toUpperCase()}`,
    description: `Delayed route fixture for ${slug}.`,
    environments: [{ name: "prod", classification: "production" }],
    capabilityPacks: [],
    connectorBindings: [],
    mcpServers: [],
    knowledgeSources: [],
    virtualServerCount: 0,
    clientCount: 0,
    activeClientCount: 0,
  };
}

function connectorDetailFixture(id: string) {
  return {
    id,
    name: `Connector ${id.toUpperCase()}`,
    connectorType: "fixture",
    description: `Delayed route fixture for ${id}.`,
    registration: { state: "registered" as const, detail: "Fixture registration." },
    readiness: { reachable: null, status: "unknown", detail: "No probe was requested.", observedAt: null, source: "unavailable" as const },
    bindings: [],
    relatedTools: [],
  };
}

test.describe("operator workflow details", () => {
  test.beforeEach(async ({ page }) => {
    await loginAs(page, "hub-admin");
  });

  test("client onboarding resumes from its durable identity and never treats a Hub check as MCP proof", async ({ page }) => {
    await page.goto("/clients");
    const clientName = `onboarding-resume-${Date.now()}`;
    await page.getByLabel("Name").fill(clientName);
    await page.getByLabel("Client profile").selectOption("native-2026");
    const createResponsePromise = page.waitForResponse((response) => {
      const url = new URL(response.url());
      return response.request().method() === "POST" && url.pathname === "/api/client-management";
    });
    await page.getByRole("button", { name: "Create pending client" }).click();
    const created = await (await createResponsePromise).json() as {
      client: { id: string };
      bootstrap: { reference: string };
      config: { kind: string; protocolVersion: string; transport: string; credentialReference: string };
      provisioning: { oauthUsername: string; issuer: string; tokenEndpoint: string; oauthClientId: string };
    };
    await expect(page.getByText(`Client created: ${clientName}`)).toBeVisible();
    await expect.poll(() => page.url()).toMatch(/\/clients\?onboard=[0-9a-f-]+$/i);
    const savedUrl = page.url();
    expect(new URL(savedUrl).searchParams.get("onboard")).toBe(created.client.id);
    await page.reload();

    await expect(page.getByText(/Resumable Hub identity/)).toBeVisible();
    const handoff = page.locator(".onboarding-config-auth");
    const configPanel = page.locator(".onboarding-config");
    const configValue = (label: string) => configPanel.locator("dl > div").filter({ hasText: label }).locator("dd");
    await expect(configValue("Client profile")).toHaveText(created.config.kind);
    await expect(configValue("Protocol version")).toHaveText(created.config.protocolVersion);
    await expect(configValue("Transport")).toHaveText(created.config.transport);
    await expect(configPanel.getByText("Credential environment variable", { exact: true })).toHaveCount(0);
    await expect(configPanel.getByText("Bridge command", { exact: true })).toHaveCount(0);
    await expect(handoff).toContainText(`External account: ${created.provisioning.oauthUsername}`);
    await expect(handoff).toContainText(`Issuer: ${created.provisioning.issuer}`);
    await expect(handoff).toContainText(`Token endpoint: ${created.provisioning.tokenEndpoint}`);
    await expect(handoff).toContainText(`OAuth client ID: ${created.provisioning.oauthClientId}`);
    const resumedText = await page.locator("body").innerText();
    expect(resumedText).not.toContain(created.bootstrap.reference);
    expect(resumedText).not.toContain(created.config.credentialReference);
    await expect(page.getByText("OAuth scopes", { exact: true })).toBeVisible();
    await expect(page.getByText(/External verification still required/)).toBeVisible();
    await expect(page.getByRole("button", { name: "Record Hub checks" })).toBeEnabled();
    const verification = page.waitForResponse((response) => (
      response.request().method() === "POST" &&
      new URL(response.url()).pathname === `/api/client-management/${created.client.id}/verify`
    ));
    await page.getByRole("button", { name: "Record Hub checks" }).click();
    expect((await verification).ok()).toBe(true);

    await expect(page.locator(".onboarding-check-recorded")).toContainText("Hub checks were recorded");
    await expect(page.getByText(/does not mark external OAuth grants or MCP discovery as complete/)).toBeVisible();
    await expect(page.locator(".onboarding-identity-bar small")).toContainText("· pending");
    expect(page.url()).toBe(savedUrl);
  });

  test("a delayed verify response cannot overwrite the onboarding identity after the route changes", async ({ page }) => {
    const onboardingStatus = (clientId: string, subjectDetail: string, verified = false) => ({
      clientId,
      project: "ludarium",
      environment: "prod",
      clientStatus: "pending",
      provisioning: {
        status: "pending-authentik-service-account",
        subject: null,
        issuer: "https://identity.example.invalid",
        oauthUsername: `svc-mcp-codex-ludarium-${clientId}`,
        tokenEndpoint: "https://identity.example.invalid/application/o/token/",
        oauthClientId: "hub-fixture-client",
        steps: ["Complete external account setup with the administrator."],
      },
      checks: {
        externalSubject: { state: "pending", detail: subjectDetail },
        externalScope: { state: "unavailable", detail: "External OAuth grants are not visible to the Hub." },
        hubBinding: { state: "pending", detail: "The client remains disabled." },
        catalog: { state: "unknown", detail: "Catalog check has not passed." },
        connector: { state: "unknown", detail: "Connector state is unknown." , observedAt: null },
        mcpProof: { state: "unavailable", detail: "MCP discovery and invocation must be confirmed externally." },
      },
      verification: { checkedAt: verified ? "2026-10-01T10:00:00.000Z" : null, checkedByManagement: verified, verifiedByManagement: verified, hubChecksPassed: verified, detail: verified ? "Client A checks passed." : "No verification record." },
    });
    let releaseVerify!: () => void;
    const verifyGate = new Promise<void>((resolve) => { releaseVerify = resolve; });
    await page.route("**/api/client-management/a/onboarding-status", (route) => route.fulfill({ json: onboardingStatus("a", "Client A is awaiting its external subject.") }));
    await page.route("**/api/client-management/a/config", (route) => route.fulfill({ json: { clientId: "a", endpoint: "https://hub.example.invalid/mcp", scopes: ["project:ludarium:read"] } }));
    await page.route("**/api/client-management/b/onboarding-status", (route) => route.fulfill({ json: onboardingStatus("b", "Client B is awaiting its external subject.") }));
    await page.route("**/api/client-management/b/config", (route) => route.fulfill({ json: { clientId: "b", endpoint: "https://hub.example.invalid/mcp", scopes: ["project:ludarium:read"] } }));
    await page.route("**/api/client-management/a/verify", async (route) => {
      await verifyGate;
      await route.fulfill({ json: onboardingStatus("a", "Client A is verified.", true) });
    });

    await page.goto("/clients?onboard=a");
    await expect(page.getByText("Client A is awaiting its external subject.")).toBeVisible();
    const verifyRequest = page.waitForRequest((request) => request.url().endsWith("/api/client-management/a/verify"));
    await page.getByRole("button", { name: "Record Hub checks" }).click();
    await verifyRequest;
    await page.evaluate(() => {
      window.history.pushState({}, "", "/clients?onboard=b");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    await expect(page.getByText("Client B is awaiting its external subject.")).toBeVisible();

    releaseVerify();
    await expect(page.getByText("Client B is awaiting its external subject.")).toBeVisible();
    await expect(page.getByText("Client A is verified.")).toHaveCount(0);
    await expect(page.getByText(/Hub checks passed/)).toHaveCount(0);
    await expect(page).toHaveURL(/\/clients\?onboard=b$/);
  });

  test("a delayed catalog preview for the previous project cannot be shown or applied", async ({ page }) => {
    await page.route((url) => url.pathname === "/api/projects" && url.searchParams.has("limit"), (route) => route.fulfill({ json: {
      kind: "projects",
      generatedAt: "2026-10-01T10:00:00.000Z",
      rows: [
        { id: "ludarium", name: "Ludarium", status: "healthy", summary: "Fixture project A" },
        { id: "forgeflow", name: "ForgeFlow", status: "healthy", summary: "Fixture project B" },
      ],
      page: { total: 2 },
    } }));

    let releasePreview!: () => void;
    const previewGate = new Promise<void>((resolve) => { releasePreview = resolve; });
    const previewProjects: string[] = [];
    await page.route("**/api/catalog/projects/*/preview", async (route) => {
      const body = { project: new URL(route.request().url()).pathname.split("/")[4] ?? "" };
      previewProjects.push(body.project);
      if (body.project === "ludarium") {
        await previewGate;
        await route.fulfill({ json: { valid: true, scope: "project", planHash: "a".repeat(64), changes: ["Project A private preview"], errors: [] } });
        return;
      }
      await route.fulfill({ json: { valid: true, scope: "project", planHash: "b".repeat(64), changes: ["Project B preview"], errors: [] } });
    });

    await page.goto("/tools");
    const workflow = page.locator(".workflow-panel").filter({ has: page.getByRole("heading", { name: "Catalog validation and preview" }) });
    const project = workflow.getByLabel("Project");
    await expect(project.locator("option")).toHaveCount(2);
    await project.selectOption("ludarium");

    const previewRequest = page.waitForRequest((request) => new URL(request.url()).pathname === "/api/catalog/projects/ludarium/preview");
    await workflow.getByRole("button", { name: "Validate and preview" }).click();
    await previewRequest;
    try {
      await project.selectOption("forgeflow");
      await expect(workflow.locator(".diff-box")).toHaveCount(0);
      releasePreview();
      await expect(workflow.getByText("Project A private preview")).toHaveCount(0);
      await expect(workflow.getByRole("button", { name: "Apply approved catalog" })).toHaveCount(0);
      expect(previewProjects).toEqual(["ludarium"]);
    } finally {
      releasePreview();
    }
  });

  test("a delayed project detail response is ignored after navigating to another project", async ({ page }) => {
    let releaseProjectA!: () => void;
    const projectGate = new Promise<void>((resolve) => { releaseProjectA = resolve; });
    await page.route("**/api/projects/a", async (route) => {
      await projectGate;
      await route.fulfill({ json: projectDetailFixture("a") });
    });
    await page.route("**/api/projects/b", (route) => route.fulfill({ json: projectDetailFixture("b") }));

    const projectARequest = page.waitForRequest((request) => new URL(request.url()).pathname === "/api/projects/a");
    await page.goto("/projects/a");
    await projectARequest;
    await page.evaluate(() => {
      window.history.pushState({}, "", "/projects/b");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    try {
      await expect(page.getByRole("heading", { name: "Project B", exact: true })).toBeVisible();
      releaseProjectA();
      await expect(page.getByRole("heading", { name: "Project A", exact: true })).toHaveCount(0);
      await expect(page).toHaveURL(/\/projects\/b$/);
    } finally {
      releaseProjectA();
    }
  });

  test("a delayed connector detail response is ignored after navigating to another connector", async ({ page }) => {
    let releaseConnectorA!: () => void;
    const connectorGate = new Promise<void>((resolve) => { releaseConnectorA = resolve; });
    await page.route("**/api/connectors/a", async (route) => {
      await connectorGate;
      await route.fulfill({ json: connectorDetailFixture("a") });
    });
    await page.route("**/api/connectors/b", (route) => route.fulfill({ json: connectorDetailFixture("b") }));

    const connectorARequest = page.waitForRequest((request) => new URL(request.url()).pathname === "/api/connectors/a");
    await page.goto("/connectors/a");
    await connectorARequest;
    await page.evaluate(() => {
      window.history.pushState({}, "", "/connectors/b");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    try {
      await expect(page.getByRole("heading", { name: "Connector B", exact: true })).toBeVisible();
      releaseConnectorA();
      await expect(page.getByRole("heading", { name: "Connector A", exact: true })).toHaveCount(0);
      await expect(page).toHaveURL(/\/connectors\/b$/);
    } finally {
      releaseConnectorA();
    }
  });

  test("typed tool arguments reach the readiness API and recent runs retain metadata only", async ({ page }) => {
    const capturedRequests: Array<Record<string, unknown>> = [];
    await page.route(/\/api\/tools(?:\?.*)?$/, (route) => route.fulfill({ json: {
      kind: "tools",
      generatedAt: "2026-10-01T10:00:00.000Z",
      rows: [{ id: "typed-tool", name: "Typed Tool", status: "healthy", summary: "Typed schema fixture", project: "ludarium", environment: "prod", risk: "R1", canonicalName: "test.typed" }],
      page: { total: 1 },
    } }));
    await page.route("**/api/tool-definitions/test.typed", (route) => route.fulfill({ json: {
      canonicalName: "test.typed",
      description: "Typed schema fixture",
      readOnly: true,
      riskClass: "R1",
      inputSchema: { type: "object", required: ["count", "enabled", "mode", "tags", "filters"], properties: {
        count: { type: "integer", title: "Count", minimum: 1, maximum: 10 },
        enabled: { type: "boolean", title: "Enabled" },
        mode: { type: "string", title: "Mode", enum: ["safe", "full"] },
        tags: { type: "array", title: "Tags" },
        filters: { type: "object", title: "Filters" },
      } },
      limits: { timeoutMs: 1000, maxOutputBytes: 2048, maxItems: 10 },
    } }));
    await page.route("**/api/tools/test", async (route) => {
      capturedRequests.push(route.request().postDataJSON() as Record<string, unknown>);
      await route.fulfill({ json: {
        ready: true,
        tool: "test.typed",
        project: "ludarium",
        environment: "prod",
        note: "Readiness only; no MCP tool invocation was performed.",
        checks: {
          catalog: { valid: true, readOnly: true, connectorType: "fixture" },
          input: { valid: true, errors: [] },
          binding: { valid: true, detail: "Fixture binding" },
          policy: { allowed: true, decision: "allow", reasonCode: "FIXTURE_ALLOWED", traceId: "ready-trace" },
          connector: { reachable: true, status: "healthy", detail: "Fixture route" },
        },
      } });
    });
    await page.route("**/api/tools/invoke", (route) => route.fulfill({ json: {
      ok: false,
      traceId: "trace-typed-001",
      tool: "test.typed",
      content: [{ type: "text", text: "controlled fixture result" }],
      error: { code: "controlled", message: "The fixture returned a controlled error." },
    } }));

    await page.goto("/tools");
    await page.getByRole("button", { name: "Readiness" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByRole("button", { name: "Run readiness check" })).toBeDisabled();
    await dialog.getByLabel("Project").selectOption("ludarium");
    await dialog.getByLabel("Environment").selectOption("prod");
    await dialog.getByLabel("Count").fill("4");
    await dialog.getByLabel("Enabled").selectOption("true");
    await dialog.getByLabel("Mode").selectOption({ label: "full" });
    await dialog.getByLabel("Tags").fill('["never-store-tags"]');
    await dialog.getByLabel("Filters").fill('{"author":"never-store-filter"}');
    await dialog.getByRole("button", { name: "Run readiness check" }).click();
    await expect(dialog.getByText("Ready", { exact: true })).toBeVisible();
    expect(capturedRequests[0]).toMatchObject({
      project: "ludarium",
      environment: "prod",
      tool: "test.typed",
      arguments: { count: 4, enabled: true, mode: "full", tags: ["never-store-tags"], filters: { author: "never-store-filter" } },
    });

    await dialog.getByLabel("Count").fill("5");
    await expect(dialog.getByText("Ready", { exact: true })).toHaveCount(0);
    await expect(dialog.getByRole("button", { name: "Run tool" })).toBeDisabled();
    await dialog.getByRole("button", { name: "Run readiness check" }).click();
    await expect(dialog.getByText("Ready", { exact: true })).toBeVisible();
    await dialog.getByRole("button", { name: "Run tool" }).click();
    await expect(dialog.getByRole("heading", { name: "Controlled error" })).toBeVisible();

    const storedHistory = await page.evaluate(() => sessionStorage.getItem("itworx-tool-history-v1"));
    expect(storedHistory).toContain("trace-typed-001");
    expect(storedHistory).not.toContain("never-store-tags");
    expect(storedHistory).not.toContain("never-store-filter");
    expect(storedHistory).not.toContain("controlled fixture result");
    await dialog.getByRole("button", { name: "Close dialog" }).click();

    const recentRuns = page.getByRole("region", { name: "Recent Tool Runs" });
    await expect(recentRuns.getByText("Controlled error")).toBeVisible();
    await expect(recentRuns.getByText("trace-typed-001")).toBeVisible();
    await recentRuns.getByRole("button", { name: "Open tool context" }).click();
    await expect(page).toHaveURL(/\/tools\?reopen=test\.typed&project=ludarium&environment=prod/);
    await expect(page.getByRole("dialog", { name: /Tool console/ })).toBeVisible();
    await expect(page.getByRole("dialog").getByLabel("Project")).toHaveValue("ludarium");
    await expect(page.getByRole("dialog").getByLabel("Environment")).toHaveValue("prod");
  });
});
