import { expect, loginAs, test } from "./fixtures";

test("official onboarding uses the real authenticated invocation route and enforces CSRF and role checks", async ({ page }) => {
  test.setTimeout(60_000);
  const plan = {
    api_version: "itworx.enrollment/v1", application_id: "onboarding-probe",
    display_name: "Onboarding browser probe", environment: "production",
    repository: "jens/onboarding-probe", revision: "a".repeat(40), profile: "internal-service",
    target: { target_type: "gitea-compose-controller", target_identity: "tower-apps", container_name: "onboarding-probe", compose_file: ".itworx/deployment.yml" },
    storage: { appdata_subpath: "data", runtime_uid: 10001, runtime_gid: 10001 },
    network: { docker_network: "itworx-apps", internal_port: 8000, host_publish: false },
    artifact: { release_version: "1.0.0", image_repository: "registry.example.com/jens/onboarding-probe", image_tag: `sha-${"a".repeat(40)}`, health_path: "/health" },
    authentication: { mode: "none" }, secrets: { oidc_client_secret_required: false, additional_secret_refs: [] },
  };
  await loginAs(page, "hub-operator");
  await page.goto("/operations");
  await page.getByLabel("Approved EnrollmentPlanV1 JSON").fill(JSON.stringify(plan));
  const calls: Array<{ project: string; environment: string; tool: string; arguments: unknown }> = [];
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/api/tools/invoke" && request.method() === "POST") calls.push(request.postDataJSON());
  });
  const preflightResponse = page.waitForResponse((response) => new URL(response.url()).pathname === "/api/tools/invoke" && response.request().postDataJSON()?.tool === "server.deployment.enrollment.preflight");
  await page.getByRole("button", { name: "Run official preflight", exact: true }).click();
  const response = await preflightResponse;
  expect(response.status()).toBe(200);
  const body = await response.json();
  expect(body.ok).toBe(true);
  expect(body.tool).toBe("server.deployment.enrollment.preflight");
  expect(body.structuredContent.status).toBe("ready");
  expect(body.structuredContent.checks).toHaveLength(10);
  expect(response.request().headers()["x-csrf-token"]).toBeTruthy();
  expect(calls).toEqual([
    { project: "server-ops", environment: "prod", tool: "server.deployment.capabilities", arguments: {} },
    { project: "server-ops", environment: "prod", tool: "server.deployment.enrollment.preflight", arguments: { plan } },
  ]);
  await expect(page.getByText("Official preflight ready", { exact: true })).toBeVisible();
  await expect(page.locator("body")).not.toContainText("private-preflight-canary");

  const payload = { project: "server-ops", environment: "prod", tool: "server.deployment.enrollment.preflight", arguments: { plan } };
  const withoutCsrf = await page.request.post("/api/tools/invoke", { data: payload });
  expect(withoutCsrf.status()).toBe(403);
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("link", { name: "Continue to sign in" })).toBeVisible();
  await loginAs(page, "hub-viewer");
  await page.goto("/operations");
  const session = await (await page.request.get("/auth/session")).json();
  const viewerDenied = await page.request.post("/api/tools/invoke", { headers: { "X-CSRF-Token": session.csrf_token }, data: payload });
  expect(viewerDenied.status()).toBe(403);
  await expect(page.getByRole("button", { name: "Run official preflight", exact: true })).toBeDisabled();
});
