import { expect, loginAs, test } from "./fixtures";

test("a gateway change survives navigation and appears in feedback", async ({ page }) => {
  await loginAs(page, "hub-admin");
  let down = false;
  await page.route("**/api/dashboard", async route => {
    const response = await route.fetch();
    const snapshot = await response.json();
    await route.fulfill({ json: { ...snapshot, generatedAt: new Date().toISOString(),
      health: { ...snapshot.health, gateway: down ? "unavailable" : "healthy" } } });
  });
  await page.goto("/");
  const gateway = page.getByRole("button", { name: /^Gateway:/ });
  await expect(gateway).toHaveAccessibleName(/healthy/i);
  down = true;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "Gateway unavailable" })).toBeVisible();
  await page.getByRole("navigation", { name: "Primary navigation" }).getByRole("link", { name: "Catalog" }).click();
  await expect(page.getByLabel("Filter records")).toBeVisible();
  await page.getByRole("navigation", { name: "Primary navigation" }).getByRole("link", { name: "Overview" }).click();
  await expect(gateway).toHaveAccessibleName(/unavailable/i);
});

test("filtered records fail closed and remain independent of dashboard availability", async ({ page }) => {
  await loginAs(page, "hub-admin");
  await page.route("**/api/dashboard", route => route.fulfill({ status: 503, json: {} }));
  await page.goto("/tools");
  const field = page.getByLabel("Filter records");
  await expect(page.getByRole("button", { name: "Readiness" }).first()).toBeVisible();
  const length = await page.evaluate(() => history.length);
  await page.route("**/api/tools?*", route => route.fulfill({ status: 503, json: {} }));
  await field.fill("missing");
  await expect(page.getByRole("alert")).toContainText("Results are unavailable");
  await expect(page.getByRole("button", { name: "Readiness" })).toHaveCount(0);
  expect(await page.evaluate(() => history.length)).toBe(length);
  await page.unroute("**/api/tools?*");
  await field.clear();
  await expect(page.getByRole("button", { name: "Readiness" }).first()).toBeVisible();
});

test("the selected project and environment follow list navigation and forms", async ({ page }) => {
  await loginAs(page, "hub-admin");
  await page.route("**/api/projects?*", route => route.fulfill({ json: {
    kind: "projects", rows: [{ id: "one", name: "One" }, { id: "two", name: "Two" }], page: { total: 2 },
  } }));
  await page.route("**/api/projects/two", route => route.fulfill({ json: { environments: [{ name: "prod" }, { name: "test" }] } }));
  for (const kind of ["clients", "policies", "tools"]) {
    await page.route("**/api/" + kind + "?*", route => route.fulfill({ json: { kind, rows: [], page: { total: 0 } } }));
  }
  await page.goto("/clients?project=two&environment=test");
  for (const id of ["client-onboarding", "policy-simulation"]) {
    if (id === "policy-simulation") await page.getByRole("link", { name: "Policies" }).click();
    const form = page.locator("#" + id);
    await expect(form.getByLabel("Project", { exact: true })).toHaveValue("two");
    await expect(form.getByLabel("Environment", { exact: true })).toHaveValue("test");
  }
});
