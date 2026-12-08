import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

test("refresh supports keyboard interaction and preserves focus", async ({ page }) => {
  await page.goto("/tests/platform-panels.fixture.html");
  const refresh = page.getByRole("button", { name: "Refresh tool evidence", exact: true });
  await refresh.focus(); await refresh.press("Enter");
  await expect(page.getByText("Refresh completions: 1", { exact: true })).toBeVisible();
  await expect(refresh).toBeFocused();
  await page.getByRole("button", { name: "Refresh release evidence", exact: true }).click();
  await expect(page.getByText("Refresh completions: 2", { exact: true })).toBeVisible();
});

test("missing and stale observations stay visibly unknown", async ({ page }) => {
  await page.goto("/tests/platform-panels.fixture.html?mode=empty");
  await expect(page.getByLabel("Status: Unknown", { exact: true })).toHaveCount(2);
  await expect(page.getByLabel("Status: Healthy", { exact: true })).toHaveCount(0);
  await page.goto("/tests/platform-panels.fixture.html?mode=stale");
  await expect(page.getByText("stale or unverified time", { exact: false })).toHaveCount(2);
  await expect(page.getByLabel("Status: Healthy", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Client binding" })).toBeVisible();
});

test("loading blocks refresh and failure payloads are never rendered", async ({ page }) => {
  await page.goto("/tests/platform-panels.fixture.html?mode=loading");
  await expect(page.getByRole("button", { name: "Refreshing tool evidence…", exact: true })).toBeDisabled();
  await expect(page.getByRole("region", { name: "AppOps tool availability" })).toHaveAttribute("aria-busy", "true");
  await page.goto("/tests/platform-panels.fixture.html?mode=error");
  await expect(page.getByRole("alert")).toHaveCount(2);
  await expect(page.locator("body")).not.toContainText("PRIVATE-CANARY");
  await expect(page.getByLabel("Status: Healthy", { exact: true })).toHaveCount(0);
});

for (const width of [320, 390, 1440]) {
  test(`evidence is readable and accessible at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/tests/platform-panels.fixture.html");
    await expect(page.getByRole("heading", { name: "AppOps tool availability" })).toBeVisible();
    await expect(page.getByText("server.appops.self_upgrade.preflight", { exact: true })).toBeVisible();
    await expect(page.getByText("Wait for the running CI checks", { exact: false })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1)).toBe(false);
    const result = await new AxeBuilder({ page }).analyze();
    expect(result.violations.filter((issue) => ["serious", "critical"].includes(issue.impact ?? ""))).toEqual([]);
  });
}

test("account guidance is accessible on mobile and failed sign-out is recoverable", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route("**/auth/session", (route) => route.fulfill({ json: { authenticated: true, csrf_token: "test-csrf" } }));
  let signouts = 0;
  await page.route("**/auth/logout", (route) => {
    signouts += 1;
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBe("test-csrf");
    return route.fulfill({ status: 500, json: { message: "PRIVATE-CANARY" } });
  });
  await page.goto("/tests/platform-panels.fixture.html?mode=session");
  await page.getByText("Account and access", { exact: true }).focus();
  await page.getByText("Account and access", { exact: true }).press("Enter");
  await expect(page.locator("details .session-access-details")).toBeVisible();
  await expect(page.locator("details")).toContainText("No management role");
  await expect(page.locator("details")).toContainText("Hub sign-out does not end");
  expect(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1)).toBe(false);
  const result = await new AxeBuilder({ page }).analyze();
  expect(result.violations.filter((issue) => ["serious", "critical"].includes(issue.impact ?? ""))).toEqual([]);
  await page.getByText("Account and access", { exact: true }).press("Enter");
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByText("Sign-out did not complete.", { exact: false })).toBeVisible();
  await expect(page.locator("body")).not.toContainText("PRIVATE-CANARY");
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect.poll(() => signouts).toBe(2);
  await page.getByRole("button", { name: "Check session again", exact: true }).click();
  await expect(page.getByText("Session checks: 1", { exact: true })).toBeVisible();
});

test("normal sign-out requires CSRF and redirects only after successful response", async ({ page }) => {
  let csrfAvailable = false;
  let signouts = 0;
  await page.route("**/auth/session", (route) => route.fulfill({ json: { authenticated: true, ...(csrfAvailable ? { csrf_token: "test-csrf" } : {}) } }));
  await page.route("**/auth/logout", (route) => { signouts += 1; return route.fulfill({ status: 204 }); });
  await page.route("http://127.0.0.1:4197/", (route) => route.fulfill({ contentType: "text/html", body: "<html lang='en'><title>Signed out</title><main><h1>Signed out</h1></main></html>" }));
  await page.goto("/tests/platform-panels.fixture.html?mode=session");
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByText("Sign-out did not complete.", { exact: false })).toBeVisible();
  expect(signouts).toBe(0);
  expect(page.url()).toContain("?mode=session");
  csrfAvailable = true;
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Signed out", exact: true })).toBeVisible();
  expect(signouts).toBe(1);
});

test("official onboarding result expires and edits invalidate readiness without reflecting details", async ({ page }) => {
  await page.clock.install();
  await page.goto("/tests/platform-panels.fixture.html?mode=enrollment");
  await page.getByLabel("Approved EnrollmentPlanV1 JSON").fill('{"profile":"internal-service"}');
  await page.getByRole("button", { name: "Run official preflight", exact: true }).click();
  await expect(page.getByText("Official preflight ready", { exact: true })).toBeVisible();
  await expect(page.getByText("Tool calls: 2", { exact: true })).toBeVisible();
  await expect(page.locator("body")).not.toContainText("PRIVATE-CANARY");
  await expect(page.getByRole("button", { name: /enroll|deploy|policy/i })).toHaveCount(0);
  await page.clock.runFor(60_001);
  await expect(page.getByText("Preflight expired — run it again.", { exact: true })).toBeVisible();
  await page.getByLabel("Approved EnrollmentPlanV1 JSON").fill('{"profile":"internal-service","display_name":"Edited"}');
  await expect(page.getByText("Official preflight ready", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Preflight expired — run it again.", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Clear plan and results", exact: true }).click();
  await expect(page.getByLabel("Approved EnrollmentPlanV1 JSON")).toHaveValue("");
});

test("an edited plan cannot acquire readiness from an earlier in-flight request", async ({ page }) => {
  await page.goto("/tests/platform-panels.fixture.html?mode=enrollment");
  await page.clock.install();
  await page.getByLabel("Approved EnrollmentPlanV1 JSON").fill('{"profile":"internal-service"}');
  await page.getByRole("button", { name: "Run official preflight", exact: true }).click();
  await page.getByLabel("Approved EnrollmentPlanV1 JSON").fill('{"profile":"changed"}');
  await page.clock.runFor(1000);
  await expect(page.getByText("Official preflight ready", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Tool calls: 1", { exact: true })).toBeVisible();
});

test("onboarding denies viewer invocation and shows generic client failures", async ({ page }) => {
  await page.goto("/tests/platform-panels.fixture.html?mode=enrollment-viewer");
  await page.getByLabel("Approved EnrollmentPlanV1 JSON").fill('{"profile":"internal-service"}');
  await expect(page.getByRole("button", { name: "Run official preflight", exact: true })).toBeDisabled();
  await page.getByRole("button", { name: "Run official preflight", exact: true }).dispatchEvent("click");
  await expect(page.getByText("Tool calls: 0", { exact: true })).toBeVisible();
  await page.goto("/tests/platform-panels.fixture.html?mode=enrollment-error");
  await page.getByLabel("Approved EnrollmentPlanV1 JSON").fill('{"profile":"internal-service"}');
  await page.getByRole("button", { name: "Run official preflight", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("No readiness is confirmed");
  await expect(page.locator("body")).not.toContainText("PRIVATE-CANARY");
});

test("account actions and onboarding fit a 320px viewport", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 568 });
  for (const mode of ["session", "enrollment"]) {
    await page.goto(`/tests/platform-panels.fixture.html?mode=${mode}`);
    expect(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1)).toBe(false);
    const result = await new AxeBuilder({ page }).analyze();
    expect(result.violations.filter((issue) => ["serious", "critical"].includes(issue.impact ?? ""))).toEqual([]);
  }
});
