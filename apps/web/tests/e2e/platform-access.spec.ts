import { expect, loginAs, test } from "./fixtures";

test("a session outage leaves loading and exposes a safe retry", async ({ page }) => {
  await page.route("**/auth/session", (route) => route.fulfill({ status: 503, body: "private-error-canary" }));
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Management data unavailable" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry connection" })).toBeVisible();
  await expect(page.getByText("private-error-canary")).toHaveCount(0);
  await page.unroute("**/auth/session");
  await page.getByRole("button", { name: "Retry connection" }).click();
  await expect(page.getByRole("link", { name: "Continue to sign in" })).toBeVisible();
});

test("dashboard denial retains own identity and normal sign-out", async ({ page }) => {
  await loginAs(page, "hub-viewer");
  await page.route("**/api/dashboard", (route) => route.fulfill({ status: 403, body: "private-denial-canary" }));
  await page.reload();
  await expect(page.getByRole("heading", { name: "Current account is not permitted" })).toBeVisible();
  await expect(page.getByRole("alert").getByText("viewer", { exact: true })).toBeVisible();
  await expect(page.getByText("private-denial-canary")).toHaveCount(0);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("link", { name: "Continue to sign in" })).toBeVisible();
});
