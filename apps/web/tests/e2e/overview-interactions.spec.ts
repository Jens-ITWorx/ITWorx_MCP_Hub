// Overview interactions: keyboard, URL-held view state, stage inspector, skeleton.
import { expect } from "@playwright/test";
import { loginAs, test } from "./fixtures";

test.setTimeout(120_000);
const settle = async (page: import("@playwright/test").Page) => {
  await page.locator(".loading-state").waitFor({ state: "detached", timeout: 60_000 }).catch(() => undefined);
};

test("keyboard, URL state and shortcut overview", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await loginAs(page, "hub-admin");
  await page.goto("/");
  await settle(page);
  const lensGroup = page.getByRole("group", { name: "Focus lens" });
  await page.keyboard.press("4");
  await expect(lensGroup.getByRole("button", { name: /^Not observed/ })).toHaveAttribute("aria-pressed", "true");
  await expect(page).toHaveURL(/lens=unobserved/);
  // The lens survives a reload.
  await page.reload();
  await settle(page);
  await expect(lensGroup.getByRole("button", { name: /^Not observed/ })).toHaveAttribute("aria-pressed", "true");
  await page.keyboard.press("1");
  await expect(page).not.toHaveURL(/lens=/);
  // Selecting a route puts it in the URL and opens the inspector; Esc clears both.
  await page.locator(".weave-system").first().click();
  await expect(page).toHaveURL(/route=/);
  await expect(page.locator(".inspector")).toBeVisible();
  // Systems run across; down follows a link to a project, right leads back.
  const systems = page.locator(".weave-system");
  await systems.first().focus();
  await page.keyboard.press("ArrowRight");
  await expect(systems.nth(1)).toBeFocused();
  await page.keyboard.press("ArrowLeft");
  await page.keyboard.press("ArrowDown");
  await expect(page.locator(".weave-project:focus")).toHaveCount(1);
  await page.keyboard.press("ArrowRight");
  await expect(page.locator(".weave-system:focus")).toHaveCount(1);
  await page.keyboard.press("Escape");
  await expect(page.locator(".inspector")).toHaveCount(0);
  await expect(page).not.toHaveURL(/route=/);
  // A stage explains itself.
  await page.getByRole("button", { name: /^Policy gate/ }).click();
  await expect(page.locator(".inspector")).toContainText("checks identity");
  await page.keyboard.press("Escape");
  // ? opens the overview of shortcuts; g p navigates.
  await page.locator("body").press("?");
  await expect(page.getByRole("dialog", { name: "Keyboard shortcuts" })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.keyboard.press("g");
  await page.keyboard.press("p");
  await expect(page).toHaveURL(/\/projects$/);
  await settle(page);
  // Registration is stated once for the page, and never as live health.
  await expect(page.getByText(/all registered in the catalog/)).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Catalog" })).toHaveCount(0);
});

test("loading skeleton keeps the overview layout", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await loginAs(page, "hub-admin");
  await page.route("**/api/dashboard", async (route) => { await new Promise((resolve) => setTimeout(resolve, 4000)); await route.continue(); });
  await page.goto("/");
  await expect(page.locator(".overview-skeleton")).toBeVisible({ timeout: 15_000 });
});
