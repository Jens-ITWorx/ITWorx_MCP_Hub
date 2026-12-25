import { expect, loginAs, test } from "./fixtures";

const captureReview = Boolean(process.env.SOL_VISUAL_REVIEW);
const viewports = [{ width: 1440, height: 900 }, { width: 1280, height: 720 }];

async function expectNoOverflow(page: import("@playwright/test").Page) {
  const width = await page.evaluate(() => ({ document: document.documentElement.scrollWidth, viewport: innerWidth }));
  expect(width.document).toBeLessThanOrEqual(width.viewport + 1);
}

/** No heading in the status strip or the path header may wrap or be cut. */
async function expectSingleLineHeadings(page: import("@playwright/test").Page) {
  const wrapped = await page.locator(".topbar h1, .weave-stage > span:not(.state-dot), .weave-axis").evaluateAll((items) => items.filter((item) => {
    const style = getComputedStyle(item);
    // A heading kept only for screen readers has no line to wrap.
    if (style.position === "absolute" && item.getBoundingClientRect().width <= 1) return false;
    const line = parseFloat(style.lineHeight) || parseFloat(style.fontSize) * 1.5;
    return item.getBoundingClientRect().height > line * 1.6 || item.scrollWidth > item.clientWidth + 1;
  }).map((item) => item.textContent));
  expect(wrapped).toEqual([]);
}

test.describe("overview composition", () => {
  for (const viewport of viewports) {
    test(`the request path, tally and lenses agree at ${viewport.width}x${viewport.height}`, async ({ page }, info) => {
      await page.setViewportSize(viewport);
      await loginAs(page, "hub-admin");
      await page.goto("/");
      const snapshot = await (await page.request.get("/api/dashboard")).json();
      const routes = page.locator(".weave-system");
      await expect(routes).toHaveCount(snapshot.connectors.length);

      if (snapshot.bindings) await expect(page.locator(".weave-field .thread")).toHaveCount(snapshot.bindings.length);

      // The state lenses partition the routes: they sum to the route count.
      const lensTotal = async (name: RegExp) => Number(await page.getByRole("group", { name: "Focus lens" }).getByRole("button", { name }).locator("span").innerText());
      expect(await lensTotal(/^Healthy/) + await lensTotal(/^Attention/) + await lensTotal(/^Not observed/)).toBe(snapshot.connectors.length);
      if (snapshot.catalog) await expect(page.locator(".weave-catalog dd").first()).toHaveText(String(snapshot.catalog.tools));

      // Each lens count equals the routes it leaves in focus.
      for (const lens of await page.getByRole("group", { name: "Focus lens" }).getByRole("button").all()) {
        const expected = Number(await lens.locator("span").innerText());
        if (await lens.isDisabled()) { expect(expected).toBe(0); continue; }
        await lens.click();
        await expect(lens).toHaveAttribute("aria-pressed", "true");
        await expect(page.locator(".weave-system:not(.is-dim)")).toHaveCount(expected);
      }
      await page.getByRole("button", { name: /^All systems/ }).click();

      await expectNoOverflow(page);
      await expectSingleLineHeadings(page);
      if (captureReview) await page.screenshot({ path: info.outputPath(`overview-${viewport.width}.png`) });
      if (captureReview) await page.screenshot({ path: info.outputPath(`overview-${viewport.width}-full.png`), fullPage: true });
    });

    test(`the inspector takes a fixed slot and Escape returns focus at ${viewport.width}x${viewport.height}`, async ({ page }, info) => {
      await page.setViewportSize(viewport);
      await loginAs(page, "hub-admin");
      await page.goto("/");
      const first = page.locator(".weave-system").first();
      await expect(first).toBeVisible();
      const mainBefore = await page.locator("main").boundingBox();
      await first.click();
      const inspector = page.getByRole("complementary", { name: await first.locator(".weave-name").innerText() });
      await expect(inspector).toBeVisible();
      await expect(first).toHaveAttribute("aria-pressed", "true");
      const mainAfter = await page.locator("main").boundingBox();
      const panel = await inspector.boundingBox();
      // The slot pushes content aside instead of covering it.
      expect((mainAfter?.x ?? 0) + (mainAfter?.width ?? 0)).toBeLessThanOrEqual((panel?.x ?? 0) + 1);
      expect(mainAfter?.width ?? 0).toBeLessThanOrEqual(mainBefore?.width ?? 0);
      await expectNoOverflow(page);
      await expectSingleLineHeadings(page);
      if (captureReview) await page.screenshot({ path: info.outputPath(`inspector-${viewport.width}.png`) });
      await page.keyboard.press("Escape");
      await expect(inspector).toHaveCount(0);
      await expect(first).toBeFocused();
    });
  }

  test("an outage rehearsal names the projects it would reach and changes nothing else", async ({ page }) => {
    await loginAs(page, "hub-admin");
    // Every route answers, so any interruption on screen comes from the rehearsal.
    await page.route("**/api/dashboard", async (route) => {
      const body = await (await route.fetch()).json();
      await route.fulfill({ json: { ...body, connectors: body.connectors.map((item: object) => ({ ...item, state: "healthy" })) } });
    });
    await page.goto("/");
    const snapshot = await page.evaluate(async () => (await fetch("/api/dashboard")).json());
    const id = snapshot.bindings[0].connector;
    const projects = snapshot.bindings.filter((item: { connector: string }) => item.connector === id).length;
    await page.locator(`.weave-system[data-node="${id}"]`).click();
    await expect(page.locator(".thread.is-lit")).toHaveCount(projects);
    await page.getByRole("button", { name: "Rehearse an outage" }).click();
    await expect(page.locator(".weave-readout")).toContainText(`down would reach ${projects} project`);
    await expect(page.locator(".weave-project.is-hit")).toHaveCount(projects);
    await expect(page.locator(".topbar")).not.toContainText("unavailable");
    await page.getByRole("button", { name: "End rehearsal" }).click();
    await expect(page.locator(".weave-project.is-hit")).toHaveCount(0);
  });

  test("motion off removes every decorative animation and is remembered", async ({ page }) => {
    await loginAs(page, "hub-admin");
    await page.goto("/");
    const toggle = page.getByRole("button", { name: "Motion" });
    const running = () => page.evaluate(() => document.getAnimations().filter((animation) => animation.playState === "running").length);
    if (await toggle.getAttribute("aria-pressed") === "false") await toggle.click();
    await expect(page.locator("html")).toHaveAttribute("data-motion", "on");
    await toggle.click();
    await expect(page.locator("html")).toHaveAttribute("data-motion", "off");
    await expect.poll(running).toBe(0);
    await page.reload();
    await expect(page.locator("html")).toHaveAttribute("data-motion", "off");
    await page.getByRole("button", { name: "Motion" }).click();
  });

  test("high contrast is a real mode with stronger hairlines", async ({ page }) => {
    await loginAs(page, "hub-admin");
    await page.goto("/");
    const line = () => page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--line").trim());
    const standard = await line();
    await page.getByRole("button", { name: "High contrast" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-contrast", "high");
    expect(await line()).not.toBe(standard);
    await page.getByRole("button", { name: "High contrast" }).click();
  });

  test("a live check outcome reaches the overview and the status strip", async ({ page }, info) => {
    await page.setViewportSize({ width: 1280, height: 720 });
    await loginAs(page, "hub-admin");
    const snapshot = await (await page.request.get("/api/dashboard")).json();
    const target = snapshot.connectors[0];
    test.skip(!target, "fixture has no connectors");
    await page.route("**/api/operations/check", (route) => route.fulfill({ json: {
      generatedAt: new Date(Date.now() + 1000).toISOString(), healthy: true,
      connectors: { probe: { reachable: true, status: "ready", detail: "fixture probe answered", connectorRefs: [{ id: target.id, name: target.name }] } },
    } }));
    await page.goto("/operations");
    await page.getByRole("button", { name: "Run live checks" }).click();
    await expect(page.locator(".live-check-summary")).toBeVisible();
    await page.getByRole("navigation", { name: "Primary navigation" }).getByRole("link", { name: "Overview", exact: true }).click();
    const chip = page.locator(`.weave-system[data-node="${target.id}"]`);
    await expect(chip).toHaveClass(/is-healthy/);
    await expect(chip).toHaveClass(/is-measured/);
    if (captureReview) await page.screenshot({ path: info.outputPath("live-check-overview-1280.png") });
  });

  test("stale, failing and empty states stay honest and composed", async ({ page }, info) => {
    await page.setViewportSize({ width: 1280, height: 720 });
    await loginAs(page, "hub-viewer");
    await page.route("**/api/dashboard", async (route) => {
      const response = await route.fetch();
      const body = await response.json();
      await route.fulfill({ json: { ...body, generatedAt: "2000-01-01T00:00:00Z", connectors: [], projects: [] } });
    });
    await page.goto("/");
    await expect(page.locator("html")).toHaveAttribute("data-posture", "stale");
    await expect(page.getByText("No connector routes are registered.")).toBeVisible();
    await expect(page.getByText("No projects have been registered")).toBeVisible();
    await expectNoOverflow(page);
    if (captureReview) await page.screenshot({ path: info.outputPath("stale-empty-1280.png"), fullPage: true });

    await page.unroute("**/api/dashboard");
    await page.route("**/api/operations/summary", (route) => route.fulfill({ status: 503, body: "unavailable" }));
    await page.goto("/operations");
    await expect(page.getByText("Alerts are unknown while the summary is unavailable.")).toBeVisible();
    await expectNoOverflow(page);
    if (captureReview) await page.screenshot({ path: info.outputPath("operations-error-1280.png") });
  });
});
