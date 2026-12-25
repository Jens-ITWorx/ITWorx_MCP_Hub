import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { SessionMenu } from "../src/components/SessionMenu";
import { SessionIdentityPanel } from "../src/components/SessionIdentityPanel";
import { ErrorPanel } from "../src/components/ErrorPanel";
import { ForbiddenPanel } from "../src/pages/ForbiddenPanel";

describe("account and access guidance", () => {
  it("does not imply a management role for an authenticated account without roles", () => {
    const html = renderToStaticMarkup(createElement(SessionMenu, { subject: "test-user", roles: [] }));
    expect(html).toContain("No management role");
    expect(html).not.toContain("<small>management</small>");
    expect(html).toContain("aria-label=\"Account and access: test-user\"");
    expect(html).toContain("Hub sign-out does not end the identity-provider session");
    expect(html).toContain("test-user");
  });
  it("displays only supplied session roles and explains per-action checks", () => {
    const html = renderToStaticMarkup(createElement(SessionIdentityPanel, { subject: "viewer-user", roles: ["viewer"] }));
    expect(html).toContain("viewer-user"); expect(html).toContain("<dd>viewer</dd>");
    expect(html).toContain("Each action is checked");
    expect(html).not.toContain("<dd>admin</dd>");
    expect(html).not.toContain("href=");
  });
  it("gives account context for a real permission error without rendering raw failure text", () => {
    const html = renderToStaticMarkup(createElement(ErrorPanel, { message: "PRIVATE-CANARY", forbidden: true, subject: "wrong-account", roles: [], retry: vi.fn() }));
    expect(html).toContain("Current account is not permitted");
    expect(html).toContain("wrong-account"); expect(html).toContain("No management role");
    expect(html).toContain("Check session again"); expect(html).not.toContain("PRIVATE-CANARY");
    expect(html).not.toContain('href="/auth/login"');
  });
  it("does not mislabel service failure as a role problem", () => {
    const html = renderToStaticMarkup(createElement(ErrorPanel, { message: "The control API is unavailable.", retry: vi.fn() }));
    expect(html).toContain("Management data unavailable");
    expect(html).not.toContain("Current account is not permitted");
    expect(html).not.toContain("No management role");
  });
  it("expired sessions use normal reauthentication without showing stale identity", () => {
    const html = renderToStaticMarkup(createElement(ErrorPanel, { message: "Your management session has expired.", expired: true, forbidden: true, subject: "old-account", roles: ["admin"], retry: vi.fn() }));
    expect(html).toContain("Session expired"); expect(html).toContain('href="/auth/login"');
    expect(html).not.toContain("old-account"); expect(html).not.toContain("<dd>admin</dd>");
  });
  it("keeps unsupported routes distinct from missing account roles", () => {
    const html = renderToStaticMarkup(createElement(ForbiddenPanel, { subject: "admin-user", roles: ["admin"] }));
    expect(html).toContain("supported route"); expect(html).toContain("admin-user");
    expect(html).not.toContain("Current account is not permitted");
    expect(html).toContain('href="/"');
  });
});
