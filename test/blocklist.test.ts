import { describe, expect, it } from "vitest";
import { isBlockedPath, normalizePath } from "../src/blocklist.js";

describe("blocklist", () => {
  it("blocks the known secret-returning GET endpoints", () => {
    expect(isBlockedPath("/org/1/pick-site-defaults")).toBe(true);
    expect(isBlockedPath("/org/1/pick-client-defaults")).toBe(true);
    expect(isBlockedPath("/org/1/site-provisioning-keys")).toBe(true);
    expect(isBlockedPath("/org/1/api-keys")).toBe(true);
    expect(isBlockedPath("/org/1/api-keys/5/actions")).toBe(true);
    expect(isBlockedPath("/org/1/my-virtual-api-keys")).toBe(true);
    expect(isBlockedPath("/resource/3/access-tokens")).toBe(true);
    expect(isBlockedPath("/virtual-api-key/vk_1")).toBe(true);
    expect(isBlockedPath("/org/1/my-virtual-api-keys/vk_1")).toBe(true);
  });

  it("blocks blueprint contents but not the blueprint run list", () => {
    expect(isBlockedPath("/resource/12/blueprint")).toBe(true);
    expect(isBlockedPath("/site-resource/3/blueprint")).toBe(true);
    expect(isBlockedPath("/org/1/blueprint/7")).toBe(true);
    expect(isBlockedPath("/org/1/blueprints")).toBe(false);
  });

  it("keeps the non-secret virtual key budget listing reachable", () => {
    expect(isBlockedPath("/virtual-api-key/vk_1/ai-budgets")).toBe(false);
  });

  it("blocks regardless of query string and trailing slash", () => {
    expect(isBlockedPath("/org/1/pick-site-defaults?orgId=1")).toBe(true);
    expect(isBlockedPath("/org/1/api-keys/")).toBe(true);
    expect(isBlockedPath("/org/1/virtual-api-keys?limit=10")).toBe(true);
  });

  it("blocks regardless of case and repeated slashes", () => {
    expect(isBlockedPath("/org/1/API-KEYS")).toBe(true);
    expect(isBlockedPath("/org/1/Pick-Site-Defaults")).toBe(true);
    expect(isBlockedPath("/org/1//site-provisioning-keys")).toBe(true);
    expect(isBlockedPath("//resource/3/Access-Tokens/")).toBe(true);
  });

  it("allows the audit-relevant read-only endpoints", () => {
    expect(isBlockedPath("/orgs")).toBe(false);
    expect(isBlockedPath("/org/1/sites")).toBe(false);
    expect(isBlockedPath("/org/1/resources")).toBe(false);
    expect(isBlockedPath("/org/1/users")).toBe(false);
    expect(isBlockedPath("/org/1/roles")).toBe(false);
    expect(isBlockedPath("/resource/3/rules")).toBe(false);
    expect(isBlockedPath("/org/1/logs/access?limit=50")).toBe(false);
    expect(isBlockedPath("/org/1/domains")).toBe(false);
  });

  it("does not treat unrelated keys endpoints as blocked", () => {
    expect(isBlockedPath("/org/1/dns-block-lists")).toBe(false);
    expect(isBlockedPath("/org/1/resource-policies")).toBe(false);
  });
});

describe("normalizePath", () => {
  it("strips query strings and trailing slashes", () => {
    expect(normalizePath("/org/1/sites?online=true")).toBe("/org/1/sites");
    expect(normalizePath("/org/1/sites/")).toBe("/org/1/sites");
    expect(normalizePath("/orgs")).toBe("/orgs");
    expect(normalizePath("/")).toBe("/");
  });

  it("lowercases and collapses repeated slashes", () => {
    expect(normalizePath("/Org//1/Sites/")).toBe("/org/1/sites");
  });
});
