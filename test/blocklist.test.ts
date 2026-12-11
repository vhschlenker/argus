import { describe, expect, it } from "vitest";
import { isBlockedPath, normalizePath } from "../src/blocklist.js";

// What stays reachable is covered by allowlist.test.ts ("contains no
// blocklisted template"), which checks every allowlisted endpoint.
describe("isBlockedPath", () => {
  it.each([
    "/org/1/pick-site-defaults",
    "/org/1/pick-client-defaults",
    "/org/1/site-provisioning-keys",
    "/org/1/api-keys",
    "/org/1/api-keys/5/actions",
    "/org/1/my-virtual-api-keys",
    "/org/1/my-virtual-api-keys/vk_1",
    "/virtual-api-key/vk_1",
    "/resource/12/blueprint",
    "/site-resource/3/blueprint",
    "/org/1/blueprint/7",
  ])("blocks %s", (path) => {
    expect(isBlockedPath(path)).toBe(true);
  });

  // Pangolin's Express router is case-insensitive (verified against 5.3.0).
  it.each(["/org/1/API-KEYS", "/org/1/Pick-Site-Defaults", "/org/1//site-provisioning-keys", "//org/1/Site-Provisioning-Keys/"])(
    "blocks the variant %s",
    (path) => {
      expect(isBlockedPath(path)).toBe(true);
    },
  );
});

// Share links are audit data: the lists carry metadata and a one-way hash,
// which redaction removes (redaction.test.ts).
it.each(["/org/1/access-tokens", "/resource/3/access-tokens"])("allows %s", (path) => {
  expect(isBlockedPath(path)).toBe(false);
});

describe("normalizePath", () => {
  it("lowercases, collapses repeated slashes and strips a trailing slash", () => {
    expect(normalizePath("/Org//1/Sites/")).toBe("/org/1/sites");
    expect(normalizePath("/orgs")).toBe("/orgs");
    expect(normalizePath("/")).toBe("/");
  });
});
