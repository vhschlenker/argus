import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { isAllowedPath } from "../src/allowlist.js";
import { ALLOWED_GET_PATHS } from "../src/allowlist.generated.js";
import { isBlockedPath } from "../src/blocklist.js";
import { OUT_PATH, renderAllowlist, SPEC_PATH } from "../scripts/gen-allowlist.js";

const spec = JSON.parse(readFileSync(SPEC_PATH, "utf8"));

describe("generated allowlist", () => {
  it("is in sync with the vendored spec (run `npm run gen:allowlist`)", () => {
    expect(readFileSync(OUT_PATH, "utf8")).toBe(renderAllowlist(spec));
  });

  it("contains no blocklisted template", () => {
    for (const template of ALLOWED_GET_PATHS) {
      expect(isBlockedPath(template.replace(/\{[^}]+\}/g, "x")), template).toBe(false);
    }
  });

  it("excludes the spec and root endpoints", () => {
    expect(ALLOWED_GET_PATHS).not.toContain("/openapi.json");
    expect(ALLOWED_GET_PATHS).not.toContain("/");
  });

  it("excludes non-JSON endpoints such as the CSV log exports", () => {
    expect(ALLOWED_GET_PATHS.filter((p) => p.endsWith("/export"))).toEqual([]);
    expect(isAllowedPath("/org/home/logs/access/export")).toBe(false);
    expect(isAllowedPath("/org/home/logs/access")).toBe(true);
  });

  it("keeps endpoints whose spec declares no response body", () => {
    expect(ALLOWED_GET_PATHS).toContain("/ai-provider/{providerId}");
  });
});

describe("isAllowedPath", () => {
  it("allows every path the dedicated tools call", () => {
    for (const path of [
      "/orgs",
      "/org/home/sites",
      "/org/home/resources",
      "/resource/12/rules",
      "/org/home/roles",
      "/org/home/users",
      "/org/home/domains",
      "/org/home/logs/access",
    ]) {
      expect(isAllowedPath(path), path).toBe(true);
    }
  });

  it("allows documented endpoints, case-insensitively, with query and trailing slash", () => {
    expect(isAllowedPath("/org/home/clients")).toBe(true);
    expect(isAllowedPath("/org/home/logs/ssh/42/commands")).toBe(true);
    expect(isAllowedPath("/Org/home/Sites/")).toBe(true);
    expect(isAllowedPath("/org/home/sites?page=2")).toBe(true);
  });

  it("refuses undocumented paths", () => {
    expect(isAllowedPath("/org/home/brand-new-endpoint")).toBe(false);
    expect(isAllowedPath("/org/home")).toBe(true);
    expect(isAllowedPath("/org")).toBe(false);
    expect(isAllowedPath("/openapi.json")).toBe(false);
  });

  it("lets a parameter match exactly one segment", () => {
    expect(isAllowedPath("/site/7")).toBe(true);
    expect(isAllowedPath("/site/7/extra")).toBe(false);
    expect(isAllowedPath("/org/a/b/sites")).toBe(false);
  });
});
