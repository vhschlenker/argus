import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { isBlockedPath } from "../src/blocklist.js";
import { loadConfig, weakTokenReason } from "../src/config.js";

const VARS = ["PANGOLIN_API_URL", "PANGOLIN_API_KEY", "PANGOLIN_ORG_ID", "AUDIT_TOKEN", "PORT", "PANGOLIN_BLOCKLIST_EXTRA"];

beforeEach(() => {
  process.env.PANGOLIN_API_URL = "https://api.example.com";
  process.env.PANGOLIN_API_KEY = "org-key";
  process.env.PANGOLIN_ORG_ID = "home";
  process.env.AUDIT_TOKEN = "a".repeat(64);
});

afterEach(() => {
  for (const name of VARS) delete process.env[name];
  vi.restoreAllMocks();
});

describe("loadConfig", () => {
  it("loads a valid config, default port 8001", () => {
    expect(loadConfig()).toMatchObject({ pangolinApiUrl: "https://api.example.com", pangolinOrgId: "home", port: 8001 });
    process.env.PORT = "9000";
    expect(loadConfig().port).toBe(9000);
  });

  it.each([
    ["a required variable is missing", { PANGOLIN_API_KEY: "" }],
    ["the base URL has a path prefix", { PANGOLIN_API_URL: "https://api.example.com/pangolin" }],
    ["the base URL is invalid", { PANGOLIN_API_URL: "not a url" }],
    ["the base URL is plain http", { PANGOLIN_API_URL: "http://api.example.com" }],
    ["PORT is not a number", { PORT: "abc" }],
    ["PORT is out of range", { PORT: "70000" }],
    ["PANGOLIN_BLOCKLIST_EXTRA has an invalid regex", { PANGOLIN_BLOCKLIST_EXTRA: "/ok,/broken(" }],
    ["AUDIT_TOKEN is the example placeholder", { AUDIT_TOKEN: "__GENERATE_WITH_openssl_rand_hex_32__" }],
    ["AUDIT_TOKEN is short", { AUDIT_TOKEN: "audit-token" }],
    ["PANGOLIN_ORG_ID is missing", { PANGOLIN_ORG_ID: "" }],
    ["PANGOLIN_ORG_ID has uppercase letters", { PANGOLIN_ORG_ID: "Home" }],
    ["PANGOLIN_ORG_ID has a path separator", { PANGOLIN_ORG_ID: "home/../x" }],
    ["PANGOLIN_ORG_ID has consecutive hyphens", { PANGOLIN_ORG_ID: "my--org" }],
    ["PANGOLIN_ORG_ID is longer than 32", { PANGOLIN_ORG_ID: "a".repeat(33) }],
  ])("refuses to start when %s", (_why, env) => {
    Object.assign(process.env, env);
    vi.spyOn(console, "error").mockImplementation(() => {});
    const exit = vi.spyOn(process, "exit").mockImplementation(() => {
      throw new Error("process.exit called");
    });
    expect(() => loadConfig()).toThrow("process.exit called");
    expect(exit).toHaveBeenCalledWith(1);
  });

  it("accepts Pangolin-style org IDs", () => {
    for (const id of ["home", "my-org_2", "a"]) {
      process.env.PANGOLIN_ORG_ID = id;
      expect(loadConfig().pangolinOrgId).toBe(id);
    }
  });

  it("applies valid PANGOLIN_BLOCKLIST_EXTRA patterns at startup", () => {
    process.env.PANGOLIN_BLOCKLIST_EXTRA = "/idp(/|$)";
    loadConfig();
    expect(isBlockedPath("/org/1/idp")).toBe(true);
  });
});

describe("weakTokenReason", () => {
  it("accepts an openssl rand -hex 32 token and flags placeholders and short tokens", () => {
    expect(weakTokenReason("3f".repeat(32))).toBeUndefined();
    expect(weakTokenReason("__GENERATE_WITH_openssl_rand_hex_32__")).toMatch(/PLACEHOLDER/);
    expect(weakTokenReason("x".repeat(31))).toMatch(/shorter than 32/);
  });
});
