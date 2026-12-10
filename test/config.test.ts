import { afterEach, describe, expect, it, vi } from "vitest";
import { loadConfig, weakTokenReason } from "../src/config.js";

function setRequiredEnv(): void {
  process.env.PANGOLIN_API_URL = "https://api.example.com";
  process.env.PANGOLIN_API_KEY = "org-key";
  process.env.AUDIT_TOKEN = "a".repeat(64);
}

afterEach(() => {
  delete process.env.PORT;
  delete process.env.PANGOLIN_BLOCKLIST_EXTRA;
  vi.restoreAllMocks();
});

describe("loadConfig", () => {
  it("loads a valid config with the default port", () => {
    setRequiredEnv();
    delete process.env.PORT;
    const config = loadConfig();
    expect(config.pangolinApiUrl).toBe("https://api.example.com");
    expect(config.port).toBe(8001);
  });

  it("accepts a custom valid port", () => {
    setRequiredEnv();
    process.env.PORT = "9000";
    expect(loadConfig().port).toBe(9000);
  });

  it("refuses to start when a required variable is missing", () => {
    setRequiredEnv();
    delete process.env.PANGOLIN_API_KEY;
    const exit = vi
      .spyOn(process, "exit")
      .mockImplementation(() => {
        throw new Error("process.exit called");
      });
    expect(() => loadConfig()).toThrow("process.exit called");
    expect(exit).toHaveBeenCalledWith(1);
  });

  it("refuses to start with a path prefix in the base URL", () => {
    setRequiredEnv();
    process.env.PANGOLIN_API_URL = "https://api.example.com/pangolin";
    const exit = vi
      .spyOn(process, "exit")
      .mockImplementation(() => {
        throw new Error("process.exit called");
      });
    expect(() => loadConfig()).toThrow("process.exit called");
    expect(exit).toHaveBeenCalledWith(1);
  });

  it("refuses to start with a non-numeric port", () => {
    setRequiredEnv();
    process.env.PORT = "abc";
    const exit = vi
      .spyOn(process, "exit")
      .mockImplementation(() => {
        throw new Error("process.exit called");
      });
    expect(() => loadConfig()).toThrow("process.exit called");
    expect(exit).toHaveBeenCalledWith(1);
  });

  it("refuses to start with an out-of-range port", () => {
    setRequiredEnv();
    process.env.PORT = "70000";
    const exit = vi
      .spyOn(process, "exit")
      .mockImplementation(() => {
        throw new Error("process.exit called");
      });
    expect(() => loadConfig()).toThrow("process.exit called");
    expect(exit).toHaveBeenCalledWith(1);
  });

  it("refuses to start with an invalid PANGOLIN_BLOCKLIST_EXTRA regex", () => {
    setRequiredEnv();
    process.env.PANGOLIN_BLOCKLIST_EXTRA = "/ok,/broken(";
    const exit = vi
      .spyOn(process, "exit")
      .mockImplementation(() => {
        throw new Error("process.exit called");
      });
    expect(() => loadConfig()).toThrow("process.exit called");
    expect(exit).toHaveBeenCalledWith(1);
  });

  it("applies valid PANGOLIN_BLOCKLIST_EXTRA patterns at startup", async () => {
    setRequiredEnv();
    process.env.PANGOLIN_BLOCKLIST_EXTRA = "/idp(/|$)";
    loadConfig();
    const { isBlockedPath } = await import("../src/blocklist.js");
    expect(isBlockedPath("/org/1/idp")).toBe(true);
  });

  it("refuses to start with the example placeholder token", () => {
    setRequiredEnv();
    process.env.AUDIT_TOKEN = "__GENERATE_WITH_openssl_rand_hex_32__";
    const exit = vi
      .spyOn(process, "exit")
      .mockImplementation(() => {
        throw new Error("process.exit called");
      });
    expect(() => loadConfig()).toThrow("process.exit called");
    expect(exit).toHaveBeenCalledWith(1);
  });

  it("refuses to start with a short token", () => {
    setRequiredEnv();
    process.env.AUDIT_TOKEN = "audit-token";
    const exit = vi
      .spyOn(process, "exit")
      .mockImplementation(() => {
        throw new Error("process.exit called");
      });
    expect(() => loadConfig()).toThrow("process.exit called");
    expect(exit).toHaveBeenCalledWith(1);
  });
});

describe("weakTokenReason", () => {
  it("accepts an openssl rand -hex 32 token", () => {
    expect(weakTokenReason("3f".repeat(32))).toBeUndefined();
  });

  it("flags placeholders and short tokens", () => {
    expect(weakTokenReason("__GENERATE_WITH_openssl_rand_hex_32__")).toMatch(/PLACEHOLDER/);
    expect(weakTokenReason("x".repeat(31))).toMatch(/shorter than 32/);
  });
});
