import { afterEach, describe, expect, it, vi } from "vitest";
import { loadConfig } from "../src/config.js";

function setRequiredEnv(): void {
  process.env.PANGOLIN_API_URL = "https://api.example.com";
  process.env.PANGOLIN_API_KEY = "org-key";
  process.env.AUDIT_TOKEN = "audit-token";
}

afterEach(() => {
  delete process.env.PORT;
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
});
