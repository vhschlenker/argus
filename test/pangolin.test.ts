import { describe, expect, it, vi } from "vitest";
import {
  API_PREFIX,
  buildUrl,
  pangolinGet,
  PangolinClientError,
  validatePath,
} from "../src/pangolin.js";
import { REDACTED } from "../src/redaction.js";
import spec from "../specs/pangolin-openapi.json" with { type: "json" };

describe("validatePath", () => {
  it("rejects relative paths, traversal and bad characters", () => {
    expect(() => validatePath("org/1/sites")).toThrow(PangolinClientError);
    expect(() => validatePath("/org/../etc")).toThrow(PangolinClientError);
    expect(() => validatePath("/org/1/a b")).toThrow(PangolinClientError);
    expect(() => validatePath("/org/1/\n")).toThrow(PangolinClientError);
  });

  it("rejects blocked paths with a 403", () => {
    try {
      validatePath("/org/1/pick-site-defaults");
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(PangolinClientError);
      expect((error as PangolinClientError).status).toBe(403);
    }
  });

  it("rejects case and percent-encoding variants of blocked paths", () => {
    expect(() => validatePath("/org/o/API-KEYS")).toThrow(PangolinClientError);
    expect(() => validatePath("/org/o/Pick-Site-Defaults")).toThrow(PangolinClientError);
    expect(() => validatePath("/org/o/api%2Dkeys")).toThrow(PangolinClientError);
    expect(() => validatePath("/org/o%2F..%2Fapi-keys")).toThrow(PangolinClientError);
  });

  it("rejects undocumented paths with a 403", () => {
    try {
      validatePath("/org/1/brand-new-endpoint");
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(PangolinClientError);
      expect((error as PangolinClientError).status).toBe(403);
      expect((error as PangolinClientError).message).toContain("not a documented");
    }
  });

  it("accepts valid read-only paths", () => {
    expect(validatePath("/orgs")).toBe("/orgs");
    expect(validatePath("/org/1/sites")).toBe("/org/1/sites");
  });
});

describe("API_PREFIX", () => {
  it("matches the vendored spec's server URL", () => {
    expect(spec.servers[0]!.url).toBe(API_PREFIX);
  });
});

describe("buildUrl", () => {
  it("appends query parameters and skips undefined values", () => {
    const url = buildUrl("https://api.example.com", "/org/1/sites", {
      page: 2,
      pageSize: 10,
      online: undefined,
    });
    expect(url).toBe("https://api.example.com/org/1/sites?page=2&pageSize=10");
  });
});

describe("pangolinGet", () => {
  it("redacts secret keys from successful responses", async () => {
    const body = {
      data: {
        sites: [
          { siteId: 1, name: "vps-1", newtSecret: "SUPERSECRETVALUE123" },
        ],
      },
      success: true,
    };
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(body), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    const result = (await pangolinGet(
      "https://api.example.com",
      "test-key",
      "/org/1/sites",
    )) as typeof body;

    expect(result.data.sites[0]!.newtSecret).toBe(REDACTED);
    expect(result.data.sites[0]!.name).toBe("vps-1");
    expect(fetchMock).toHaveBeenCalledWith(
      "https://api.example.com/v1/org/1/sites",
      expect.objectContaining({ method: "GET" }),
    );
  });

  it("never issues a non-GET request", async () => {
    const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    await pangolinGet("https://api.example.com", "test-key", "/orgs");
    expect(fetchMock).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({ method: "GET" }),
    );
  });

  it("surfaces upstream errors with redacted messages", async () => {
    const body = { message: "invalid apiKey sk-1234567890abcdef", success: false };
    vi.stubGlobal("fetch", async () => new Response(JSON.stringify(body), { status: 401 }));
    try {
      await pangolinGet("https://api.example.com", "test-key", "/orgs");
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(PangolinClientError);
      expect((error as PangolinClientError).status).toBe(401);
      expect((error as PangolinClientError).message).toContain(REDACTED);
      expect((error as PangolinClientError).message).not.toContain("sk-1234567890abcdef");
    }
  });
});
