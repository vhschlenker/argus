import { afterEach, describe, expect, it, vi } from "vitest";
import { API_PREFIX, pangolinGet, PangolinClientError, validatePath } from "../src/pangolin.js";
import { REDACTED } from "../src/redaction.js";
import spec from "../specs/pangolin-openapi.json" with { type: "json" };

afterEach(() => {
  vi.unstubAllGlobals();
});

/** HTTP-like status validatePath refuses a path with, or "ok". */
function verdict(path: string): number | "ok" {
  try {
    validatePath(path);
    return "ok";
  } catch (error) {
    expect(error).toBeInstanceOf(PangolinClientError);
    return (error as PangolinClientError).status;
  }
}

describe("validatePath", () => {
  it.each([
    ["org/1/sites", 400], // relative
    ["/org/../etc", 400], // traversal
    ["/org/1/a b", 400], // charset
    ["/org/1/\n", 400],
    ["/org/o/api%2Dkeys", 400], // percent-encoding could hide a blocked path
    ["/org/o%2F..%2Fapi-keys", 400],
    ["/org/1/pick-site-defaults", 403], // blocklist
    ["/org/1/brand-new-endpoint", 403], // not in the allowlist
    ["/orgs", "ok"],
    ["/org/1/sites", "ok"],
  ] as const)("%j -> %s", (path, expected) => {
    expect(verdict(path)).toBe(expected);
  });

  it("says why an undocumented path is refused", () => {
    expect(() => validatePath("/org/1/brand-new-endpoint")).toThrow(/not a documented/);
  });
});

describe("API_PREFIX", () => {
  it("matches the vendored spec's server URL", () => {
    expect(spec.servers[0]!.url).toBe(API_PREFIX);
  });
});

describe("pangolinGet", () => {
  it("GETs {base}/v1{path} with query params and redacts the response", async () => {
    const body = { data: { sites: [{ siteId: 1, name: "vps-1", newtSecret: "SUPERSECRETVALUE123" }] } };
    const fetchMock = vi.fn(async (_url: URL, _init: RequestInit) => new Response(JSON.stringify(body)));
    vi.stubGlobal("fetch", fetchMock);

    const result = (await pangolinGet("https://api.example.com", "k", "/org/1/sites", {
      page: 2,
      online: undefined,
    })) as typeof body;

    expect(result.data.sites[0]).toEqual({ siteId: 1, name: "vps-1", newtSecret: REDACTED });
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(String(url)).toBe("https://api.example.com/v1/org/1/sites?page=2");
    expect(init.method).toBe("GET");
  });

  it("surfaces upstream errors with redacted messages", async () => {
    const body = { message: "invalid apiKey sk-1234567890abcdef", success: false };
    vi.stubGlobal("fetch", async () => new Response(JSON.stringify(body), { status: 401 }));
    const error = await pangolinGet("https://api.example.com", "k", "/orgs").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(PangolinClientError);
    expect((error as PangolinClientError).status).toBe(401);
    expect((error as PangolinClientError).message).toContain(REDACTED);
    expect((error as PangolinClientError).message).not.toContain("sk-1234567890abcdef");
  });
});
