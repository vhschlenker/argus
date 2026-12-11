import { afterEach, describe, expect, it, vi } from "vitest";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { REDACTED } from "../src/redaction.js";
import { SUMMARY_MAX_ENTRIES, SUMMARY_PAGE_SIZE, slimRequestLog, summarize } from "../src/request-log.js";
import { registerTools } from "../src/tools.js";

type Handler = (args: Record<string, unknown>) => Promise<{ content: Array<{ text: string }>; isError?: boolean }>;
const handlers = new Map<string, Handler>();
registerTools(
  { tool: (name: string, _d: string, _s: unknown, h: Handler) => handlers.set(name, h) } as unknown as McpServer,
  { pangolinApiUrl: "https://api.example.com", pangolinApiKey: "k", pangolinOrgId: "home", auditToken: "t".repeat(64), port: 8001 },
);

afterEach(() => {
  vi.unstubAllGlobals();
});

const T0 = Date.parse("2026-12-01T00:00:00Z") / 1000;
const entry = (id: number, over: Record<string, unknown> = {}) => ({
  id,
  timestamp: T0 + id,
  action: false,
  reason: 299,
  ip: "203.0.113.7",
  location: "BE",
  resourceId: 3,
  resourceName: "Immich",
  host: "photos.example.com",
  path: "/.env",
  ...over,
});

describe("pangolin_get_request_logs response", () => {
  it("drops filterAttributes and never-recorded fields, labels reasons, truncates paths, keeps redaction", async () => {
    const longPath = "/" + "a/".repeat(300);
    const body = {
      data: {
        log: [{ ...entry(1), orgId: "home", userAgent: null, headers: null, path: longPath,
          originalRequestURL: "https://x.example.com/?token=abc123def456ghi789" }],
        pagination: { total: 1, limit: 1000, offset: 0 },
        filterAttributes: { paths: ["/a", "/b"] },
      },
    };
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body))));
    const result = await handlers.get("pangolin_get_request_logs")!({ ip: "203.0.113.7,198.51.100.1" });
    const out = JSON.parse(result.content[0]!.text);
    expect(out.data.filterAttributes).toBeUndefined();
    expect(out.data.pagination.total).toBe(1);
    const [e] = out.data.log;
    expect(e).not.toHaveProperty("userAgent");
    expect(e).not.toHaveProperty("headers");
    expect(e).not.toHaveProperty("orgId");
    expect(e.reason).toBe("299 no more auth methods (unauthenticated, stopped at login)");
    expect(e.path.length).toBeLessThan(250);
    expect(e.path).toContain("…[+");
    expect(e.originalRequestURL).toContain(REDACTED);
    expect(e.originalRequestURL).not.toContain("abc123def456ghi789");
  });

  it("keeps userAgent and headers if Pangolin starts recording them", () => {
    const out = slimRequestLog({ data: { log: [entry(1, { userAgent: "curl/8", headers: "{}" })] } }) as {
      data: { log: Array<Record<string, unknown>> };
    };
    expect(out.data.log[0]).toMatchObject({ userAgent: "curl/8", headers: "{}" });
  });
});

describe("summarize", () => {
  const entries = [
    ...Array.from({ length: 5 }, (_, i) => entry(i)),
    entry(10, { ip: "198.51.100.1", location: "DE", action: true, reason: 107, path: "/", timestamp: T0 + 86400 }),
    entry(11, { ip: "198.51.100.1", location: "DE", action: false, reason: 203, path: "/admin", timestamp: T0 + 86400 }),
  ];

  it("groups by ip with counts, blocked, first/last seen, reasons and top details", () => {
    const { distinctGroups, groups } = summarize(entries, "ip", 20);
    expect(distinctGroups).toBe(2);
    expect(groups[0]).toMatchObject({
      ip: "203.0.113.7",
      count: 5,
      blocked: 5,
      firstSeen: new Date(T0 * 1000).toISOString(),
      lastSeen: new Date((T0 + 4) * 1000).toISOString(),
      reasons: ["299 no more auth methods (unauthenticated, stopped at login) (5x)"],
      paths: { distinct: 1, top: ["/.env (5x)"] },
      resources: { distinct: 1, top: ["Immich (5x)"] },
    });
    expect(groups[0]).not.toHaveProperty("ips");
    expect(groups[1]).toMatchObject({ ip: "198.51.100.1", count: 2, blocked: 1 });
  });

  it("respects top, but returns every day in order for groupBy=day", () => {
    expect(summarize(entries, "ip", 1).groups).toHaveLength(1);
    const days = summarize(entries, "day", 1).groups.map((g) => g.day);
    expect(days).toEqual(["2026-12-01", "2026-12-02"]);
  });
});

describe("pangolin_summarize_request_logs", () => {
  function stubLog(total: number) {
    const fetchMock = vi.fn(async (url: URL) => {
      const q = new URL(String(url)).searchParams;
      const limit = Number(q.get("limit"));
      // Late-arriving entry: pages overlap by one, which de-duplication absorbs.
      const offset = Math.max(0, Number(q.get("offset")) - 1);
      const n = Math.max(0, Math.min(limit, total - offset));
      const log = Array.from({ length: n }, (_, i) => entry(offset + i));
      return new Response(JSON.stringify({ data: { log, pagination: { total, limit, offset }, filterAttributes: {} } }));
    });
    vi.stubGlobal("fetch", fetchMock);
    return fetchMock;
  }
  const run = async (args: Record<string, unknown>) =>
    JSON.parse((await handlers.get("pangolin_summarize_request_logs")!(args)).content[0]!.text);

  it("pages with a pinned window and forwarded filters, de-duplicates, and reports completeness", async () => {
    const fetchMock = stubLog(4500);
    const out = await run({ action: false, ip: "203.0.113.7" });
    const urls = fetchMock.mock.calls.map(([u]) => new URL(String(u)));
    expect(urls.length).toBeGreaterThan(1);
    for (const u of urls) {
      expect(u.pathname).toBe("/v1/org/home/logs/request");
      expect(u.searchParams.get("action")).toBe("false");
      expect(u.searchParams.get("ip")).toBe("203.0.113.7");
      expect(u.searchParams.get("limit")).toBe(String(SUMMARY_PAGE_SIZE));
      expect(u.searchParams.get("timeEnd")).toBe(out.timeEnd);
      expect(u.searchParams.get("timeStart")).toBe(out.timeStart);
    }
    expect(Date.parse(out.timeEnd) - Date.parse(out.timeStart)).toBe(7 * 24 * 3600 * 1000);
    expect(out).toMatchObject({ total: 4500, scanned: 4500, complete: true, groupBy: "ip" });
    expect(out.groups[0].count).toBe(4500);
  });

  it("stops at the entry cap and says the result is partial", async () => {
    const fetchMock = stubLog(SUMMARY_MAX_ENTRIES * 3);
    const out = await run({ groupBy: "path" });
    expect(fetchMock.mock.calls.length).toBeLessThanOrEqual(SUMMARY_MAX_ENTRIES / SUMMARY_PAGE_SIZE + 1);
    expect(out.complete).toBe(false);
    expect(out.note).toContain("narrow");
  });

  it("returns upstream errors as tool errors", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response('{"message":"Forbidden"}', { status: 403 })));
    const result = await handlers.get("pangolin_summarize_request_logs")!({});
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain("403");
  });
});
