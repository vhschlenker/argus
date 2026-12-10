import { afterEach, describe, expect, it, vi } from "vitest";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ArgusConfig } from "../src/config.js";
import { errorResult, registerTools } from "../src/tools.js";
import { PangolinClientError } from "../src/pangolin.js";
import { REDACTED } from "../src/redaction.js";

type Handler = (args: Record<string, unknown>) => Promise<{
  content: Array<{ text: string }>;
  isError?: boolean;
}>;

const config: ArgusConfig = {
  pangolinApiUrl: "https://api.example.com",
  pangolinApiKey: "k",
  auditToken: "t".repeat(64),
  port: 8001,
};

function collectTools(): Map<string, Handler> {
  const tools = new Map<string, Handler>();
  const fake = {
    tool: (name: string, _desc: string, _schema: unknown, handler: Handler) => {
      tools.set(name, handler);
    },
  };
  registerTools(fake as unknown as McpServer, config);
  return tools;
}

/** Call a tool with a stubbed fetch; return the requested URL. */
async function call(name: string, args: Record<string, unknown>): Promise<URL> {
  const fetchMock = vi.fn(async () => new Response('{"data":{}}', { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  const result = await collectTools().get(name)!(args);
  expect(result.isError, result.content[0]?.text).toBeFalsy();
  expect(fetchMock).toHaveBeenCalledTimes(1);
  return new URL((fetchMock.mock.calls[0] as unknown as [string])[0]);
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("errorResult", () => {
  it("redacts secrets in unexpected internal errors", () => {
    const result = errorResult(new Error("boom with Bearer abc123def456ghi789"));
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain(REDACTED);
    expect(result.content[0]!.text).not.toContain("abc123def456ghi789");
  });

  it("passes through already-redacted client errors", () => {
    const result = errorResult(new PangolinClientError("HTTP 404: not found", 404));
    expect(result.content[0]!.text).toBe("HTTP 404: not found");
  });
});

describe("roles and users filters", () => {
  it("passes query, sort and order to /roles", async () => {
    const url = await call("pangolin_list_roles", {
      orgId: "home",
      query: "admin",
      sort_by: "name",
      order: "desc",
    });
    expect(url.pathname).toBe("/v1/org/home/roles");
    expect(Object.fromEntries(url.searchParams)).toEqual({
      query: "admin",
      sort_by: "name",
      order: "desc",
    });
  });

  it("passes query and idp_id to /users", async () => {
    const url = await call("pangolin_list_users", { orgId: "home", query: "vhs", idp_id: "internal" });
    expect(url.pathname).toBe("/v1/org/home/users");
    expect(url.searchParams.get("query")).toBe("vhs");
    expect(url.searchParams.get("idp_id")).toBe("internal");
  });
});
