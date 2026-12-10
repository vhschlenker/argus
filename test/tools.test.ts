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

describe("audit tools", () => {
  it("registers the expected tool set", () => {
    expect([...collectTools().keys()].sort()).toEqual([
      "pangolin_get_access_logs",
      "pangolin_get_action_logs",
      "pangolin_get_resource_whitelist",
      "pangolin_get_ssh_session_commands",
      "pangolin_get_ssh_sessions",
      "pangolin_list_clients",
      "pangolin_list_domains",
      "pangolin_list_orgs",
      "pangolin_list_resource_policies",
      "pangolin_list_resources",
      "pangolin_list_roles",
      "pangolin_list_rules",
      "pangolin_list_sites",
      "pangolin_list_user_devices",
      "pangolin_list_users",
      "pangolin_read",
    ]);
  });

  // Every dedicated tool must call an allowlisted, non-blocked path (a
  // refused path would surface as isError in call()).
  it.each([
    ["pangolin_list_orgs", {}, "/v1/orgs"],
    ["pangolin_list_sites", { orgId: "home" }, "/v1/org/home/sites"],
    ["pangolin_list_resources", { orgId: "home" }, "/v1/org/home/resources"],
    ["pangolin_list_rules", { resourceId: 12 }, "/v1/resource/12/rules"],
    ["pangolin_list_roles", { orgId: "home" }, "/v1/org/home/roles"],
    ["pangolin_list_users", { orgId: "home" }, "/v1/org/home/users"],
    ["pangolin_list_domains", { orgId: "home" }, "/v1/org/home/domains"],
    ["pangolin_get_access_logs", { orgId: "home" }, "/v1/org/home/logs/access"],
    ["pangolin_get_action_logs", { orgId: "home" }, "/v1/org/home/logs/action"],
    ["pangolin_get_ssh_sessions", { orgId: "home" }, "/v1/org/home/logs/ssh"],
    ["pangolin_get_ssh_session_commands", { orgId: "home", sshSessionLogId: 42 }, "/v1/org/home/logs/ssh/42/commands"],
    ["pangolin_list_clients", { orgId: "home" }, "/v1/org/home/clients"],
    ["pangolin_list_user_devices", { orgId: "home" }, "/v1/org/home/user-devices"],
    ["pangolin_list_resource_policies", { orgId: "home" }, "/v1/org/home/resource-policies"],
    ["pangolin_get_resource_whitelist", { resourceId: 12 }, "/v1/resource/12/whitelist"],
  ] as const)("%s calls %s", async (name, args, path) => {
    const url = await call(name, { ...args });
    expect(url.pathname).toBe(path);
  });

  it("forwards filters as query parameters", async () => {
    const url = await call("pangolin_get_ssh_sessions", {
      orgId: "home",
      transport: "browser",
      username: "vhs",
      timeStart: "2026-12-01T00:00:00Z",
    });
    expect(Object.fromEntries(url.searchParams)).toEqual({
      transport: "browser",
      username: "vhs",
      timeStart: "2026-12-01T00:00:00Z",
    });
    const devices = await call("pangolin_list_user_devices", { orgId: "home", status: "pending,denied" });
    expect(devices.searchParams.get("status")).toBe("pending,denied");
  });

  it("encodes orgId so it cannot inject path segments", async () => {
    const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const result = await collectTools().get("pangolin_list_clients")!({ orgId: "home/../api-keys" });
    expect(result.isError).toBe(true);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
