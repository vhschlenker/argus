import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ArgusConfig } from "../src/config.js";
import { PangolinClientError } from "../src/pangolin.js";
import { REDACTED } from "../src/redaction.js";
import { errorResult, registerTools, serverInstructions } from "../src/tools.js";
import { DEFAULT_USERNAME } from "../src/truenas-config.js";
import spec from "../specs/pangolin-openapi.json" with { type: "json" };

type Handler = (args: Record<string, unknown>) => Promise<{
  content: Array<{ text: string }>;
  isError?: boolean;
}>;

const config: ArgusConfig = {
  pangolinApiUrl: "https://api.example.com",
  pangolinApiKey: "k",
  pangolinOrgId: "home",
  auditToken: "t".repeat(64),
  port: 8001,
};

const handlers = new Map<string, Handler>();
const schemas = new Map<string, Record<string, z.ZodType>>();
registerTools(
  {
    tool: (name: string, _desc: string, schema: Record<string, z.ZodType>, handler: Handler) => {
      handlers.set(name, handler);
      schemas.set(name, schema);
    },
  } as unknown as McpServer,
  config,
);

const paths = spec.paths as unknown as Record<string, { get?: unknown }>;

/** Single source of truth: every dedicated tool and the spec GET it calls. */
const TOOL_PATHS: Record<string, string> = {
  pangolin_get_org_security_settings: "/org/{orgId}",
  pangolin_get_resource_access: "/resource/{resourceId}/policies",
  pangolin_list_share_links: "/org/{orgId}/access-tokens",
  pangolin_list_resource_sessions: "/org/{orgId}/resource-sessions",
  pangolin_list_invitations: "/org/{orgId}/invitations",
  pangolin_get_request_analytics: "/org/{orgId}/logs/analytics",
  pangolin_list_sites: "/org/{orgId}/sites",
  pangolin_list_resources: "/org/{orgId}/resources",
  pangolin_list_private_resources: "/org/{orgId}/private-resources",
  pangolin_list_rules: "/resource/{resourceId}/rules",
  pangolin_list_roles: "/org/{orgId}/roles",
  pangolin_list_users: "/org/{orgId}/users",
  pangolin_list_domains: "/org/{orgId}/domains",
  pangolin_get_access_logs: "/org/{orgId}/logs/access",
  pangolin_get_request_logs: "/org/{orgId}/logs/request",
  pangolin_summarize_request_logs: "/org/{orgId}/logs/request",
  pangolin_get_connection_logs: "/org/{orgId}/logs/connection",
  pangolin_get_action_logs: "/org/{orgId}/logs/action",
  pangolin_get_ssh_sessions: "/org/{orgId}/logs/ssh",
  pangolin_get_ssh_session_commands: "/org/{orgId}/logs/ssh/{sshSessionLogId}/commands",
  pangolin_list_clients: "/org/{orgId}/clients",
  pangolin_list_user_devices: "/org/{orgId}/user-devices",
  pangolin_list_resource_policies: "/org/{orgId}/resource-policies",
  pangolin_get_resource_whitelist: "/resource/{resourceId}/whitelist",
};
// Tool parameters handled in argus, not sent upstream.
const LOCAL_PARAMS: Record<string, string[]> = { pangolin_summarize_request_logs: ["groupBy", "top"] };
// orgId comes from the config ("home"), not from the tool call.
const PATH_PARAMS: Record<string, string | number> = { orgId: "home", resourceId: 12, sshSessionLogId: 42 };

/** Call a tool with a stubbed fetch; return the requested URL. */
async function call(name: string, args: Record<string, unknown>): Promise<URL> {
  const fetchMock = vi.fn(async (_url: URL) => new Response('{"data":{}}'));
  vi.stubGlobal("fetch", fetchMock);
  const result = await handlers.get(name)!(args);
  expect(result.isError, result.content[0]?.text).toBeFalsy();
  expect(fetchMock).toHaveBeenCalledTimes(1);
  return new URL(String(fetchMock.mock.calls[0]![0]));
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("tools", () => {
  it("registers exactly the dedicated tools plus pangolin_read", () => {
    expect([...handlers.keys()].sort()).toEqual(
      [...Object.keys(TOOL_PATHS), "pangolin_get_private_resource_access", "pangolin_read"].sort(),
    );
  });

  it("pangolin_get_private_resource_access combines roles, users and clients, each failing on its own", async () => {
    const fetchMock = vi.fn(async (url: URL) =>
      String(url).endsWith("/users")
        ? new Response('{"message":"Forbidden"}', { status: 403 })
        : new Response(`{"data":{"from":"${new URL(String(url)).pathname}"}}`),
    );
    vi.stubGlobal("fetch", fetchMock);
    const result = await handlers.get("pangolin_get_private_resource_access")!({ siteResourceId: 7 });
    expect(result.isError).toBeFalsy();
    const body = JSON.parse(result.content[0]!.text);
    expect(body.roles.data.from).toBe("/v1/private-resource/7/roles");
    expect(body.clients.data.from).toBe("/v1/private-resource/7/clients");
    expect(body.users.error).toContain("403");
    for (const path of ["roles", "users", "clients"]) {
      expect(paths["/private-resource/{resourceId}/" + path]?.get, path).toBeDefined();
    }
  });

  // A refused path (blocklist, allowlist, charset) would surface as isError.
  it.each(Object.entries(TOOL_PATHS))("%s calls GET /v1%s", async (name, template) => {
    const args = Object.fromEntries(
      [...template.matchAll(/\{(\w+)\}/g)]
        .filter(([, param]) => param !== "orgId")
        .map(([, param]) => [param!, PATH_PARAMS[param!]]),
    );
    const expected = template.replace(/\{(\w+)\}/g, (_m, param: string) => String(PATH_PARAMS[param]));
    expect((await call(name, args)).pathname).toBe(`/v1${expected}`);
  });

  it("forwards set filters as query parameters and drops unset ones", async () => {
    const url = await call("pangolin_get_ssh_sessions", {
      transport: "browser",
      username: "vhs",
      timeStart: "2026-12-01T00:00:00Z",
      userId: undefined,
    });
    expect(Object.fromEntries(url.searchParams)).toEqual({
      transport: "browser",
      username: "vhs",
      timeStart: "2026-12-01T00:00:00Z",
    });
  });

  it("lists clients and user devices in every status unless the model narrows it", async () => {
    expect((await call("pangolin_list_clients", {})).searchParams.get("status")).toBe("active,blocked,archived");
    expect((await call("pangolin_list_user_devices", {})).searchParams.get("status")).toBe(
      "active,pending,denied,blocked,archived",
    );
    expect((await call("pangolin_list_user_devices", { status: "blocked" })).searchParams.get("status")).toBe("blocked");
    // Every default value must be one the spec enumerates.
    for (const [path, name] of [["/org/{orgId}/clients", "pangolin_list_clients"], ["/org/{orgId}/user-devices", "pangolin_list_user_devices"]] as const) {
      const allowed = JSON.stringify((paths[path] as { get: { parameters: Array<{ name: string; schema: unknown }> } }).get.parameters.find((p) => p.name === "status")!.schema);
      for (const value of (await call(name, {})).searchParams.get("status")!.split(",")) expect(allowed, `${name}: ${value}`).toContain(`"${value}"`);
    }
  });

  it("gives the model no orgId parameter and names the configured org for pangolin_read", () => {
    for (const [name, schema] of schemas) expect(Object.keys(schema), name).not.toContain("orgId");
    expect(schemas.get("pangolin_read")!.path!.description).toContain("/org/home/");
  });
});

describe("serverInstructions", () => {
  // Open WebUI appends these to the system prompt; the tool names must exist
  // or the model is pointed at tools it can't call.
  const text = serverInstructions(config);
  it("names the org, argus's TrueNAS account and only real pangolin-audit tools", () => {
    expect(text).toContain('"home"');
    expect(text).toContain(`"${DEFAULT_USERNAME}"`);
    expect(text).toContain(REDACTED);
    for (const [name] of text.matchAll(/\bpangolin_\w+/g)) expect(handlers.has(name), name).toBe(true);
  });
});

describe("errorResult", () => {
  it("redacts secrets in unexpected internal errors", () => {
    const result = errorResult(new Error("boom with Bearer abc123def456ghi789"));
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain(REDACTED);
    expect(result.content[0]!.text).not.toContain("abc123def456ghi789");
  });

  it("passes through already-redacted client errors", () => {
    expect(errorResult(new PangolinClientError("HTTP 404: not found", 404)).content[0]!.text).toBe(
      "HTTP 404: not found",
    );
  });
});

// Every dedicated tool's parameters must exist in the vendored spec with a
// compatible type, so a regenerated spec that renames or retypes a parameter
// fails here instead of silently sending ignored query strings.
describe("tool parameters match the vendored spec", () => {
  type Param = { name: string; in: string; schema: Record<string, unknown> };
  const paths = spec.paths as unknown as Record<string, { get?: { parameters?: Param[] } }>;

  // Unwrap .optional() to the base zod type.
  function baseType(schema: z.ZodType): { type: string; values?: string[] } {
    let inner: z.ZodType = schema;
    while (inner instanceof z.ZodOptional) inner = inner.unwrap() as z.ZodType;
    if (inner instanceof z.ZodEnum) return { type: "enum", values: inner.options as string[] };
    if (inner instanceof z.ZodNumber) return { type: "number" };
    if (inner instanceof z.ZodBoolean) return { type: "boolean" };
    if (inner instanceof z.ZodString) return { type: "string" };
    return { type: "other" };
  }

  function specTypes(schema: Record<string, unknown>): string[] {
    if (Array.isArray(schema.anyOf)) return (schema.anyOf as Array<Record<string, unknown>>).flatMap(specTypes);
    return [String(schema.type)];
  }

  it.each(Object.entries(TOOL_PATHS))("%s -> %s", (tool, path) => {
    const op = paths[path]?.get;
    expect(op, `spec has no GET ${path}`).toBeDefined();
    const params = new Map((op!.parameters ?? []).map((p) => [p.name, p]));
    for (const [name, schema] of Object.entries(schemas.get(tool)!)) {
      if (LOCAL_PARAMS[tool]?.includes(name)) continue;
      const param = params.get(name);
      expect(param, `${tool}: '${name}' is not a parameter of GET ${path}`).toBeDefined();
      expect(param!.in, `${tool}: '${name}' location`).toBe(path.includes(`{${name}}`) ? "path" : "query");
      // Path params are strings on the wire whatever either side declares
      // (Pangolin documents some numeric IDs as string and coerces them).
      if (param!.in === "path") continue;
      const ours = baseType(schema);
      const theirs = specTypes(param!.schema);
      if (ours.type === "number") expect(theirs.some((t) => t === "integer" || t === "number"), `${tool}.${name}`).toBe(true);
      if (ours.type === "boolean") expect(theirs, `${tool}.${name}`).toContain("boolean");
      if (ours.type === "enum") expect(param!.schema.enum, `${tool}.${name}`).toEqual(ours.values);
      // Strings may carry comma-separated lists where the spec says array.
      if (ours.type === "string") {
        expect(theirs.some((t) => t === "string" || t === "array"), `${tool}.${name}: spec type ${theirs}`).toBe(true);
      }
    }
  });
});
