import type { ArgusConfig } from "./config.js";
import { pangolinGet, PangolinClientError } from "./pangolin.js";
import { redactString } from "./redaction.js";
import { z } from "zod";

/**
 * Read-only audit tool surface for the Pangolin Integration API.
 *
 * Every tool is a GET against the upstream API. Paths and query parameters
 * follow the vendored OpenAPI specification in specs/pangolin-openapi.json.
 * Responses pass through the central redaction layer before they are
 * returned to the LLM.
 */

export function registerTools(
  server: import("@modelcontextprotocol/sdk/server/mcp.js").McpServer,
  config: ArgusConfig,
): void {
  const get = (path: string, query?: Record<string, string | number | boolean | undefined>) =>
    pangolinGet(config.pangolinApiUrl, config.pangolinApiKey, path, query);

  const json = async (path: string, query?: Record<string, string | number | boolean | undefined>) => {
    try {
      return {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify(await get(path, query), null, 2),
          },
        ],
      };
    } catch (error) {
      return errorResult(error);
    }
  };

  server.tool(
    "pangolin_list_orgs",
    "List all organizations visible to the API key. Read-only.",
    {
      limit: z.string().optional().describe("Maximum number of results"),
      offset: z.string().optional().describe("Offset into the result list"),
    },
    async ({ limit, offset }) => json("/orgs", { limit, offset }),
  );

  server.tool(
    "pangolin_list_sites",
    "List the sites (Pangolin instances behind this Pangolin) of an organization, including online status. Read-only.",
    {
      orgId: z.string().describe("Organization ID, e.g. from pangolin_list_orgs"),
      page: z.number().int().min(1).optional().describe("Page number"),
      pageSize: z.number().int().min(1).optional().describe("Results per page"),
      online: z.boolean().optional().describe("Filter by online status"),
    },
    async ({ orgId, page, pageSize, online }) =>
      json(`/org/${encodeURIComponent(orgId)}/sites`, { page, pageSize, online }),
  );

  server.tool(
    "pangolin_list_resources",
    "List the resources (proxied services) of an organization, including auth state, protocol and health status. Read-only.",
    {
      orgId: z.string().describe("Organization ID"),
      page: z.number().int().min(1).optional().describe("Page number"),
      pageSize: z.number().int().min(1).optional().describe("Results per page"),
      enabled: z.boolean().optional().describe("Filter by enabled state"),
      siteId: z.number().int().optional().describe("Filter by site ID"),
    },
    async ({ orgId, page, pageSize, enabled, siteId }) =>
      json(`/org/${encodeURIComponent(orgId)}/resources`, {
        page,
        pageSize,
        enabled,
        siteId,
      }),
  );

  server.tool(
    "pangolin_list_rules",
    "List the access rules attached to a resource. Read-only.",
    {
      resourceId: z.number().int().positive().describe("Resource ID"),
      limit: z.string().optional().describe("Maximum number of results"),
      offset: z.string().optional().describe("Offset into the result list"),
    },
    async ({ resourceId, limit, offset }) =>
      json(`/resource/${resourceId}/rules`, { limit, offset }),
  );

  server.tool(
    "pangolin_list_roles",
    "List the roles of an organization, including SSH sudo mode and device approval settings. Read-only.",
    {
      orgId: z.string().describe("Organization ID"),
      page: z.number().int().min(1).optional().describe("Page number"),
      pageSize: z.number().int().min(1).optional().describe("Results per page"),
      query: z.string().optional().describe("Filter roles by name"),
      sort_by: z.enum(["name"]).optional().describe("Field to sort by"),
      order: z.enum(["asc", "desc"]).optional().describe("Sort order"),
    },
    async ({ orgId, page, pageSize, query, sort_by, order }) =>
      json(`/org/${encodeURIComponent(orgId)}/roles`, { page, pageSize, query, sort_by, order }),
  );

  server.tool(
    "pangolin_list_users",
    "List the users of an organization. Read-only.",
    {
      orgId: z.string().describe("Organization ID"),
      page: z.number().int().min(1).optional().describe("Page number"),
      pageSize: z.number().int().min(1).optional().describe("Results per page"),
      query: z.string().optional().describe("Search users"),
      sort_by: z.enum(["username"]).optional().describe("Field to sort by"),
      order: z.enum(["asc", "desc"]).optional().describe("Sort order"),
      idp_id: z
        .string()
        .optional()
        .describe('Filter by identity provider ID, or "internal" for internal users'),
    },
    async ({ orgId, page, pageSize, query, sort_by, order, idp_id }) =>
      json(`/org/${encodeURIComponent(orgId)}/users`, {
        page,
        pageSize,
        query,
        sort_by,
        order,
        idp_id,
      }),
  );

  server.tool(
    "pangolin_list_domains",
    "List the domains attached to an organization. Read-only.",
    {
      orgId: z.string().describe("Organization ID"),
      limit: z.string().optional().describe("Maximum number of results"),
      offset: z.string().optional().describe("Offset into the result list"),
    },
    async ({ orgId, limit, offset }) =>
      json(`/org/${encodeURIComponent(orgId)}/domains`, { limit, offset }),
  );

  server.tool(
    "pangolin_get_access_logs",
    "Read the access log of an organization (recent connections to resources). Useful for security audits. Read-only.",
    {
      orgId: z.string().describe("Organization ID"),
      timeStart: z
        .string()
        .optional()
        .describe("Filter: logs since this timestamp"),
      timeEnd: z
        .string()
        .optional()
        .describe("Filter: logs until this timestamp"),
      limit: z.string().optional().describe("Maximum number of results"),
      offset: z.string().optional().describe("Offset into the result list"),
    },
    async ({ orgId, timeStart, timeEnd, limit, offset }) =>
      json(`/org/${encodeURIComponent(orgId)}/logs/access`, {
        timeStart,
        timeEnd,
        limit,
        offset,
      }),
  );

  server.tool(
    "pangolin_read",
    "Perform a read-only GET against any documented Pangolin Integration API endpoint. Use this for endpoints without a dedicated tool; only GET paths from the Pangolin API spec are allowed, and known secret-returning endpoints are blocked.",
    {
      path: z
        .string()
        .describe(
          "Absolute API path without the /v1 prefix, with parameters filled in, e.g. /org/home/clients",
        ),
      query: z
        .record(z.string(), z.string())
        .optional()
        .describe("Optional query parameters as a JSON object of strings"),
    },
    async ({ path, query }) => json(path, query),
  );
}

export function errorResult(error: unknown) {
  const message =
    error instanceof PangolinClientError
      ? error.message
      : `internal error: ${redactString(String(error))}`;
  return {
    content: [{ type: "text" as const, text: message }],
    isError: true,
  };
}
