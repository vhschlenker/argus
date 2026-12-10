import { loadBlocklist } from "./blocklist.js";

export interface ArgusConfig {
  /** Base URL of the Pangolin Integration API, scheme://host[:port], no path (the client adds /v1). */
  pangolinApiUrl: string;
  /** Organization API key with read-only permissions. Required. */
  pangolinApiKey: string;
  /** Bearer token that Open WebUI must present to reach this MCP server. Required. */
  auditToken: string;
  /** TCP port for the Streamable HTTP endpoint. */
  port: number;
}

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value || value.trim() === "") {
    console.error(
      `argus: refusing to start, required environment variable ${name} is not set.`,
    );
    process.exit(1);
  }
  return value.trim();
}

export function loadConfig(): ArgusConfig {
  // Fail closed: without the API key every tool call would 401 anyway,
  // and without the audit token the server would be unauthenticated.
  const pangolinApiUrl = requireEnv("PANGOLIN_API_URL").replace(/\/+$/, "");
  const pangolinApiKey = requireEnv("PANGOLIN_API_KEY");
  const auditToken = requireEnv("AUDIT_TOKEN");

  let parsed: URL;
  try {
    parsed = new URL(pangolinApiUrl);
  } catch {
    console.error(
      `argus: refusing to start, PANGOLIN_API_URL is not a valid URL: ${pangolinApiUrl}`,
    );
    process.exit(1);
  }
  // Request URLs are built from absolute API paths, which silently drops any
  // path prefix in the base URL — reject that misconfiguration up front.
  if (parsed.pathname !== "/") {
    console.error(
      `argus: refusing to start, PANGOLIN_API_URL must not include a path (got '${parsed.pathname}'); only scheme://host[:port] is supported, the /v1 prefix is added automatically.`,
    );
    process.exit(1);
  }

  const portRaw = process.env.PORT?.trim();
  const port = portRaw ? Number(portRaw) : 8001;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error(
      `argus: refusing to start, PORT must be an integer between 1 and 65535, got: '${portRaw ?? ""}'`,
    );
    process.exit(1);
  }

  try {
    loadBlocklist();
  } catch (error) {
    console.error(
      `argus: refusing to start, PANGOLIN_BLOCKLIST_EXTRA contains an invalid regex: ${String(error)}`,
    );
    process.exit(1);
  }

  return { pangolinApiUrl, pangolinApiKey, auditToken, port };
}
