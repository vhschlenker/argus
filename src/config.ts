import { loadBlocklist } from "./blocklist.js";

export interface ArgusConfig {
  /** Base URL of the Pangolin Integration API, scheme://host[:port], no path (the client adds /v1). */
  pangolinApiUrl: string;
  /** Organization API key with read-only permissions. Required. */
  pangolinApiKey: string;
  /** The organization that API key belongs to; every tool targets it. Required. */
  pangolinOrgId: string;
  /** Bearer token that Open WebUI must present to reach this MCP server. Required. */
  auditToken: string;
  /** TCP port for the Streamable HTTP endpoint. */
  port: number;
}

/** Minimum bearer token length; `openssl rand -hex 32` yields 64. */
const MIN_TOKEN_LENGTH = 32;

/** Pangolin's own orgId rule (server/routers/org/createOrg.ts), max 32 chars. */
const ORG_ID = /^[a-z0-9_]+(-[a-z0-9_]+)*$/;

function refuse(reason: string): never {
  console.error(`argus: refusing to start, ${reason}`);
  process.exit(1);
}

function requireEnv(name: string): string {
  const value = process.env[name]?.trim();
  return value || refuse(`required environment variable ${name} is not set.`);
}

/**
 * Why a bearer token is unusable, or undefined if it is fine. Rejects the
 * __PLACEHOLDER__ values from deploy/truenas-custom-app.yml.example (public
 * in the repo, so a known token) and anything too short to be random.
 */
export function weakTokenReason(token: string): string | undefined {
  if (/^__.*__$/.test(token)) {
    return "is still the __PLACEHOLDER__ from the example file";
  }
  if (token.length < MIN_TOKEN_LENGTH) {
    return `is shorter than ${MIN_TOKEN_LENGTH} characters (generate one with: openssl rand -hex 32)`;
  }
  return undefined;
}

/** Fails closed: any missing or invalid setting stops the process. */
export function loadConfig(): ArgusConfig {
  const pangolinApiUrl = requireEnv("PANGOLIN_API_URL").replace(/\/+$/, "");
  const pangolinApiKey = requireEnv("PANGOLIN_API_KEY");
  const auditToken = requireEnv("AUDIT_TOKEN");
  const weak = weakTokenReason(auditToken);
  if (weak) refuse(`AUDIT_TOKEN ${weak}.`);
  const pangolinOrgId = requireEnv("PANGOLIN_ORG_ID");
  if (!ORG_ID.test(pangolinOrgId) || pangolinOrgId.length > 32) {
    refuse(
      `PANGOLIN_ORG_ID is not a valid Pangolin organization ID (lowercase letters, digits, underscores, single hyphens, max 32): ${pangolinOrgId}`,
    );
  }

  if (!URL.canParse(pangolinApiUrl)) {
    refuse(`PANGOLIN_API_URL is not a valid URL: ${pangolinApiUrl}`);
  }
  const { protocol, pathname } = new URL(pangolinApiUrl);
  if (protocol !== "https:") {
    refuse(`PANGOLIN_API_URL must use https (the API key is sent with every request), got: ${protocol}`);
  }
  // Request URLs are built from absolute API paths, which silently drops any
  // path prefix in the base URL — reject that misconfiguration up front.
  if (pathname !== "/") {
    refuse(
      `PANGOLIN_API_URL must not include a path (got '${pathname}'); only scheme://host[:port] is supported, the /v1 prefix is added automatically.`,
    );
  }

  const portRaw = process.env.PORT?.trim();
  const port = portRaw ? Number(portRaw) : 8001;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    refuse(`PORT must be an integer between 1 and 65535, got: '${portRaw ?? ""}'`);
  }

  try {
    loadBlocklist();
  } catch (error) {
    refuse(`PANGOLIN_BLOCKLIST_EXTRA contains an invalid regex: ${String(error)}`);
  }

  return { pangolinApiUrl, pangolinApiKey, pangolinOrgId, auditToken, port };
}
