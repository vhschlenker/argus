export interface ArgusConfig {
  /** Base URL of the Pangolin Integration API, no trailing slash. */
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
  const pangolinApiUrl = (
    process.env.PANGOLIN_API_URL ?? "https://api.example.com"
  ).replace(/\/+$/, "");

  return {
    pangolinApiUrl,
    // Fail closed: without the API key every tool call would 401 anyway,
    // and without the audit token the server would be unauthenticated.
    pangolinApiKey: requireEnv("PANGOLIN_API_KEY"),
    auditToken: requireEnv("AUDIT_TOKEN"),
    port: Number(process.env.PORT ?? 8001),
  };
}
