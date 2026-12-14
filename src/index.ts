import express from "express";
import { createHash, timingSafeEqual } from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { loadConfig } from "./config.js";
import { registerTools, serverInstructions } from "./tools.js";

const config = loadConfig();

function bearerMatches(provided: string | undefined): boolean {
  if (!provided) return false;
  const a = createHash("sha256").update(provided).digest();
  const b = createHash("sha256").update(config.auditToken).digest();
  return timingSafeEqual(a, b);
}

function requireAuth(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction,
): void {
  const header = req.headers.authorization;
  if (header?.startsWith("Bearer ") && bearerMatches(header.slice(7))) {
    next();
    return;
  }
  res.status(401).json({ error: "unauthorized" });
}

function buildServer(): McpServer {
  const server = new McpServer(
    { name: "argus-pangolin-audit", version: "0.1.0" },
    { capabilities: { logging: {} }, instructions: serverInstructions(config) },
  );
  registerTools(server, config);
  return server;
}

const app = express();
app.use(express.json({ limit: "1mb" }));

// Unauthenticated health probe for container orchestration and smoke tests.
app.get("/healthz", (_req, res) => {
  res.json({ ok: true, server: "argus-pangolin-audit" });
});

app.get("/mcp", requireAuth, (_req, res) => {
  // Stateless server: sessions and GET-based SSE streams are not used.
  res.status(405).json({
    jsonrpc: "2.0",
    error: { code: -32000, message: "Method not allowed: use POST" },
  });
});

app.post("/mcp", requireAuth, async (req, res) => {
  const started = Date.now();
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });
  res.on("close", () => {
    void transport.close();
  });

  try {
    // A fresh server instance per request: no shared state between calls.
    const server = buildServer();
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (error) {
    console.error(
      JSON.stringify({
        ts: new Date().toISOString(),
        event: "mcp_request_error",
        error: String(error),
      }),
    );
    if (!res.headersSent) {
      res.status(500).json({
        jsonrpc: "2.0",
        error: { code: -32603, message: "Internal error" },
      });
    }
  } finally {
    console.log(
      JSON.stringify({
        ts: new Date().toISOString(),
        event: "mcp_request",
        durationMs: Date.now() - started,
      }),
    );
  }
});

// Express 5 hands startup errors (e.g. EADDRINUSE) to this callback instead
// of throwing; without the check the process would log "listening" with no
// socket. Express 4 never passes an error here and crashes on its own.
app.listen(config.port, (error?: Error) => {
  if (error) {
    console.error(`argus: refusing to start, cannot listen on port ${config.port}: ${error.message}`);
    process.exit(1);
  }
  console.log(
    JSON.stringify({
      ts: new Date().toISOString(),
      event: "listening",
      port: config.port,
      endpoint: "/mcp",
      pangolinApiUrl: config.pangolinApiUrl,
    }),
  );
});
